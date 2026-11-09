/*
 * Copyright (C) 2026 VoltageOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "TrackerShieldCore.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>

namespace android {
namespace net {
namespace trackershield {

bool parseLine(const std::string& line, Entry* out) {
    if (out == nullptr || line.size() < 5) {
        return false;
    }
    const char type = line[0];
    if (type != 'E' && type != 'S') {
        return false;
    }
    const size_t first = line.find(' ');
    if (first == std::string::npos) {
        return false;
    }
    const size_t maskAt = line.find(' ', first + 1);
    if (maskAt == std::string::npos) {
        return false;
    }
    const std::string host = line.substr(first + 1, maskAt - first - 1);
    if (host.empty() || host.size() > 253) {
        return false;
    }
    const int32_t mask = static_cast<int32_t>(strtol(line.c_str() + maskAt + 1, nullptr, 10));
    if (mask <= 0) {
        return false;
    }
    int32_t trackerId = -1;
    const size_t idAt = line.find(' ', maskAt + 1);
    if (idAt != std::string::npos) {
        trackerId = static_cast<int32_t>(strtol(line.c_str() + idAt + 1, nullptr, 10));
    }
    out->host = normalizeHost(host);
    out->suffix = type == 'S';
    out->mask = mask;
    out->trackerId = trackerId;
    return !out->host.empty();
}

size_t parseTable(const char* data, size_t size, std::vector<Entry>* out) {
    if (out == nullptr) {
        return 0;
    }
    out->clear();
    if (data == nullptr || size == 0) {
        return 0;
    }
    size_t pos = 0;
    while (pos < size) {
        size_t end = pos;
        while (end < size && data[end] != '\n') {
            end++;
        }
        const size_t length = end - pos;
        if (length > 0 && length < 1024) {
            const std::string line(data + pos, length);
            if (line[0] != '#') {
                Entry entry;
                if (parseLine(line, &entry)) {
                    out->push_back(entry);
                }
            }
        }
        pos = end + 1;
    }
    std::sort(out->begin(), out->end(), [](const Entry& a, const Entry& b) {
        return a.host > b.host;
    });
    return out->size();
}

std::string normalizeHost(const std::string& host) {
    std::string out(host);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (out.size() > 1 && out.back() == '.') {
        out.pop_back();
    }
    return out;
}

int32_t effectiveUid(int32_t uid) {
    const int32_t appId = uid % kPerUserRange;
    if (appId >= kFirstSandboxAppId && appId < kFirstSandboxAppId + kFirstAppId) {
        return uid - kFirstAppId;
    }
    return uid;
}

bool isAppUid(int32_t uid) {
    const int32_t appId = uid % kPerUserRange;
    if (appId >= kFirstSandboxAppId && appId < kFirstSandboxAppId + kFirstAppId) {
        return true;
    }
    return appId >= kFirstAppId;
}

int32_t maskForUid(const Policy& policy, int32_t uid) {
    const int32_t app = effectiveUid(uid);
    for (const auto& entry : policy.uidMasks) {
        if (entry.first == app) {
            return entry.second;
        }
    }
    return policy.defaultMask;
}

namespace {

bool allowed(const Policy& policy, int32_t uid, int32_t trackerId) {
    const int32_t app = effectiveUid(uid);
    for (const auto& entry : policy.allowed) {
        if (entry.first == app && entry.second == trackerId) {
            return true;
        }
    }
    return false;
}

bool exemptUid(const Policy& policy, int32_t uid) {
    for (int32_t entry : policy.exemptUids) {
        if (entry == uid || entry == effectiveUid(uid)) {
            return true;
        }
    }
    return false;
}

bool exemptHost(const Policy& policy, const std::string& host) {
    for (const std::string& entry : policy.exemptHosts) {
        if (entry == host) {
            return true;
        }
    }
    return false;
}

}  // namespace

void Table::build(std::vector<Entry> entries) {
    mByHost.clear();
    mByHost.reserve(entries.size());
    for (const Entry& entry : entries) {
        mByHost[entry.host].push_back({entry.suffix, entry.mask, entry.trackerId});
    }
    mSize = entries.size();
}

size_t Table::size() const {
    return mSize;
}

bool Table::empty() const {
    return mByHost.empty();
}

int32_t Table::match(const std::string& host, int32_t mask) const {
    const auto exact = mByHost.find(host);
    if (exact != mByHost.end()) {
        for (const Row& row : exact->second) {
            if ((row.mask & mask) != 0) {
                return row.trackerId;
            }
        }
    }
    for (size_t dot = host.find('.'); dot != std::string::npos; dot = host.find('.', dot + 1)) {
        const auto entry = mByHost.find(host.substr(dot + 1));
        if (entry == mByHost.end()) {
            continue;
        }
        for (const Row& row : entry->second) {
            if (row.suffix && (row.mask & mask) != 0) {
                return row.trackerId;
            }
        }
    }
    return -1;
}

Verdict decide(const Policy& policy, const Table& table, int32_t uid,
               const std::string& rawHost) {
    const std::string host = normalizeHost(rawHost);
    Verdict verdict;
    if (!policy.enabled) {
        verdict.reason = "DISABLED";
        return verdict;
    }
    if (host.empty()) {
        verdict.reason = "NO_MATCH";
        return verdict;
    }
    if (!isAppUid(uid)) {
        verdict.reason = "NOT_APP_UID";
        return verdict;
    }
    if (exemptUid(policy, uid)) {
        verdict.reason = "CAPTIVE_APP";
        return verdict;
    }
    if (exemptHost(policy, host)) {
        verdict.reason = "CAPTIVE_HOST";
        return verdict;
    }
    const int32_t mask = maskForUid(policy, uid);
    verdict.mask = mask;
    if (mask == 0) {
        verdict.reason = "NO_MASK";
        return verdict;
    }
    const int32_t trackerId = table.match(host, mask);
    if (trackerId < 0) {
        verdict.reason = "NO_MATCH";
        return verdict;
    }
    verdict.trackerId = trackerId;
    if (allowed(policy, uid, trackerId)) {
        verdict.reason = "ALLOWED_TRACKER";
        return verdict;
    }
    verdict.block = true;
    verdict.reason = "BLOCKED";
    return verdict;
}

Verdict decide(const Policy& policy, const std::vector<Entry>& entries, int32_t uid,
               const std::string& host) {
    Table table;
    table.build(entries);
    return decide(policy, table, uid, host);
}

void BlockedCounters::increment(int32_t uid, int32_t trackerId) {
    const uint64_t key = (static_cast<uint64_t>(static_cast<uint32_t>(uid)) << 32) |
                         static_cast<uint32_t>(trackerId);
    std::lock_guard<std::mutex> lock(mMutex);
    const auto entry = mCounts.find(key);
    if (entry != mCounts.end()) {
        entry->second++;
        return;
    }
    if (mCounts.size() >= kMaxPairs) {
        mDropped++;
        return;
    }
    mCounts.emplace(key, 1);
}

std::vector<std::string> BlockedCounters::drain() {
    std::lock_guard<std::mutex> lock(mMutex);
    std::vector<std::string> out;
    out.reserve(mCounts.size());
    for (const auto& entry : mCounts) {
        out.push_back(std::to_string(static_cast<int32_t>(entry.first >> 32)) + "|" +
                      std::to_string(static_cast<int32_t>(entry.first & 0xffffffffu)) + "|" +
                      std::to_string(entry.second));
    }
    mCounts.clear();
    return out;
}

size_t BlockedCounters::pairs() {
    std::lock_guard<std::mutex> lock(mMutex);
    return mCounts.size();
}

uint64_t BlockedCounters::dropped() {
    std::lock_guard<std::mutex> lock(mMutex);
    return mDropped;
}

}  // namespace trackershield
}  // namespace net
}  // namespace android
