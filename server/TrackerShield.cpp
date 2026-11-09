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

#define LOG_TAG "TrackerShield"

#include "TrackerShield.h"

#include <android-base/logging.h>
#include <android/binder_auto_utils.h>
#include <android/binder_ibinder.h>
#include <android/binder_manager.h>
#include <android/binder_status.h>
#include <netd_resolv/resolv.h>
#include <private/android_filesystem_config.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <chrono>
#include <cstring>
#include <sstream>
#include <utility>

#include <aidl/org/voltageos/trackershield/BnTrackerShieldPolicy.h>
#include <aidl/org/voltageos/trackershield/ITrackerShieldPolicy.h>

namespace android {
namespace net {

namespace {

constexpr const char* kTablePath = "/system/etc/tracker-resolver/hosts.txt";
constexpr const char* kServiceName = "tracker_shield_policy";
constexpr size_t kMaxBlocked = 128;

bool isTrustedCaller() {
    const uid_t uid = AIBinder_getCallingUid();
    return uid == AID_SYSTEM || uid == AID_ROOT || uid == AID_SHELL;
}

std::string escapeJson(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c < 0x20 || c == 0x7f) {
            char escaped[7];
            snprintf(escaped, sizeof(escaped), "\\u%04x", c);
            out.append(escaped);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

class TrackerShieldPolicyService : public aidl::org::voltageos::trackershield::BnTrackerShieldPolicy {
  public:
    ndk::ScopedAStatus setPolicy(int32_t generation, bool enabled, int32_t defaultMask,
                                 const std::vector<int32_t>& uids,
                                 const std::vector<int32_t>& masks,
                                 const std::vector<int32_t>& allowUids,
                                 const std::vector<int32_t>& allowTrackerIds,
                                 const std::vector<int32_t>& exemptUids,
                                 const std::vector<std::string>& exemptHosts) override {
        if (!isTrustedCaller()) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        }
        TrackerShield::get().applyPolicy(generation, enabled, defaultMask, uids, masks, allowUids,
                                         allowTrackerIds, exemptUids, exemptHosts);
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus explain(int32_t uid, const std::string& host,
                               std::string* _aidl_return) override {
        if (!isTrustedCaller()) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        }
        *_aidl_return = TrackerShield::get().explain(uid, host.c_str());
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus clearPolicy() override {
        if (!isTrustedCaller()) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        }
        TrackerShield::get().clearPolicy();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus getAppliedGeneration(int32_t* _aidl_return) override {
        if (!isTrustedCaller()) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        }
        *_aidl_return = TrackerShield::get().appliedGeneration();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus isTableLoaded(bool* _aidl_return) override {
        if (!isTrustedCaller()) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        }
        *_aidl_return = TrackerShield::get().tableLoaded();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus getTableEntryCount(int32_t* _aidl_return) override {
        if (!isTrustedCaller()) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        }
        *_aidl_return = TrackerShield::get().tableEntryCount();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus drainBlocked(std::vector<std::string>* _aidl_return) override {
        if (!isTrustedCaller()) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        }
        *_aidl_return = TrackerShield::get().drainBlocked();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus drainBlockedCounts(std::vector<std::string>* _aidl_return) override {
        if (!isTrustedCaller()) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY);
        }
        *_aidl_return = TrackerShield::get().drainBlockedCounts();
        return ndk::ScopedAStatus::ok();
    }
};

}  // namespace

TrackerShield& TrackerShield::get() {
    static TrackerShield instance;
    return instance;
}

int TrackerShield::start() {
    loadTable();
    std::shared_ptr<TrackerShieldPolicyService> service =
            ndk::SharedRefBase::make<TrackerShieldPolicyService>();
    const binder_exception_t status = AServiceManager_addService(service->asBinder().get(),
                                                                 kServiceName);
    if (status != EX_NONE) {
        LOG(ERROR) << "cannot register " << kServiceName << ": " << status;
        return -1;
    }
    return 0;
}

void TrackerShield::loadTable() {
    std::lock_guard<std::mutex> load(mLoadMutex);
    if (mTable) {
        return;
    }
    const int fd = open(kTablePath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        LOG(INFO) << "no host table at " << kTablePath << ", blocking stays open";
        return;
    }
    struct stat info {};
    if (fstat(fd, &info) != 0 || info.st_size <= 0 || info.st_size > (16 * 1024 * 1024)) {
        close(fd);
        return;
    }
    void* mapped = mmap(nullptr, info.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        LOG(WARNING) << "cannot map host table";
        return;
    }
    const size_t size = static_cast<size_t>(info.st_size);
    std::vector<trackershield::Entry> entries;
    trackershield::parseTable(static_cast<const char*>(mapped), size, &entries);
    munmap(mapped, size);
    auto table = std::make_shared<trackershield::Table>();
    table->build(std::move(entries));
    const size_t count = table->size();
    {
        std::lock_guard<std::mutex> lock(mSnapshotMutex);
        mTable = std::move(table);
    }
    LOG(INFO) << count << " host table entries";
}

void TrackerShield::applyPolicy(int32_t generation, bool enabled, int32_t defaultMask,
                                const std::vector<int32_t>& uids,
                                const std::vector<int32_t>& masks,
                                const std::vector<int32_t>& allowUids,
                                const std::vector<int32_t>& allowTrackerIds,
                                const std::vector<int32_t>& exemptUids,
                                const std::vector<std::string>& exemptHosts) {
    loadTable();
    auto policy = std::make_shared<trackershield::Policy>();
    policy->enabled = enabled;
    policy->defaultMask = defaultMask;
    const size_t count = std::min(uids.size(), masks.size());
    policy->uidMasks.reserve(count);
    for (size_t i = 0; i < count; i++) {
        policy->uidMasks.push_back({uids[i], masks[i]});
    }
    const size_t allowed = std::min(allowUids.size(), allowTrackerIds.size());
    policy->allowed.reserve(allowed);
    for (size_t i = 0; i < allowed; i++) {
        policy->allowed.push_back({allowUids[i], allowTrackerIds[i]});
    }
    policy->exemptUids = exemptUids;
    policy->exemptHosts.reserve(exemptHosts.size());
    for (const std::string& host : exemptHosts) {
        const std::string lowered = trackershield::normalizeHost(host);
        if (!lowered.empty()) {
            policy->exemptHosts.push_back(lowered);
        }
    }
    {
        std::lock_guard<std::mutex> lock(mSnapshotMutex);
        mPolicy = std::move(policy);
        mGeneration.store(generation);
    }
    LOG(INFO) << "policy " << generation << " enabled=" << enabled << " default=0x" << std::hex
              << defaultMask << std::dec << " uids=" << count
              << " allowed=" << allowed << " exempt=" << exemptUids.size() << "/"
              << exemptHosts.size();
}

void TrackerShield::clearPolicy() {
    {
        std::lock_guard<std::mutex> lock(mSnapshotMutex);
        mPolicy = std::make_shared<trackershield::Policy>();
        mGeneration.store(0);
    }
}

std::vector<std::string> TrackerShield::drainBlocked() {
    std::lock_guard<std::mutex> lock(mBlockedMutex);
    std::vector<std::string> events(mBlocked.begin(), mBlocked.end());
    mBlocked.clear();
    return events;
}

int32_t TrackerShield::appliedGeneration() {
    return mGeneration.load();
}

std::vector<std::string> TrackerShield::drainBlockedCounts() {
    return mBlockedCounts.drain();
}

bool TrackerShield::tableLoaded() {
    std::lock_guard<std::mutex> lock(mSnapshotMutex);
    return mTable != nullptr;
}

int32_t TrackerShield::tableEntryCount() {
    std::lock_guard<std::mutex> lock(mSnapshotMutex);
    return mTable == nullptr ? 0 : static_cast<int32_t>(mTable->size());
}

std::string TrackerShield::explain(int32_t uid, const char* name) {
    std::shared_ptr<const trackershield::Policy> policy;
    std::shared_ptr<const trackershield::Table> table;
    {
        std::lock_guard<std::mutex> lock(mSnapshotMutex);
        policy = mPolicy;
        table = mTable;
    }
    const std::string host = trackershield::normalizeHost(name == nullptr ? std::string() : name);
    trackershield::Verdict verdict;
    if (policy != nullptr && table != nullptr) {
        verdict = trackershield::decide(*policy, *table, uid, host);
    }
    std::ostringstream out;
    out << "{\"verdict\":\"" << (verdict.block ? "BLOCK" : "ALLOW") << "\",\"reason\":\""
        << escapeJson(verdict.reason) << "\",\"uid\":" << uid << ",\"mask\":" << verdict.mask
        << ",\"trackerId\":" << verdict.trackerId << ",\"host\":\"" << escapeJson(host) << "\"}";
    return out.str();
}

bool TrackerShield::allowName(const android_net_context& netcontext, const char* name) {
    if (name == nullptr || name[0] == '\0') {
        return true;
    }
    std::shared_ptr<const trackershield::Policy> policy;
    std::shared_ptr<const trackershield::Table> table;
    {
        std::lock_guard<std::mutex> lock(mSnapshotMutex);
        policy = mPolicy;
        table = mTable;
    }
    if (policy == nullptr || !policy->enabled || table == nullptr || table->empty()) {
        return true;
    }
    const std::string host = trackershield::normalizeHost(name);
    const trackershield::Verdict verdict =
            trackershield::decide(*policy, *table, static_cast<int32_t>(netcontext.uid), host);
    if (!verdict.block) {
        return true;
    }
    const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    {
        std::lock_guard<std::mutex> lock(mBlockedMutex);
        mBlocked.push_back(std::to_string(static_cast<int32_t>(netcontext.uid)) + "|" +
                           std::to_string(now) + "|" + host);
        if (mBlocked.size() > kMaxBlocked) {
            mBlocked.pop_front();
        }
    }
    mBlockedCounts.increment(static_cast<int32_t>(netcontext.uid), verdict.trackerId);
    return false;
}

}  // namespace net
}  // namespace android
