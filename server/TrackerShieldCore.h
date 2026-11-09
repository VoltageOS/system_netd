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

#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace android {
namespace net {
namespace trackershield {

constexpr int32_t kPerUserRange = 100000;
constexpr int32_t kFirstAppId = 10000;
constexpr int32_t kFirstSandboxAppId = 20000;

struct Entry {
    std::string host;
    bool suffix = false;
    int32_t mask = 0;
    int32_t trackerId = -1;
};

struct Policy {
    bool enabled = false;
    int32_t defaultMask = 0;
    std::vector<std::pair<int32_t, int32_t>> uidMasks;
    std::vector<std::pair<int32_t, int32_t>> allowed;
    std::vector<int32_t> exemptUids;
    std::vector<std::string> exemptHosts;
};

struct Verdict {
    bool block = false;
    std::string reason = "DISABLED";
    int32_t trackerId = -1;
    int32_t mask = 0;
};

class Table {
  public:
    void build(std::vector<Entry> entries);

    size_t size() const;

    bool empty() const;

    int32_t match(const std::string& host, int32_t mask) const;

  private:
    struct Row {
        bool suffix = false;
        int32_t mask = 0;
        int32_t trackerId = -1;
    };

    std::unordered_map<std::string, std::vector<Row>> mByHost;
    size_t mSize = 0;
};

bool parseLine(const std::string& line, Entry* out);

size_t parseTable(const char* data, size_t size, std::vector<Entry>* out);

std::string normalizeHost(const std::string& host);

int32_t effectiveUid(int32_t uid);

bool isAppUid(int32_t uid);

int32_t maskForUid(const Policy& policy, int32_t uid);

Verdict decide(const Policy& policy, const std::vector<Entry>& entries, int32_t uid,
               const std::string& host);

Verdict decide(const Policy& policy, const Table& table, int32_t uid, const std::string& host);

class BlockedCounters {
  public:
    static constexpr size_t kMaxPairs = 50000;

    void increment(int32_t uid, int32_t trackerId);

    std::vector<std::string> drain();

    size_t pairs();
    uint64_t dropped();

  private:
    std::mutex mMutex;
    std::unordered_map<uint64_t, uint64_t> mCounts;
    uint64_t mDropped = 0;
};

}  // namespace trackershield
}  // namespace net
}  // namespace android
