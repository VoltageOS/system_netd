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

#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include <netdutils/StatusOr.h>

#include "TrackerShieldCore.h"

struct android_net_context;

namespace android {
namespace net {

class TrackerShield {
  public:
    static TrackerShield& get();

    int start();

    bool allowName(const android_net_context& netcontext, const char* name);

    std::string explain(int32_t uid, const char* name);

    void applyPolicy(int32_t generation, bool enabled, int32_t defaultMask,
                     const std::vector<int32_t>& uids, const std::vector<int32_t>& masks,
                     const std::vector<int32_t>& allowUids,
                     const std::vector<int32_t>& allowTrackerIds,
                     const std::vector<int32_t>& exemptUids,
                     const std::vector<std::string>& exemptHosts);
    void clearPolicy();
    int32_t appliedGeneration();
    std::vector<std::string> drainBlocked();
    std::vector<std::string> drainBlockedCounts();
    bool tableLoaded();
    int32_t tableEntryCount();

  private:
    TrackerShield() = default;

    void loadTable();

    std::mutex mLoadMutex;
    std::mutex mSnapshotMutex;
    std::mutex mBlockedMutex;
    std::shared_ptr<const trackershield::Table> mTable;
    std::shared_ptr<const trackershield::Policy> mPolicy;
    std::atomic<int32_t> mGeneration{0};
    trackershield::BlockedCounters mBlockedCounts;
    std::deque<std::string> mBlocked;
};

}  // namespace net
}  // namespace android
