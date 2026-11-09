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

#include "server/TrackerShieldCore.h"

#include <atomic>
#include <cstdlib>
#include <thread>

#include <gtest/gtest.h>

namespace {

using android::net::trackershield::Entry;
using android::net::trackershield::Policy;
using android::net::trackershield::Table;
using android::net::trackershield::Verdict;

constexpr int32_t BALANCED = 0x03;
constexpr int32_t STRICT = 0x3f;

std::vector<Entry> table() {
    std::vector<Entry> entries;
    entries.push_back({"sentry.io", true, 0x08, 19});
    entries.push_back({"app-measurement.com", true, 0x02, 1});
    entries.push_back({"googleapis.com", false, 0x02, 1});
    return entries;
}

Policy strictFor(int32_t uid) {
    Policy policy;
    policy.enabled = true;
    policy.uidMasks.push_back({uid, STRICT});
    return policy;
}

Verdict verdictFor(int32_t uid, const char* host) {
    return android::net::trackershield::decide(strictFor(uid), table(), uid, host);
}

Verdict verdictForApp(int32_t appUid, int32_t uid, const char* host) {
    return android::net::trackershield::decide(strictFor(appUid), table(), uid, host);
}

}  // namespace

TEST(TrackerShieldCore, ParsesLines) {
    Entry entry;
    ASSERT_TRUE(android::net::trackershield::parseLine("S sentry.io 8 19", &entry));
    EXPECT_EQ(entry.host, "sentry.io");
    EXPECT_TRUE(entry.suffix);
    EXPECT_EQ(entry.mask, 8);
    EXPECT_EQ(entry.trackerId, 19);

    EXPECT_TRUE(android::net::trackershield::parseLine("E googleapis.com 2 1", &entry));
    EXPECT_FALSE(entry.suffix);
    EXPECT_EQ(entry.trackerId, 1);

    EXPECT_FALSE(android::net::trackershield::parseLine("# comment", &entry));
    EXPECT_FALSE(android::net::trackershield::parseLine("", &entry));
    EXPECT_FALSE(android::net::trackershield::parseLine("S sentry.io 0 19", &entry));
    EXPECT_FALSE(android::net::trackershield::parseLine("X sentry.io 8 19", &entry));
    EXPECT_FALSE(android::net::trackershield::parseLine("S sentry.io", &entry));
}

TEST(TrackerShieldCore, NormalizesHosts) {
    EXPECT_EQ(android::net::trackershield::normalizeHost("Sentry.IO."), "sentry.io");
    EXPECT_EQ(android::net::trackershield::normalizeHost(".."), ".");
}

TEST(TrackerShieldCore, NeverBlocksSystemUids) {
    for (int32_t uid : {0, 1000, 1073, 2000, 9999, 1001073}) {
        EXPECT_EQ(verdictFor(uid, "sentry.io").reason, "NOT_APP_UID") << uid;
    }
    EXPECT_EQ(verdictFor(10215, "sentry.io").reason, "BLOCKED");
    EXPECT_EQ(verdictForApp(10215, 20215, "sentry.io").reason, "BLOCKED");
    EXPECT_EQ(verdictForApp(1010215, 1020215, "sentry.io").reason, "BLOCKED");
    EXPECT_TRUE(android::net::trackershield::isAppUid(19999));
    EXPECT_FALSE(android::net::trackershield::isAppUid(9999));
    EXPECT_TRUE(android::net::trackershield::isAppUid(20000));
    EXPECT_TRUE(android::net::trackershield::isAppUid(29999));
    EXPECT_TRUE(android::net::trackershield::isAppUid(30000));
    EXPECT_TRUE(android::net::trackershield::isAppUid(10000));
}

TEST(TrackerShieldCore, MapsSandboxUids) {
    EXPECT_EQ(android::net::trackershield::effectiveUid(20215), 10215);
    EXPECT_EQ(android::net::trackershield::effectiveUid(1020215), 1010215);
    EXPECT_EQ(android::net::trackershield::effectiveUid(10215), 10215);
}

TEST(TrackerShieldCore, MatchesSuffixAndExact) {
    EXPECT_TRUE(verdictFor(10215, "sentry.io").block);
    EXPECT_TRUE(verdictFor(10215, "x1.y2.sentry.io").block);
    EXPECT_TRUE(verdictFor(10215, "SENTRY.IO.").block);
    EXPECT_FALSE(verdictFor(10215, "notsentry.io").block);
    EXPECT_TRUE(verdictFor(10215, "googleapis.com").block);
    EXPECT_FALSE(verdictFor(10215, "www.googleapis.com").block);
    EXPECT_FALSE(verdictFor(10215, "example.com").block);
}

TEST(TrackerShieldCore, MaskGatesCategories) {
    Policy policy;
    policy.enabled = true;
    policy.defaultMask = BALANCED;
    const Verdict balanced = android::net::trackershield::decide(policy, table(), 10215,
                                                                  "sentry.io");
    EXPECT_FALSE(balanced.block);
    EXPECT_EQ(balanced.reason, "NO_MATCH");
    EXPECT_TRUE(android::net::trackershield::decide(policy, table(), 10215,
                                                   "app-measurement.com").block);
}

TEST(TrackerShieldCore, Precedence) {
    Policy policy = strictFor(10215);
    policy.enabled = false;
    EXPECT_EQ(android::net::trackershield::decide(policy, table(), 10215, "sentry.io").reason,
              "DISABLED");

    Policy paused = strictFor(10215);
    paused.uidMasks.clear();
    paused.uidMasks.push_back({10215, 0});
    EXPECT_EQ(android::net::trackershield::decide(paused, table(), 10215, "sentry.io").reason,
              "NO_MASK");

    Policy allowed = strictFor(10215);
    allowed.allowed.push_back({10215, 19});
    const Verdict allowedVerdict =
            android::net::trackershield::decide(allowed, table(), 10215, "sentry.io");
    EXPECT_FALSE(allowedVerdict.block);
    EXPECT_EQ(allowedVerdict.reason, "ALLOWED_TRACKER");
    EXPECT_TRUE(android::net::trackershield::decide(allowed, table(), 10215,
                                                   "app-measurement.com").block);

    Policy exempt = strictFor(10215);
    exempt.exemptUids.push_back(10215);
    EXPECT_EQ(android::net::trackershield::decide(exempt, table(), 10215, "sentry.io").reason,
              "CAPTIVE_APP");

    Policy captiveHosts = strictFor(10215);
    captiveHosts.exemptHosts.push_back("sentry.io");
    EXPECT_EQ(android::net::trackershield::decide(captiveHosts, table(), 10215, "sentry.io")
                      .reason,
              "CAPTIVE_HOST");
    EXPECT_TRUE(android::net::trackershield::decide(captiveHosts, table(), 10215,
                                                   "x.sentry.io").block);
}

TEST(TrackerShieldCore, EmptyTableAllows) {
    Policy policy = strictFor(10215);
    EXPECT_FALSE(android::net::trackershield::decide(policy, std::vector<Entry>{}, 10215,
                                                    "sentry.io").block);
}

TEST(TrackerShieldCore, SandboxUsesAppProfile) {
    Policy policy = strictFor(10215);
    EXPECT_TRUE(android::net::trackershield::decide(policy, table(), 20215, "sentry.io").block);
    Policy second;
    second.enabled = true;
    second.defaultMask = STRICT;
    second.uidMasks.push_back({1010215, 0});
    EXPECT_EQ(android::net::trackershield::decide(second, table(), 1010215, "sentry.io").reason,
              "NO_MASK");
    EXPECT_TRUE(android::net::trackershield::decide(second, table(), 10215, "sentry.io").block);
}

TEST(TrackerShieldCore, ParseTableFailsOpen) {
    std::vector<Entry> entries;
    const std::string valid = "S sentry.io 8 19\n";

    EXPECT_EQ(android::net::trackershield::parseTable(nullptr, 0, &entries), 0u);
    EXPECT_TRUE(entries.empty());
    EXPECT_EQ(android::net::trackershield::parseTable("", 0, &entries), 0u);
    EXPECT_EQ(android::net::trackershield::parseTable(valid.data(), valid.size(), nullptr), 0u);

    const std::string mixed = "# header\n\nS sentry.io 8 19\nE googleapis.com 2 1";
    EXPECT_EQ(android::net::trackershield::parseTable(mixed.data(), mixed.size(), &entries), 2u);

    const std::string broken =
            "X sentry.io 8 19\nS onlyhost\nS sentry.io 0 19\nnodashes\nS a 8 19\n";
    EXPECT_EQ(android::net::trackershield::parseTable(broken.data(), broken.size(), &entries), 1u);
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries[0].host, "a");

    std::string huge = "S " + std::string(1024 * 1024, 'h') + " 8 19\n";
    EXPECT_EQ(android::net::trackershield::parseTable(huge.data(), huge.size(), &entries), 0u);

    const std::string duplicates =
            "S sentry.io 8 19\nS x.sentry.io 2 1\nE sentry.io 4 1\n";
    EXPECT_EQ(android::net::trackershield::parseTable(duplicates.data(), duplicates.size(),
                                                     &entries), 3u);
    EXPECT_EQ(entries[0].host, "x.sentry.io");
    bool exact = false;
    bool suffix = false;
    for (size_t i = 1; i < entries.size(); i++) {
        EXPECT_EQ(entries[i].host, "sentry.io");
        exact = exact || !entries[i].suffix;
        suffix = suffix || entries[i].suffix;
    }
    EXPECT_TRUE(exact);
    EXPECT_TRUE(suffix);
}

TEST(TrackerShieldCore, ZeroEntriesAllowsEverything) {
    std::vector<Entry> entries;
    const std::string garbage = "not a table\n";
    EXPECT_EQ(android::net::trackershield::parseTable(garbage.data(), garbage.size(), &entries), 0u);
    Policy policy = strictFor(10215);
    EXPECT_FALSE(android::net::trackershield::decide(policy, entries, 10215, "sentry.io").block);
}

namespace {

using android::net::trackershield::BlockedCounters;

uint64_t totalIn(const std::vector<std::string>& lines) {
    uint64_t total = 0;
    for (const std::string& line : lines) {
        total += static_cast<uint64_t>(strtoul(line.substr(line.rfind('|') + 1).c_str(), nullptr, 10));
    }
    return total;
}

}  // namespace

TEST(TrackerShieldCore, BlockedCountersCountPerPairAndDrain) {
    BlockedCounters counters;
    counters.increment(10215, 19);
    counters.increment(10215, 19);
    counters.increment(10215, 19);
    counters.increment(10215, 1);
    counters.increment(20215, 19);
    EXPECT_EQ(counters.pairs(), 3u);
    EXPECT_EQ(counters.dropped(), 0u);

    const std::vector<std::string> drained = counters.drain();
    ASSERT_EQ(drained.size(), 3u);
    EXPECT_EQ(totalIn(drained), 5u);
    bool appPair = false;
    for (const std::string& line : drained) {
        if (line == "10215|19|3") {
            appPair = true;
        }
    }
    EXPECT_TRUE(appPair);

    EXPECT_TRUE(counters.drain().empty());
    EXPECT_EQ(counters.pairs(), 0u);
    counters.increment(10215, 19);
    EXPECT_EQ(totalIn(counters.drain()), 1u);
}

TEST(TrackerShieldCore, BlockedCountersTwoThreads) {
    BlockedCounters counters;
    std::atomic<bool> go{false};
    auto worker = [&counters, &go](int32_t uid) {
        while (!go.load()) {
        }
        for (int32_t i = 0; i < 5000; i++) {
            counters.increment(uid, 19);
            counters.increment(uid, i % 7);
        }
    };
    std::thread first(worker, 10215);
    std::thread second(worker, 10216);
    go = true;
    first.join();
    second.join();
    EXPECT_EQ(totalIn(counters.drain()), 20000u);
    EXPECT_EQ(counters.pairs(), 0u);
}

TEST(TrackerShieldCore, BlockedCountersCapCountsDropped) {
    BlockedCounters counters;
    for (size_t i = 0; i <= BlockedCounters::kMaxPairs; i++) {
        counters.increment(10215, static_cast<int32_t>(i));
    }
    EXPECT_EQ(counters.pairs(), BlockedCounters::kMaxPairs);
    EXPECT_EQ(counters.dropped(), 1u);
    counters.increment(10215, 0);
    counters.increment(10215, 0);
    EXPECT_EQ(counters.dropped(), 1u);
    EXPECT_EQ(totalIn(counters.drain()), BlockedCounters::kMaxPairs + 2);
}

TEST(TrackerShieldCore, BlockedCountersDrainDuringIncrement) {
    BlockedCounters counters;
    std::atomic<bool> stop{false};
    std::thread worker([&counters, &stop]() {
        for (int32_t i = 0; i < 20000; i++) {
            counters.increment(10215, 19);
        }
        stop = true;
    });
    uint64_t drained = 0;
    while (!stop.load()) {
        drained += totalIn(counters.drain());
    }
    worker.join();
    drained += totalIn(counters.drain());
    EXPECT_EQ(drained, 20000u);
}

TEST(TrackerShieldCore, TableCountsEntriesNotHosts) {
    Table table;
    table.build({{"sentry.io", true, 0x08, 19}, {"sentry.io", false, 0x02, 1}});
    EXPECT_EQ(table.size(), 2u);
    EXPECT_FALSE(table.empty());
}

TEST(TrackerShieldCore, EmptyTableHasNoMatch) {
    Table table;
    EXPECT_TRUE(table.empty());
    EXPECT_EQ(table.size(), 0u);
    EXPECT_EQ(table.match("sentry.io", STRICT), -1);
}

TEST(TrackerShieldCore, ExactEntryDoesNotCoverSubdomains) {
    Table table;
    table.build({{"api.sentry.io", false, 0x08, 19}, {"sentry.io", true, 0x08, 7}});
    EXPECT_EQ(table.match("api.sentry.io", 0x08), 19);
    EXPECT_EQ(table.match("x.api.sentry.io", 0x08), 7);
    EXPECT_EQ(table.match("sentry.io", 0x08), 7);
}

TEST(TrackerShieldCore, SuffixMatchesOnlyOnALabelBoundary) {
    Table table;
    table.build({{"sentry.io", true, 0x08, 19}});
    EXPECT_EQ(table.match("sentry.io", 0x08), 19);
    EXPECT_EQ(table.match("api.sentry.io", 0x08), 19);
    EXPECT_EQ(table.match("deep.api.sentry.io", 0x08), 19);
    EXPECT_EQ(table.match("notsentry.io", 0x08), -1);
    EXPECT_EQ(table.match("sentry.io.example", 0x08), -1);
}

TEST(TrackerShieldCore, PrefersTheLongestSuffix) {
    Table table;
    table.build({{"io", true, 0x08, 5}, {"sentry.io", true, 0x08, 19}});
    EXPECT_EQ(table.match("api.sentry.io", 0x08), 19);
    EXPECT_EQ(table.match("example.io", 0x08), 5);
}

TEST(TrackerShieldCore, MaskMismatchFallsThroughToTheNextSuffix) {
    Table table;
    table.build({{"sentry.io", true, 0x08, 19}, {"io", true, 0x02, 5}});
    EXPECT_EQ(table.match("api.sentry.io", 0x08), 19);
    EXPECT_EQ(table.match("api.sentry.io", 0x02), 5);
    EXPECT_EQ(table.match("api.sentry.io", 0x10), -1);
}

TEST(TrackerShieldCore, PicksTheEntryWhoseMaskMatches) {
    Table table;
    table.build({{"sentry.io", true, 0x02, 5}, {"sentry.io", true, 0x08, 19}});
    EXPECT_EQ(table.match("sentry.io", 0x08), 19);
    EXPECT_EQ(table.match("sentry.io", 0x02), 5);
    EXPECT_EQ(table.match("sentry.io", 0x01), -1);
}

TEST(TrackerShieldCore, DecideNormalizesBeforeMatching) {
    Table table;
    table.build({{"sentry.io", true, 0x08, 19}});
    EXPECT_TRUE(android::net::trackershield::decide(strictFor(10215), table, 10215,
                                                    "API.Sentry.IO.").block);
}
