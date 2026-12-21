// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <primitives/block.h>
#include <primitives/transaction.h>
#include <private_broadcast.h>
#include <test/util/setup_common.h>
#include <util/time.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(private_broadcast_tests, BasicTestingSetup)

namespace {
using Add = PrivateBroadcast::AddResult;
using State = PrivateBroadcast::State;
using Status = PrivateBroadcast::Snapshot::Status;

CTransactionRef MakeDummyTx(uint32_t id, size_t witness_bytes = 0)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin.front().nSequence = id;
    if (witness_bytes) tx.vin.front().scriptWitness.stack.emplace_back(witness_bytes);
    return MakeTransactionRef(std::move(tx));
}
} // namespace

BOOST_AUTO_TEST_CASE(lifecycle_and_retries)
{
    const auto start{Now<NodeSeconds>()};
    SetMockTime(start);
    PrivateBroadcast queue;
    const auto tx{MakeDummyTx(1)};
    const CService address{in_addr{0xa0b0c001}, 1111};
    BOOST_CHECK(!queue.HasScheduledTransactions());
    BOOST_REQUIRE(queue.Add(tx) == Add::ADDED);
    BOOST_CHECK(queue.Add(tx) == Add::ALREADY_PRESENT);
    BOOST_CHECK(queue.GetStale().empty());

    for (NodeId peer{1}; peer <= 3; ++peer) {
        BOOST_REQUIRE(queue.PickTxForSend(peer, address) == tx);
        BOOST_REQUIRE(queue.GetTxForNode(peer) == tx);
    }
    BOOST_CHECK(!queue.PickTxForSend(4, address));
    SetMockTime(start + 2min);
    BOOST_CHECK(queue.GetStale().empty()); // Do not race the in-flight initial attempts.
    queue.NodeConfirmedReception(1);
    queue.NodeConfirmedReception(1);
    for (NodeId peer{1}; peer <= 3; ++peer) queue.FinishAttempt(peer);
    BOOST_CHECK(!queue.GetTxForNode(1));
    BOOST_CHECK(queue.GetStale().empty());
    auto snapshot{queue.GetBroadcastInfo()};
    BOOST_REQUIRE_EQUAL(snapshot.transactions.size(), 1U);
    const auto& first{snapshot.transactions.front()};
    BOOST_CHECK(first.state == State::WAITING);
    BOOST_CHECK_EQUAL(first.peers.size(), 3U);
    BOOST_CHECK(first.peers.at(0).received.has_value());
    BOOST_CHECK(!first.peers.at(1).received.has_value());

    for (size_t attempt{3}; attempt < PrivateBroadcast::MAX_ATTEMPTS; ++attempt) {
        SetMockTime(Now<NodeSeconds>() + 59s);
        BOOST_CHECK(!queue.ScheduleRetry(tx));
        SetMockTime(Now<NodeSeconds>() + 1s);
        BOOST_REQUIRE(queue.GetStale() == std::vector<CTransactionRef>{tx});
        BOOST_REQUIRE(queue.ScheduleRetry(tx));
        BOOST_CHECK(!queue.ScheduleRetry(tx));
        BOOST_REQUIRE(queue.PickTxForSend(std::nullopt, address) == tx); // A refused dial consumes one attempt.
    }
    BOOST_CHECK(!queue.HasScheduledTransactions());
    BOOST_CHECK(!queue.ScheduleRetry(tx));
    snapshot = queue.GetBroadcastInfo();
    const auto& exhausted{snapshot.transactions.front()};
    BOOST_CHECK(exhausted.state == State::EXHAUSTED);
    BOOST_CHECK_EQUAL(exhausted.attempts_remaining, 0U);
    BOOST_CHECK_EQUAL(exhausted.peers.size(), 3U);

    BOOST_CHECK(queue.Add(tx) == Add::RETRIED);
    BOOST_CHECK(queue.GetStale().empty());
    snapshot = queue.GetBroadcastInfo();
    BOOST_CHECK(snapshot.transactions.front().state == State::QUEUED);
    BOOST_CHECK(snapshot.transactions.front().peers.empty());
    BOOST_CHECK_EQUAL(snapshot.transactions.front().attempts_remaining, PrivateBroadcast::MAX_ATTEMPTS);
    BOOST_CHECK(queue.RemoveById(tx->GetHash().ToUint256()) == std::vector<CTransactionRef>{tx});
    BOOST_CHECK(!queue.HasScheduledTransactions());
}

BOOST_AUTO_TEST_CASE(admission_and_inspection)
{
    PrivateBroadcast small;
    const auto tx{MakeDummyTx(0)};
    for (size_t i{0}; i < PrivateBroadcast::MAX_TRANSACTIONS; ++i) {
        BOOST_REQUIRE(small.Add(MakeDummyTx(i)) == Add::ADDED);
    }
    BOOST_CHECK(small.Add(tx) == Add::ALREADY_PRESENT);
    BOOST_CHECK(small.Add(MakeDummyTx(PrivateBroadcast::MAX_TRANSACTIONS)) == Add::QUEUE_FULL);
    BOOST_REQUIRE(small.Remove(tx).has_value());
    BOOST_CHECK(small.Add(MakeDummyTx(PrivateBroadcast::MAX_TRANSACTIONS)) == Add::ADDED);

    PrivateBroadcast large;
    size_t accepted{0};
    for (; accepted < PrivateBroadcast::MAX_TRANSACTIONS; ++accepted) {
        if (large.Add(MakeDummyTx(accepted, 340'000)) == Add::QUEUE_FULL) break;
    }
    BOOST_REQUIRE(accepted > 3 && accepted < PrivateBroadcast::MAX_TRANSACTIONS);
    BOOST_CHECK(large.Add(MakeDummyTx(0, 340'000)) == Add::ALREADY_PRESENT);
    BOOST_CHECK(large.GetBroadcastInfo().status == Status::TOO_LARGE);
    const auto page{large.GetBroadcastInfo({}, /*limit=*/16, /*paginate=*/true)};
    BOOST_REQUIRE(page.status == Status::OK && page.next);
    BOOST_REQUIRE(!page.transactions.empty());
    const auto next{large.GetBroadcastInfo(page.next, /*limit=*/16, /*paginate=*/true)};
    BOOST_REQUIRE(next.status == Status::OK && !next.transactions.empty());
    BOOST_CHECK(page.transactions.back().tx->GetWitnessHash() < next.transactions.front().tx->GetWitnessHash());
    BOOST_REQUIRE(large.Remove(page.transactions.front().tx));
    BOOST_CHECK(large.GetBroadcastInfo(page.next, /*limit=*/16, /*paginate=*/true).status == Status::STALE);
    BOOST_CHECK(large.Add(MakeDummyTx(accepted, 340'000)) == Add::ADDED);
}

BOOST_AUTO_TEST_CASE(transport_fallback_keeps_the_original_attempt)
{
    PrivateBroadcast queue;
    const auto tx{MakeDummyTx(1)};
    const CService address{in_addr{0xa0b0c001}, 1111};
    BOOST_REQUIRE(queue.Add(tx) == Add::ADDED);
    BOOST_REQUIRE(queue.PickTxForSend(1, address) == tx);
    BOOST_REQUIRE(queue.PrepareFallback(1));
    queue.FinishAttempt(1);
    queue.ResumeFallback(1, 2);
    BOOST_CHECK(!queue.GetTxForNode(1));
    BOOST_CHECK(queue.GetTxForNode(2) == tx);
    queue.NodeConfirmedReception(2);
    queue.FinishAttempt(2);
    const auto snapshot{queue.GetBroadcastInfo()};
    BOOST_REQUIRE_EQUAL(snapshot.transactions.size(), 1U);
    BOOST_CHECK_EQUAL(snapshot.transactions.front().attempts_remaining, PrivateBroadcast::MAX_ATTEMPTS - 1);
    BOOST_CHECK_EQUAL(snapshot.transactions.front().peers.size(), 1U);
    BOOST_CHECK(snapshot.transactions.front().peers.front().received.has_value());
}

BOOST_AUTO_TEST_CASE(confirmation_clears_witness_variants)
{
    const auto tx{MakeDummyTx(7, 2)};
    const auto variant{MakeDummyTx(7, 3)};
    BOOST_REQUIRE(tx->GetHash() == variant->GetHash());
    BOOST_REQUIRE(tx->GetWitnessHash() != variant->GetWitnessHash());
    PrivateBroadcast queue;
    BOOST_REQUIRE(queue.Add(tx) == Add::ADDED);
    BOOST_REQUIRE(queue.Add(variant) == Add::ADDED);
    CBlock block;
    block.vtx.push_back(tx);
    queue.RemoveConfirmed(block);
    BOOST_CHECK(!queue.HasScheduledTransactions());
    BOOST_CHECK(queue.GetBroadcastInfo().transactions.empty());
}

BOOST_AUTO_TEST_SUITE_END()
