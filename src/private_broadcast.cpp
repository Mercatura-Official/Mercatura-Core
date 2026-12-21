// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.

#include <private_broadcast.h>

#include <core_memusage.h>
#include <primitives/block.h>

#include <algorithm>
#include <cassert>
#include <set>
#include <tuple>

PrivateBroadcast::State PrivateBroadcast::Entry::GetState() const
{
    if (in_flight) return State::IN_FLIGHT;
    if (scheduled) return State::QUEUED;
    if (picked == MAX_ATTEMPTS) return State::EXHAUSTED;
    return State::WAITING;
}

bool PrivateBroadcast::Entry::RetryEligible(NodeClock::time_point now) const
{
    return GetState() == State::WAITING && last_activity + 1min <= now;
}

PrivateBroadcast::AddResult PrivateBroadcast::Add(const CTransactionRef& tx)
{
    LOCK(m_mutex);
    const auto existing{m_transactions.find(tx->GetWitnessHash())};
    const auto now{NodeClock::now()};
    if (existing != m_transactions.end()) {
        auto& entry{existing->second};
        if (entry.GetState() != State::EXHAUSTED) return AddResult::ALREADY_PRESENT;
        entry = Entry{entry.tx, entry.charge, now, now};
        ++m_revision;
        return AddResult::RETRIED;
    }

    // Tor and I2P addresses can allocate outside the inline address buffer.
    const size_t max_address_allocation{memusage::MallocUsage(ADDR_TORV3_SIZE * 2)};
    static_assert(ADDR_I2P_SIZE <= ADDR_TORV3_SIZE);
    const size_t charge{RecursiveDynamicUsage(tx) + memusage::IncrementalDynamicUsage(m_transactions) +
                        MAX_ATTEMPTS * max_address_allocation};
    if (m_transactions.size() == MAX_TRANSACTIONS || charge > MAX_QUEUE_MEMORY - m_queue_memory) {
        return AddResult::QUEUE_FULL;
    }
    m_transactions.emplace(tx->GetWitnessHash(), Entry{tx, charge, now, now});
    m_queue_memory += charge;
    ++m_revision;
    return AddResult::ADDED;
}

PrivateBroadcast::Entries::iterator PrivateBroadcast::Erase(Entries::iterator entry)
{
    AssertLockHeld(m_mutex);
    m_queue_memory -= entry->second.charge;
    ++m_revision;
    return m_transactions.erase(entry);
}

std::optional<size_t> PrivateBroadcast::Remove(const CTransactionRef& tx)
{
    LOCK(m_mutex);
    const auto entry{m_transactions.find(tx->GetWitnessHash())};
    if (entry == m_transactions.end()) return std::nullopt;
    const size_t acknowledged{entry->second.acknowledged};
    Erase(entry);
    return acknowledged;
}

std::vector<CTransactionRef> PrivateBroadcast::RemoveById(const uint256& id)
{
    LOCK(m_mutex);
    std::vector<CTransactionRef> removed;
    for (auto it{m_transactions.begin()}; it != m_transactions.end();) {
        const auto& tx{it->second.tx};
        if (tx->GetHash().ToUint256() == id || tx->GetWitnessHash().ToUint256() == id) {
            removed.push_back(tx);
            it = Erase(it);
        } else {
            ++it;
        }
    }
    return removed;
}

void PrivateBroadcast::RemoveConfirmed(const CBlock& block)
{
    LOCK(m_mutex);
    if (m_transactions.empty()) return;

    // The lookup sets are bounded by the queue, including on large blocks.
    std::set<Txid> outstanding;
    for (const auto& [_, entry] : m_transactions) outstanding.insert(entry.tx->GetHash());
    std::set<Txid> confirmed;
    for (const auto& tx : block.vtx) {
        if (outstanding.contains(tx->GetHash())) confirmed.insert(tx->GetHash());
    }
    for (auto it{m_transactions.begin()}; it != m_transactions.end();) {
        if (confirmed.contains(it->second.tx->GetHash())) {
            it = Erase(it);
        } else {
            ++it;
        }
    }
}

std::optional<CTransactionRef> PrivateBroadcast::PickTxForSend(std::optional<NodeId> nodeid, const CService& address)
{
    LOCK(m_mutex);
    Entry* best{nullptr};
    for (auto& [_, entry] : m_transactions) {
        if (!entry.scheduled) continue;
        if (!best || std::tie(entry.picked, entry.acknowledged, entry.last_activity, entry.added) <
                     std::tie(best->picked, best->acknowledged, best->last_activity, best->added)) {
            best = &entry;
        }
    }
    if (!best) return std::nullopt;

    assert(best->picked < MAX_ATTEMPTS);
    const auto now{NodeClock::now()};
    best->attempts[best->picked++] = Attempt{nodeid, nodeid ? std::optional{PeerSendInfo{address, now, std::nullopt}} : std::nullopt};
    best->last_activity = now;
    --best->scheduled;
    if (nodeid) ++best->in_flight;
    ++m_revision;
    return best->tx;
}

std::pair<PrivateBroadcast::Entry*, PrivateBroadcast::Attempt*> PrivateBroadcast::FindAttempt(NodeId node)
{
    AssertLockHeld(m_mutex);
    for (auto& [_, entry] : m_transactions) {
        const auto attempts{std::span{entry.attempts}.first(entry.picked)};
        const auto it{std::ranges::find_if(attempts, [&](const Attempt& attempt) { return attempt.node == node; })};
        if (it != attempts.end()) return {&entry, &*it};
    }
    return {nullptr, nullptr};
}

std::optional<CTransactionRef> PrivateBroadcast::GetTxForNode(NodeId nodeid)
{
    LOCK(m_mutex);
    const auto [entry, _]{FindAttempt(nodeid)};
    if (entry) return entry->tx;
    return std::nullopt;
}

void PrivateBroadcast::NodeConfirmedReception(NodeId nodeid)
{
    LOCK(m_mutex);
    const auto [entry, attempt]{FindAttempt(nodeid)};
    if (!attempt || attempt->info->received) return;
    const auto now{NodeClock::now()};
    attempt->info->received = now;
    entry->last_activity = now;
    ++entry->acknowledged;
    ++m_revision;
}

bool PrivateBroadcast::PrepareFallback(NodeId nodeid)
{
    LOCK(m_mutex);
    const auto [_, attempt]{FindAttempt(nodeid)};
    if (!attempt) return false;
    attempt->fallback_pending = true;
    return true;
}

void PrivateBroadcast::ResumeFallback(NodeId previous, NodeId current)
{
    LOCK(m_mutex);
    const auto [_, attempt]{FindAttempt(previous)};
    if (!attempt) return;
    assert(attempt->fallback_pending);
    attempt->fallback_pending = false;
    attempt->node = current;
}

void PrivateBroadcast::FinishAttempt(NodeId nodeid, bool fallback_failed)
{
    LOCK(m_mutex);
    const auto [entry, attempt]{FindAttempt(nodeid)};
    if (!attempt || (attempt->fallback_pending && !fallback_failed)) return;
    attempt->node.reset();
    assert(entry->in_flight > 0);
    --entry->in_flight;
    entry->last_activity = NodeClock::now();
    ++m_revision;
}

bool PrivateBroadcast::HasScheduledTransactions() const
{
    LOCK(m_mutex);
    return std::ranges::any_of(m_transactions, [](const auto& item) { return item.second.scheduled > 0; });
}

std::vector<CTransactionRef> PrivateBroadcast::GetStale() const
{
    LOCK(m_mutex);
    const auto now{NodeClock::now()};
    std::vector<CTransactionRef> stale;
    for (const auto& [_, entry] : m_transactions) {
        if (entry.RetryEligible(now)) stale.push_back(entry.tx);
    }
    return stale;
}

bool PrivateBroadcast::ScheduleRetry(const CTransactionRef& tx)
{
    LOCK(m_mutex);
    const auto it{m_transactions.find(tx->GetWitnessHash())};
    if (it == m_transactions.end() || !it->second.RetryEligible(NodeClock::now())) return false;
    it->second.scheduled = 1;
    ++m_revision;
    return true;
}

PrivateBroadcast::Snapshot PrivateBroadcast::GetBroadcastInfo(std::optional<Cursor> cursor, size_t limit, bool paginate) const
{
    LOCK(m_mutex);
    if (cursor && cursor->revision != m_revision) return {Snapshot::Status::STALE, {}, {}};

    Snapshot result;
    size_t budget{MAX_SNAPSHOT_MEMORY};
    const auto first{cursor ? m_transactions.upper_bound(cursor->after) : m_transactions.begin()};
    for (auto it{first}; it != m_transactions.end(); ++it) {
        const auto& entry{it->second};
        // Include the temporary encoded hex, UniValue storage, serialization,
        // and the copied peer records. Peer addresses and timestamps are bounded.
        const size_t charge{8 * GetSerializeSize(TX_WITH_WITNESS(*entry.tx)) + 1024 * entry.picked + 512};
        if (result.transactions.size() == limit || charge > budget) {
            if (!paginate || result.transactions.empty()) return {Snapshot::Status::TOO_LARGE, {}, {}};
            result.next = Cursor{m_revision, result.transactions.back().tx->GetWitnessHash()};
            break;
        }
        budget -= charge;
        std::vector<PeerSendInfo> peers;
        peers.reserve(entry.picked);
        for (const auto& attempt : std::span{entry.attempts}.first(entry.picked)) {
            if (attempt.info) peers.push_back(*attempt.info);
        }
        result.transactions.push_back({entry.tx, std::move(peers), entry.added, entry.GetState(), MAX_ATTEMPTS - entry.picked});
    }
    return result;
}
