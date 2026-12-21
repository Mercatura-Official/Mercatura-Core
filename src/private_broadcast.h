// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_PRIVATE_BROADCAST_H
#define BITCOIN_PRIVATE_BROADCAST_H

#include <net.h>
#include <primitives/transaction.h>
#include <sync.h>
#include <util/time.h>

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <vector>

class CBlock;

/** Queue and per-transaction lifecycle for private outbound broadcast. */
class PrivateBroadcast
{
public:
    static constexpr size_t MAX_TRANSACTIONS{512};
    static constexpr size_t MAX_QUEUE_MEMORY{32 * 1024 * 1024};
    static constexpr size_t MAX_ATTEMPTS{32};
    static constexpr size_t MAX_SNAPSHOT_MEMORY{8 * 1024 * 1024};

    enum class AddResult { ADDED, ALREADY_PRESENT, RETRIED, QUEUE_FULL };
    enum class State { QUEUED, IN_FLIGHT, WAITING, EXHAUSTED };

    struct PeerSendInfo {
        CService address;
        NodeClock::time_point sent;
        std::optional<NodeClock::time_point> received;
    };

    struct TxBroadcastInfo {
        CTransactionRef tx;
        std::vector<PeerSendInfo> peers;
        NodeClock::time_point added;
        State state;
        size_t attempts_remaining;
    };

    struct Cursor {
        uint64_t revision;
        Wtxid after;
    };

    struct Snapshot {
        enum class Status { OK, TOO_LARGE, STALE };
        Status status{Status::OK};
        std::vector<TxBroadcastInfo> transactions;
        std::optional<Cursor> next;
    };

    AddResult Add(const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::optional<size_t> Remove(const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::vector<CTransactionRef> RemoveById(const uint256& id) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void RemoveConfirmed(const CBlock& block) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Claim one queued attempt. A refused dial has no live peer ID. */
    std::optional<CTransactionRef> PickTxForSend(std::optional<NodeId> nodeid, const CService& address)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::optional<CTransactionRef> GetTxForNode(NodeId nodeid) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void NodeConfirmedReception(NodeId nodeid) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool PrepareFallback(NodeId nodeid) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void ResumeFallback(NodeId previous, NodeId current) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void FinishAttempt(NodeId nodeid, bool fallback_failed = false) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool HasScheduledTransactions() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    std::vector<CTransactionRef> GetStale() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool ScheduleRetry(const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    Snapshot GetBroadcastInfo(std::optional<Cursor> cursor = {}, size_t limit = MAX_TRANSACTIONS,
                              bool paginate = false) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    static constexpr size_t INITIAL_ATTEMPTS{3};

    struct Attempt {
        std::optional<NodeId> node;
        std::optional<PeerSendInfo> info;
        bool fallback_pending{false};
    };

    struct Entry {
        CTransactionRef tx;
        size_t charge;
        NodeClock::time_point added;
        NodeClock::time_point last_activity;
        std::array<Attempt, MAX_ATTEMPTS> attempts{};
        size_t picked{0};
        size_t acknowledged{0};
        size_t scheduled{INITIAL_ATTEMPTS};
        size_t in_flight{0};

        State GetState() const;
        bool RetryEligible(NodeClock::time_point now) const;
    };

    using Entries = std::map<Wtxid, Entry>;
    Entries::iterator Erase(Entries::iterator entry) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    std::pair<Entry*, Attempt*> FindAttempt(NodeId node) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    mutable Mutex m_mutex;
    Entries m_transactions GUARDED_BY(m_mutex);
    size_t m_queue_memory GUARDED_BY(m_mutex){0};
    uint64_t m_revision GUARDED_BY(m_mutex){1};
};

#endif // BITCOIN_PRIVATE_BROADCAST_H
