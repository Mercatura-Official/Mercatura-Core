// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef BITCOIN_RPC_BLOCKSTATS_H
#define BITCOIN_RPC_BLOCKSTATS_H

#include <consensus/amount.h>
#include <rpc/request.h>
#include <rpc/protocol.h>
#include <util/overflow.h>

#include <algorithm>
#include <cstdint>
#include <optional>

/** Nonnegative block-statistics observations; absence is distinct from any value. */
struct BlockStatsRange {
    std::optional<int64_t> minimum;
    int64_t maximum{0};

    void Observe(int64_t value)
    {
        minimum = minimum ? std::min(*minimum, value) : value;
        maximum = std::max(maximum, value);
    }
};

/** Block turnover is not supply: totals above MAX_MONEY are valid if representable. */
inline CAmount CheckedBlockStatsOutputTotal(CAmount total, CAmount value)
{
    const auto result = CheckedAdd(total, value);
    if (!result) throw JSONRPCError(RPC_MISC_ERROR, "getblockstats total_out exceeds signed 64-bit representation");
    return *result;
}

#endif // BITCOIN_RPC_BLOCKSTATS_H
