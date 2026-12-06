// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_MINING_H
#define BITCOIN_RPC_MINING_H

#include <consensus/amount.h>

#include <cstdint>
#include <vector>

class UniValue;

// Append validated candidate-block reward accounting in base units.
void AppendBlockTemplateReward(
    UniValue& result,
    CAmount subsidy,
    const std::vector<CAmount>& tx_fees,
    CAmount coinbase_value);

/** Default max iterations to try in RPC generatetodescriptor, generatetoaddress, and generateblock. */
static const uint64_t DEFAULT_MAX_TRIES{1000000};

#endif // BITCOIN_RPC_MINING_H
