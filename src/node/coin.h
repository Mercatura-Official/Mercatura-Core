// Copyright (c) 2019-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_COIN_H
#define BITCOIN_NODE_COIN_H

#include <map>
#include <optional>
#include <primitives/transaction_identifier.h>

class COutPoint;
class Coin;

namespace node {
struct NodeContext;

/**
 * Look up unspent output information. Returns coins in the mempool and in the
 * current chain UTXO set. Iterates through all the keys in the map and
 * populates the values.
 *
 * @param[in] node The node context to use for lookup
 * @param[in,out] coins map to fill
 * @param[in] check_mempool_spends exclude outputs currently spent in the mempool
 * @param[in] replacing_txid allow spends by this specific replacement target
 */
void FindCoins(const node::NodeContext& node, std::map<COutPoint, Coin>& coins, bool check_mempool_spends = false, const std::optional<Txid>& replacing_txid = std::nullopt);
} // namespace node

#endif // BITCOIN_NODE_COIN_H
