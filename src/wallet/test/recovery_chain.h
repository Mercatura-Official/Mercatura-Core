// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license.
#ifndef BITCOIN_WALLET_TEST_RECOVERY_CHAIN_H
#define BITCOIN_WALLET_TEST_RECOVERY_CHAIN_H
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <policy/fees/block_policy_estimator.h>
#include <policy/feerate.h>
#include <util/translation.h>
#include <utility>

namespace wallet::test {
using namespace interfaces;
// Test-only forwarding adapter. Every operation delegates to the real node;
// a derived fixture can synchronize the existing block-read boundary.
class RecoveryChain : public interfaces::Chain {
protected:
    interfaces::Chain& m_inner;
public:
    explicit RecoveryChain(interfaces::Chain& inner) : m_inner(inner) {}
    std::optional<int> getHeight() override { return m_inner.getHeight(); }
    uint256 getBlockHash(int height) override { return m_inner.getBlockHash(std::forward<decltype(height)>(height)); }
    bool haveBlockOnDisk(int height) override { return m_inner.haveBlockOnDisk(std::forward<decltype(height)>(height)); }
    std::optional<int> findLocatorFork(const CBlockLocator& locator) override { return m_inner.findLocatorFork(std::forward<decltype(locator)>(locator)); }
    bool hasBlockFilterIndex(BlockFilterType filter_type) override { return m_inner.hasBlockFilterIndex(std::forward<decltype(filter_type)>(filter_type)); }
    std::optional<bool> blockFilterMatchesAny(BlockFilterType filter_type, const uint256& block_hash, const GCSFilter::ElementSet& filter_set) override { return m_inner.blockFilterMatchesAny(std::forward<decltype(filter_type)>(filter_type), std::forward<decltype(block_hash)>(block_hash), std::forward<decltype(filter_set)>(filter_set)); }
    bool findBlock(const uint256& hash, const FoundBlock& block={}) override { return m_inner.findBlock(std::forward<decltype(hash)>(hash), std::forward<decltype(block)>(block)); }
    bool findFirstBlockWithTimeAndHeight(int64_t min_time, int min_height, const FoundBlock& block={}) override { return m_inner.findFirstBlockWithTimeAndHeight(std::forward<decltype(min_time)>(min_time), std::forward<decltype(min_height)>(min_height), std::forward<decltype(block)>(block)); }
    bool findAncestorByHeight(const uint256& block_hash, int ancestor_height, const FoundBlock& ancestor_out={}) override { return m_inner.findAncestorByHeight(std::forward<decltype(block_hash)>(block_hash), std::forward<decltype(ancestor_height)>(ancestor_height), std::forward<decltype(ancestor_out)>(ancestor_out)); }
    bool findAncestorByHash(const uint256& block_hash, const uint256& ancestor_hash, const FoundBlock& ancestor_out={}) override { return m_inner.findAncestorByHash(std::forward<decltype(block_hash)>(block_hash), std::forward<decltype(ancestor_hash)>(ancestor_hash), std::forward<decltype(ancestor_out)>(ancestor_out)); }
    bool findCommonAncestor(const uint256& block_hash1, const uint256& block_hash2, const FoundBlock& ancestor_out={}, const FoundBlock& block1_out={}, const FoundBlock& block2_out={}) override { return m_inner.findCommonAncestor(std::forward<decltype(block_hash1)>(block_hash1), std::forward<decltype(block_hash2)>(block_hash2), std::forward<decltype(ancestor_out)>(ancestor_out), std::forward<decltype(block1_out)>(block1_out), std::forward<decltype(block2_out)>(block2_out)); }
    void findCoins(std::map<COutPoint, Coin>& coins, bool check_mempool_spends = false, const std::optional<Txid>& replacing_txid = std::nullopt) override { return m_inner.findCoins(coins, check_mempool_spends, replacing_txid); }
    double guessVerificationProgress(const uint256& block_hash) override { return m_inner.guessVerificationProgress(std::forward<decltype(block_hash)>(block_hash)); }
    bool hasBlocks(const uint256& block_hash, int min_height = 0, std::optional<int> max_height = {}) override { return m_inner.hasBlocks(std::forward<decltype(block_hash)>(block_hash), std::forward<decltype(min_height)>(min_height), std::forward<decltype(max_height)>(max_height)); }
    RBFTransactionState isRBFOptIn(const CTransaction& tx) override { return m_inner.isRBFOptIn(std::forward<decltype(tx)>(tx)); }
    bool isInMempool(const Txid& txid) override { return m_inner.isInMempool(std::forward<decltype(txid)>(txid)); }
    bool hasDescendantsInMempool(const Txid& txid) override { return m_inner.hasDescendantsInMempool(std::forward<decltype(txid)>(txid)); }
    bool broadcastTransaction(const CTransactionRef& tx, const CAmount& max_tx_fee, node::TxBroadcast broadcast_method, std::string& err_string) override { return m_inner.broadcastTransaction(std::forward<decltype(tx)>(tx), std::forward<decltype(max_tx_fee)>(max_tx_fee), std::forward<decltype(broadcast_method)>(broadcast_method), std::forward<decltype(err_string)>(err_string)); }
    void getTransactionAncestry(const Txid& txid, size_t& ancestors, size_t& cluster_count, size_t* ancestorsize = nullptr, CAmount* ancestorfees = nullptr) override { return m_inner.getTransactionAncestry(std::forward<decltype(txid)>(txid), std::forward<decltype(ancestors)>(ancestors), std::forward<decltype(cluster_count)>(cluster_count), std::forward<decltype(ancestorsize)>(ancestorsize), std::forward<decltype(ancestorfees)>(ancestorfees)); }
    std::map<COutPoint, CAmount> calculateIndividualBumpFees(const std::vector<COutPoint>& outpoints, const CFeeRate& target_feerate) override { return m_inner.calculateIndividualBumpFees(std::forward<decltype(outpoints)>(outpoints), std::forward<decltype(target_feerate)>(target_feerate)); }
    std::optional<CAmount> calculateCombinedBumpFee(const std::vector<COutPoint>& outpoints, const CFeeRate& target_feerate) override { return m_inner.calculateCombinedBumpFee(std::forward<decltype(outpoints)>(outpoints), std::forward<decltype(target_feerate)>(target_feerate)); }
    void getPackageLimits(unsigned int& limit_ancestor_count, unsigned int& limit_descendant_count) override { return m_inner.getPackageLimits(std::forward<decltype(limit_ancestor_count)>(limit_ancestor_count), std::forward<decltype(limit_descendant_count)>(limit_descendant_count)); }
    util::Result<void> checkChainLimits(const CTransactionRef& tx) override { return m_inner.checkChainLimits(std::forward<decltype(tx)>(tx)); }
    CFeeRate estimateSmartFee(int num_blocks, bool conservative, FeeCalculation* calc = nullptr) override { return m_inner.estimateSmartFee(std::forward<decltype(num_blocks)>(num_blocks), std::forward<decltype(conservative)>(conservative), std::forward<decltype(calc)>(calc)); }
    unsigned int estimateMaxBlocks() override { return m_inner.estimateMaxBlocks(); }
    CFeeRate mempoolMinFee() override { return m_inner.mempoolMinFee(); }
    CFeeRate relayMinFee() override { return m_inner.relayMinFee(); }
    CFeeRate relayIncrementalFee() override { return m_inner.relayIncrementalFee(); }
    CFeeRate relayDustFee() override { return m_inner.relayDustFee(); }
    bool havePruned() override { return m_inner.havePruned(); }
    std::optional<int> getPruneHeight() override { return m_inner.getPruneHeight(); }
    bool isReadyToBroadcast() override { return m_inner.isReadyToBroadcast(); }
    bool isInitialBlockDownload() override { return m_inner.isInitialBlockDownload(); }
    bool shutdownRequested() override { return m_inner.shutdownRequested(); }
    void initMessage(const std::string& message) override { return m_inner.initMessage(std::forward<decltype(message)>(message)); }
    void initWarning(const bilingual_str& message) override { return m_inner.initWarning(std::forward<decltype(message)>(message)); }
    void initError(const bilingual_str& message) override { return m_inner.initError(std::forward<decltype(message)>(message)); }
    void showProgress(const std::string& title, int progress, bool resume_possible) override { return m_inner.showProgress(std::forward<decltype(title)>(title), std::forward<decltype(progress)>(progress), std::forward<decltype(resume_possible)>(resume_possible)); }
    std::unique_ptr<Handler> handleNotifications(std::shared_ptr<Notifications> notifications) override { return m_inner.handleNotifications(std::forward<decltype(notifications)>(notifications)); }
    void waitForNotificationsIfTipChanged(const uint256& old_tip) override { return m_inner.waitForNotificationsIfTipChanged(std::forward<decltype(old_tip)>(old_tip)); }
    void waitForNotifications() override { return m_inner.waitForNotifications(); }
    std::unique_ptr<Handler> handleRpc(const CRPCCommand& command) override { return m_inner.handleRpc(std::forward<decltype(command)>(command)); }
    bool rpcEnableDeprecated(const std::string& method) override { return m_inner.rpcEnableDeprecated(std::forward<decltype(method)>(method)); }
    common::SettingsValue getSetting(const std::string& arg) override { return m_inner.getSetting(std::forward<decltype(arg)>(arg)); }
    std::vector<common::SettingsValue> getSettingsList(const std::string& arg) override { return m_inner.getSettingsList(std::forward<decltype(arg)>(arg)); }
    common::SettingsValue getRwSetting(const std::string& name) override { return m_inner.getRwSetting(std::forward<decltype(name)>(name)); }
    bool updateRwSetting(const std::string& name, const SettingsUpdate& update_function) override { return m_inner.updateRwSetting(std::forward<decltype(name)>(name), std::forward<decltype(update_function)>(update_function)); }
    bool overwriteRwSetting(const std::string& name, common::SettingsValue value, SettingsAction action = SettingsAction::WRITE) override { return m_inner.overwriteRwSetting(std::forward<decltype(name)>(name), std::forward<decltype(value)>(value), std::forward<decltype(action)>(action)); }
    bool deleteRwSettings(const std::string& name, SettingsAction action = SettingsAction::WRITE) override { return m_inner.deleteRwSettings(std::forward<decltype(name)>(name), std::forward<decltype(action)>(action)); }
    void requestMempoolTransactions(Notifications& notifications) override { return m_inner.requestMempoolTransactions(std::forward<decltype(notifications)>(notifications)); }
    bool hasAssumedValidChain() override { return m_inner.hasAssumedValidChain(); }
};
}
#endif // BITCOIN_WALLET_TEST_RECOVERY_CHAIN_H
