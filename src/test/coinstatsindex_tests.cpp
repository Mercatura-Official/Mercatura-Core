// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <index/coinstatsindex.h>
#include <interfaces/chain.h>
#include <kernel/coinstats.h>
#include <kernel/types.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

using kernel::ChainstateRole;

struct IndexTestAccess {
    static CBlockLocator ReadDurableLocator(const BaseIndex& index) { return index.GetDB().ReadBestBlock(); }
    static void Flush(BaseIndex& index, const ChainstateRole& role, const CBlockLocator& locator)
    {
        index.ChainStateFlushed(role, locator);
    }
};

BOOST_AUTO_TEST_SUITE(coinstatsindex_tests)

BOOST_FIXTURE_TEST_CASE(index_commit_requires_durable_chainstate, TestChain100Setup)
{
    auto& chainstate{m_node.chainman->ActiveChainstate()};
    const auto old_tip{WITH_LOCK(cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE(old_tip);
    chainstate.ForceFlushStateToDisk();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    CoinStatsIndex index{interfaces::MakeChain(m_node), 1 << 20};
    BOOST_REQUIRE(index.Init());
    index.Sync();
    BOOST_REQUIRE(IndexTestAccess::ReadDurableLocator(index).vHave.at(0) == old_tip->GetBlockHash());

    const auto block{CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    const auto next_tip{WITH_LOCK(cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE(next_tip && next_tip != old_tip);
    BOOST_REQUIRE(next_tip->GetBlockHash() == block.GetHash());
    BOOST_CHECK(WITH_LOCK(cs_main, return chainstate.GetLastFlushedBlock()) == old_tip);
    BOOST_REQUIRE(index.LookUpStats(*next_tip));

    const auto role{WITH_LOCK(cs_main, return chainstate.GetRole())};
    m_node.validation_signals->ChainStateFlushed(role, GetLocator(old_tip));
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE(IndexTestAccess::ReadDurableLocator(index).vHave.at(0) == old_tip->GetBlockHash());

    chainstate.ForceFlushStateToDisk();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK(WITH_LOCK(cs_main, return chainstate.GetLastFlushedBlock()) == next_tip);
    BOOST_REQUIRE(IndexTestAccess::ReadDurableLocator(index).vHave.at(0) == next_tip->GetBlockHash());
    index.Stop();

    // Deliver a flush ahead of the block notification, then deliver only the
    // connection. The index can commit as soon as it reaches the checkpoint.
    const auto later_block{CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    chainstate.ForceFlushStateToDisk();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    const auto* checkpoint{WITH_LOCK(cs_main, return chainstate.GetLastFlushedBlock())};
    BOOST_REQUIRE(checkpoint && checkpoint->GetBlockHash() == later_block.GetHash());
    IndexTestAccess::Flush(index, role, GetLocator(checkpoint));
    BOOST_REQUIRE(IndexTestAccess::ReadDurableLocator(index).vHave.at(0) == next_tip->GetBlockHash());
    ValidationInterfaceTest::BlockConnected(role, index, std::make_shared<const CBlock>(later_block), checkpoint);
    BOOST_REQUIRE(IndexTestAccess::ReadDurableLocator(index).vHave.at(0) == checkpoint->GetBlockHash());
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_initial_sync, TestChain100Setup)
{
    CoinStatsIndex coin_stats_index{interfaces::MakeChain(m_node), 1 << 20, true};
    BOOST_REQUIRE(coin_stats_index.Init());

    const CBlockIndex* block_index;
    {
        LOCK(cs_main);
        block_index = m_node.chainman->ActiveChain().Tip();
    }

    // CoinStatsIndex should not be found before it is started.
    BOOST_CHECK(!coin_stats_index.LookUpStats(*block_index));

    // BlockUntilSyncedToCurrentChain should return false before CoinStatsIndex
    // is started.
    BOOST_CHECK(!coin_stats_index.BlockUntilSyncedToCurrentChain());

    coin_stats_index.Sync();

    // Check that CoinStatsIndex works for genesis block.
    const CBlockIndex* genesis_block_index;
    {
        LOCK(cs_main);
        genesis_block_index = m_node.chainman->ActiveChain().Genesis();
    }
    BOOST_CHECK(coin_stats_index.LookUpStats(*genesis_block_index));

    // Check that CoinStatsIndex updates with new blocks.
    BOOST_CHECK(coin_stats_index.LookUpStats(*block_index));

    const CScript script_pub_key{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    std::vector<CMutableTransaction> noTxns;
    CreateAndProcessBlock(noTxns, script_pub_key);

    // Let the CoinStatsIndex to catch up again.
    BOOST_CHECK(coin_stats_index.BlockUntilSyncedToCurrentChain());

    const CBlockIndex* new_block_index;
    {
        LOCK(cs_main);
        new_block_index = m_node.chainman->ActiveChain().Tip();
    }
    BOOST_CHECK(coin_stats_index.LookUpStats(*new_block_index));

    BOOST_CHECK(block_index != new_block_index);

    // Shutdown sequence (c.f. Shutdown() in init.cpp)
    coin_stats_index.Stop();
}

// Test shutdown between BlockConnected and ChainStateFlushed notifications,
// make sure index is not corrupted and is able to reload.
BOOST_FIXTURE_TEST_CASE(coinstatsindex_unclean_shutdown, TestChain100Setup)
{
    Chainstate& chainstate = Assert(m_node.chainman)->ActiveChainstate();
    const CChainParams& params = Params();
    {
        CoinStatsIndex index{interfaces::MakeChain(m_node), 1 << 20};
        BOOST_REQUIRE(index.Init());
        index.Sync();
        std::shared_ptr<const CBlock> new_block;
        CBlockIndex* new_block_index = nullptr;
        {
            const CScript script_pub_key{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
            const CBlock block = this->CreateBlock({}, script_pub_key, chainstate);

            new_block = std::make_shared<CBlock>(block);

            LOCK(cs_main);
            BlockValidationState state;
            BOOST_CHECK(CheckBlock(block, state, params.GetConsensus()));
            BOOST_CHECK(m_node.chainman->AcceptBlock(new_block, state, &new_block_index, true, nullptr, nullptr, true));
            CCoinsViewCache view(&chainstate.CoinsTip());
            BOOST_CHECK(chainstate.ConnectBlock(block, state, new_block_index, view));
        }
        // Send block connected notification, then stop the index without
        // sending a chainstate flushed notification. Prior to #24138, this
        // would cause the index to be corrupted and fail to reload.
        ValidationInterfaceTest::BlockConnected(ChainstateRole{}, index, new_block, new_block_index);
        index.Stop();
    }

    {
        CoinStatsIndex index{interfaces::MakeChain(m_node), 1 << 20};
        BOOST_REQUIRE(index.Init());
        // Make sure the index can be loaded.
        BOOST_REQUIRE(index.StartBackgroundSync());
        index.Stop();
    }
}

BOOST_AUTO_TEST_SUITE_END()
