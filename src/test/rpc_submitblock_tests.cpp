// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <primitives/block.h>
#include <rpc/block_validation_catcher.h>
#include <test/util/setup_common.h>
#include <util/string.h>
#include <util/task_runner.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>
#include <atomic>
#include <barrier>
#include <chrono>
#include <future>
#include <thread>

namespace {
using namespace std::chrono_literals;
std::shared_ptr<CBlock> Body()
{
    auto block = std::make_shared<CBlock>();
    block->nVersion = 4;
    block->nBits = Params().GenesisBlock().nBits;
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].scriptSig = CScript{} << OP_1 << OP_1;
    cb.vout.emplace_back(1, CScript{} << OP_TRUE);
    block->vtx.push_back(MakeTransactionRef(cb));
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    return block;
}
}
BOOST_FIXTURE_TEST_SUITE(rpc_submitblock_tests, BasicTestingSetup)
BOOST_AUTO_TEST_CASE(exact_object_identity_in_both_notification_orders)
{
    for (bool reverse : {false,true}) {
        ValidationSignals signals{std::make_unique<util::ImmediateTaskRunner>()};
        auto good = Body();
        auto bad = std::make_shared<CBlock>(*good);
        CMutableTransaction changed{*bad->vtx[0]}; changed.vout[0].nValue++;
        bad->vtx[0] = MakeTransactionRef(changed);
        BOOST_CHECK(good->GetHash() == bad->GetHash()); // Legacy matcher accepts both bodies.
        BlockValidationState valid, invalid;
        BOOST_REQUIRE(CheckBlock(*good, valid, Params().GetConsensus(), false, true));
        BOOST_REQUIRE(!CheckBlock(*bad, invalid, Params().GetConsensus(), false, true));
        BOOST_CHECK_EQUAL(invalid.GetRejectReason(), "bad-txnmrklroot");
        auto a = std::make_shared<SubmitBlockStateCatcher>(good);
        auto b = std::make_shared<SubmitBlockStateCatcher>(bad);
        ScopedValidationInterfaceRegistration ra{signals,a}, rb{signals,b};
        if (reverse) {
            signals.BlockChecked(good,valid);
            BOOST_CHECK(!b->GetState());
            signals.BlockChecked(bad,invalid);
        } else {
            signals.BlockChecked(bad,invalid);
            BOOST_CHECK(!a->GetState());
            signals.BlockChecked(good,valid);
        }
        BOOST_REQUIRE(a->GetState()); BOOST_CHECK(a->GetState()->IsValid());
        BOOST_REQUIRE(b->GetState()); BOOST_CHECK_EQUAL(b->GetState()->GetRejectReason(),"bad-txnmrklroot");
        signals.BlockChecked(std::make_shared<const CBlock>(*good), invalid); // Copied/disk-style object is unrelated.
        signals.BlockChecked(Body(), invalid);
        signals.BlockChecked(good, invalid); // First own observation remains authoritative.
        BOOST_CHECK(a->GetState()->IsValid());
    }
}
BOOST_AUTO_TEST_CASE(concurrent_publication_and_coherent_snapshots)
{
    ValidationSignals signals{std::make_unique<util::ImmediateTaskRunner>()};
    auto block = Body();
    auto catcher = std::make_shared<SubmitBlockStateCatcher>(block);
    ScopedValidationInterfaceRegistration registration{signals,catcher};
    constexpr int writers{4};
    std::barrier start{writers+1};
    std::atomic<int> completed{0};
    std::vector<std::thread> threads;
    for (int i=0;i<writers;++i) threads.emplace_back([&,i] {
        BlockValidationState state;
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,"writer-"+util::ToString(i),"complete-"+util::ToString(i));
        start.arrive_and_wait();
        for (int j=0;j<200;++j) signals.BlockChecked(block,state);
        ++completed;
    });
    start.arrive_and_wait();
    bool coherent{true};
    std::optional<std::string> first;
    const auto deadline = std::chrono::steady_clock::now()+10s;
    do {
        if (auto result=catcher->GetState()) {
            const auto reason=result->GetRejectReason();
            if (!first) first=reason;
            const auto suffix=reason.substr(7);
            coherent &= result->IsInvalid() && reason==*first && result->GetDebugMessage()=="complete-"+suffix;
        }
    } while (completed.load()!=writers && std::chrono::steady_clock::now()<deadline);
    for (auto& thread:threads) thread.join();
    BOOST_CHECK_EQUAL(completed.load(),writers);
    BOOST_CHECK(coherent);
    BOOST_REQUIRE(catcher->GetState());
    BOOST_CHECK(catcher->GetState()->IsInvalid());
}
BOOST_AUTO_TEST_SUITE_END()
