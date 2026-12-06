// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <wallet/wallet.h>
#include <coins.h>
#include <validation.h>
#include <chainparams.h>
#include <core_io.h>
#include <node/psbt.h>
#include <policy/policy.h>
#include <script/pqgroup_psbt.h>
#include <script/solver.h>
#include <script/sign.h>
#include <streams.h>
#include <util/strencodings.h>
#include <limits>
#include <test/util/setup_common.h>
#include <wallet/test/util.h>
#include <boost/test/unit_test.hpp>

namespace wallet {
namespace {
struct AnalysisSetup : TestingSetup {
    AnalysisSetup() : TestingSetup(ChainType::REGTEST, {.extra_args={"-mercaweaveheight=0"}}) {}
    std::shared_ptr<CWallet> Owner()
    {
        auto w = std::make_shared<CWallet>(m_node.chain.get(), "analysis", CreateMockableWalletDatabase());
        LOCK(w->cs_wallet);
        w->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        BOOST_REQUIRE(w->InitializeMercaturaPQWallet());
        w->SetLastBlockProcessed(0, Params().GetConsensus().hashGenesisBlock);
        return w;
    }
    std::string Encode(const PartiallySignedTransaction& p) { DataStream s; s << p; return EncodeBase64(s); }
};
}
BOOST_FIXTURE_TEST_SUITE(psbt_analysis_tests, AnalysisSetup)
BOOST_AUTO_TEST_CASE(native_roles_resources_and_invalid_authorization)
{
    auto w = Owner();
    std::vector<CScript> scripts;
    {
        LOCK(w->cs_wallet);
        for (int i = 0; i < 2; ++i) {
            const auto d = w->GetNewMercaturaPQDestination(false); BOOST_REQUIRE(d);
            scripts.push_back(GetScriptForDestination(*d));
        }
        for (int i = 0; i < 3; ++i) {
            const auto d = w->GetNewPQGroupDestination("analysis", i == 2 ? 1 : 0); BOOST_REQUIRE(d);
            scripts.push_back(GetScriptForDestination(*d));
        }
    }
    const auto execution = mercaweave::IsolatedExecution::ForConsensus(Params().GetConsensus(), 0);
    BOOST_REQUIRE(execution);
    for (const auto& indices : {std::vector<int>{0}, {0,1}, {2,3}, {2,3,4}, {0,1,2,3,4}}) {
        CMutableTransaction tx;
        tx.version = 2;
        tx.vout.emplace_back(50, scripts[0]);
        tx.vout.emplace_back(40, scripts[1]);
        for (int index : indices) tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(index+1)}),0});
        PartiallySignedTransaction p{tx};
        for (size_t i = 0; i < indices.size(); ++i) p.inputs[i].witness_utxo = CTxOut{100, scripts[indices[i]]};
        {
            LOCK(cs_main);
            auto& view = m_node.chainman->ActiveChainstate().CoinsTip();
            for (size_t i = 0; i < indices.size(); ++i)
                view.AddCoin(tx.vin[i].prevout, Coin{CTxOut{100,scripts[indices[i]]},0,false}, true);
        }
        bool complete;
        WITH_LOCK(w->cs_wallet, BOOST_REQUIRE(!w->FillPSBT(p, complete, SIGHASH_DEFAULT, false, false, nullptr, false)));
        // Wallet Standard PQ metadata is populated during signing. Retain
        // only public ownership fields to construct a prepared unsigned fixture.
        WITH_LOCK(w->cs_wallet, BOOST_REQUIRE(!w->FillPSBT(p, complete, SIGHASH_DEFAULT, true, false, nullptr, false)));
        for (auto& input : p.inputs) {
            input.m_proprietary.erase(MakeMercaturaPQPSBTProprietary(PSBT_MERCATURA_PQ_SIGNATURE, {}));
            input.m_proprietary.erase(mercaweave::psbt::Field(4, {}));
        }
        const auto original = Encode(p);
        const auto unsigned_result = node::AnalyzePSBT(p, execution.get());
        BOOST_REQUIRE_MESSAGE(unsigned_result.error.empty(), unsigned_result.error);
        BOOST_CHECK(unsigned_result.next == PSBTRole::SIGNER);
        for (const auto& input : unsigned_result.inputs) {
            BOOST_CHECK(input.next == PSBTRole::SIGNER);
            BOOST_CHECK(!input.is_final);
            BOOST_REQUIRE_EQUAL(input.missing_native.size(), 1U);
            BOOST_CHECK_EQUAL(input.missing_native[0], input.native_type == "mercaweave" ? "group_signature" : "signature");
        }
        BOOST_CHECK_EQUAL(Encode(p), original);
        if (indices.back() < 2) {
            auto probe = p;
            const auto txdata = PrecomputePSBTData(probe);
            SignatureData legacy_missing;
            BOOST_CHECK(SignPSBTInput(DUMMY_SIGNING_PROVIDER, probe, 0, &txdata, SIGHASH_DEFAULT, &legacy_missing, false) == common::PSBTError::INCOMPLETE);
            BOOST_CHECK(legacy_missing.missing_sigs.empty()); // Old role selector therefore chose updater.
            BOOST_CHECK(SignPSBTInput(DUMMY_SIGNING_PROVIDER, probe, 0, nullptr, SIGHASH_DEFAULT) == common::PSBTError::INCOMPLETE);
        }
        if (indices.size() == 1) {
            for (size_t outputs : {252U, 253U}) {
                auto boundary = p;
                boundary.tx->vout.assign(outputs, CTxOut{0,scripts[0]});
                boundary.outputs.resize(outputs);
                const auto estimate = node::AnalyzePSBT(boundary, execution.get());
                BOOST_REQUIRE(estimate.estimated_fee_size);
                BOOST_CHECK_EQUAL(*estimate.estimated_fee_size, 5321 + 43 * outputs + (outputs >= 253 ? 2 : 0));
            }
            for (size_t inputs : {16U,64U,253U}) {
                auto larger = p;
                larger.tx->vin.resize(inputs, p.tx->vin[0]);
                larger.inputs.resize(inputs, p.inputs[0]);
                for (size_t j = 0; j < inputs; ++j) larger.tx->vin[j].prevout.n = j;
                const auto estimate = node::AnalyzePSBT(larger, execution.get());
                BOOST_REQUIRE_MESSAGE(estimate.estimated_fee_size,estimate.error);
                BOOST_CHECK_EQUAL(*estimate.estimated_fee_size, 98 + 5309 * inputs + (inputs >= 253 ? 2 : 0));
                BOOST_CHECK(estimate.next == PSBTRole::SIGNER);
            }
        }
        auto signed_p = p;
        WITH_LOCK(w->cs_wallet, BOOST_REQUIRE(!w->FillPSBT(signed_p, complete, SIGHASH_DEFAULT, true, false, nullptr, false)));
        const auto signed_result = node::AnalyzePSBT(signed_p, execution.get());
        BOOST_REQUIRE_MESSAGE(signed_result.error.empty(), signed_result.error);
        BOOST_CHECK(signed_result.next == PSBTRole::FINALIZER);
        auto final = signed_p;
        CMutableTransaction raw;
        WITH_LOCK(w->cs_wallet, BOOST_REQUIRE(w->FinalizeWalletPSBT(final, &raw)));
        const auto final_result = node::AnalyzePSBT(final, execution.get());
        BOOST_REQUIRE_MESSAGE(final_result.error.empty(), final_result.error);
        BOOST_CHECK(final_result.next == PSBTRole::EXTRACTOR);
        // Independent literal byte accounting: 10 base + 41/input + 43/output,
        // marker/flag=2; PQ witness=5268, anchor=5301, follower=39 bytes.
        size_t bytes = 12 + 41 * indices.size() + 43 * 2;
        size_t group_members = 0;
        for (int index : indices) {
            if (index < 2) bytes += 5268;
            else { bytes += index == 3 ? 39 : 5301; ++group_members; }
        }
        (void)group_members;
        BOOST_CHECK_EQUAL(CTransaction{raw}.ComputeTotalSize(), bytes);
        const size_t vsize = (3 * (10 + 41 * indices.size() + 43 * 2) + bytes + 3) / 4;
        for (const auto* result : {&unsigned_result, &signed_result, &final_result}) {
            BOOST_REQUIRE(result->estimated_fee_size);
            BOOST_REQUIRE(result->estimated_vsize);
            BOOST_REQUIRE(result->estimated_feerate);
            BOOST_CHECK_EQUAL(*result->estimated_fee_size, bytes);
            BOOST_CHECK_EQUAL(*result->estimated_vsize, vsize);
            BOOST_CHECK_EQUAL(*result->fee, 100 * indices.size() - 90);
            BOOST_CHECK_EQUAL(result->estimated_feerate->GetFeePerK(), (100 * indices.size() - 90) * 1000 / bytes);
        }
        auto partial = final;
        partial.inputs[0].final_script_witness.SetNull();
        BOOST_CHECK(node::AnalyzePSBT(partial, execution.get()).next == PSBTRole::FINALIZER);
        partial = signed_p;
        if (indices[0] < 2) partial.inputs[0].m_proprietary.erase(MakeMercaturaPQPSBTProprietary(PSBT_MERCATURA_PQ_SIGNATURE, {}));
        else partial.inputs[0].m_proprietary.erase(mercaweave::psbt::Field(4, {}));
        BOOST_CHECK(node::AnalyzePSBT(partial, execution.get()).next == PSBTRole::SIGNER);
        auto invalid_signature = signed_p;
        const auto native_signature = GetMercaturaPQPSBTSignature(invalid_signature.inputs[0]);
        if (native_signature) {
            auto bytes = *native_signature; bytes[0] ^= 1;
            invalid_signature.inputs[0].m_proprietary.erase(MakeMercaturaPQPSBTProprietary(PSBT_MERCATURA_PQ_SIGNATURE, {}));
            BOOST_REQUIRE(SetMercaturaPQPSBTSignature(invalid_signature.inputs[0], bytes));
        } else {
            auto bytes = *mercaweave::psbt::Get(invalid_signature.inputs[0], 4); bytes[0] ^= 1;
            invalid_signature.inputs[0].m_proprietary.erase(mercaweave::psbt::Field(4, {}));
            mercaweave::psbt::Put(invalid_signature.inputs[0], 4, bytes);
        }
        BOOST_CHECK(!node::AnalyzePSBT(invalid_signature, execution.get()).error.empty());
        auto bad = final;
        bad.inputs[0].final_script_witness.stack[0][0] ^= 1;
        const auto invalid = node::AnalyzePSBT(bad, execution.get());
        BOOST_CHECK(invalid.next == PSBTRole::CREATOR);
        BOOST_CHECK(!invalid.error.empty());
        BOOST_CHECK(!invalid.estimated_fee_size);
        bad = p;
        bad.inputs[0].witness_utxo.SetNull();
        const auto missing = node::AnalyzePSBT(bad, execution.get());
        BOOST_CHECK(missing.next == PSBTRole::UPDATER);
        BOOST_CHECK(!missing.fee);
        BOOST_CHECK(!missing.estimated_fee_size);
        bad = p;
        bad.inputs[0].m_proprietary.clear();
        const auto metadata = node::AnalyzePSBT(bad, execution.get());
        BOOST_CHECK(metadata.next == PSBTRole::UPDATER);
        BOOST_CHECK(!metadata.estimated_fee_size);
        if (indices.back() >= 2) {
            const auto inactive = node::AnalyzePSBT(p);
            BOOST_CHECK(inactive.next == PSBTRole::CREATOR);
            BOOST_CHECK(!inactive.error.empty());
            bad = p;
            auto& input = bad.inputs.back();
            if (mercaweave::psbt::Get(input,2)) {
                input.m_proprietary.erase(mercaweave::psbt::Field(2,{}));
                mercaweave::psbt::Put(input,2,std::vector<unsigned char>(4,255));
                BOOST_CHECK(!node::AnalyzePSBT(bad,execution.get()).error.empty());
            }
            bad = p;
            bad.inputs[0].partial_sigs[CKeyID{}] = {};
            BOOST_CHECK(!node::AnalyzePSBT(bad,execution.get()).error.empty());
        }
        bad = p;
        bad.tx->vin.resize(mercaweave::MAX_INPUTS + 1);
        bad.inputs.resize(mercaweave::MAX_INPUTS + 1);
        for (size_t j = 0; j < bad.tx->vin.size(); ++j) bad.tx->vin[j].prevout.n = j;
        BOOST_CHECK(!node::AnalyzePSBT(bad, execution.get()).error.empty());
        bad = p;
        bad.tx->vout[0].nValue = MAX_MONEY;
        BOOST_CHECK(!node::AnalyzePSBT(bad,execution.get()).error.empty());
    }
}
BOOST_AUTO_TEST_CASE(empty_duplicate_and_monetary_boundaries)
{
    CMutableTransaction tx;
    tx.vout.emplace_back(0, CScript{} << OP_TRUE);
    BOOST_CHECK(!node::AnalyzePSBT(PartiallySignedTransaction{tx}).error.empty());
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{1}),0});
    PartiallySignedTransaction p{tx};
    p.inputs[0].witness_utxo = CTxOut{MAX_MONEY, CScript{} << OP_2 << std::vector<unsigned char>(32)};
    auto a = node::AnalyzePSBT(p);
    BOOST_REQUIRE(a.fee);
    BOOST_CHECK_EQUAL(*a.fee, MAX_MONEY);
    const auto script = CScript{} << OP_TRUE;
    p.inputs[0].witness_utxo.scriptPubKey = GetScriptForDestination(WitnessV0ScriptHash{script});
    p.inputs[0].final_script_witness.stack = {{OP_TRUE}};
    BOOST_CHECK(node::AnalyzePSBT(p).error.find("fee rate exceeds") != std::string::npos);
    p.inputs[0].witness_utxo.nValue = std::numeric_limits<CAmount>::max();
    BOOST_CHECK(!node::AnalyzePSBT(p).error.empty());
    p.inputs[0].witness_utxo.nValue = 0;
    p.tx->vout[0].nValue = 1;
    BOOST_CHECK(!node::AnalyzePSBT(p).error.empty());
}
BOOST_AUTO_TEST_CASE(generic_compatibility_roles)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{7}),0});
    tx.vout.emplace_back(90, CScript{} << OP_TRUE);
    PartiallySignedTransaction p{tx};
    const CScript script = CScript{} << OP_TRUE;
    p.inputs[0].witness_utxo = CTxOut{100, GetScriptForDestination(WitnessV0ScriptHash{script})};
    p.inputs[0].final_script_witness.stack = {{OP_TRUE}};
    const auto final = node::AnalyzePSBT(p);
    BOOST_CHECK(final.next == PSBTRole::EXTRACTOR);
    BOOST_REQUIRE(final.estimated_fee_size);
    CMutableTransaction raw = tx;
    raw.vin[0].scriptWitness = p.inputs[0].final_script_witness;
    BOOST_CHECK_EQUAL(*final.estimated_fee_size, CTransaction{raw}.ComputeTotalSize());
    const CPubKey pub{ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
    p.inputs[0].final_script_witness.SetNull();
    p.inputs[0].witness_utxo.scriptPubKey = GetScriptForDestination(WitnessV0KeyHash{pub});
    const auto missing_key = node::AnalyzePSBT(p);
    BOOST_CHECK(missing_key.next == PSBTRole::UPDATER);
    BOOST_CHECK(!missing_key.inputs[0].missing_pubkeys.empty());
    p.inputs[0].hd_keypaths[pub] = {};
    const auto missing_sig = node::AnalyzePSBT(p);
    BOOST_CHECK(missing_sig.next == PSBTRole::SIGNER);
    BOOST_CHECK(!missing_sig.inputs[0].missing_sigs.empty());
}
BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
