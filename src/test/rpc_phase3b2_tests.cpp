// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <addresstype.h>
#include <coins.h>
#include <script/solver.h>
#include <core_io.h>
#include <psbt.h>
#include <rpc/blockstats.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>
#include <limits>

namespace {
struct RPCSetup : TestingSetup {
    RPCSetup() { if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished(); }
    UniValue Call(const std::string& method, UniValue params)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        return tableRPC.execute(request);
    }
    UniValue Combine(const std::vector<CMutableTransaction>& variants)
    {
        UniValue txs{UniValue::VARR}, params{UniValue::VARR};
        for (const auto& tx : variants) txs.push_back(EncodeHexTx(CTransaction{tx}));
        params.push_back(txs);
        return Call("combinerawtransaction", params);
    }
    CMutableTransaction Transaction(const std::vector<CScript>& scripts)
    {
        CMutableTransaction tx;
        LOCK(cs_main);
        uint8_t id{1};
        for (const auto& script : scripts) {
            tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{id++}), 0});
            m_node.chainman->ActiveChainstate().CoinsTip().AddCoin(tx.vin.back().prevout,
                Coin{CTxOut{100, script}, 1, false}, true);
        }
        tx.vout.emplace_back(1, CScript{} << OP_TRUE);
        return tx;
    }
    UniValue Descriptor(const PartiallySignedTransaction& psbt, bool finalize)
    {
        DataStream stream;
        stream << psbt;
        UniValue params{UniValue::VARR};
        params.push_back(EncodeBase64(stream));
        params.push_back(UniValue{UniValue::VARR});
        params.push_back("DEFAULT");
        params.push_back(true);
        params.push_back(finalize);
        return Call("descriptorprocesspsbt", params);
    }
};
bool Error(const UniValue& e, int code, const std::string& text)
{
    return e["code"].getInt<int>() == code && e["message"].get_str().find(text) != std::string::npos;
}
}

BOOST_FIXTURE_TEST_SUITE(rpc_phase3b2_tests, RPCSetup)
BOOST_AUTO_TEST_CASE(raw_prevout_classification_and_compatibility)
{
    const auto pq = CScript{} << OP_2 << std::vector<unsigned char>(32, 1);
    const auto group = CScript{} << OP_3 << std::vector<unsigned char>(32, 2);
    const auto classical = CScript{} << OP_TRUE;
    for (const auto& scripts : {std::vector<CScript>{pq}, {group}, {pq, group}, {classical, pq}, {classical, group}}) {
        const auto tx = Transaction(scripts);
        auto malformed = tx;
        malformed.vin.back().scriptWitness.stack = {{1}};
        for (const auto& variants : {std::vector<CMutableTransaction>{tx}, {tx, tx}, {tx, malformed}, {malformed, tx}}) {
            BOOST_CHECK_EXCEPTION(Combine(variants), UniValue, [](const UniValue& e) { return Error(e, RPC_INVALID_PARAMETER, "native PQ"); });
        }
    }
    auto tx = Transaction({classical});
    BOOST_CHECK_EQUAL(Combine({tx, tx}).get_str(), EncodeHexTx(CTransaction{tx}));
    auto different = tx;
    different.nLockTime++;
    BOOST_CHECK_EXCEPTION(Combine({tx, different}), UniValue, [](const UniValue& e) { return Error(e, RPC_INVALID_PARAMETER, "same unsigned transaction"); });
    different = tx;
    different.vin[0].prevout.n++;
    BOOST_CHECK_EXCEPTION(Combine({different}), UniValue, [](const UniValue& e) { return Error(e, RPC_VERIFY_ERROR, "Input not found"); });
    different = tx;
    different.vout[0].nValue++;
    BOOST_CHECK_EXCEPTION(Combine({tx, different}), UniValue, [](const UniValue& e) { return Error(e, RPC_INVALID_PARAMETER, "same unsigned transaction"); });
    different = tx;
    different.vin[0].nSequence--;
    BOOST_CHECK_EXCEPTION(Combine({tx, different}), UniValue, [](const UniValue& e) { return Error(e, RPC_INVALID_PARAMETER, "same unsigned transaction"); });
}

BOOST_AUTO_TEST_CASE(descriptor_invalid_final_and_partial_results)
{
    const auto pq = CScript{} << OP_2 << std::vector<unsigned char>(32, 1);
    for (const auto& script : {pq, CScript{} << OP_0 << std::vector<unsigned char>(20, 2)}) {
        const auto tx = Transaction({script});
        PartiallySignedTransaction p{tx};
        p.inputs[0].witness_utxo = CTxOut{100, script};
        for (bool finalize : {false, true}) {
            auto result = Descriptor(p, finalize);
            BOOST_CHECK(!result["complete"].get_bool());
            BOOST_CHECK(!result.exists("hex"));
            auto invalid = p;
            invalid.inputs[0].final_script_witness.stack = {{1}};
            result = Descriptor(invalid, finalize);
            BOOST_CHECK(!result["complete"].get_bool());
            BOOST_CHECK(!result.exists("hex"));
        }
    }
    // No authoritative UTXO and no supplied UTXO remains an incomplete PSBT.
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{99}), 0});
    tx.vout.emplace_back(1, CScript{} << OP_TRUE);
    PartiallySignedTransaction p{tx};
    p.inputs[0].final_script_witness.stack = {{1}};
    for (bool finalize : {false, true}) {
        const auto result = Descriptor(p, finalize);
        BOOST_CHECK(!result["complete"].get_bool());
        BOOST_CHECK(!result.exists("hex"));
    }
}

BOOST_AUTO_TEST_CASE(descriptor_supported_witness_script)
{
    const CScript witness_script = CScript{} << OP_TRUE;
    const CScript output = GetScriptForDestination(WitnessV0ScriptHash{witness_script});
    const auto tx = Transaction({output});
    PartiallySignedTransaction p{tx};
    p.inputs[0].witness_utxo = CTxOut{100, output};
    p.inputs[0].witness_script = witness_script;
    const auto partial = Descriptor(p, false);
    BOOST_CHECK(!partial["complete"].get_bool());
    BOOST_CHECK(!partial.exists("hex"));
    PartiallySignedTransaction decoded;
    std::string error;
    BOOST_REQUIRE(DecodeBase64PSBT(decoded, partial["psbt"].get_str(), error));
    BOOST_CHECK(decoded.inputs[0].final_script_witness.IsNull());
    p.inputs[0].final_script_witness.stack = {{OP_TRUE}};
    const auto complete = Descriptor(p, true);
    BOOST_CHECK(complete["complete"].get_bool());
    BOOST_CHECK(complete.exists("hex"));
    decoded = PartiallySignedTransaction{};
    BOOST_REQUIRE_MESSAGE(DecodeBase64PSBT(decoded, complete["psbt"].get_str(), error), error);
    BOOST_CHECK(!decoded.inputs[0].final_script_witness.IsNull());
    const auto finalized = Descriptor(decoded, false);
    BOOST_CHECK(finalized["complete"].get_bool());
    BOOST_CHECK_EQUAL(finalized["hex"].get_str(), complete["hex"].get_str());
}

BOOST_AUTO_TEST_CASE(statistics_observed_boundaries)
{
    for (const auto& values : {std::vector<int64_t>{}, {100}, {100, 4000000, 4000001},
                              {4000000}, {4000001}, {4000001, 5000000}, {0},
                              {0, 100, MAX_MONEY}, {MAX_MONEY}}) {
        BlockStatsRange range;
        for (const auto value : values) range.Observe(value);
        BOOST_CHECK_EQUAL(range.minimum.has_value(), !values.empty());
        BOOST_CHECK_EQUAL(range.minimum.value_or(0), values.empty() ? 0 : *std::min_element(values.begin(), values.end()));
        BOOST_CHECK_EQUAL(range.maximum, values.empty() ? 0 : *std::max_element(values.begin(), values.end()));
    }
}

BOOST_AUTO_TEST_CASE(statistics_checked_turnover_and_amount_precision)
{
    constexpr CAmount limit = std::numeric_limits<CAmount>::max();
    for (const auto& [a, b] : {std::pair<CAmount, CAmount>{0, 0}, {100, 23}, {0, MAX_MONEY},
                             {MAX_MONEY, 1}, {limit - MAX_MONEY, MAX_MONEY}}) {
        const auto total = CheckedBlockStatsOutputTotal(a, b);
        BOOST_CHECK_EQUAL(total, a + b);
        // getblockstats retains integer base units, amount RPCs retain exact cents.
        if (total <= MAX_MONEY) BOOST_CHECK_EQUAL(AmountFromValue(ValueFromAmount(total)), total);
    }
    BOOST_CHECK_EQUAL(ValueFromAmount(MAX_MONEY).getValStr(), "9999999999999999.99");
    BOOST_CHECK_EQUAL(ValueFromAmount(limit).getValStr(), "92233720368547758.07");
    BOOST_CHECK_EXCEPTION(CheckedBlockStatsOutputTotal(limit, 1), UniValue,
        [](const UniValue& e) { return Error(e, RPC_MISC_ERROR, "total_out exceeds signed 64-bit"); });
}
BOOST_AUTO_TEST_SUITE_END()
