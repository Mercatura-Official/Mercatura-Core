// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license.
#include <core_io.h>
#include <key.h>
#include <psbt.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <script/pqgroup_psbt.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <boost/test/unit_test.hpp>

namespace {
struct JoinSetup : TestingSetup {
    JoinSetup() { if(RPCIsInWarmup(nullptr))SetRPCWarmupFinished(); }
    PartiallySignedTransaction PSBT(uint8_t id) {
        CMutableTransaction tx;tx.version=2;tx.nLockTime=20;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{id}),0});
        tx.vout.emplace_back(id,CScript()<<OP_TRUE);
        PartiallySignedTransaction p{tx};
        p.inputs[0].unknown[{0x80}]={id};p.outputs[0].unknown[{0x81}]={id};return p;
    }
    std::string Encode(const PartiallySignedTransaction& p){DataStream s;s<<p;return EncodeBase64(s);}
    UniValue Call(const std::vector<PartiallySignedTransaction>& psbts) {
        JSONRPCRequest req;req.context=&m_node;req.strMethod="joinpsbts";req.params=UniValue{UniValue::VARR};
        UniValue raw{UniValue::VARR};for(const auto& p:psbts)raw.push_back(Encode(p));req.params.push_back(raw);
        return tableRPC.execute(req);
    }
    PartiallySignedTransaction Join(const std::vector<PartiallySignedTransaction>& psbts) {
        PartiallySignedTransaction result;std::string error;
        BOOST_REQUIRE_MESSAGE(DecodeBase64PSBT(result,Call(psbts).get_str(),error),error);return result;
    }
    void Error(const std::vector<PartiallySignedTransaction>& psbts,const std::string& text) {
        BOOST_CHECK_EXCEPTION(Call(psbts),UniValue,[&](const UniValue& e){return e["code"].getInt<int>()==RPC_INVALID_PARAMETER && e["message"].get_str().find(text)!=std::string::npos;});
    }
};
}
BOOST_FIXTURE_TEST_SUITE(rpc_join_tests, JoinSetup)
BOOST_AUTO_TEST_CASE(global_metadata_and_authorization)
{
    CExtKey key1,key2;std::array<std::byte,32> seed{};seed[0]=std::byte{1};key1.SetSeed(seed);seed[0]=std::byte{2};key2.SetSeed(seed);
    KeyOriginInfo origin{};origin.fingerprint[0]=1;origin.path={7};
    auto a=PSBT(1),b=PSBT(2);b.tx->version=3;b.tx->nLockTime=10;
    a.m_xpubs[origin].insert(key1.Neuter());b.m_xpubs[origin].insert(key1.Neuter());b.m_xpubs[origin].insert(key2.Neuter());
    a.unknown[{0x80,1}]={1};b.unknown[{0x80,2}]={2};
    PSBTProprietary prop{7,{'t','e','s','t'},{0xfc,4,'t','e','s','t',7},{9}};
    a.m_proprietary.insert(prop);b.m_proprietary.insert(prop);
    a.inputs[0].m_proprietary.insert(prop);a.outputs[0].m_proprietary.insert(prop);
    a.inputs[0].partial_sigs[key1.key.GetPubKey().GetID()]={key1.key.GetPubKey(),{1,2,3}};
    a.inputs[0].final_script_sig=CScript()<<OP_TRUE;a.inputs[0].final_script_witness.stack={{1}};
    a.inputs[0].m_tap_key_sig=std::vector<unsigned char>(64,1);
    BOOST_REQUIRE(SetMercaturaPQPSBTPublicKey(a.inputs[0],std::vector<unsigned char>(1952,1)));
    BOOST_REQUIRE(SetMercaturaPQPSBTSignature(a.inputs[0],std::vector<unsigned char>(3309,2)));
    for(unsigned repeat=0;repeat<12;++repeat) {
        const auto joined=Join({a,b});BOOST_CHECK_EQUAL(joined.tx->version,3);BOOST_CHECK_EQUAL(joined.tx->nLockTime,10U);
        BOOST_CHECK((joined.m_xpubs==std::map<KeyOriginInfo,std::set<CExtPubKey>>({{origin,{key1.Neuter(),key2.Neuter()}}})));
        BOOST_CHECK((joined.unknown==std::map<std::vector<unsigned char>,std::vector<unsigned char>>({{{0x80,1},{1}},{{0x80,2},{2}}})));
        BOOST_REQUIRE_EQUAL(joined.m_proprietary.size(),1U);BOOST_CHECK(joined.m_proprietary.begin()->value==prop.value);
        for(size_t i=0;i<joined.inputs.size();++i) {
            const bool first=joined.tx->vin[i].prevout==a.tx->vin[0].prevout;
            BOOST_REQUIRE_EQUAL(joined.inputs[i].unknown.size(), 1U);
            BOOST_CHECK(joined.inputs[i].unknown.begin()->first == std::vector<unsigned char>{0x80});
            BOOST_CHECK(joined.inputs[i].unknown.begin()->second == std::vector<unsigned char>{static_cast<unsigned char>(first ? 1 : 2)});
            BOOST_CHECK(joined.inputs[i].partial_sigs.empty());BOOST_CHECK(joined.inputs[i].final_script_sig.empty());
            BOOST_CHECK(joined.inputs[i].final_script_witness.IsNull());BOOST_CHECK(joined.inputs[i].m_tap_key_sig.empty());
            BOOST_CHECK(!GetMercaturaPQPSBTSignature(joined.inputs[i]));
            if(first){BOOST_CHECK(GetMercaturaPQPSBTPublicKey(joined.inputs[i]));BOOST_CHECK(joined.inputs[i].m_proprietary.contains(prop));}
        }
        for(size_t i=0;i<joined.outputs.size();++i) {
            const auto id=static_cast<unsigned char>(joined.tx->vout[i].nValue);
            BOOST_REQUIRE_EQUAL(joined.outputs[i].unknown.size(), 1U);
            BOOST_CHECK(joined.outputs[i].unknown.begin()->first == std::vector<unsigned char>{0x81});
            BOOST_CHECK(joined.outputs[i].unknown.begin()->second == std::vector<unsigned char>{id});
            if(id==1)BOOST_CHECK(joined.outputs[i].m_proprietary.contains(prop));
        }
        PartiallySignedTransaction roundtrip;std::string error;BOOST_REQUIRE(DecodeBase64PSBT(roundtrip,Encode(joined),error));BOOST_CHECK(roundtrip.m_xpubs==joined.m_xpubs);
    }
    auto conflict=b;conflict.m_xpubs.clear();auto different=origin;different.path={8};conflict.m_xpubs[different].insert(key1.Neuter());Error({a,conflict},"Conflicting");
    conflict=b;conflict.unknown[{0x80,1}]={3};Error({a,conflict},"Conflicting");
    conflict=b;conflict.m_proprietary.clear();prop.value={8};conflict.m_proprietary.insert(prop);Error({a,conflict},"Conflicting");
    Error({a,a},"exists in multiple");conflict=b;conflict.tx->vin[0].prevout=a.tx->vin[0].prevout;conflict.tx->vin[0].nSequence=1;Error({a,conflict},"exists in multiple");
    auto only=PSBT(3);BOOST_CHECK_EQUAL(Join({PSBT(1),only}).inputs.size(),2U);
}
BOOST_AUTO_TEST_CASE(group_reference_reindexing)
{
    auto a=PSBT(1),b=PSBT(3);a.tx->vin.push_back(PSBT(2).tx->vin[0]);a.inputs.push_back(PSBT(2).inputs[0]);
    const std::vector<unsigned char> pk(1952,3),signature(3309,4);
    for(auto* p:{&a,&b})for(auto& input:p->inputs)mercaweave::psbt::Put(input,1,std::vector<unsigned char>(32,5));
    mercaweave::psbt::Put(a.inputs[0],3,pk);mercaweave::psbt::Put(a.inputs[0],4,signature);
    mercaweave::psbt::Put(a.inputs[1],2,std::vector<unsigned char>(4,0));mercaweave::psbt::Put(b.inputs[0],3,pk);mercaweave::psbt::Put(b.inputs[0],4,signature);
    for(unsigned repeat=0;repeat<16;++repeat) {
        const auto joined=Join({a,b});BOOST_REQUIRE_EQUAL(joined.inputs.size(),3U);
        for(size_t i=0;i<3;++i) {
            const auto& input=joined.inputs[i];BOOST_CHECK(!mercaweave::psbt::Get(input,4));
            BOOST_CHECK(mercaweave::psbt::Get(input,1));
            if(i==0){BOOST_REQUIRE(mercaweave::psbt::Get(input,3));BOOST_CHECK(*mercaweave::psbt::Get(input,3)==pk);BOOST_CHECK(!mercaweave::psbt::Get(input,2));}
            else {BOOST_CHECK(!mercaweave::psbt::Get(input,3));BOOST_REQUIRE(mercaweave::psbt::Get(input,2));BOOST_CHECK(*mercaweave::psbt::Get(input,2)==std::vector<unsigned char>(4,0));}
        }
    }
    auto bad=a;bad.inputs[1].m_proprietary.erase(mercaweave::psbt::Field(2,{}));mercaweave::psbt::Put(bad.inputs[1],2,std::vector<unsigned char>{99,0,0,0});Error({bad,b},"reference");
}
BOOST_AUTO_TEST_SUITE_END()
