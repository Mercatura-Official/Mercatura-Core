// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license.
#include <wallet/wallet.h>
#include <chainparams.h>
#include <core_io.h>
#include <coins.h>
#include <psbt.h>
#include <script/pqgroup_psbt.h>
#include <script/descriptor.h>
#include <streams.h>
#include <util/strencodings.h>
#include <validation.h>
#include <key_io.h>
#include <interfaces/chain.h>
#include <rpc/protocol.h>
#include <rpc/rawtransaction_util.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <test/util/setup_common.h>
#include <wallet/context.h>
#include <wallet/rpc/wallet.h>
#include <wallet/test/util.h>
#include <wallet/test/recovery_chain.h>
#include <boost/test/unit_test.hpp>
#include <limits>

namespace wallet {
namespace {
struct RPCWalletSetup : TestingSetup {
    CRPCTable rpc;
    RPCWalletSetup() : TestingSetup(ChainType::REGTEST, {.extra_args={"-mercaweaveheight=0"}}) {
        for (const auto& cmd : GetWalletRPCCommands()) rpc.appendCommand(cmd.name, &cmd);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    }
    std::shared_ptr<CWallet> Wallet(bool native=true, interfaces::Chain* chain=nullptr) {
        auto w=std::make_shared<CWallet>(chain ? chain : m_node.chain.get(), "rpc-qualification", CreateMockableWalletDatabase());
        LOCK(w->cs_wallet);
        w->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        if (native) BOOST_REQUIRE(w->InitializeMercaturaPQWallet());
        w->SetLastBlockProcessed(0, Params().GetConsensus().hashGenesisBlock);
        return w;
    }
    UniValue Call(const std::shared_ptr<CWallet>& w, const std::string& method, UniValue params=UniValue{UniValue::VARR}) {
        WalletContext context; context.chain=m_node.chain.get();context.args=&m_args;
        { LOCK(context.wallets_mutex);context.wallets.push_back(w); }
        JSONRPCRequest req;req.context=&context;req.strMethod=method;req.params=std::move(params);
        return rpc.execute(req);
    }
    void Error(const std::shared_ptr<CWallet>& w,const std::string& method,const UniValue& params,int code,const std::string& message) {
        BOOST_CHECK_EXCEPTION(Call(w,method,params),UniValue,[&](const UniValue& e){
            return e["code"].getInt<int>()==code && e["message"].get_str().find(message)!=std::string::npos;
        });
    }
};
class SimulationChain : public test::RecoveryChain {
public:
    std::map<COutPoint,Coin> utxos;
    explicit SimulationChain(interfaces::Chain& inner):RecoveryChain(inner){}
    void findCoins(std::map<COutPoint,Coin>& coins, bool = false, const std::optional<Txid>& = std::nullopt) override {
        for(auto& [point,coin]:coins) if(utxos.contains(point)) coin=utxos.at(point);
    }
};
}
BOOST_FIXTURE_TEST_SUITE(rpc_correctness_tests, RPCWalletSetup)

BOOST_AUTO_TEST_CASE(coinbase_wallet_maturity_boundary)
{
    auto w = Wallet();
    CMutableTransaction reward;
    reward.vin.resize(1);
    reward.vout.emplace_back(100, CScript{} << OP_TRUE);
    const auto hash = Params().GetConsensus().hashGenesisBlock;
    const CWalletTx confirmed{MakeTransactionRef(reward), TxStateConfirmed{hash, 1, 0}};
    BOOST_REQUIRE(confirmed.IsCoinBase());

    LOCK(w->cs_wallet);
    for (const int depth : {99, 100, 101, 99}) {
        w->SetLastBlockProcessed(depth, hash);
        BOOST_CHECK_EQUAL(w->GetTxDepthInMainChain(confirmed), depth);
        BOOST_CHECK_EQUAL(w->GetTxBlocksToMaturity(confirmed), depth == 99 ? 1 : 0);
        BOOST_CHECK_EQUAL(w->IsTxImmatureCoinBase(confirmed), depth == 99);
    }
}

BOOST_AUTO_TEST_CASE(ordered_repeated_destinations)
{
    auto w = Wallet();
    const auto native = WITH_LOCK(w->cs_wallet, return w->GetNewMercaturaPQDestination(false));
    const auto grouped = WITH_LOCK(w->cs_wallet, return w->GetNewPQGroupDestination("grouped"));
    BOOST_REQUIRE(native);
    BOOST_REQUIRE(grouped);

    UniValue outputs{UniValue::VARR};
    for (const auto& [destination, amount] : std::vector<std::pair<CTxDestination, CAmount>>{
             {*native, 120}, {*grouped, 130}, {*native, 140}, {*grouped, 150}}) {
        UniValue out{UniValue::VOBJ};
        out.pushKV(EncodeDestination(destination), ValueFromAmount(amount));
        outputs.push_back(std::move(out));
    }
    const auto tx = ConstructTransaction(UniValue{UniValue::VARR}, outputs, {}, std::nullopt,
                                         CTransaction::CURRENT_VERSION);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 4U);
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        BOOST_CHECK_EQUAL(tx.vout[i].nValue, 120 + 10 * i);
        BOOST_CHECK(tx.vout[i].scriptPubKey == GetScriptForDestination(i % 2 == 0 ? *native : *grouped));
    }

    const std::string address = EncodeDestination(*native);
    UniValue duplicate_object;
    BOOST_REQUIRE(duplicate_object.read("{\"" + address + "\":1.20,\"" + address + "\":1.40}"));
    BOOST_CHECK_THROW(ConstructTransaction(UniValue{UniValue::VARR}, duplicate_object, {}, std::nullopt,
                                           CTransaction::CURRENT_VERSION), UniValue);
}

BOOST_AUTO_TEST_CASE(history_pagination)
{
    auto w=Wallet();
    const auto dest=WITH_LOCK(w->cs_wallet, return w->GetNewMercaturaPQDestination(false));
    BOOST_REQUIRE(dest);
    for (int i=0;i<3;++i) {
        CMutableTransaction tx;tx.nLockTime=i;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{1}),0});
        tx.vout.emplace_back(100+i,GetScriptForDestination(*dest));
        LOCK(w->cs_wallet);BOOST_REQUIRE(w->AddToWallet(MakeTransactionRef(tx),TxStateInactive{}));
    }
    const auto all=Call(w,"listtransactions");BOOST_REQUIRE_EQUAL(all.size(),3U);
    for (size_t i=0;i<3;++i) BOOST_CHECK_EQUAL(AmountFromValue(all[i]["amount"]),100+i);
    const int max=std::numeric_limits<int>::max();
    for (auto [count,skip]:std::vector<std::pair<int,int>>{{0,0},{0,max},{1,0},{2,1},{3,0},{3,3},{3,4},{9,0},{max,0},{max,1},{max,max},{1,max},{max-1,max-1}}) {
        UniValue args{UniValue::VARR};args.push_back("*");args.push_back(count);args.push_back(skip);
        const auto actual=Call(w,"listtransactions",args);
        const size_t from=std::min<size_t>(skip,3), n=std::min<size_t>(count,3-from);
        BOOST_REQUIRE_EQUAL(actual.size(),n);
        for(size_t i=0;i<n;++i) BOOST_CHECK_EQUAL(actual[i].write(),all[3-from-n+i].write());
    }
    for (const auto* raw:{"[\"*\",-1,0]","[\"*\",1,-1]"}) {
        UniValue args;BOOST_REQUIRE(args.read(raw));Error(w,"listtransactions",args,RPC_INVALID_PARAMETER,"Negative");
    }
    for (const auto* raw:{"[\"*\",1.5,0]","[\"*\",1,1.5]","[\"*\",2147483648,0]","[\"*\",1,2147483648]"}) {
        UniValue args;BOOST_REQUIRE(args.read(raw));
        Error(w,"listtransactions",args,RPC_MISC_ERROR,"JSON integer out of range");
    }
    UniValue args;BOOST_REQUIRE(args.read("[\"*\",\"invalid\",0]"));Error(w,"listtransactions",args,RPC_TYPE_ERROR,"");
}
BOOST_AUTO_TEST_CASE(simulation_amounts)
{
    SimulationChain chain{*m_node.chain};auto w=Wallet(true,&chain);
    const auto native=WITH_LOCK(w->cs_wallet,return w->GetNewMercaturaPQDestination(false));
    const auto grouped=WITH_LOCK(w->cs_wallet,return w->GetNewPQGroupDestination("grouped"));
    BOOST_REQUIRE(native);BOOST_REQUIRE(grouped);
    const CScript owned=GetScriptForDestination(*native),group=GetScriptForDestination(*grouped),other=CScript()<<OP_TRUE;
    const COutPoint external{Txid::FromUint256(uint256{42}),0};
    chain.utxos.emplace(external,Coin{CTxOut{MAX_MONEY,other},1,false});
    auto tx=[&](CAmount value,const CScript& script,COutPoint point) {
        CMutableTransaction t;t.vin.emplace_back(point);t.vout.emplace_back(value,script);return t;
    };
    auto args=[](const std::vector<CMutableTransaction>& txs){
        UniValue raw{UniValue::VARR};for(const auto& t:txs)raw.push_back(EncodeHexTx(CTransaction{t}));
        UniValue p{UniValue::VARR};p.push_back(raw);return p;
    };
    auto check=[&](const std::vector<CMutableTransaction>& txs,CAmount amount){
        BOOST_CHECK_EQUAL(Call(w,"simulaterawtransaction",args(txs))["balance_change"].write(),ValueFromAmount(amount).write());
    };
    auto invalid=[&](const std::vector<CMutableTransaction>& txs,const std::string& message="amount"){
        Error(w,"simulaterawtransaction",args(txs),RPC_INVALID_PARAMETER,message);
    };
    check({},0);
    for(const auto& script:{owned,group}) {
        auto incoming=tx(123,script,external);check({incoming},123);
        auto outgoing=tx(100,other,COutPoint{incoming.GetHash(),0});check({incoming,outgoing},0);
        auto change=tx(100,script,COutPoint{incoming.GetHash(),0});check({incoming,change},100);
        auto mixed=incoming;mixed.vout.emplace_back(77,script);mixed.vout.emplace_back(99,other);check({mixed},200);
        check({tx(0,script,external)},0);check({tx(MAX_MONEY,script,external)},MAX_MONEY);
        for(CAmount bad:{CAmount{-1},MAX_MONEY+1,std::numeric_limits<CAmount>::max(),std::numeric_limits<CAmount>::min()})invalid({tx(bad,script,external)});
        auto aggregate=tx(MAX_MONEY,script,external);aggregate.vout.emplace_back(1,other);invalid({aggregate});
        aggregate.vout[1].nValue=MAX_MONEY;invalid({aggregate});
        invalid({incoming,incoming},"same output");
        auto missing=tx(1,script,COutPoint{Txid::FromUint256(uint256{250}),0});invalid({missing},"missing");
    }
    // Existing on-chain owned prevouts exercise GetDebit and legitimate negatives.
    CMutableTransaction funding;funding.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{251}),0});
    funding.vout.emplace_back(123,owned);
    WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(w->AddToWallet(MakeTransactionRef(funding),TxStateInactive{})));
    COutPoint input{funding.GetHash(),0};chain.utxos.emplace(input,Coin{funding.vout[0],1,false});
    check({tx(100,other,input)},-123);check({tx(23,owned,input)},-100);check({tx(123,owned,input)},0);
    // Per-transaction MAX_MONEY is not an aggregate package cap.
    std::vector<CMutableTransaction> incoming,outgoing;
    for(unsigned i=0;i<10;++i) {
        COutPoint point{Txid::FromUint256(uint256{static_cast<uint8_t>(100+i)}),0};chain.utxos.emplace(point,Coin{CTxOut{MAX_MONEY,other},1,false});
        incoming.push_back(tx(MAX_MONEY,owned,point));
        auto prev=tx(MAX_MONEY,owned,COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(200+i)}),0});
        WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(w->AddToWallet(MakeTransactionRef(prev),TxStateInactive{})));
        COutPoint own{prev.GetHash(),0};chain.utxos.emplace(own,Coin{prev.vout[0],1,false});outgoing.push_back(tx(0,other,own));
    }
    check({incoming[0],incoming[1]},2*MAX_MONEY);check({outgoing[0],outgoing[1]},-2*MAX_MONEY);
    invalid(incoming,"overflow");invalid(outgoing,"overflow");
    std::vector<CMutableTransaction> near_min(outgoing.begin(),outgoing.begin()+9);
    near_min.push_back(tx(MAX_MONEY,owned,outgoing[9].vin[0].prevout));
    check(near_min,-9*MAX_MONEY); // A zero-net transaction must not overflow a temporary debit.
    near_min.back().vout[0].nValue=MAX_MONEY + (std::numeric_limits<CAmount>::min()+9*MAX_MONEY);
    check(near_min,std::numeric_limits<CAmount>::min());
    BOOST_CHECK_EQUAL(Call(w,"simulaterawtransaction",args(near_min))["balance_change"].write(),"-92233720368547758.08");
    auto near_max=std::vector<CMutableTransaction>(incoming.begin(),incoming.begin()+9);
    near_max.push_back(tx(std::numeric_limits<CAmount>::max()-9*MAX_MONEY,owned,incoming[9].vin[0].prevout));
    check(near_max,std::numeric_limits<CAmount>::max());
    BOOST_CHECK_EQUAL(Call(w,"simulaterawtransaction",args(near_max))["balance_change"].write(),"92233720368547758.07");
    // Non-owned simulated outputs still count toward the child's input total.
    auto external1=incoming[0],external2=incoming[1];
    external1.vout[0].scriptPubKey=other;external2.vout[0].scriptPubKey=other;
    auto child=tx(0,other,COutPoint{external1.GetHash(),0});child.vin.emplace_back(COutPoint{external2.GetHash(),0});
    invalid({external1,external2,child});
    auto inputs=tx(0,other,external);inputs.vin.emplace_back(incoming[0].vin[0].prevout);invalid({inputs});
    auto invalid_nonowned=tx(-1,other,external);invalid({invalid_nonowned});
    UniValue malformed;BOOST_REQUIRE(malformed.read("[[\"not-hex\"]]"));Error(w,"simulaterawtransaction",malformed,RPC_DESERIALIZATION_ERROR,"decoding");
}
// Synthetic values exercise representation, not present mainnet supply.
BOOST_AUTO_TEST_CASE(received_cumulative_boundaries)
{
    for (bool grouped : {false, true}) {
        auto w=Wallet();
        auto destination=WITH_LOCK(w->cs_wallet, return grouped ? w->GetNewPQGroupDestination("mixed") : w->GetNewMercaturaPQDestination(false));
        auto second=WITH_LOCK(w->cs_wallet, return w->GetNewMercaturaPQDestination(false));
        BOOST_REQUIRE(destination); BOOST_REQUIRE(second);
        WITH_LOCK(w->cs_wallet, w->SetAddressBook(*destination,"mixed",AddressPurpose::RECEIVE));
        WITH_LOCK(w->cs_wallet, w->SetAddressBook(*second,"mixed",AddressPurpose::RECEIVE));
        auto args=[](const std::string& value) { UniValue a{UniValue::VARR};a.push_back(value);a.push_back(0);return a; };
        UniValue listing{UniValue::VARR};listing.push_back(0);listing.push_back(true);
        auto check=[&](CAmount total) {
            const auto expected=ValueFromAmount(total).write();
            BOOST_CHECK_EQUAL(Call(w,"getreceivedbyaddress",args(EncodeDestination(*destination))).write(),expected);
            BOOST_CHECK_EQUAL(Call(w,"getreceivedbylabel",args("mixed")).write(),expected);
            const auto addresses=Call(w,"listreceivedbyaddress",listing);
            bool found=false;for(const auto& row:addresses.getValues())if(row["address"].get_str()==EncodeDestination(*destination)){found=true;BOOST_CHECK_EQUAL(row["amount"].write(),expected);}
            BOOST_CHECK(found);
            const auto labels=Call(w,"listreceivedbylabel",listing);BOOST_REQUIRE_EQUAL(labels.size(),1U);BOOST_CHECK_EQUAL(labels[0]["amount"].write(),expected);
        };
        unsigned sequence{0};
        auto receive=[&](CAmount amount,const CTxDestination& dest) {
            CMutableTransaction tx;tx.nLockTime=++sequence;tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{1}),0});
            tx.vout.emplace_back(amount,GetScriptForDestination(dest));
            WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(w->AddToWallet(MakeTransactionRef(tx),TxStateInactive{})));
        };
        check(0);receive(MAX_MONEY,*destination);check(MAX_MONEY);
        receive(1,*destination);check(MAX_MONEY+1);
        for(int n=0;n<8;++n)receive(MAX_MONEY,*destination);
        receive(std::numeric_limits<CAmount>::max()-(9*MAX_MONEY+1),*destination);
        check(std::numeric_limits<CAmount>::max());
        BOOST_CHECK_EQUAL(Call(w,"getreceivedbylabel",args("mixed")).write(),"92233720368547758.07");
        // Each address is representable; only the shared label overflows.
        receive(1,*second);
        for(const auto& method:{"getreceivedbylabel","listreceivedbylabel"})
            Error(w,method,std::string(method)=="getreceivedbylabel"?args("mixed"):listing,RPC_WALLET_ERROR,"overflow");
        receive(1,*destination);
        Error(w,"getreceivedbyaddress",args(EncodeDestination(*destination)),RPC_WALLET_ERROR,"overflow");
        Error(w,"listreceivedbyaddress",listing,RPC_WALLET_ERROR,"overflow");
    }
}
BOOST_AUTO_TEST_CASE(recovery_projections_and_authoritative_simulation)
{
    SimulationChain chain{*m_node.chain};auto original=Wallet(true,&chain);
    const auto native=WITH_LOCK(original->cs_wallet,return original->GetNewMercaturaPQDestination(false));
    const auto grouped=WITH_LOCK(original->cs_wallet,return original->GetNewPQGroupDestination("mixed"));
    BOOST_REQUIRE(native);BOOST_REQUIRE(grouped);
    WITH_LOCK(original->cs_wallet,original->SetAddressBook(*native,"mixed",AddressPurpose::RECEIVE));
    const auto native_script=GetScriptForDestination(*native),group_script=GetScriptForDestination(*grouped);
    CMutableTransaction mixed;mixed.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{20}),0});
    mixed.vout.emplace_back(300,native_script);mixed.vout.emplace_back(200,group_script);
    WITH_LOCK(original->cs_wallet,BOOST_REQUIRE(original->AddToWallet(MakeTransactionRef(mixed),TxStateConfirmed{Params().GetConsensus().hashGenesisBlock,0,0})));
    chain.utxos.emplace(COutPoint{mixed.GetHash(),0},Coin{mixed.vout[0],0,false});
    chain.utxos.emplace(COutPoint{mixed.GetHash(),1},Coin{mixed.vout[1],0,false});
    // This authenticated chain prevout has never been discovered by the wallet.
    CMutableTransaction undiscovered;undiscovered.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{21}),0});undiscovered.vout.emplace_back(200,group_script);
    COutPoint missing{undiscovered.GetHash(),0};chain.utxos.emplace(missing,Coin{undiscovered.vout[0],0,false});
    CMutableTransaction outgoing;outgoing.vin.emplace_back(missing);outgoing.vout.emplace_back(123,CScript()<<OP_TRUE);
    WITH_LOCK(original->cs_wallet,BOOST_REQUIRE(original->AddToWallet(MakeTransactionRef(outgoing),TxStateInactive{})));
    UniValue known_spend{UniValue::VARR};known_spend.push_back(outgoing.GetHash().GetHex());
    auto simulation=[&](const CMutableTransaction& tx) { UniValue raw{UniValue::VARR};raw.push_back(EncodeHexTx(CTransaction{tx}));UniValue a{UniValue::VARR};a.push_back(raw);return a; };
    UniValue known{UniValue::VARR};known.push_back(mixed.GetHash().GetHex());known.push_back(true);known.push_back(true);
    UniValue unknown{UniValue::VARR};unknown.push_back(Txid::FromUint256(uint256{99}).GetHex());
    auto check_pending=[&](const std::shared_ptr<CWallet>& w) {
        UniValue a{UniValue::VARR};a.push_back(EncodeDestination(*grouped));a.push_back(0);
        Error(w,"getreceivedbyaddress",a,RPC_WALLET_ERROR,"incomplete");a.clear();a.setArray();a.push_back("mixed");a.push_back(0);
        Error(w,"getreceivedbylabel",a,RPC_WALLET_ERROR,"incomplete");
        UniValue list{UniValue::VARR};list.push_back(0);list.push_back(true);
        Error(w,"listreceivedbyaddress",list,RPC_WALLET_ERROR,"incomplete");Error(w,"listreceivedbylabel",list,RPC_WALLET_ERROR,"incomplete");
        Error(w,"gettransaction",known,RPC_WALLET_ERROR,"incomplete");
        Error(w,"gettransaction",known_spend,RPC_WALLET_ERROR,"incomplete");
        Error(w,"gettransaction",unknown,RPC_INVALID_ADDRESS_OR_KEY,"non-wallet");
        UniValue recipients{UniValue::VARR};recipients.push_back(EncodeDestination(*native));
        UniValue opts{UniValue::VOBJ};opts.pushKV("psbt",true);opts.pushKV("fee_rate",UniValue{UniValue::VNUM,"0.001"});
        UniValue sweep{UniValue::VARR};sweep.push_back(recipients);sweep.push_back(UniValue{});sweep.push_back(UniValue{});sweep.push_back(UniValue{});sweep.push_back(opts);
        const auto before=WITH_LOCK(w->cs_wallet,return w->mapWallet.size());
        Error(w,"sendall",sweep,RPC_WALLET_ERROR,"incomplete");
        BOOST_CHECK_EQUAL(WITH_LOCK(w->cs_wallet,return w->mapWallet.size()),before);
        // Explicit empty inputs retain their existing non-selection semantics.
        opts.pushKV("inputs",UniValue{UniValue::VARR});sweep.clear();sweep.setArray();sweep.push_back(recipients);sweep.push_back(UniValue{});sweep.push_back(UniValue{});sweep.push_back(UniValue{});sweep.push_back(opts);
        BOOST_CHECK_EXCEPTION(Call(w,"sendall",sweep),UniValue,[](const UniValue& e){return e["message"].get_str().find("incomplete")==std::string::npos;});
    };
    const SecureString pass{"disposable-accounting"};BOOST_REQUIRE(original->EncryptWallet(pass));
    BOOST_REQUIRE(original->GetDatabase().MakeBatch()->Erase(DBKeys::PQGROUP_MONITORING));
    auto load=[&](std::unique_ptr<WalletDatabase> db){auto w=std::make_shared<CWallet>(&chain,"recovery",std::move(db));bilingual_str error;std::vector<bilingual_str> warnings;BOOST_REQUIRE(w->PopulateWalletFromDB(error,warnings)==DBErrors::LOAD_OK);WITH_LOCK(w->cs_wallet,w->SetLastBlockProcessed(0,Params().GetConsensus().hashGenesisBlock));return w;};
    auto w=load(DuplicateMockDatabase(original->GetDatabase()));
    BOOST_REQUIRE(w->PQGroupAuthenticationPending());check_pending(w);
    Error(w,"simulaterawtransaction",simulation(outgoing),RPC_WALLET_ERROR,"authentication");
    auto standard=outgoing;standard.vin[0].prevout=COutPoint{mixed.GetHash(),0};
    BOOST_CHECK_EQUAL(Call(w,"simulaterawtransaction",simulation(standard))["balance_change"].write(),"-3.00");
    BOOST_REQUIRE(w->Unlock(pass));BOOST_REQUIRE(w->Lock());
    BOOST_REQUIRE(!w->PQGroupAuthenticationPending());BOOST_REQUIRE(w->PQGroupCatchupPending());check_pending(w);
    BOOST_CHECK(!WITH_LOCK(w->cs_wallet,return w->GetTXO(missing)).has_value());
    BOOST_CHECK_EQUAL(Call(w,"simulaterawtransaction",simulation(outgoing))["balance_change"].write(),"-2.00");
    // Authentication alone does not make history complete; reload remains closed.
    w=load(DuplicateMockDatabase(w->GetDatabase()));check_pending(w);
    w->CatchUpPQGroups();BOOST_REQUIRE(!w->PQGroupCatchupPending());
    WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(w->AddToWallet(MakeTransactionRef(undiscovered),TxStateInactive{})));
    const auto spent_projection=Call(w,"gettransaction",known_spend);
    BOOST_CHECK_EQUAL(spent_projection["amount"].write(),"-1.23");
    BOOST_CHECK_EQUAL(spent_projection["fee"].write(),"-0.77");
    BOOST_REQUIRE_EQUAL(spent_projection["details"].size(),1U);
    BOOST_CHECK_EQUAL(spent_projection["details"][0]["amount"].write(),"-1.23");
    BOOST_CHECK_EQUAL(Call(w,"gettransaction",known)["amount"].write(),"5.00");
    BOOST_CHECK(Call(w,"gettransaction",known).exists("decoded"));
    BOOST_CHECK_EQUAL(Call(w,"simulaterawtransaction",simulation(outgoing))["balance_change"].write(),"-2.00");
}
BOOST_AUTO_TEST_CASE(native_raw_combination_and_descriptor_completion)
{
    auto w=Wallet();
    const auto native=WITH_LOCK(w->cs_wallet,return w->GetNewMercaturaPQDestination(false));
    const auto group=WITH_LOCK(w->cs_wallet,return w->GetNewPQGroupDestination("compatibility"));
    BOOST_REQUIRE(native);BOOST_REQUIRE(group);
    const auto native_script=GetScriptForDestination(*native),group_script=GetScriptForDestination(*group);
    CMutableTransaction funding;funding.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{42}),0});
    for(const auto& script:{native_script,group_script,group_script,CScript()<<OP_TRUE})funding.vout.emplace_back(5*COIN,script);
    { LOCK(cs_main);auto& coins=m_node.chainman->ActiveChainstate().CoinsTip();for(uint32_t i=0;i<funding.vout.size();++i)coins.AddCoin(COutPoint{funding.GetHash(),i},Coin{funding.vout[i],0,false},false); }
    auto node_call=[&](const std::string& method,UniValue params){JSONRPCRequest r;r.context=&m_node;r.strMethod=method;r.params=std::move(params);return tableRPC.execute(r);};
    auto encode=[](const PartiallySignedTransaction& p){DataStream st;st<<p;return EncodeBase64(st);};
    auto combine_args=[](const std::vector<CMutableTransaction>& txs){UniValue raw{UniValue::VARR};for(const auto& tx:txs)raw.push_back(EncodeHexTx(CTransaction{tx}));UniValue args{UniValue::VARR};args.push_back(raw);return args;};
    auto reject_raw=[&](const std::vector<CMutableTransaction>& txs,int code,const std::string& message){
        try {const auto result=node_call("combinerawtransaction",combine_args(txs));CMutableTransaction got;BOOST_REQUIRE(DecodeHexTx(got,result.get_str()));BOOST_TEST_MESSAGE("RPC017 pre-fix raw result: original_witness="<<txs[0].HasWitness()<<" returned_witness="<<got.HasWitness());BOOST_ERROR("combinerawtransaction accepted unsupported native input");}
        catch(const UniValue& e){BOOST_CHECK_EQUAL(e["code"].getInt<int>(),code);BOOST_CHECK(e["message"].get_str().find(message)!=std::string::npos);}
    };
    auto descriptor=[&](const PartiallySignedTransaction& p,bool finalize,bool expected){
        UniValue args{UniValue::VARR};args.push_back(encode(p));args.push_back(UniValue{UniValue::VARR});args.push_back("DEFAULT");args.push_back(true);args.push_back(finalize);
        try {
            const auto result=node_call("descriptorprocesspsbt",args);BOOST_CHECK_EQUAL(result["complete"].get_bool(),expected);BOOST_CHECK_EQUAL(result.exists("hex"),expected);
            PartiallySignedTransaction got;std::string error;BOOST_REQUIRE(DecodeBase64PSBT(got,result["psbt"].get_str(),error));
            if(!finalize)for(size_t i=0;i<p.inputs.size();++i)BOOST_CHECK(got.inputs[i].final_script_witness.stack==p.inputs[i].final_script_witness.stack);
            if(expected){CMutableTransaction checked;BOOST_REQUIRE(DecodeHexTx(checked,result["hex"].get_str()));BOOST_CHECK(checked.HasWitness());}
        } catch(const UniValue& e){BOOST_ERROR("descriptorprocesspsbt unexpected error: "+e.write());}
    };
    for(int kind:{0,1,2}) {
        CMutableTransaction tx;tx.version=2;tx.vout.emplace_back(COIN,native_script);
        for(uint32_t n:kind==0?std::vector<uint32_t>{0}:kind==1?std::vector<uint32_t>{1,2}:std::vector<uint32_t>{0,1,2})tx.vin.emplace_back(COutPoint{funding.GetHash(),n});
        PartiallySignedTransaction p{tx};bool complete=false;
        for(size_t i=0;i<tx.vin.size();++i)p.inputs[i].witness_utxo=funding.vout[tx.vin[i].prevout.n];
        WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(!w->FillPSBT(p,complete,SIGHASH_DEFAULT,false,true,nullptr,false)));
        descriptor(p,false,false);descriptor(p,true,false);
        auto signed_p=p;WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(!w->FillPSBT(signed_p,complete,SIGHASH_DEFAULT,true,true,nullptr,false))); // Standard PQ reports finalized completeness; verify with the finalizer below.
        auto final_p=signed_p;CMutableTransaction raw;WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(w->FinalizeWalletPSBT(final_p,&raw)));
        BOOST_REQUIRE(raw.HasWitness());
        reject_raw({raw},RPC_INVALID_PARAMETER,"PSBT");reject_raw({raw,raw},RPC_INVALID_PARAMETER,"PSBT");
        reject_raw({tx},RPC_INVALID_PARAMETER,"PSBT");auto malformed=raw;malformed.vin[0].scriptWitness.stack={{1}};reject_raw({malformed},RPC_INVALID_PARAMETER,"PSBT");
        auto another=p;WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(!w->FillPSBT(another,complete,SIGHASH_DEFAULT,true,true,nullptr,false)));CMutableTransaction randomized;WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(w->FinalizeWalletPSBT(another,&randomized)));reject_raw({raw,randomized},RPC_INVALID_PARAMETER,"PSBT");
        auto incompatible=raw;incompatible.nLockTime=1;reject_raw({raw,incompatible},RPC_INVALID_PARAMETER,"same unsigned transaction");
        descriptor(signed_p,false,true);descriptor(signed_p,true,true);descriptor(final_p,false,true);descriptor(final_p,true,true);
        auto invalid=final_p;invalid.inputs.back().final_script_witness.stack[0][0]^=1;
        if(kind==0){invalid.inputs[0].m_proprietary.clear();} // No valid alternate authorization to repair the witness.
        descriptor(invalid,false,false);descriptor(invalid,true,false);
        if(kind!=0){
            auto missing_anchor=p;for(auto& input:missing_anchor.inputs)input.m_proprietary.erase(mercaweave::psbt::Field(3,{}));descriptor(missing_anchor,true,false);
            auto bad_reference=p;auto& input=bad_reference.inputs.back();input.m_proprietary.erase(mercaweave::psbt::Field(2,{}));input.m_proprietary.insert(mercaweave::psbt::Field(2,std::vector<unsigned char>(4,255)));descriptor(bad_reference,true,false);
        }
        auto missing=p;missing.inputs[0].witness_utxo.SetNull();missing.inputs[0].non_witness_utxo.reset();missing.tx->vin[0].prevout=COutPoint{Txid::FromUint256(uint256{99}),0};
        UniValue a{UniValue::VARR};a.push_back(encode(missing));a.push_back(UniValue{UniValue::VARR});
        if(kind==0)BOOST_CHECK(!node_call("descriptorprocesspsbt",a)["complete"].get_bool());
        else BOOST_CHECK_EXCEPTION(node_call("descriptorprocesspsbt",a),UniValue,[](const UniValue& e){return e["code"].getInt<int>()==RPC_INVALID_PARAMETER;});
    }
    CMutableTransaction legacy;legacy.vin.emplace_back(COutPoint{funding.GetHash(),3});legacy.vout.emplace_back(COIN,native_script);
    BOOST_CHECK_EQUAL(node_call("combinerawtransaction",combine_args({legacy,legacy})).get_str(),EncodeHexTx(CTransaction{legacy}));
    auto mixed=legacy;mixed.vin.emplace_back(COutPoint{funding.GetHash(),0});reject_raw({mixed},RPC_INVALID_PARAMETER,"PSBT");
    auto unavailable=legacy;unavailable.vin[0].prevout=COutPoint{Txid::FromUint256(uint256{99}),0};
    BOOST_CHECK_EXCEPTION(node_call("combinerawtransaction",combine_args({unavailable})),UniValue,[](const UniValue& e){return e["code"].getInt<int>()==RPC_VERIFY_ERROR;});
    // Legacy witness-script metadata/finalization without disabled ECDSA signing.
    const CScript redeem=CScript()<<OP_TRUE;const CScript script=GetScriptForDestination(WitnessV0ScriptHash{redeem});
    PartiallySignedTransaction classical{legacy};classical.inputs[0].witness_utxo=CTxOut{5*COIN,script};classical.inputs[0].witness_script=redeem;
    classical.inputs[0].final_script_witness.stack={{OP_TRUE}};
    descriptor(classical,false,true);descriptor(classical,true,true);
}
BOOST_AUTO_TEST_CASE(hd_private_counterparts)
{
    auto empty=Wallet(false);BOOST_CHECK(Call(empty,"gethdkeys").empty());
    UniValue private_args;BOOST_REQUIRE(private_args.read("[{\"private\":true}]"));
    BOOST_CHECK(Call(empty,"gethdkeys",private_args).empty());
    CExtKey first,second;std::array<std::byte,32> seed{};seed[0]=std::byte{1};first.SetSeed(seed);seed[0]=std::byte{2};second.SetSeed(seed);
    auto add=[&](const std::shared_ptr<CWallet>& w,const std::string& key){
        BOOST_REQUIRE(CreateDescriptor(*w,"wpkh("+key+"/*)",true));
    };
    auto watch=Wallet(false);WITH_LOCK(watch->cs_wallet,watch->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS));
    add(watch,EncodeExtPubKey(first.Neuter()));
    auto pub=Call(watch,"gethdkeys");BOOST_REQUIRE_EQUAL(pub.size(),1U);BOOST_CHECK(!pub[0]["has_private"].get_bool());BOOST_CHECK(!pub[0].exists("xprv"));
    auto check=[&](const std::shared_ptr<CWallet>& w,size_t total,size_t secrets){
        const auto result=Call(w,"gethdkeys",private_args);BOOST_REQUIRE_EQUAL(result.size(),total);
        size_t count=0;for(const auto& row:result.getValues()) {
            BOOST_CHECK_EQUAL(row.exists("xprv"),row["has_private"].get_bool());
            if(row.exists("xprv")){++count;BOOST_CHECK(row["xprv"].get_str()==EncodeExtKey(second));}
        }
        BOOST_CHECK_EQUAL(count,secrets);
    };
    check(watch,1,0);
    auto mixed=Wallet(false);add(mixed,EncodeExtPubKey(first.Neuter()));add(mixed,EncodeExtKey(second));
    check(mixed,2,1);
    const SecureString pass{"disposable-HD-qualification"};BOOST_REQUIRE(mixed->EncryptWallet(pass));
    Error(mixed,"gethdkeys",private_args,RPC_WALLET_UNLOCK_NEEDED,"walletpassphrase");
    const auto locked_public=Call(mixed,"gethdkeys");
    for(const auto& row:locked_public.getValues())BOOST_CHECK(!row.exists("xprv"));
    BOOST_REQUIRE(mixed->Unlock(pass));check(mixed,2,1);BOOST_REQUIRE(mixed->Lock());
    auto native=Wallet();BOOST_CHECK(Call(native,"gethdkeys",private_args).empty());
    BOOST_REQUIRE(WITH_LOCK(native->cs_wallet,return native->GetNewPQGroupDestination("grouped")));
    BOOST_CHECK(Call(native,"gethdkeys",private_args).empty());
    BOOST_REQUIRE(native->EncryptWallet(pass));Error(native,"gethdkeys",private_args,RPC_WALLET_UNLOCK_NEEDED,"walletpassphrase");
    BOOST_REQUIRE(native->Unlock(pass));BOOST_CHECK(Call(native,"gethdkeys",private_args).empty());
}
BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
