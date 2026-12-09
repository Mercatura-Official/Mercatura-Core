// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license.
#include <wallet/wallet.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <core_io.h>
#include <key_io.h>
#include <psbt.h>
#include <interfaces/handler.h>
#include <rpc/server.h>
#include <rpc/protocol.h>
#include <rpc/util.h>
#include <streams.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <validationinterface.h>
#include <wallet/context.h>
#include <wallet/coincontrol.h>
#include <wallet/spend.h>
#include <txmempool.h>
#include <wallet/rpc/wallet.h>
#include <wallet/sqlite.h>
#include <wallet/test/recovery_chain.h>
#include <wallet/test/util.h>
#include <wallet/transaction.h>
#include <boost/test/unit_test.hpp>
#include <atomic>
#include <condition_variable>
#include <future>
#include <mutex>
#include <thread>

namespace wallet {
namespace {
// Pauses the real disk-read boundary, outside cs_wallet and cs_main. No
// production hook, synthetic ownership or replacement chain implementation.
class PausedChain : public test::RecoveryChain {
public:
    std::function<void(const uint256&, const interfaces::FoundBlock&)> before_read;
    std::atomic<unsigned> availability_queries{0};
    bool fail_availability{false};
    void findCoins(std::map<COutPoint,Coin>& coins, bool check_mempool_spends=false, const std::optional<Txid>& replacing_txid=std::nullopt) override {
        if(check_mempool_spends) { ++availability_queries;if(fail_availability)throw std::runtime_error("availability unavailable"); }
        m_inner.findCoins(coins,check_mempool_spends,replacing_txid);
    }
    explicit PausedChain(interfaces::Chain& inner) : RecoveryChain(inner) {}
    bool findBlock(const uint256& hash, const interfaces::FoundBlock& out = {}) override
    {
        if (out.m_data && before_read) before_read(hash, out);
        return m_inner.findBlock(hash, out);
    }
};
struct Gate {
    std::mutex mutex;
    std::condition_variable cv;
    bool entered{false}, released{false};
    void Pause() {
        std::unique_lock lock(mutex);
        entered = true; cv.notify_all();
        if (!cv.wait_for(lock, std::chrono::seconds{30}, [&]{ return released; })) throw std::runtime_error("recovery gate timeout");
    }
    bool Wait() {
        std::unique_lock lock(mutex);
        return cv.wait_for(lock, std::chrono::seconds{30}, [&]{ return entered; });
    }
    void Release() { std::lock_guard lock(mutex); released=true; cv.notify_all(); }
    ~Gate() { Release(); }
};
struct ReleaseGate { Gate& gate; ~ReleaseGate(){ gate.Release(); } };
struct Fault {
    std::string record;
    bool throws{false};
    unsigned hits{0};
    bool commit{false};
};
class FaultBatch : public DatabaseBatch {
    std::unique_ptr<DatabaseBatch> inner;
    Fault& fault;
    bool ReadKey(DataStream&& key, DataStream& value) override {
        auto c=inner->GetNewPrefixCursor(std::span<const std::byte>{key}); DataStream actual;
        return c->Next(actual,value)==DatabaseCursor::Status::MORE && std::equal(key.begin(),key.end(),actual.begin(),actual.end());
    }
    bool WriteKey(DataStream&& key, DataStream&& value, bool overwrite) override {
        SpanReader r{std::span<const std::byte>{key}}; std::string type; r >> type;
        if (type==fault.record) {
            fault.record.clear(); ++fault.hits;
            if (fault.throws) throw std::runtime_error("Injected recovery write exception");
            return false;
        }
        return inner->Write(std::span<const std::byte>{key},std::span<const std::byte>{value},overwrite);
    }
    bool EraseKey(DataStream&& key) override { return inner->Erase(std::span<const std::byte>{key}); }
    bool HasKey(DataStream&& key) override { return inner->Exists(std::span<const std::byte>{key}); }
    bool ErasePrefix(std::span<const std::byte> prefix) override { return inner->ErasePrefix(prefix); }
public:
    FaultBatch(std::unique_ptr<DatabaseBatch> b,Fault& f):inner(std::move(b)),fault(f){}
    void Close() override { inner->Close(); }
    std::unique_ptr<DatabaseCursor> GetNewCursor() override { return inner->GetNewCursor(); }
    std::unique_ptr<DatabaseCursor> GetNewPrefixCursor(std::span<const std::byte> p) override { return inner->GetNewPrefixCursor(p); }
    bool TxnBegin() override { return inner->TxnBegin(); }
    bool TxnCommit() override {
        if (fault.commit) {
            fault.commit = false;
            ++fault.hits;
            if (fault.throws) {
                throw std::runtime_error(
                    "Injected recovery commit exception");
            }
            return false;
        }
        return inner->TxnCommit();
    }
    bool TxnAbort() override { return inner->TxnAbort(); }
    bool HasActiveTxn() override { return inner->HasActiveTxn(); }
};
class FaultDatabase : public WalletDatabase {
    std::unique_ptr<WalletDatabase> inner;
public:
    Fault fault;
    explicit FaultDatabase(std::unique_ptr<WalletDatabase> db):inner(std::move(db)){}
    void Open() override { inner->Open(); }
    void Close() override { inner->Close(); }
    bool Rewrite() override { return inner->Rewrite(); }
    bool Backup(const std::string& p) const override { return inner->Backup(p); }
    std::string Filename() override { return inner->Filename(); }
    std::vector<fs::path> Files() override { return inner->Files(); }
    std::string Format() override { return inner->Format(); }
    std::unique_ptr<DatabaseBatch> MakeBatch() override { return std::make_unique<FaultBatch>(inner->MakeBatch(),fault); }
};
struct RecoverySetup : TestChain100Setup {
    // Existing test-only PoW stand-in: real chain selection, scripts, ML-DSA,
    // emission, block storage and SQLite; this is not MercaHash qualification.
    RecoverySetup():TestChain100Setup(ChainType::REGTEST,{.extra_args={"-mercaweaveheight=0"},.simulate_pow=true}){}
    CBlock Fund(const CScript& script, CAmount amount) {
        auto b=std::make_shared<CBlock>(CreateBlock({},CScript()<<OP_TRUE,m_node.chainman->ActiveChainstate()));
        CMutableTransaction cb{*b->vtx[0]};
        cb.vout[0].nValue-=amount; cb.vout.emplace_back(amount,script); b->vtx[0]=MakeTransactionRef(cb);
        node::RegenerateCommitments(*b,*m_node.chainman);
        BOOST_REQUIRE(!MineBlock(m_node,b).IsNull());
        return *b;
    }
};
}
BOOST_FIXTURE_TEST_SUITE(recovery_accounting_tests, RecoverySetup)
BOOST_AUTO_TEST_CASE(concurrent_batches_faults_restart_and_midbatch_reorg)
{
    PausedChain chain{*m_node.chain};
    auto open = [&](const fs::path& path) {
        DatabaseOptions options; DatabaseStatus status; bilingual_str error;
        auto result=MakeSQLiteDatabase(path,options,status,error);
        BOOST_REQUIRE_MESSAGE(result,error.original); return result;
    };
    auto db=std::make_unique<FaultDatabase>(open(m_path_root/"original"));
    auto original=std::make_shared<CWallet>(&chain,"qualification",std::move(db));
    CScript grouped,native;
    const SecureString pass{"disposable-recovery-qualification"};
    {
        LOCK(original->cs_wallet);
        original->SetWalletFlag(WALLET_FLAG_DESCRIPTORS|WALLET_FLAG_BLANK_WALLET);
        BOOST_REQUIRE(original->InitializeMercaturaPQWallet());
        auto g=original->GetNewPQGroupDestination("mixed"); BOOST_REQUIRE(g); grouped=GetScriptForDestination(*g);
        auto n=original->GetNewMercaturaPQDestination(false); BOOST_REQUIRE(n); native=GetScriptForDestination(*n);
        original->SetAddressBook(*n,"mixed",AddressPurpose::RECEIVE);
    }
    const CScript other=CScript()<<OP_TRUE;
    while (chain.getHeight().value()<125) CreateAndProcessBlock({},other);
    std::map<Txid,CAmount> expected;
    for (auto [script,amount] : std::vector<std::pair<CScript,CAmount>>{{native,7*COIN},{grouped,2*COIN},{grouped,3*COIN},{grouped,5*COIN}}) {
        auto b=Fund(script,amount); expected.emplace(b.vtx[0]->GetHash(),amount);
        if(script==native) { LOCK(original->cs_wallet);BOOST_REQUIRE(original->AddToWallet(b.vtx[0],TxStateConfirmed{b.GetHash(),126,0})); }
    }
    while (chain.getHeight().value()<260) CreateAndProcessBlock({},other);
    BOOST_REQUIRE(original->EncryptWallet(pass));
    BOOST_REQUIRE(original->GetDatabase().MakeBatch()->Erase(DBKeys::PQGROUP_MONITORING));
    MockableData baseline;
    {
        auto batch=original->GetDatabase().MakeBatch();
        auto c=batch->GetNewCursor(); DataStream k,v;
        while(c->Next(k,v)==DatabaseCursor::Status::MORE) {
            baseline.emplace(SerializeData{k.begin(),k.end()},SerializeData{v.begin(),v.end()});
            k.clear();v.clear();
        }
    }

    unsigned serial{0};
    auto load = [&](const fs::path& path,bool create) {
        auto backing=open(path);
        if (create) {
            auto b=backing->MakeBatch(); BOOST_REQUIRE(b->TxnBegin());
            for(const auto& [k,v]:baseline) BOOST_REQUIRE(b->Write(std::span<const std::byte>{k},std::span<const std::byte>{v}));
            BOOST_REQUIRE(b->TxnCommit());
        }
        auto wrapped=std::make_unique<FaultDatabase>(std::move(backing));
        auto w=std::make_shared<CWallet>(&chain,"recovery",std::move(wrapped));
        bilingual_str error;std::vector<bilingual_str> warnings;
        BOOST_REQUIRE_MESSAGE(w->PopulateWalletFromDB(error,warnings)==DBErrors::LOAD_OK,error.original);
        WITH_LOCK(w->cs_wallet,w->SetLastBlockProcessed(chain.getHeight().value(),chain.getBlockHash(chain.getHeight().value())));
        return w;
    };
    CRPCTable table;
    for(const auto& cmd:GetWalletRPCCommands()) table.appendCommand(cmd.name,&cmd);
    if(RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    std::atomic<unsigned> requests{0},errors{0},successes{0};
    auto query = [&](const std::shared_ptr<CWallet>& w,bool complete,const std::map<Txid,CAmount>& amounts,unsigned rounds=25,bool transition=false) {
        WalletContext context;context.chain=&chain;context.args=&m_args;
        { LOCK(context.wallets_mutex);context.wallets.push_back(w); }
        std::mutex failures_mutex;std::vector<std::string> failures;
        auto fail=[&](std::string s){ std::lock_guard lock(failures_mutex);failures.push_back(std::move(s)); };
        std::vector<std::thread> clients;
        for(const char* method:{"getbalance","getbalances","listtransactions","listsinceblock","getreceivedbyaddress","getreceivedbylabel","listreceivedbyaddress","listreceivedbylabel","gettransaction"}) clients.emplace_back([&,method]{
            for(unsigned i=0;i<rounds;++i) {
                JSONRPCRequest req;req.context=&context;req.strMethod=method;req.params=UniValue{UniValue::VARR};
                if(req.strMethod=="getreceivedbyaddress") { CTxDestination d;BOOST_REQUIRE(ExtractDestination(grouped,d));req.params.push_back(EncodeDestination(d)); }
                if(req.strMethod=="getreceivedbylabel") req.params.push_back("mixed");
                if(req.strMethod=="gettransaction") for(const auto& [id,value]:amounts) if(value==7*COIN) req.params.push_back(id.GetHex());
                ++requests;
                try {
                    const auto result=table.execute(req); ++successes;
                    if(!complete && !transition) { fail(std::string(method)+" returned incomplete accounting");continue; }
                    if(transition && w->PQGroupCatchupPending()) fail(std::string(method)+" succeeded before recovery completed");
                    CAmount total{0};for(const auto& [id,n]:amounts) total+=n;
                    if(req.strMethod=="getbalance" || req.strMethod=="getbalances") {
                        const auto& value=req.strMethod=="getbalance"?result:result["mine"]["trusted"];
                        if(AmountFromValue(value)!=total) fail(std::string(method)+" monetary mismatch: "+result.write());
                    } else if(req.strMethod=="getreceivedbyaddress") {
                        if(AmountFromValue(result)!=total-7*COIN) fail("grouped received mismatch");
                    } else if(req.strMethod=="getreceivedbylabel") {
                        if(AmountFromValue(result)!=total) fail("mixed label mismatch");
                    } else if(req.strMethod=="listreceivedbylabel") {
                        if(result.size()!=1 || result[0]["label"].get_str()!="mixed" || AmountFromValue(result[0]["amount"])!=total) fail("listed mixed label mismatch");
                    } else if(req.strMethod=="listreceivedbyaddress") {
                        CAmount observed=0;for(const auto& row:result.getValues()) observed+=AmountFromValue(row["amount"]);
                        if(observed!=total) fail("listed received mismatch");
                    } else if(req.strMethod=="gettransaction") {
                        if(AmountFromValue(result["amount"])!=7*COIN || result["details"].size()!=1) fail("known transaction projection mismatch");
                    } else {
                        const auto& history=req.strMethod=="listsinceblock"?result["transactions"]:result;
                        std::map<Txid,CAmount> observed;
                        for(const auto& entry:history.getValues()) {
                            if(entry["confirmations"].getInt<int>()>0 && entry["category"].get_str()=="generate") {
                                observed[Txid::FromUint256(uint256::FromHex(entry["txid"].get_str()).value())]+=AmountFromValue(entry["amount"]);
                            }
                        }
                        if(observed!=amounts) fail(std::string(method)+" confirmed history mismatch: "+history.write());
                    }
                } catch(const UniValue& e) {
                    ++errors;
                    if((complete && !transition) || e["code"].getInt<int>()!=RPC_WALLET_ERROR || e["message"].get_str().find("incomplete")==std::string::npos) fail(std::string(method)+" unexpected RPC error: "+e.write());
                } catch(const std::exception& e) { fail(std::string(method)+" unexpected exception: "+e.what()); }
            }
        });
        for(auto& t:clients)t.join();
        for(const auto& f:failures) BOOST_ERROR(f);
    };
    auto cursor=[&](CWallet& w) {
        CBlockLocator loc;WalletBatch(w.GetDatabase()).ReadPQGroupCatchup(loc);return loc;
    };
    // Query the actual RPC while recovery is paused at controlled boundaries.
    auto check_recovery = [&](const std::shared_ptr<CWallet>& w,
                              const std::string& status,
                              const CBlockLocator& checkpoint) {
        WalletContext context;
        context.chain = &chain;
        context.args = &m_args;
        { LOCK(context.wallets_mutex); context.wallets.push_back(w); }
        JSONRPCRequest req;
        req.context = &context;
        req.strMethod = "getwalletinfo";
        req.params = UniValue{UniValue::VARR};
        const auto info = table.execute(req);
        const auto& recovery = info["mercaweave_recovery"];
        BOOST_REQUIRE(recovery.isObject());
        BOOST_CHECK_EQUAL(recovery["status"].get_str(), status);
        BOOST_CHECK_EQUAL(recovery["authentication_pending"].get_bool(),
                          status == "authentication_pending");
        BOOST_CHECK(!recovery["authentication_failed"].get_bool());
        BOOST_CHECK_EQUAL(recovery["catchup_pending"].get_bool(),
                          status != "complete");
        BOOST_CHECK_EQUAL(recovery["catchup_in_progress"].get_bool(),
                          status == "catchup_in_progress");
        BOOST_CHECK_EQUAL(info["accounting_complete"].get_bool(),
                          status == "complete");
        BOOST_CHECK_EQUAL(recovery["authentication_pending"].get_bool(),
                          info["pq_group_authentication_pending"].get_bool());
        BOOST_CHECK_EQUAL(recovery["catchup_pending"].get_bool(),
                          info["pq_group_catchup_pending"].get_bool());
        BOOST_CHECK_EQUAL(recovery["error"].get_str(),
                          info["pq_group_catchup_error"].get_str());
        if (status == "catchup_error") {
            BOOST_CHECK(!recovery["error"].get_str().empty());
        } else if (status != "catchup_in_progress") {
            BOOST_CHECK(recovery["error"].get_str().empty());
        }
        if (checkpoint.IsNull() || status == "complete" ||
            status == "authentication_pending") {
            BOOST_CHECK(!recovery.exists("checkpoint_hash"));
            BOOST_CHECK(!recovery.exists("checkpoint_height"));
        } else {
            BOOST_CHECK_EQUAL(recovery["checkpoint_hash"].get_str(),
                              checkpoint.vHave.front().GetHex());
            int height{-1};
            BOOST_REQUIRE(chain.findBlock(checkpoint.vHave.front(),
                                          interfaces::FoundBlock().height(height)));
            BOOST_CHECK_EQUAL(recovery["checkpoint_height"].getInt<int>(), height);
        }
    };

    // Inclusive batches overlap at the persisted boundary: [0,127],
    // [127,254], [254,260]. Real funded receipts straddle 127/128/129.
    for(int pause_height:{126,127,128,254,255,256}) {
        const auto path=m_path_root/fs::u8path(strprintf("fault-%u",serial++));
        auto w=load(path,true);
        check_recovery(w, "authentication_pending", cursor(*w));
        query(w,false,expected);
        BOOST_REQUIRE(w->Unlock(pass));BOOST_REQUIRE(w->Lock());
        BOOST_REQUIRE(!w->PQGroupAuthenticationPending());BOOST_REQUIRE(w->PQGroupCatchupPending());
        query(w,false,expected);
        if(pause_height>=128) w->CatchUpPQGroups();
        if(pause_height>=255) w->CatchUpPQGroups();
        const auto before=cursor(*w);
        check_recovery(w, "catchup_pending", before);
        Gate gate;std::atomic<bool> once{false};
        chain.before_read=[&](const uint256& hash,const interfaces::FoundBlock&) {
            if(hash==chain.getBlockHash(pause_height) && !once.exchange(true)) { gate.Pause();if(pause_height==128) BOOST_CHECK(m_interrupt()); else w->AbortRescan(); }
        };
        auto recovery=std::async(std::launch::async,[&]{w->CatchUpPQGroups();});
        ReleaseGate release{gate};
        const bool entered=gate.Wait();
        if(entered) {
            check_recovery(w, "catchup_in_progress", before);
            query(w,false,expected);
        }
        gate.Release();recovery.get();chain.before_read={};
        if(pause_height==128) BOOST_REQUIRE(m_interrupt.reset());
        BOOST_REQUIRE(entered);BOOST_REQUIRE(w->PQGroupCatchupPending());
        BOOST_CHECK(cursor(*w).vHave==before.vHave);
        check_recovery(w, "catchup_error", before);
        query(w,false,expected);
        // Write failure/exception after interrupted processing, before advancing
        // its cursor. The wrapper delegates successful writes/transactions to SQLite.
        auto& control=dynamic_cast<FaultDatabase&>(w->GetDatabase()).fault;
        control.record="mercaturapqgroupcatchup";control.throws=pause_height%2;
        w->CatchUpPQGroups();
        BOOST_REQUIRE_EQUAL(control.hits,1U);BOOST_REQUIRE(w->PQGroupCatchupPending());
        BOOST_CHECK(cursor(*w).vHave==before.vHave);query(w,false,expected);
        check_recovery(w, "catchup_error", before);
        w.reset();w=load(path,false); // Close and reopen the real SQLite database, locked.
        BOOST_CHECK(!w->PQGroupAuthenticationPending());BOOST_REQUIRE(w->PQGroupCatchupPending());
        BOOST_CHECK(cursor(*w).vHave==before.vHave);query(w,false,expected);
        check_recovery(w, "catchup_pending", before);
        for(unsigned n=0;n<4 && w->PQGroupCatchupPending();++n) w->CatchUpPQGroups();
        BOOST_REQUIRE(!w->PQGroupCatchupPending());query(w,true,expected);
        check_recovery(w, "complete", cursor(*w));
    }
    // Before-cursor transaction persistence faults must also be retryable.
    for(bool after_first:{false,true}) for(bool throws:{false,true}) {
        auto w=load(m_path_root/fs::u8path(strprintf("tx-fault-%u",serial++)),true);
        BOOST_REQUIRE(w->Unlock(pass));BOOST_REQUIRE(w->Lock());
        if(after_first) w->CatchUpPQGroups();
        const auto before=cursor(*w);
        auto& f=dynamic_cast<FaultDatabase&>(w->GetDatabase()).fault;f.record=DBKeys::TX;f.throws=throws;
        w->CatchUpPQGroups();BOOST_REQUIRE_EQUAL(f.hits,1U);BOOST_CHECK(cursor(*w).vHave==before.vHave);
        BOOST_REQUIRE(w->PQGroupCatchupPending());query(w,false,expected);
        for(unsigned n=0;n<4 && w->PQGroupCatchupPending();++n)w->CatchUpPQGroups();
        BOOST_REQUIRE(!w->PQGroupCatchupPending());query(w,true,expected);
    }
    // Repeat queries across real authentication and completion transitions.
    // An accepted result must always equal the complete, independently funded
    // expectation. The deterministic gates above cover stable pending states.
    for(unsigned iteration=0;iteration<5;++iteration) {
        auto w=load(m_path_root/fs::u8path(strprintf("stress-%u",iteration)),true);
        auto callers=std::async(std::launch::async,[&]{ query(w,true,expected,400,true); });
        BOOST_REQUIRE(w->Unlock(pass)); BOOST_REQUIRE(w->Lock());
        for(unsigned n=0;n<4 && w->PQGroupCatchupPending();++n) w->CatchUpPQGroups();
        callers.get();
        BOOST_REQUIRE(!w->PQGroupCatchupPending());query(w,true,expected);
    }
    // Reorg after metadata lookup but before the historical block read. The
    // real node validates/selects a competing branch and delivers notifications.
    auto w=load(m_path_root/"reorg",true);
    BOOST_REQUIRE(w->Unlock(pass));BOOST_REQUIRE(w->Lock());
    auto notifications=chain.handleNotifications(w);
    Gate gate;std::atomic<bool> once{false};const auto orphan=chain.getBlockHash(127);
    chain.before_read=[&](const uint256& hash,const interfaces::FoundBlock&) {
        if(hash==orphan && !once.exchange(true))gate.Pause();
    };
    auto recovery=std::async(std::launch::async,[&]{w->CatchUpPQGroups();});
        ReleaseGate release{gate};
    bool entered=gate.Wait();
    if(entered) {
        query(w,false,expected);
        BlockValidationState state;
        CBlockIndex* index;
        { LOCK(cs_main);index=m_node.chainman->m_blockman.LookupBlockIndex(orphan); }
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state,index));
        auto replacement=Fund(grouped,11*COIN);
        while(chain.getHeight().value()<263)CreateAndProcessBlock({},other);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        query(w,false,expected);
        expected.clear();
        // The native receipt at 126 survives; old grouped 127/128/129 do not.
        CBlock native_block;chain.findBlock(chain.getBlockHash(126),interfaces::FoundBlock().data(native_block));
        expected.emplace(native_block.vtx[0]->GetHash(),7*COIN);
        expected.emplace(replacement.vtx[0]->GetHash(),11*COIN);
    }
    gate.Release();recovery.get();chain.before_read={};BOOST_REQUIRE(entered);
    BOOST_REQUIRE(w->PQGroupCatchupPending());query(w,false,expected);
    for(unsigned n=0;n<4 && w->PQGroupCatchupPending();++n)w->CatchUpPQGroups();
    BOOST_REQUIRE(!w->PQGroupCatchupPending());query(w,true,expected);
    notifications.reset();
    w.reset();w=load(m_path_root/"reorg",false);
    BOOST_REQUIRE(w->PQGroupCatchupPending());query(w,false,expected);
    w->CatchUpPQGroups();BOOST_REQUIRE(!w->PQGroupCatchupPending());query(w,true,expected);
    BOOST_TEST_MESSAGE("RECOVERY qualification: clients=9 requests="<<requests<<" successes="<<successes<<" expected_errors="<<errors<<" boundary_cases=6 tx_faults=4 transition_stress_iterations=5 reorg_cases=1 reorg_reload=1");
}
BOOST_AUTO_TEST_CASE(stale_grouped_utxo_during_authentication)
{
    PausedChain chain{*m_node.chain};
    auto original=std::make_shared<CWallet>(&chain,"stale-source",CreateMockableWalletDatabase());
    CTxDestination group,foreign,native;
    {
        LOCK(original->cs_wallet);original->SetWalletFlag(WALLET_FLAG_DESCRIPTORS|WALLET_FLAG_BLANK_WALLET);
        BOOST_REQUIRE(original->InitializeMercaturaPQWallet());
        const auto g=original->GetNewPQGroupDestination("stale");BOOST_REQUIRE(g);group=*g;
        const auto n=original->GetNewMercaturaPQDestination(false);BOOST_REQUIRE(n);native=*n;
    }
    auto other=std::make_shared<CWallet>(&chain,"foreign",CreateMockableWalletDatabase());
    { LOCK(other->cs_wallet);other->SetWalletFlag(WALLET_FLAG_DESCRIPTORS|WALLET_FLAG_BLANK_WALLET);BOOST_REQUIRE(other->InitializeMercaturaPQWallet());const auto d=other->GetNewMercaturaPQDestination(false);BOOST_REQUIRE(d);foreign=*d; }
    const auto funded=Fund(GetScriptForDestination(group),20*COIN);
    const int height=chain.getHeight().value();
    WITH_LOCK(original->cs_wallet,BOOST_REQUIRE(original->AddToWallet(funded.vtx[0],TxStateConfirmed{funded.GetHash(),height,0})));
    const auto control=Fund(GetScriptForDestination(group),10*COIN);
    WITH_LOCK(original->cs_wallet,BOOST_REQUIRE(original->AddToWallet(control.vtx[0],TxStateConfirmed{control.GetHash(),height+1,0})));
    const auto standard=Fund(GetScriptForDestination(native),5*COIN);
    WITH_LOCK(original->cs_wallet,BOOST_REQUIRE(original->AddToWallet(standard.vtx[0],TxStateConfirmed{standard.GetHash(),height+2,0})));
    for(int n=0;n<101;++n)CreateAndProcessBlock({},CScript()<<OP_TRUE);
    WITH_LOCK(original->cs_wallet,original->SetLastBlockProcessed(chain.getHeight().value(),chain.getBlockHash(chain.getHeight().value())));
    const COutPoint point{funded.vtx[0]->GetHash(),1};
    std::map<COutPoint,Coin> coins{{point,Coin{funded.vtx[0]->vout[1],height,true}}};
    CMutableTransaction spending;spending.vin.emplace_back(point);spending.vout.emplace_back(19*COIN,GetScriptForDestination(foreign));
    std::map<int,bilingual_str> input_errors;
    WITH_LOCK(original->cs_wallet,BOOST_REQUIRE(original->SignTransaction(spending,coins,SIGHASH_DEFAULT,input_errors)));
    const SecureString pass{"disposable-stale-qualification"};BOOST_REQUIRE(original->EncryptWallet(pass));
    BOOST_REQUIRE(original->GetDatabase().MakeBatch()->Erase(DBKeys::PQGROUP_MONITORING));
    auto w=std::make_shared<CWallet>(&chain,"stale-recovery",DuplicateMockDatabase(original->GetDatabase()));
    bilingual_str error;std::vector<bilingual_str> warnings;BOOST_REQUIRE(w->PopulateWalletFromDB(error,warnings)==DBErrors::LOAD_OK);
    WITH_LOCK(w->cs_wallet,w->SetLastBlockProcessed(chain.getHeight().value(),chain.getBlockHash(chain.getHeight().value())));
    BOOST_REQUIRE(w->PQGroupAuthenticationPending());
    auto notifications=chain.handleNotifications(w);
    CreateAndProcessBlock({spending},CScript()<<OP_TRUE);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    coins.at(point)=Coin{};chain.findCoins(coins);BOOST_REQUIRE(coins.at(point).IsSpent());
    BOOST_REQUIRE(WITH_LOCK(w->cs_wallet,return w->mapWallet.contains(point.hash)));
    BOOST_CHECK(!WITH_LOCK(w->cs_wallet,return w->mapWallet.contains(spending.GetHash())));
    BOOST_REQUIRE(w->Unlock(pass));BOOST_REQUIRE(w->Lock());
    BOOST_REQUIRE(!w->PQGroupAuthenticationPending());BOOST_REQUIRE(w->PQGroupCatchupPending());
    CRPCTable rpc;for(const auto& cmd:GetWalletRPCCommands())rpc.appendCommand(cmd.name,&cmd);
    if(RPCIsInWarmup(nullptr))SetRPCWarmupFinished();
    WalletContext context;context.chain=&chain;context.args=&m_args;context.wallets.push_back(w);
    auto call=[&](const std::string& method,UniValue params=UniValue{UniValue::VARR}){JSONRPCRequest r;r.context=&context;r.strMethod=method;r.params=std::move(params);return rpc.execute(r);};
    const COutPoint live{control.vtx[0]->GetHash(),1},standard_point{standard.vtx[0]->GetHash(),1};
    auto check_listing=[&](const UniValue& rows) {
        std::set<COutPoint> actual;CAmount total{0};
        for(const auto& row:rows.getValues()) { const COutPoint p{Txid::FromUint256(*uint256::FromHex(row["txid"].get_str())),row["vout"].getInt<uint32_t>()};actual.insert(p);total+=AmountFromValue(row["amount"]);BOOST_CHECK(p!=point); }
        BOOST_CHECK(actual==std::set<COutPoint>({live,standard_point}));BOOST_CHECK_EQUAL(total,15*COIN);
    };
    check_listing(call("listunspent"));
    BOOST_REQUIRE(w->PQGroupCatchupPending());
    BOOST_CHECK(!WITH_LOCK(w->cs_wallet,return w->mapWallet.contains(spending.GetHash())));
    for(bool count_limit:{false,true}) {
        UniValue opts{UniValue::VOBJ};if(count_limit)opts.pushKV("maximumCount",1);else opts.pushKV("minimumSumAmount",UniValue{UniValue::VNUM,"16.00"});
        UniValue args{UniValue::VARR};args.push_back(1);args.push_back(9999999);args.push_back(UniValue{UniValue::VARR});args.push_back(true);args.push_back(opts);
        const auto rows=call("listunspent",args);BOOST_CHECK_EQUAL(rows.size(),count_limit?1U:2U);
        CAmount total{0};for(const auto& row:rows.getValues()){BOOST_CHECK(row["txid"].get_str()!=point.hash.GetHex());total+=AmountFromValue(row["amount"]);}BOOST_CHECK(total<=15*COIN);
    }
    WITH_LOCK(w->cs_wallet,w->LockCoin(live,false));BOOST_CHECK_EQUAL(call("listunspent").size(),1U);WITH_LOCK(w->cs_wallet,w->UnlockCoin(live));
    chain.fail_availability=true;
    WITH_LOCK(w->cs_wallet,BOOST_CHECK_THROW(GetUnavailablePQGroupInputs(*w,{point,live}),std::runtime_error));
    chain.fail_availability=false;check_listing(call("listunspent"));
    // A live, explicitly selected grouped input remains usable despite the
    // unrelated missing historical spend. Signing still requires unlocking.
    BOOST_REQUIRE(w->Unlock(pass));
    UniValue recipients{UniValue::VARR};recipients.push_back(EncodeDestination(foreign));
    UniValue selected{UniValue::VARR},point_arg{UniValue::VOBJ};
    point_arg.pushKV("txid",control.vtx[0]->GetHash().GetHex());point_arg.pushKV("vout",1);selected.push_back(point_arg);
    UniValue options{UniValue::VOBJ};options.pushKV("inputs",selected);options.pushKV("psbt",true);options.pushKV("fee_rate",UniValue{UniValue::VNUM,"0.001"});
    UniValue params{UniValue::VARR};params.push_back(recipients);params.push_back(UniValue{});params.push_back(UniValue{});params.push_back(UniValue{});params.push_back(options);
    const auto sweep=call("sendall",params);BOOST_CHECK(sweep["complete"].get_bool());
    PartiallySignedTransaction psbt;std::string decode_error;BOOST_REQUIRE(DecodeBase64PSBT(psbt,sweep["psbt"].get_str(),decode_error));
    BOOST_REQUIRE_EQUAL(psbt.tx->vin.size(),1U);
    BOOST_CHECK(psbt.tx->vin[0].prevout==COutPoint(control.vtx[0]->GetHash(),1));
    BOOST_REQUIRE_EQUAL(psbt.tx->vout.size(),1U);BOOST_CHECK(psbt.tx->vout[0].nValue>0);BOOST_CHECK(psbt.tx->vout[0].nValue<10*COIN);
    BOOST_CHECK(w->PQGroupCatchupPending());
    auto explicit_request = [&](const COutPoint& input) {
        UniValue item{UniValue::VOBJ};item.pushKV("txid",input.hash.GetHex());item.pushKV("vout",input.n);
        UniValue inputs{UniValue::VARR};inputs.push_back(item);
        UniValue opts{UniValue::VOBJ};opts.pushKV("inputs",inputs);opts.pushKV("psbt",true);opts.pushKV("fee_rate",UniValue{UniValue::VNUM,"0.001"});
        UniValue args{UniValue::VARR};args.push_back(recipients);args.push_back(UniValue{});args.push_back(UniValue{});args.push_back(UniValue{});args.push_back(opts);return args;
    };
    const auto before=WITH_LOCK(w->cs_wallet,return w->GetMercaturaPQState().next_internal_index);
    const auto tx_count=WITH_LOCK(w->cs_wallet,return w->mapWallet.size());
    BOOST_CHECK_EXCEPTION(call("sendall",explicit_request(point)),UniValue,[](const UniValue& e){return e["code"].getInt<int>()==RPC_INVALID_PARAMETER;});
    BOOST_CHECK_EXCEPTION(call("sendall",explicit_request(COutPoint{Txid::FromUint256(uint256{42}),0})),UniValue,[](const UniValue& e){return e["code"].getInt<int>()==RPC_INVALID_PARAMETER;});
    BOOST_CHECK_EQUAL(WITH_LOCK(w->cs_wallet,return w->GetMercaturaPQState().next_internal_index),before);
    BOOST_CHECK_EQUAL(WITH_LOCK(w->cs_wallet,return w->mapWallet.size()),tx_count);
    // Shared explicit funding rejection occurs before native change issuance.
    auto fund=[&](CAmount amount,bool explicit_stale) {
        UniValue inputs{UniValue::VARR};if(explicit_stale){UniValue item{UniValue::VOBJ};item.pushKV("txid",point.hash.GetHex());item.pushKV("vout",point.n);inputs.push_back(item);}
        UniValue outputs{UniValue::VARR},output{UniValue::VOBJ};output.pushKV(EncodeDestination(foreign),ValueFromAmount(amount));outputs.push_back(output);
        UniValue opts{UniValue::VOBJ};opts.pushKV("fee_rate",UniValue{UniValue::VNUM,"0.001"});
        if(!explicit_stale)opts.pushKV("changeAddress",EncodeDestination(native));
        UniValue args{UniValue::VARR};args.push_back(inputs);args.push_back(outputs);args.push_back(0);args.push_back(opts);return call("walletcreatefundedpsbt",args);
    };
    BOOST_CHECK_EXCEPTION(fund(6*COIN,true),UniValue,[](const UniValue& e){return e["message"].get_str().find("not currently available")!=std::string::npos;});
    BOOST_CHECK_EQUAL(WITH_LOCK(w->cs_wallet,return w->GetMercaturaPQState().next_internal_index),before);
    const auto funded_psbt=fund(6*COIN,false);PartiallySignedTransaction funded_result;BOOST_REQUIRE(DecodeBase64PSBT(funded_result,funded_psbt["psbt"].get_str(),decode_error));
    CAmount selected_value{0};for(const auto& in:funded_result.tx->vin){BOOST_CHECK(in.prevout==live || in.prevout==standard_point);selected_value+=in.prevout==live?10*COIN:5*COIN;}
    BOOST_CHECK_EQUAL(selected_value-CTransaction{*funded_result.tx}.GetValueOut(),AmountFromValue(funded_psbt["fee"]));
    BOOST_CHECK_EXCEPTION(fund(20*COIN,false),UniValue,[](const UniValue& e){return e["message"].get_str().find("Insufficient funds")!=std::string::npos;});
    BOOST_REQUIRE(w->PQGroupCatchupPending());BOOST_CHECK(!WITH_LOCK(w->cs_wallet,return w->mapWallet.contains(spending.GetHash())));
    auto retry=spending;retry.vout[0].nValue-=1;
    std::map<COutPoint,Coin> spent_coins{{point,Coin{}}};
    WITH_LOCK(w->cs_wallet,BOOST_CHECK(!w->SignTransaction(retry,spent_coins,SIGHASH_DEFAULT,input_errors)));
    // Unknown mempool spends must be excluded even when the legacy coin lookup
    // still returns the confirmed parent. Mempool-created coins remain visible.
    notifications.reset();m_node.validation_signals->SyncWithValidationInterfaceQueue();
    CMutableTransaction memtx;memtx.vin.emplace_back(live);memtx.vout.emplace_back(9*COIN,GetScriptForDestination(group));
    std::map<COutPoint,Coin> live_coins{{live,Coin{control.vtx[0]->vout[1],height+1,true}}};
    WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(w->SignTransaction(memtx,live_coins,SIGHASH_DEFAULT,input_errors)));
    auto accept=[&] { LOCK(cs_main);const auto r=m_node.chainman->ProcessTransaction(MakeTransactionRef(memtx));BOOST_REQUIRE_MESSAGE(r.m_result_type==MempoolAcceptResult::ResultType::VALID,r.m_state.ToString()); };
    auto remove=[&] { LOCK(m_node.mempool->cs);m_node.mempool->removeRecursive(CTransaction{memtx},MemPoolRemovalReason::EXPIRY); };
    accept();m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK(!WITH_LOCK(w->cs_wallet,return w->IsSpent(live)));
    const COutPoint child{memtx.GetHash(),0};
    std::map<COutPoint,Coin> view{{live,Coin{}},{child,Coin{}}};chain.findCoins(view);BOOST_CHECK(!view.at(live).IsSpent());
    chain.findCoins(view,true);BOOST_CHECK(view.at(live).IsSpent());BOOST_REQUIRE(!view.at(child).IsSpent());BOOST_CHECK_EQUAL(view.at(child).out.nValue,9*COIN);
    CCoinControl replacement_control;replacement_control.m_replacing_txid=memtx.GetHash();
    WITH_LOCK(w->cs_wallet,BOOST_CHECK(GetUnavailablePQGroupInputs(*w,{live},&replacement_control).empty()));
    replacement_control.m_replacing_txid=Txid::FromUint256(uint256{42});
    WITH_LOCK(w->cs_wallet,BOOST_CHECK(GetUnavailablePQGroupInputs(*w,{live},&replacement_control).contains(live)));
    // Caller-supplied external data cannot bypass availability for an owned
    // group, while genuinely external signing workflows retain their contract.
    CCoinControl external_control;external_control.Select(child).SetTxOut(memtx.vout[0]);
    WITH_LOCK(w->cs_wallet,BOOST_CHECK(GetUnavailablePQGroupInputs(*w,{child},&external_control).empty()));
    const COutPoint absent{Txid::FromUint256(uint256{42}),0};external_control.Select(absent).SetTxOut(memtx.vout[0]);
    WITH_LOCK(w->cs_wallet,BOOST_CHECK(GetUnavailablePQGroupInputs(*w,{absent},&external_control).contains(absent)));
    external_control.Select(absent).SetTxOut(CTxOut{COIN,CScript()<<OP_TRUE});
    WITH_LOCK(w->cs_wallet,BOOST_CHECK(GetUnavailablePQGroupInputs(*w,{absent},&external_control).empty()));
    BOOST_CHECK_EQUAL(call("listunspent").size(),1U); // Only the Standard PQ control remains.
    remove();m_node.validation_signals->SyncWithValidationInterfaceQueue();check_listing(call("listunspent"));
    accept();w->transactionAddedToMempool(MakeTransactionRef(memtx));
    UniValue unconfirmed{UniValue::VARR};unconfirmed.push_back(0);unconfirmed.push_back(9999999);unconfirmed.push_back(UniValue{UniValue::VARR});unconfirmed.push_back(true);
    const auto mem_listing=call("listunspent",unconfirmed);bool child_found=false;
    for(const auto& row:mem_listing.getValues())if(row["txid"].get_str()==child.hash.GetHex()){child_found=true;BOOST_CHECK_EQUAL(AmountFromValue(row["amount"]),9*COIN);}
    BOOST_CHECK(child_found);
    // Replacement may reuse inputs spent by its own target, not another tx.
    w->m_default_max_tx_fee=20*COIN;
    UniValue bump_options{UniValue::VOBJ};bump_options.pushKV("fee_rate",UniValue{UniValue::VNUM,"0.030"});
    UniValue bump_args{UniValue::VARR};bump_args.push_back(memtx.GetHash().GetHex());bump_args.push_back(bump_options);
    const auto bumped=call("psbtbumpfee",bump_args);PartiallySignedTransaction bumped_psbt;
    BOOST_REQUIRE(DecodeBase64PSBT(bumped_psbt,bumped["psbt"].get_str(),decode_error));
    bool reuses_live=false;for(const auto& in:bumped_psbt.tx->vin)reuses_live|=in.prevout==live;BOOST_CHECK(reuses_live);
    remove();w->transactionRemovedFromMempool(MakeTransactionRef(memtx),MemPoolRemovalReason::EXPIRY);
    BOOST_REQUIRE(w->AbandonTransaction(memtx.GetHash()));check_listing(call("listunspent"));
    // A reorg restores the original outpoint. Availability is transient and must
    // never be persisted as a permanent wallet spend or blacklist.
    CBlockIndex* spent_index;{LOCK(cs_main);spent_index=m_node.chainman->m_blockman.LookupBlockIndex(chain.getBlockHash(chain.getHeight().value()));}
    BlockValidationState reorg_state;BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(reorg_state,spent_index));
    { LOCK(m_node.mempool->cs);m_node.mempool->removeRecursive(CTransaction{spending},MemPoolRemovalReason::EXPIRY); }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    WITH_LOCK(w->cs_wallet,w->SetLastBlockProcessed(chain.getHeight().value(),chain.getBlockHash(chain.getHeight().value())));
    coins.at(point)=Coin{};chain.findCoins(coins,true);BOOST_REQUIRE(!coins.at(point).IsSpent());
    BOOST_CHECK_EQUAL(call("listunspent").size(),3U);
    auto replacement=spending;replacement.vout[0].nValue=18*COIN;
    WITH_LOCK(w->cs_wallet,BOOST_REQUIRE(w->SignTransaction(replacement,coins,SIGHASH_DEFAULT,input_errors)));
    CreateAndProcessBlock({replacement},CScript()<<OP_TRUE);m_node.validation_signals->SyncWithValidationInterfaceQueue();
    WITH_LOCK(w->cs_wallet,w->SetLastBlockProcessed(chain.getHeight().value(),chain.getBlockHash(chain.getHeight().value())));
    BOOST_CHECK(!WITH_LOCK(w->cs_wallet,return w->mapWallet.contains(replacement.GetHash())));check_listing(call("listunspent"));
    // Reload the incomplete wallet from its database with authenticated public
    // metadata; then interrupt recovery before it discovers the historical spend.
    auto reload=std::make_shared<CWallet>(&chain,"reloaded-availability",DuplicateMockDatabase(w->GetDatabase()));
    BOOST_REQUIRE(reload->PopulateWalletFromDB(error,warnings)==DBErrors::LOAD_OK);
    WITH_LOCK(reload->cs_wallet,reload->SetLastBlockProcessed(chain.getHeight().value(),chain.getBlockHash(chain.getHeight().value())));
    context.wallets.clear();w=std::move(reload);context.wallets.push_back(w);
    BOOST_REQUIRE(w->PQGroupCatchupPending());BOOST_REQUIRE(!w->PQGroupAuthenticationPending());check_listing(call("listunspent"));
    chain.before_read=[&](const uint256&,const interfaces::FoundBlock&){w->AbortRescan();};
    w->CatchUpPQGroups();chain.before_read={};BOOST_REQUIRE(w->PQGroupCatchupPending());check_listing(call("listunspent"));
    Gate availability_gate;std::atomic<bool> availability_once{false};
    chain.before_read=[&](const uint256&,const interfaces::FoundBlock&){if(!availability_once.exchange(true))availability_gate.Pause();};
    auto worker=std::async(std::launch::async,[&]{w->CatchUpPQGroups();});ReleaseGate release_availability{availability_gate};
    const bool recovery_entered=availability_gate.Wait();
    std::atomic<unsigned> availability_requests{0},availability_errors{0};std::mutex progress_mutex;std::condition_variable progress;
    std::vector<std::future<void>> readers;
    if(recovery_entered)for(unsigned client=0;client<4;++client)readers.push_back(std::async(std::launch::async,[&]{
        for(unsigned n=0;n<400;++n){
            try { const auto rows=call("listunspent");CAmount sum=0;for(const auto& row:rows.getValues()){if(row["txid"].get_str()==point.hash.GetHex())++availability_errors;sum+=AmountFromValue(row["amount"]);}if(rows.size()!=2 || sum!=15*COIN)++availability_errors; }
            catch(...){++availability_errors;}
            {std::lock_guard lock(progress_mutex);++availability_requests;}progress.notify_all();
        }
    }));
    if(recovery_entered){std::unique_lock lock(progress_mutex);BOOST_CHECK(progress.wait_for(lock,std::chrono::seconds{15},[&]{return availability_requests>=100;}));}
    availability_gate.Release();worker.get();chain.before_read={};BOOST_REQUIRE(recovery_entered);
    for(unsigned n=0;n<4 && w->PQGroupCatchupPending();++n)w->CatchUpPQGroups();
    BOOST_REQUIRE(!w->PQGroupCatchupPending());
    for(auto& reader:readers)reader.get();
    BOOST_CHECK_EQUAL(availability_requests.load(),1600U);BOOST_CHECK_EQUAL(availability_errors.load(),0U);
    BOOST_TEST_MESSAGE("RPC020 availability: clients=4 requests="<<availability_requests<<" unexpected_errors="<<availability_errors);
    BOOST_CHECK(WITH_LOCK(w->cs_wallet,return w->mapWallet.contains(replacement.GetHash())));
    const auto lookups_before=chain.availability_queries.load();
    const auto completed=call("listunspent");
    BOOST_CHECK_EQUAL(chain.availability_queries.load(),lookups_before);
    for(const auto& row:completed.getValues())BOOST_CHECK(row["txid"].get_str()!=point.hash.GetHex() || row["vout"].getInt<int>()!=1);
    notifications.reset();
}


BOOST_AUTO_TEST_CASE(grouped_portable_import_atomicity)
{
    PausedChain chain{*m_node.chain};

    auto open = [&](const fs::path& path) {
        DatabaseOptions options;
        DatabaseStatus status;
        bilingual_str error;
        auto db = MakeSQLiteDatabase(path, options, status, error);
        BOOST_REQUIRE_MESSAGE(db, error.original);
        return db;
    };

    CWallet source(&chain, "group-portable-source",
        open(m_path_root / "group-portable-source"));

    {
        LOCK(source.cs_wallet);
        source.SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        BOOST_REQUIRE(source.InitializeMercaturaPQWallet());
    }

    const auto seed = source.ExportMercaturaPQSeed();
    BOOST_REQUIRE(seed);

    const auto destination = source.GetNewPQGroupDestination("group");
    BOOST_REQUIRE(destination);

    const auto portable = source.ExportMercaWeaveRecords();
    BOOST_REQUIRE(portable);

    const auto script = GetScriptForDestination(*destination);
    const auto funded = Fund(script, 7 * COIN);

    const auto genesis = Params().GetConsensus().hashGenesisBlock;
    const int height = chain.getHeight().value();
    const auto tip = chain.getBlockHash(height);

    const auto path = m_path_root / "group-portable-target";
    auto db = std::make_unique<FaultDatabase>(open(path));
    auto& fault = db->fault;

    auto target = std::make_unique<CWallet>(
        &chain, "group-portable-target", std::move(db));

    {
        LOCK(target->cs_wallet);
        target->SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        target->SetLastBlockProcessed(height, tip);
        BOOST_REQUIRE(target->RestoreMercaturaPQSeed(*seed));
    }

    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        const auto result = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false, true);

        BOOST_REQUIRE(result.status == CWallet::ScanResult::SUCCESS);

        BOOST_REQUIRE(target->CompleteMercaturaPQRecovery(
            genesis, 0, result, reserver));
    }

    auto logical_records = [&]() {
        MockableData records;
        auto batch = target->GetDatabase().MakeBatch();
        auto cursor = batch->GetNewCursor();
        DataStream key, value;

        while (cursor->Next(key, value) ==
                DatabaseCursor::Status::MORE) {
            records.emplace(
                SerializeData{key.begin(), key.end()},
                SerializeData{value.begin(), value.end()});
            key.clear();
            value.clear();
        }

        return records;
    };

    const auto before = logical_records();

    const std::vector<std::string> write_faults{
        DBKeys::PQGROUP_REQUIRED,
        DBKeys::PQGROUP_RECORDS,
        DBKeys::PQGROUP_MONITORING,
        "mercaturapqgroupcatchup",
        DBKeys::MERCATURA_PQ_KEY_LOCATOR,
        DBKeys::MERCATURA_PQ_STATE,
        DBKeys::FLAGS,
    };

    auto unchanged = [&]() {
        LOCK(target->cs_wallet);
        BOOST_CHECK(!target->PQRecoveryPending());
        BOOST_CHECK(!target->IsWalletFlagSet(WALLET_FLAG_MERCAWEAVE));
        BOOST_CHECK(!target->IsMine(script));
        BOOST_CHECK(logical_records() == before);
    };

    for (const bool throws : {false, true}) {
        for (const auto& record : write_faults) {
            fault.record = record;
            fault.throws = throws;
            fault.hits = 0;

            if (throws) {
                BOOST_CHECK_THROW(
                    (void)target->ImportMercaWeaveRecords(*portable),
                    std::runtime_error);
            } else {
                BOOST_CHECK(!target->ImportMercaWeaveRecords(*portable));
            }

            BOOST_CHECK_EQUAL(fault.hits, 1U);
            unchanged();
        }

        fault.commit = true;
        fault.throws = throws;
        fault.hits = 0;

        if (throws) {
            BOOST_CHECK_THROW(
                (void)target->ImportMercaWeaveRecords(*portable),
                std::runtime_error);
        } else {
            BOOST_CHECK(!target->ImportMercaWeaveRecords(*portable));
        }

        BOOST_CHECK_EQUAL(fault.hits, 1U);
        unchanged();
    }

    fault.throws = false;

    {
        WalletRescanReserver active(*target);
        BOOST_REQUIRE(active.reserve());
        BOOST_CHECK(!target->ImportMercaWeaveRecords(*portable));
    }

    unchanged();

    BOOST_REQUIRE(target->ImportMercaWeaveRecords(*portable));

    {
        LOCK(target->cs_wallet);
        BOOST_CHECK(target->IsMine(script));
        BOOST_CHECK(target->PQRecoveryPending());
        BOOST_CHECK(target->PQGroupCatchupPending());
    }

    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        const auto result = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false, true);

        BOOST_REQUIRE(result.status == CWallet::ScanResult::SUCCESS);

        // The grouped cursor must commit atomically with the
        // native recovery completion flag.
        fault.record = "mercaturapqgroupcatchup";
        fault.hits = 0;

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, result, reserver));

        BOOST_CHECK_EQUAL(fault.hits, 1U);
        BOOST_CHECK(target->PQRecoveryPending());
        BOOST_CHECK(target->PQGroupCatchupPending());

        BOOST_REQUIRE(target->CompleteMercaturaPQRecovery(
            genesis, 0, result, reserver));
    }

    BOOST_CHECK(!target->PQRecoveryPending());
    BOOST_CHECK(!target->PQGroupCatchupPending());

    {
        LOCK(target->cs_wallet);
        BOOST_CHECK(target->mapWallet.contains(funded.vtx[0]->GetHash()));
    }

    const auto exported = target->ExportMercaWeaveRecords();
    BOOST_REQUIRE(exported);
    BOOST_CHECK(*exported == *portable);

    target.reset();

    CWallet reloaded(&chain, "group-portable-reloaded", open(path));

    bilingual_str error;
    std::vector<bilingual_str> warnings;

    BOOST_REQUIRE_MESSAGE(
        reloaded.PopulateWalletFromDB(error, warnings) ==
            DBErrors::LOAD_OK, error.original);

    {
        LOCK(reloaded.cs_wallet);
        BOOST_CHECK(reloaded.IsMine(script));
        BOOST_CHECK(!reloaded.PQRecoveryPending());
        BOOST_CHECK(reloaded.mapWallet.contains(funded.vtx[0]->GetHash()));
    }

    const auto roundtrip = reloaded.ExportMercaWeaveRecords();
    BOOST_REQUIRE(roundtrip);
    BOOST_CHECK(*roundtrip == *portable);
}

BOOST_AUTO_TEST_CASE(grouped_portable_import_encrypted_atomicity)
{
    PausedChain chain{*m_node.chain};

    auto open = [&](const fs::path& path) {
        DatabaseOptions options;
        DatabaseStatus status;
        bilingual_str error;
        auto db = MakeSQLiteDatabase(path, options, status, error);
        BOOST_REQUIRE_MESSAGE(db, error.original);
        return db;
    };

    CWallet source(&chain, "group-encrypted-portable-source",
        open(m_path_root / "group-encrypted-portable-source"));

    {
        LOCK(source.cs_wallet);
        source.SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        BOOST_REQUIRE(source.InitializeMercaturaPQWallet());
    }

    const auto seed = source.ExportMercaturaPQSeed();
    BOOST_REQUIRE(seed);

    const auto destination = source.GetNewPQGroupDestination("group");
    BOOST_REQUIRE(destination);

    const auto portable = source.ExportMercaWeaveRecords();
    BOOST_REQUIRE(portable);

    const auto script = GetScriptForDestination(*destination);
    const auto funded = Fund(script, 7 * COIN);

    const auto genesis = Params().GetConsensus().hashGenesisBlock;
    const int height = chain.getHeight().value();
    const auto tip = chain.getBlockHash(height);

    const auto path = m_path_root / "group-encrypted-portable-target";
    auto db = std::make_unique<FaultDatabase>(open(path));
    auto& fault = db->fault;

    auto target = std::make_unique<CWallet>(
        &chain, "group-encrypted-portable-target", std::move(db));

    {
        LOCK(target->cs_wallet);
        target->SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        target->SetLastBlockProcessed(height, tip);
        BOOST_REQUIRE(target->RestoreMercaturaPQSeed(*seed));
    }

    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        const auto result = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false, true);

        BOOST_REQUIRE(result.status == CWallet::ScanResult::SUCCESS);

        BOOST_REQUIRE(target->CompleteMercaturaPQRecovery(
            genesis, 0, result, reserver));
    }

    const SecureString pass{"disposable-group-atomicity"};
    BOOST_REQUIRE(target->EncryptWallet(pass));
    BOOST_REQUIRE(target->Unlock(pass));

    auto logical_records = [&]() {
        MockableData records;
        auto batch = target->GetDatabase().MakeBatch();
        auto cursor = batch->GetNewCursor();
        DataStream key, value;

        while (cursor->Next(key, value) ==
                DatabaseCursor::Status::MORE) {
            records.emplace(
                SerializeData{key.begin(), key.end()},
                SerializeData{value.begin(), value.end()});
            key.clear();
            value.clear();
        }

        return records;
    };

    const auto before = logical_records();

    const std::vector<std::string> write_faults{
        DBKeys::PQGROUP_REQUIRED,
        DBKeys::PQGROUP_RECORDS,
        DBKeys::PQGROUP_MONITORING,
        "mercaturapqgroupcatchup",
        DBKeys::MERCATURA_PQ_KEY_LOCATOR,
        DBKeys::MERCATURA_PQ_STATE,
        DBKeys::FLAGS,
    };

    auto unchanged = [&]() {
        LOCK(target->cs_wallet);
        BOOST_CHECK(!target->PQRecoveryPending());
        BOOST_CHECK(!target->IsWalletFlagSet(WALLET_FLAG_MERCAWEAVE));
        BOOST_CHECK(!target->IsMine(script));
        BOOST_CHECK(logical_records() == before);
    };

    for (const bool throws : {false, true}) {
        for (const auto& record : write_faults) {
            fault.record = record;
            fault.throws = throws;
            fault.hits = 0;

            if (throws) {
                BOOST_CHECK_THROW(
                    (void)target->ImportMercaWeaveRecords(*portable),
                    std::runtime_error);
            } else {
                BOOST_CHECK(!target->ImportMercaWeaveRecords(*portable));
            }

            BOOST_CHECK_EQUAL(fault.hits, 1U);
            unchanged();
        }

        fault.commit = true;
        fault.throws = throws;
        fault.hits = 0;

        if (throws) {
            BOOST_CHECK_THROW(
                (void)target->ImportMercaWeaveRecords(*portable),
                std::runtime_error);
        } else {
            BOOST_CHECK(!target->ImportMercaWeaveRecords(*portable));
        }

        BOOST_CHECK_EQUAL(fault.hits, 1U);
        unchanged();
    }

    fault.throws = false;

    {
        WalletRescanReserver active(*target);
        BOOST_REQUIRE(active.reserve());
        BOOST_CHECK(!target->ImportMercaWeaveRecords(*portable));
    }

    unchanged();

    BOOST_REQUIRE(target->ImportMercaWeaveRecords(*portable));

    {
        LOCK(target->cs_wallet);
        BOOST_CHECK(target->IsMine(script));
        BOOST_CHECK(target->PQRecoveryPending());
        BOOST_CHECK(target->PQGroupCatchupPending());
    }

    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        const auto result = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false, true);

        BOOST_REQUIRE(result.status == CWallet::ScanResult::SUCCESS);

        // The grouped cursor must commit atomically with the
        // native recovery completion flag.
        fault.record = "mercaturapqgroupcatchup";
        fault.hits = 0;

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, result, reserver));

        BOOST_CHECK_EQUAL(fault.hits, 1U);
        BOOST_CHECK(target->PQRecoveryPending());
        BOOST_CHECK(target->PQGroupCatchupPending());

        BOOST_REQUIRE(target->CompleteMercaturaPQRecovery(
            genesis, 0, result, reserver));
    }

    BOOST_CHECK(!target->PQRecoveryPending());
    BOOST_CHECK(!target->PQGroupCatchupPending());

    {
        LOCK(target->cs_wallet);
        BOOST_CHECK(target->mapWallet.contains(funded.vtx[0]->GetHash()));
    }

    const auto exported = target->ExportMercaWeaveRecords();
    BOOST_REQUIRE(exported);
    BOOST_CHECK(*exported == *portable);

    target.reset();

    CWallet reloaded(&chain, "group-encrypted-portable-reloaded", open(path));

    bilingual_str error;
    std::vector<bilingual_str> warnings;

    BOOST_REQUIRE_MESSAGE(
        reloaded.PopulateWalletFromDB(error, warnings) ==
            DBErrors::LOAD_OK, error.original);

    {
        LOCK(reloaded.cs_wallet);
        BOOST_CHECK(reloaded.IsMine(script));
        BOOST_CHECK(!reloaded.PQRecoveryPending());
        BOOST_CHECK(reloaded.mapWallet.contains(funded.vtx[0]->GetHash()));
    }

    BOOST_REQUIRE(reloaded.Unlock(pass));

    const auto roundtrip = reloaded.ExportMercaWeaveRecords();
    BOOST_REQUIRE(roundtrip);
    BOOST_CHECK(*roundtrip == *portable);
}

BOOST_AUTO_TEST_CASE(native_portable_recovery_completion)
{
    PausedChain chain{*m_node.chain};

    auto open = [&](const fs::path& path) {
        DatabaseOptions options;
        DatabaseStatus status;
        bilingual_str error;

        auto result = MakeSQLiteDatabase(path, options, status, error);
        BOOST_REQUIRE_MESSAGE(result, error.original);
        return result;
    };

    CWallet source(
        &chain,
        "native-portable-source",
        open(m_path_root / "native-portable-source"));

    {
        LOCK(source.cs_wallet);
        source.SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        BOOST_REQUIRE(source.InitializeMercaturaPQWallet());
    }

    const auto destination = source.GetNewMercaturaPQDestination(false);
    BOOST_REQUIRE(destination);

    const auto record = source.ExportMercaturaPQSeed();
    BOOST_REQUIRE(record);

    const auto funded = Fund(
        GetScriptForDestination(*destination), 7 * COIN);

    const auto txid = funded.vtx[0]->GetHash();

    const auto genesis = Params().GetConsensus().hashGenesisBlock;
    int height = chain.getHeight().value();
    auto tip = chain.getBlockHash(height);
    std::optional<Txid> replacement_txid;

    const auto path = m_path_root / "native-portable-target";

    auto database = std::make_unique<FaultDatabase>(open(path));
    auto& fault = database->fault;

    auto target = std::make_unique<CWallet>(
        &chain, "native-portable-target", std::move(database));

    {
        LOCK(target->cs_wallet);

        target->SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);

        target->SetLastBlockProcessed(height, tip);

        {
            WalletRescanReserver active_scan(*target);
            BOOST_REQUIRE(active_scan.reserve());
            BOOST_CHECK(!target->RestoreMercaturaPQSeed(*record));
            BOOST_CHECK(!target->PQRecoveryPending());
            BOOST_CHECK(target->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET));
            BOOST_CHECK_EQUAL(target->GetMercaturaPQKeyLocatorCount(), 0U);
        }

        BOOST_REQUIRE(target->RestoreMercaturaPQSeed(*record));
        BOOST_CHECK(target->PQRecoveryPending());
        BOOST_CHECK(target->mapWallet.empty());

        WalletRescanReserver active_scan(*target);
        BOOST_REQUIRE(active_scan.reserve());

        BOOST_CHECK(!target->ExtendMercaturaPQRecoveryRange(2, 1));
        BOOST_CHECK_EQUAL(
            target->GetMercaturaPQKeyLocatorCount(), 1U);
        BOOST_CHECK(target->PQRecoveryPending());
    }

    CWallet::ScanResult fabricated;
    fabricated.last_scanned_block = tip;
    fabricated.last_scanned_height = height;

    // Matching endpoint information alone cannot authorize completion.
    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, fabricated, reserver));

        BOOST_CHECK(target->PQRecoveryPending());

        // Ordinary wallet initialization must remain possible
        // even while historical recovery is pending.
        const auto catchup = target->ScanForWalletTransactions(
            tip, height, std::nullopt, reserver,
            true, true, false);

        BOOST_REQUIRE(
            catchup.status == CWallet::ScanResult::SUCCESS);

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, catchup, reserver));

        BOOST_CHECK(target->PQRecoveryPending());

        // Even an ordinary full scan cannot authorize completion.
        const auto ordinary_full = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false);

        BOOST_REQUIRE(
            ordinary_full.status == CWallet::ScanResult::SUCCESS);

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, ordinary_full, reserver));

        BOOST_CHECK(target->PQRecoveryPending());

        // A partial historical scan is not sufficient.
        const auto partial = target->ScanForWalletTransactions(
            genesis, 0, height - 1, reserver,
            true, false, false, /*complete_native_recovery=*/true);

        BOOST_CHECK(partial.status == CWallet::ScanResult::FAILURE);

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, partial, reserver));

        BOOST_CHECK(target->PQRecoveryPending());
    }


    // An interrupted historical scan must not authorize
    // recovery completion, even if some blocks were processed.
    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        bool interrupted{false};

        chain.before_read = [&](const uint256& hash,
                                const interfaces::FoundBlock&) {
            if (hash == chain.getBlockHash(height / 2)) {
                interrupted = true;
                target->AbortRescan();
            }
        };

        const auto aborted = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false, /*complete_native_recovery=*/true);

        chain.before_read = {};

        BOOST_REQUIRE(interrupted);
        BOOST_CHECK(aborted.status == CWallet::ScanResult::USER_ABORT);

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, aborted, reserver));

        BOOST_CHECK(target->PQRecoveryPending());
    }

    CWallet::ScanResult successful;

    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        bool advanced{false};
        std::optional<Txid> additional_txid;
        const auto original_tip = tip;

        chain.before_read = [&](const uint256& hash,
                                const interfaces::FoundBlock&) {
            if (hash != original_tip || advanced) return;

            advanced = true;

            const auto additional = Fund(
                GetScriptForDestination(*destination), 3 * COIN);

            additional_txid = additional.vtx[0]->GetHash();

            height = chain.getHeight().value();
            tip = chain.getBlockHash(height);

            LOCK(target->cs_wallet);
            target->SetLastBlockProcessed(height, tip);
        };

        successful = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false, /*complete_native_recovery=*/true);

        chain.before_read = {};

        BOOST_REQUIRE(advanced);
        BOOST_REQUIRE(additional_txid);
        BOOST_REQUIRE(successful.status == CWallet::ScanResult::SUCCESS);

        {
            LOCK(target->cs_wallet);
            BOOST_REQUIRE(target->mapWallet.contains(*additional_txid));
            BOOST_CHECK(target->mapWallet.at(*additional_txid).isConfirmed());
        }
        BOOST_REQUIRE(successful.last_scanned_height);
        BOOST_CHECK_EQUAL(*successful.last_scanned_height, height);
        BOOST_CHECK(successful.last_scanned_block == tip);

        {
            LOCK(target->cs_wallet);

            BOOST_REQUIRE(target->mapWallet.contains(txid));
            BOOST_CHECK(target->mapWallet.at(txid).isConfirmed());
            BOOST_CHECK(target->PQRecoveryPending());
        }

        // Restore the original chain before the reorganization test.
        BlockValidationState state;
        CBlockIndex* added_index;

        {
            LOCK(cs_main);
            added_index =
                m_node.chainman->m_blockman.LookupBlockIndex(tip);
        }

        BOOST_REQUIRE(added_index);
        BOOST_REQUIRE(
            m_node.chainman->ActiveChainstate().InvalidateBlock(
                state, added_index));

        height = chain.getHeight().value();
        tip = chain.getBlockHash(height);

        BOOST_CHECK(tip == original_tip);

        {
            LOCK(target->cs_wallet);
            target->SetLastBlockProcessed(height, tip);
        }

        // Deliberately release the reservation without completion.
    }

    // Reorganize the real chain after the old receipt has been
    // discovered, at the historical block-read boundary.
    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        const auto orphan = tip;
        bool reorganized{false};

        chain.before_read = [&](const uint256& hash,
                                const interfaces::FoundBlock&) {
            if (hash != orphan || reorganized) return;

            reorganized = true;

            BlockValidationState state;
            CBlockIndex* index;

            {
                LOCK(cs_main);
                index = m_node.chainman->m_blockman.LookupBlockIndex(orphan);
            }

            BOOST_REQUIRE(index);
            BOOST_REQUIRE(
                m_node.chainman->ActiveChainstate().InvalidateBlock(
                    state, index));

            const auto replacement = Fund(
                GetScriptForDestination(*destination), 11 * COIN);

            replacement_txid = replacement.vtx[0]->GetHash();

            BOOST_REQUIRE_EQUAL(chain.getHeight().value(), height);

            tip = chain.getBlockHash(height);
            BOOST_CHECK(tip != orphan);

            {
                LOCK(target->cs_wallet);
                target->SetLastBlockProcessed(height, tip);
            }
        };

        const auto reorganized_scan = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false, /*complete_native_recovery=*/true);

        chain.before_read = {};

        BOOST_REQUIRE(reorganized);
        BOOST_REQUIRE(replacement_txid);
        BOOST_CHECK(
            reorganized_scan.status != CWallet::ScanResult::SUCCESS);

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, reorganized_scan, reserver));

        BOOST_CHECK(target->PQRecoveryPending());
    }

    {
        WalletRescanReserver reserver(*target);
        BOOST_REQUIRE(reserver.reserve());

        // Successful evidence from an earlier reservation is invalid.
        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, successful, reserver));

        BOOST_CHECK(target->PQRecoveryPending());

        successful = target->ScanForWalletTransactions(
            genesis, 0, std::nullopt, reserver,
            true, false, false, /*complete_native_recovery=*/true);

        BOOST_REQUIRE(successful.status == CWallet::ScanResult::SUCCESS);

        auto altered = successful;
        altered.last_scanned_height = height - 1;

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, altered, reserver));

        BOOST_CHECK(target->PQRecoveryPending());

        // Ordinary advancement after scanning must permit
        // authenticated incremental recovery.
        const auto previous_height = height;

        const auto additional = Fund(
            GetScriptForDestination(*destination), 3 * COIN);

        const auto additional_txid = additional.vtx[0]->GetHash();

        height = chain.getHeight().value();
        tip = chain.getBlockHash(height);

        BOOST_REQUIRE_EQUAL(height, previous_height + 1);

        {
            LOCK(target->cs_wallet);
            target->SetLastBlockProcessed(height, tip);
        }

        bool retryable{false};

        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, successful, reserver, &retryable));

        BOOST_CHECK(retryable);
        BOOST_CHECK(target->PQRecoveryPending());

        successful = target->ScanForWalletTransactions(
            tip, height, std::nullopt, reserver,
            true, false, false, /*complete_native_recovery=*/true);

        BOOST_REQUIRE(successful.status == CWallet::ScanResult::SUCCESS);
        BOOST_REQUIRE(successful.last_scanned_height);
        BOOST_CHECK_EQUAL(*successful.last_scanned_height, height);
        BOOST_CHECK(successful.last_scanned_block == tip);

        {
            LOCK(target->cs_wallet);
            BOOST_REQUIRE(target->mapWallet.contains(additional_txid));
            BOOST_CHECK(target->mapWallet.at(additional_txid).isConfirmed());
            BOOST_CHECK(target->PQRecoveryPending());
        }

        // Each injected write failure must leave recovery pending.
        for (const auto& key : {
                DBKeys::TX,
                DBKeys::BESTBLOCK,
                DBKeys::BESTBLOCK_NOMERKLE,
                DBKeys::FLAGS}) {

            fault.record = key;
            fault.throws = false;
            fault.hits = 0;

            BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
                genesis, 0, successful, reserver));

            BOOST_CHECK_EQUAL(fault.hits, 1U);
            BOOST_CHECK(target->PQRecoveryPending());
        }


        // Exceptions must also preserve the pending recovery state.
        for (const auto& key : {
                DBKeys::TX,
                DBKeys::BESTBLOCK,
                DBKeys::BESTBLOCK_NOMERKLE,
                DBKeys::FLAGS}) {

            fault.record = key;
            fault.throws = true;
            fault.hits = 0;

            bool failed{false};

            try {
                failed = !target->CompleteMercaturaPQRecovery(
                    genesis, 0, successful, reserver);
            } catch (const std::runtime_error&) {
                failed = true;
            }

            BOOST_CHECK(failed);
            BOOST_CHECK_EQUAL(fault.hits, 1U);
            BOOST_CHECK(target->PQRecoveryPending());
        }

        // Fail before SQLite commits, both by return value
        // and by exception. The durable pending flag must survive.
        for (bool throws : {false, true}) {
            fault.commit = true;
            fault.throws = throws;
            fault.hits = 0;

            bool failed{false};
            try {
                failed = !target->CompleteMercaturaPQRecovery(
                    genesis, 0, successful, reserver);
            } catch (const std::runtime_error&) {
                failed = true;
            }

            BOOST_CHECK(failed);
            BOOST_CHECK_EQUAL(fault.hits, 1U);
            BOOST_CHECK(target->PQRecoveryPending());

            auto batch = target->GetDatabase().MakeBatch();
            BOOST_CHECK(!batch->HasActiveTxn());

            DataStream prefix;
            prefix << DBKeys::FLAGS;

            auto cursor = batch->GetNewPrefixCursor(
                std::span<const std::byte>{prefix});

            DataStream key, value;
            BOOST_REQUIRE(cursor->Next(key, value) ==
                DatabaseCursor::Status::MORE);

            uint64_t flags{0};
            value >> flags;

            BOOST_CHECK(
                flags & WALLET_FLAG_PQ_RECOVERY_PENDING);
        }

        fault.throws = false;

        BOOST_REQUIRE(target->CompleteMercaturaPQRecovery(
            genesis, 0, successful, reserver));

        BOOST_CHECK(!target->PQRecoveryPending());

        {
            LOCK(target->cs_wallet);
            BOOST_REQUIRE(target->mapWallet.contains(txid));
            BOOST_CHECK(target->mapWallet.at(txid).isAbandoned());

            BOOST_REQUIRE(replacement_txid);
            BOOST_REQUIRE(target->mapWallet.contains(*replacement_txid));
            BOOST_CHECK(
                target->mapWallet.at(*replacement_txid).isConfirmed());
        }

        // Completion evidence cannot be consumed twice.
        BOOST_CHECK(!target->CompleteMercaturaPQRecovery(
            genesis, 0, successful, reserver));
    }

    target.reset();

    CWallet reloaded(
        &chain, "native-portable-reloaded", open(path));

    bilingual_str error;
    std::vector<bilingual_str> warnings;

    BOOST_REQUIRE_MESSAGE(
        reloaded.PopulateWalletFromDB(error, warnings) ==
            DBErrors::LOAD_OK,
        error.original);

    {
        LOCK(reloaded.cs_wallet);

        reloaded.SetLastBlockProcessed(height, tip);

        BOOST_CHECK(!reloaded.PQRecoveryPending());
        BOOST_CHECK(reloaded.IsMine(*destination));
        BOOST_REQUIRE(reloaded.mapWallet.contains(txid));
        BOOST_CHECK(reloaded.mapWallet.at(txid).isAbandoned());

        BOOST_REQUIRE(replacement_txid);
        BOOST_REQUIRE(reloaded.mapWallet.contains(*replacement_txid));
        BOOST_CHECK(
            reloaded.mapWallet.at(*replacement_txid).isConfirmed());

        const auto exported = reloaded.ExportMercaturaPQSeed();
        BOOST_REQUIRE(exported);
        BOOST_CHECK(*exported == *record);
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
