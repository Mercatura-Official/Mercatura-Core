// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <wallet/wallet.h>

#include <chainparams.h>
#include <crypto/mercatura_pqderive.h>
#include <support/cleanse.h>

#include <interfaces/chain.h>
#include <key_io.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/translation.h>
#include <wallet/sqlite.h>
#include <wallet/context.h>
#include <wallet/rpc/wallet.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/test/util.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <memory>
#include <string>

namespace wallet {
namespace {

// Only this test translation unit can install faults. All successful operations
// are delegated to a real SQLite database, including commit, rollback and reload.
enum class EncryptionFault { NONE, MAKE_BATCH_THROW, BEGIN, BEGIN_THROW, WRITE, WRITE_THROW, ERASE, COMMIT, COMMIT_THROW, ABORT, ABORT_THROW, REWRITE };

struct EncryptionFaultControl {
    EncryptionFault fault{EncryptionFault::NONE};
    std::string record;
    unsigned hits{0};

    bool Fail(EncryptionFault operation, const std::string& type = {})
    {
        if (fault != operation || (!record.empty() && type != record)) return false;
        ++hits;
        fault = EncryptionFault::NONE;
        return true;
    }
};

class EncryptionFaultBatch : public DatabaseBatch
{
    std::unique_ptr<DatabaseBatch> m_inner;
    EncryptionFaultControl& m_control;

    static std::string Type(const DataStream& key)
    {
        SpanReader reader{std::span<const std::byte>{key}};
        std::string type;
        reader >> type;
        return type;
    }

    bool ReadKey(DataStream&& key, DataStream& value) override
    {
        auto cursor = m_inner->GetNewPrefixCursor(std::span<const std::byte>{key});
        DataStream actual_key;
        if (cursor->Next(actual_key, value) != DatabaseCursor::Status::MORE) return false;
        return std::equal(key.begin(), key.end(), actual_key.begin(), actual_key.end());
    }
    bool WriteKey(DataStream&& key, DataStream&& value, bool overwrite) override
    {
        // Leave the fault armed until the explicit abort after this failed write.
        if (m_control.fault == EncryptionFault::ABORT_THROW && m_control.record == Type(key)) return false;
        if (m_control.Fail(EncryptionFault::WRITE_THROW, Type(key))) throw std::runtime_error("Injected wallet write exception");
        if (m_control.Fail(EncryptionFault::WRITE, Type(key))) return false;
        return m_inner->Write(std::span<const std::byte>{key}, std::span<const std::byte>{value}, overwrite);
    }
    bool EraseKey(DataStream&& key) override
    {
        if (m_control.Fail(EncryptionFault::ERASE, Type(key))) return false;
        return m_inner->Erase(std::span<const std::byte>{key});
    }
    bool HasKey(DataStream&& key) override { return m_inner->Exists(std::span<const std::byte>{key}); }
    bool ErasePrefix(std::span<const std::byte> prefix) override { return m_inner->ErasePrefix(prefix); }

public:
    EncryptionFaultBatch(std::unique_ptr<DatabaseBatch> inner, EncryptionFaultControl& control)
        : m_inner{std::move(inner)}, m_control{control} {}
    void Close() override { m_inner->Close(); }
    std::unique_ptr<DatabaseCursor> GetNewCursor() override { return m_inner->GetNewCursor(); }
    std::unique_ptr<DatabaseCursor> GetNewPrefixCursor(std::span<const std::byte> prefix) override { return m_inner->GetNewPrefixCursor(prefix); }
    bool TxnBegin() override
    {
        if (m_control.Fail(EncryptionFault::BEGIN_THROW)) throw std::runtime_error("Injected wallet begin exception");
        return !m_control.Fail(EncryptionFault::BEGIN) && m_inner->TxnBegin();
    }
    bool TxnCommit() override
    {
        if (m_control.Fail(EncryptionFault::COMMIT_THROW)) throw std::runtime_error("Injected wallet commit exception");
        return !m_control.Fail(EncryptionFault::COMMIT) && m_inner->TxnCommit();
    }
    bool TxnAbort() override
    {
        if (m_control.Fail(EncryptionFault::ABORT_THROW, m_control.record)) throw std::runtime_error("Injected wallet abort exception");
        return !m_control.Fail(EncryptionFault::ABORT) && m_inner->TxnAbort();
    }
    bool HasActiveTxn() override { return m_inner->HasActiveTxn(); }
};

class EncryptionFaultDatabase : public WalletDatabase
{
    std::unique_ptr<WalletDatabase> m_inner;

public:
    EncryptionFaultControl control;
    explicit EncryptionFaultDatabase(std::unique_ptr<WalletDatabase> inner) : m_inner{std::move(inner)} {}
    void Open() override { m_inner->Open(); }
    void Close() override { m_inner->Close(); }
    bool Rewrite() override { return !control.Fail(EncryptionFault::REWRITE) && m_inner->Rewrite(); }
    bool Backup(const std::string& dest) const override { return m_inner->Backup(dest); }
    std::string Filename() override { return m_inner->Filename(); }
    std::vector<fs::path> Files() override { return m_inner->Files(); }
    std::string Format() override { return m_inner->Format(); }
    std::unique_ptr<DatabaseBatch> MakeBatch() override
    {
        if (control.Fail(EncryptionFault::MAKE_BATCH_THROW)) throw std::runtime_error("Injected wallet batch construction exception");
        return std::make_unique<EncryptionFaultBatch>(m_inner->MakeBatch(), control);
    }
};

std::unique_ptr<WalletDatabase> OpenEncryptionDatabase(const fs::path& path)
{
    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str error;
    auto database = MakeSQLiteDatabase(path, options, status, error);
    BOOST_REQUIRE_MESSAGE(database, error.original);
    return database;
}

const SecureString OLD_PASSPHRASE{"old-pq-encryption-test-passphrase"};
const SecureString NEW_PASSPHRASE{"new-pq-encryption-test-passphrase"};

void CheckInitialEncryptionFailure(const fs::path& path, interfaces::Chain* chain, EncryptionFault fault, const std::string& record = {})
{
    auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
    auto& control = database->control;
    auto wallet = std::make_unique<CWallet>(chain, "initial-failure", std::move(database));
    CKeyingMaterial original_seed;
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
        BOOST_REQUIRE(wallet->InitializeMercaturaPQWallet());
        BOOST_REQUIRE(wallet->WithMercaturaPQMasterSeed([&](const CKeyingMaterial& seed) { original_seed = seed; return true; }));
    }
    const auto receive = wallet->GetNewMercaturaPQDestination(false);
    const auto change = wallet->GetNewMercaturaPQDestination(true);
    BOOST_REQUIRE(receive);
    BOOST_REQUIRE(change);
    CKey key;
    key.MakeNewKey(true);
    auto* descriptor = CreateDescriptor(*wallet, "wpkh(" + EncodeSecret(key) + ")", true);
    WITH_LOCK(wallet->cs_wallet, wallet->SetWalletFlag(WALLET_FLAG_BLANK_WALLET));
    control.fault = fault;
    control.record = record;
    bilingual_str encryption_error;
    BOOST_CHECK(!wallet->EncryptWallet(OLD_PASSPHRASE, &encryption_error));
    BOOST_CHECK(!encryption_error.empty());
    BOOST_CHECK_EQUAL(control.hits, 1U);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(!wallet->HasEncryptionKeys());
        BOOST_CHECK_EQUAL(wallet->nMasterKeyMaxID, 0U);
        BOOST_CHECK(!wallet->HaveCryptedKeys());
        BOOST_CHECK(wallet->HasMercaturaPQPlaintextSeed());
        BOOST_CHECK(wallet->WithMercaturaPQMasterSeed([&](const CKeyingMaterial& seed) { return seed == original_seed; }));
        BOOST_CHECK_EQUAL(wallet->GetMercaturaPQKeyLocatorCount(), 2U);
        BOOST_CHECK(wallet->IsMine(*receive));
        BOOST_CHECK(wallet->IsMine(*change));
        LOCK(descriptor->cs_desc_man);
        BOOST_CHECK(descriptor->GetKey(key.GetPubKey().GetID()).has_value());
        BOOST_CHECK(!descriptor->HaveCryptedKeys());
    }
    {
        auto batch = wallet->GetDatabase().MakeBatch();
        BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::MASTER_KEY, 1U)));
        BOOST_CHECK(batch->Exists(DBKeys::MERCATURA_PQ_SEED));
        BOOST_CHECK(!batch->Exists(DBKeys::MERCATURA_PQ_CRYPTED_SEED));
    }
    wallet.reset();
    CWallet reloaded{chain, "reloaded", OpenEncryptionDatabase(path)};
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    BOOST_REQUIRE(reloaded.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
    {
        LOCK(reloaded.cs_wallet);
        BOOST_CHECK(!reloaded.HasEncryptionKeys());
        BOOST_CHECK(reloaded.WithMercaturaPQMasterSeed([&](const CKeyingMaterial& seed) { return seed == original_seed; }));
        BOOST_CHECK_EQUAL(reloaded.GetMercaturaPQKeyLocatorCount(), 2U);
        BOOST_CHECK(reloaded.IsMine(*receive));
        BOOST_CHECK(reloaded.IsMine(*change));
    }
    // A confirmed rollback must leave a wallet that can be encrypted normally.
    BOOST_REQUIRE(reloaded.EncryptWallet(NEW_PASSPHRASE));
    BOOST_CHECK(reloaded.IsLocked());
    BOOST_REQUIRE(reloaded.Unlock(NEW_PASSPHRASE));
    reloaded.Lock();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(encryption_persistence_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(descriptor_key_write_retry_and_reload)
{
    for (const bool encrypted : {false, true}) {
        const auto path{m_path_root / (encrypted ? "encrypted-key-write" : "plaintext-key-write")};
        auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
        auto& control = database->control;
        auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "descriptor-key", std::move(database));
        WITH_LOCK(wallet->cs_wallet, wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS));
        if (encrypted) {
            BOOST_REQUIRE(wallet->EncryptWallet(OLD_PASSPHRASE));
            BOOST_REQUIRE(wallet->Unlock(OLD_PASSPHRASE));
        }
        const auto key{GenerateRandomKey()};
        const auto pubkey{key.GetPubKey()};
        auto* descriptor = CreateDescriptor(*wallet, "wpkh(" + HexStr(pubkey) + ")", true);
        const auto id{descriptor->GetID()};
        const auto& type = encrypted ? DBKeys::WALLETDESCRIPTORCKEY : DBKeys::WALLETDESCRIPTORKEY;
        const auto record{std::make_pair(type, std::make_pair(id, pubkey))};
        const auto fail_add = [&](EncryptionFault fault, const std::string& record_type) {
            control.fault = fault;
            control.record = record_type;
            BOOST_CHECK_THROW(descriptor->AddDescriptorKey(key, pubkey), std::runtime_error);
            BOOST_CHECK(control.fault == EncryptionFault::NONE);
            BOOST_CHECK(!descriptor->HavePrivateKeys());
            BOOST_CHECK(!wallet->GetDatabase().MakeBatch()->Exists(record));
        };
        fail_add(EncryptionFault::WRITE, type);
        if (encrypted) fail_add(EncryptionFault::ERASE, DBKeys::WALLETDESCRIPTORKEY);
        fail_add(EncryptionFault::COMMIT, {});
        fail_add(EncryptionFault::ABORT_THROW, type);

        descriptor->AddDescriptorKey(key, pubkey);
        BOOST_CHECK(descriptor->HavePrivateKeys());
        BOOST_CHECK(wallet->GetDatabase().MakeBatch()->Exists(record));
        wallet.reset();

        CWallet reloaded{m_node.chain.get(), "reloaded", OpenEncryptionDatabase(path)};
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        BOOST_REQUIRE_MESSAGE(reloaded.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK, error.original);
        if (encrypted) BOOST_REQUIRE(reloaded.Unlock(OLD_PASSPHRASE));
        auto* loaded = dynamic_cast<DescriptorScriptPubKeyMan*>(reloaded.GetScriptPubKeyMan(id));
        BOOST_REQUIRE(loaded);
        BOOST_CHECK(WITH_LOCK(loaded->cs_desc_man, return loaded->GetKey(pubkey.GetID())) == key);
    }
}

BOOST_AUTO_TEST_CASE(descriptor_key_caller_transaction)
{
    auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(m_path_root / "descriptor-key-outer"));
    auto& control = database->control;
    CWallet wallet{m_node.chain.get(), "descriptor-outer", std::move(database)};
    LOCK(wallet.cs_wallet);
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    CExtKey master;
    master.SetSeed(GenerateRandomKey());
    const auto pubkey{master.key.GetPubKey()};

    for (const bool commit : {false, true}) {
        DescriptorScriptPubKeyMan descriptor{wallet, /*keypool_size=*/1};
        WalletBatch batch{wallet.GetDatabase()};
        BOOST_REQUIRE(batch.TxnBegin());
        BOOST_REQUIRE(descriptor.SetupDescriptorGeneration(batch, master, OutputType::BECH32, /*internal=*/false));
        BOOST_CHECK_EQUAL(descriptor.GetScriptPubKeys().size(), 1U);
        BOOST_CHECK(!descriptor.HavePrivateKeys());

        if (commit) {
            BOOST_REQUIRE(batch.TxnCommit());
        } else {
            control.fault = EncryptionFault::COMMIT;
            BOOST_CHECK(!batch.TxnCommit());
            BOOST_CHECK(!descriptor.HavePrivateKeys());
            control.fault = EncryptionFault::ABORT;
            BOOST_CHECK(!batch.TxnAbort());
            BOOST_CHECK(!descriptor.HavePrivateKeys());
            BOOST_REQUIRE(batch.TxnAbort());
        }
        BOOST_CHECK_EQUAL(descriptor.HavePrivateKeys(), commit);
        const auto record{std::make_pair(DBKeys::WALLETDESCRIPTORKEY, std::make_pair(descriptor.GetID(), pubkey))};
        BOOST_CHECK_EQUAL(wallet.GetDatabase().MakeBatch()->Exists(record), commit);
    }
}

BOOST_AUTO_TEST_CASE(passphrase_master_key_write_failure)
{
    const auto path = m_path_root / "passphrase-write-failure";
    auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
    auto& control = database->control;
    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "fault-wallet", std::move(database));
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
        BOOST_REQUIRE(wallet->InitializeMercaturaPQWallet());
    }
    const auto receive = wallet->GetNewMercaturaPQDestination(false);
    const auto change = wallet->GetNewMercaturaPQDestination(true);
    BOOST_REQUIRE(receive);
    BOOST_REQUIRE(change);
    BOOST_REQUIRE(wallet->EncryptWallet(OLD_PASSPHRASE));

    control.fault = EncryptionFault::WRITE;
    control.record = DBKeys::MASTER_KEY;
    BOOST_CHECK(!wallet->ChangeWalletPassphrase(OLD_PASSPHRASE, NEW_PASSPHRASE));
    BOOST_CHECK_EQUAL(control.hits, 1U);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(wallet->Unlock(OLD_PASSPHRASE));
    wallet->Lock();
    BOOST_CHECK(!wallet->Unlock(NEW_PASSPHRASE));
    wallet->Lock();
    wallet.reset();

    // Closing and reopening the actual SQLite file must agree with live state.
    CWallet reloaded{m_node.chain.get(), "reloaded", OpenEncryptionDatabase(path)};
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    BOOST_REQUIRE(reloaded.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
    BOOST_CHECK(reloaded.IsLocked());
    BOOST_CHECK(reloaded.Unlock(OLD_PASSPHRASE));
    reloaded.Lock();
    BOOST_CHECK(!reloaded.Unlock(NEW_PASSPHRASE));
    {
        LOCK(reloaded.cs_wallet);
        BOOST_CHECK_EQUAL(reloaded.GetMercaturaPQKeyLocatorCount(), 2U);
        BOOST_CHECK(reloaded.IsMine(*receive));
        BOOST_CHECK(reloaded.IsMine(*change));
    }
}

BOOST_AUTO_TEST_CASE(passphrase_transaction_failures)
{
    for (const auto fault : {EncryptionFault::BEGIN, EncryptionFault::COMMIT}) {
        for (const bool locked : {false, true}) {
            const auto path = m_path_root / (fault == EncryptionFault::BEGIN
                ? (locked ? "begin-locked" : "begin-unlocked")
                : (locked ? "commit-locked" : "commit-unlocked"));
            auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
            auto& control = database->control;
            CWallet wallet{m_node.chain.get(), "transaction-failure", std::move(database)};
            {
                LOCK(wallet.cs_wallet);
                wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
                BOOST_REQUIRE(wallet.InitializeMercaturaPQWallet());
            }
            BOOST_REQUIRE(wallet.EncryptWallet(OLD_PASSPHRASE));
            if (!locked) BOOST_REQUIRE(wallet.Unlock(OLD_PASSPHRASE));
            control.fault = fault;
            bilingual_str error;
            BOOST_CHECK(!wallet.ChangeWalletPassphrase(OLD_PASSPHRASE, NEW_PASSPHRASE, &error));
            BOOST_CHECK(!error.empty());
            BOOST_CHECK_EQUAL(control.hits, 1U);
            BOOST_CHECK_EQUAL(wallet.IsLocked(), locked);
            wallet.Lock();
            BOOST_CHECK(wallet.Unlock(OLD_PASSPHRASE));
            wallet.Lock();
            BOOST_CHECK(!wallet.Unlock(NEW_PASSPHRASE));
            wallet.Lock();
            CMasterKey stored;
            BOOST_REQUIRE(wallet.GetDatabase().MakeBatch()->Read(std::make_pair(DBKeys::MASTER_KEY, wallet.nMasterKeyMaxID), stored));
            LOCK(wallet.cs_wallet);
            BOOST_CHECK(stored.vchCryptedKey == wallet.mapMasterKeys.at(wallet.nMasterKeyMaxID).vchCryptedKey);
        }
    }
}

BOOST_AUTO_TEST_CASE(passphrase_rpc_failure_and_success)
{
    const auto path = m_path_root / "passphrase-rpc";
    auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
    auto& control = database->control;
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "rpc-fault-wallet", std::move(database));
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
        BOOST_REQUIRE(wallet->InitializeMercaturaPQWallet());
    }
    BOOST_REQUIRE(wallet->EncryptWallet(OLD_PASSPHRASE));
    {
        WalletContext context;
        context.chain = m_node.chain.get();
        context.args = m_node.args;
        BOOST_REQUIRE(AddWallet(context, wallet));
        JSONRPCRequest request;
        request.context = &context;
        request.strMethod = "walletpassphrasechange";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(std::string{OLD_PASSPHRASE.begin(), OLD_PASSPHRASE.end()});
        request.params.push_back(std::string{NEW_PASSPHRASE.begin(), NEW_PASSPHRASE.end()});
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        CRPCTable rpc;
        for (const auto& command : GetWalletRPCCommands()) rpc.appendCommand(command.name, &command);
        control.fault = EncryptionFault::WRITE;
        control.record = DBKeys::MASTER_KEY;
        BOOST_CHECK_EXCEPTION(rpc.execute(request), UniValue, [](const UniValue& response) {
            const UniValue& code = response.find_value("code");
            return code.isNum() && code.getInt<int>() == RPC_DATABASE_ERROR;
        });
        BOOST_CHECK(wallet->Unlock(OLD_PASSPHRASE));
        wallet->Lock();
        BOOST_CHECK(rpc.execute(request).isNull());
        BOOST_CHECK(wallet->IsLocked());
        BOOST_CHECK(!wallet->Unlock(OLD_PASSPHRASE));
        BOOST_CHECK(wallet->Unlock(NEW_PASSPHRASE));
        wallet->Lock();
    }
    wallet.reset();
    CWallet reloaded{m_node.chain.get(), "reloaded", OpenEncryptionDatabase(path)};
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    BOOST_REQUIRE(reloaded.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
    BOOST_CHECK(!reloaded.Unlock(OLD_PASSPHRASE));
    BOOST_CHECK(reloaded.Unlock(NEW_PASSPHRASE));
    reloaded.Lock();
}

BOOST_AUTO_TEST_CASE(initial_encryption_begin_failure)
{
    CheckInitialEncryptionFailure(m_path_root / "begin", m_node.chain.get(), EncryptionFault::BEGIN);
}

BOOST_AUTO_TEST_CASE(initial_encryption_master_key_write_failure)
{
    CheckInitialEncryptionFailure(m_path_root / "master-write", m_node.chain.get(), EncryptionFault::WRITE, DBKeys::MASTER_KEY);
}

BOOST_AUTO_TEST_CASE(initial_encryption_commit_failure)
{
    CheckInitialEncryptionFailure(m_path_root / "commit", m_node.chain.get(), EncryptionFault::COMMIT);
}

BOOST_AUTO_TEST_CASE(initial_encryption_seed_and_descriptor_failures)
{
    for (const auto& [fault, record] : std::vector<std::pair<EncryptionFault, std::string>>{
             {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_CRYPTED_SEED},
             {EncryptionFault::ERASE, DBKeys::MERCATURA_PQ_SEED},
             {EncryptionFault::WRITE, DBKeys::WALLETDESCRIPTORCKEY},
             {EncryptionFault::ERASE, DBKeys::WALLETDESCRIPTORKEY}}) {
        CheckInitialEncryptionFailure(m_path_root / fs::u8path(record), m_node.chain.get(), fault, record);
    }
}

BOOST_AUTO_TEST_CASE(initial_encryption_rewrite_failure)
{
    const auto path = m_path_root / "rewrite";
    auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
    auto& control = database->control;
    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "rewrite", std::move(database));
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
        BOOST_REQUIRE(wallet->InitializeMercaturaPQWallet());
    }
    control.fault = EncryptionFault::REWRITE;
    bilingual_str encryption_error;
    BOOST_CHECK(!wallet->EncryptWallet(OLD_PASSPHRASE, &encryption_error));
    BOOST_CHECK(encryption_error.original.find("encryption was committed") != std::string::npos);
    BOOST_CHECK(encryption_error.original.find("encrypted and locked") != std::string::npos);
    BOOST_CHECK_EQUAL(control.hits, 1U);
    BOOST_CHECK(wallet->HasEncryptionKeys());
    BOOST_CHECK(wallet->IsLocked());
    BOOST_REQUIRE(wallet->Unlock(OLD_PASSPHRASE));
    wallet->Lock();
    wallet.reset();
    CWallet reloaded{m_node.chain.get(), "reloaded", OpenEncryptionDatabase(path)};
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    BOOST_REQUIRE(reloaded.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
    BOOST_CHECK(reloaded.HasEncryptionKeys());
    BOOST_CHECK(reloaded.IsLocked());
    BOOST_CHECK(reloaded.Unlock(OLD_PASSPHRASE));
    reloaded.Lock();
}

BOOST_AUTO_TEST_CASE(initial_encryption_rpc_failure_reporting)
{
    const auto path = m_path_root / "initial-rpc";
    auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
    auto& control = database->control;
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "initial-rpc", std::move(database));
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
        BOOST_REQUIRE(wallet->InitializeMercaturaPQWallet());
    }
    WalletContext context;
    context.chain = m_node.chain.get();
    context.args = m_node.args;
    BOOST_REQUIRE(AddWallet(context, wallet));
    JSONRPCRequest request;
    request.context = &context;
    request.strMethod = "encryptwallet";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back(std::string{OLD_PASSPHRASE.begin(), OLD_PASSPHRASE.end()});
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    CRPCTable rpc;
    for (const auto& command : GetWalletRPCCommands()) rpc.appendCommand(command.name, &command);
    auto is_encryption_error = [](const UniValue& response) {
        const UniValue& code = response.find_value("code");
        return code.isNum() && code.getInt<int>() == RPC_WALLET_ENCRYPTION_FAILED;
    };
    control.fault = EncryptionFault::WRITE;
    control.record = DBKeys::MASTER_KEY;
    BOOST_CHECK_EXCEPTION(rpc.execute(request), UniValue, is_encryption_error);
    BOOST_CHECK(!wallet->HasEncryptionKeys());
    control.fault = EncryptionFault::REWRITE;
    control.record.clear();
    BOOST_CHECK_EXCEPTION(rpc.execute(request), UniValue, [&](const UniValue& response) {
        return is_encryption_error(response) && response.find_value("message").get_str().find("encryption was committed") != std::string::npos;
    });
    BOOST_CHECK(wallet->HasEncryptionKeys());
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(wallet->Unlock(OLD_PASSPHRASE));
    wallet->Lock();
}

// Real native activation with disposable SQLite storage; reuse the encryption
// suite's record-specific fault injection rather than adding production hooks.
struct AddressBookSetup : TestingSetup {
    AddressBookSetup() : TestingSetup(ChainType::REGTEST, {.extra_args={"-mercaweaveheight=0"}}) {}
};

BOOST_FIXTURE_TEST_CASE(address_book_failure_preserves_issuance, AddressBookSetup)
{
    for (const bool grouped : {false, true}) {
        for (const auto& record_type : {DBKeys::PURPOSE, DBKeys::NAME}) {
            const auto path = m_path_root / fs::u8path(std::string(grouped ? "group-" : "native-") + record_type);
            auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
            auto& control = database->control;
            auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "address-book", std::move(database));
            CTxDestination first_dest, failed, next_dest;
            {
                LOCK(wallet->cs_wallet);
                wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
                BOOST_REQUIRE(wallet->InitializeMercaturaPQWallet());
                const auto issue = [&]() { return grouped ? wallet->GetNewPQGroupDestination("receive") : wallet->GetNewDestination(OutputType::BECH32M, "receive"); };
                const auto first = issue();
                BOOST_REQUIRE(first);
                control.fault = EncryptionFault::WRITE;
                control.record = record_type;
                BOOST_CHECK(!issue());
                BOOST_CHECK_EQUAL(control.hits, 1U);
                const auto scripts = grouped ? wallet->GetPQGroupScripts() : wallet->GetMercaturaPQScriptPubKeys();
                BOOST_REQUIRE_EQUAL(scripts.size(), 2U);
                first_dest = *first;
                for (const auto& script : scripts) {
                    if (script != GetScriptForDestination(*first)) BOOST_REQUIRE(ExtractDestination(script, failed));
                }
                BOOST_CHECK(wallet->IsMine(failed));
                BOOST_CHECK(!wallet->FindAddressBookEntry(failed));
                // A failed update must not publish a label that was never saved.
                control.fault = EncryptionFault::WRITE;
                BOOST_CHECK(!wallet->SetAddressBook(*first, "unsaved", AddressPurpose::SEND));
                BOOST_CHECK_EQUAL(wallet->FindAddressBookEntry(*first)->GetLabel(), "receive");
                BOOST_CHECK(wallet->FindAddressBookEntry(*first)->purpose == AddressPurpose::RECEIVE);
                // Neither a failure to begin nor a failed commit may publish metadata.
                control.record.clear();
                for (const auto fault : {EncryptionFault::BEGIN, EncryptionFault::COMMIT}) {
                    control.fault = fault;
                    BOOST_CHECK(!wallet->SetAddressBook(*first, "uncommitted", AddressPurpose::SEND));
                    BOOST_CHECK_EQUAL(wallet->FindAddressBookEntry(*first)->GetLabel(), "receive");
                    BOOST_CHECK(wallet->FindAddressBookEntry(*first)->purpose == AddressPurpose::RECEIVE);
                }
                auto batch = wallet->GetDatabase().MakeBatch();
                BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::PURPOSE, EncodeDestination(failed))));
                BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::NAME, EncodeDestination(failed))));
                const auto next = issue();
                BOOST_REQUIRE(next);
                BOOST_CHECK(*next != failed && *next != *first);
                next_dest = *next;
            }
            wallet.reset();
            // Verify persisted ownership and monotonic issuance after reopening.
            CWallet reloaded{m_node.chain.get(), "reloaded-address-book", OpenEncryptionDatabase(path)};
            bilingual_str error;
            std::vector<bilingual_str> warnings;
            BOOST_REQUIRE(reloaded.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
            LOCK(reloaded.cs_wallet);
            BOOST_CHECK(reloaded.IsMine(failed));
            BOOST_CHECK(!reloaded.FindAddressBookEntry(failed, /*allow_change=*/true));
            BOOST_REQUIRE(reloaded.FindAddressBookEntry(first_dest));
            BOOST_CHECK_EQUAL(reloaded.FindAddressBookEntry(first_dest)->GetLabel(), "receive");
            BOOST_CHECK(reloaded.FindAddressBookEntry(first_dest)->purpose == AddressPurpose::RECEIVE);
            const auto after_restart = grouped ? reloaded.GetNewPQGroupDestination("receive") : reloaded.GetNewDestination(OutputType::BECH32M, "receive");
            BOOST_REQUIRE(after_restart);
            BOOST_CHECK(*after_restart != failed && *after_restart != first_dest && *after_restart != next_dest);
            BOOST_CHECK(reloaded.IsMine(next_dest));
        }
    }
}


BOOST_FIXTURE_TEST_CASE(group_monitoring_migration_is_atomic_and_public_only, AddressBookSetup)
{
    const std::vector<std::pair<EncryptionFault, std::string>> faults{
        {EncryptionFault::BEGIN, {}},
        {EncryptionFault::WRITE, DBKeys::PQGROUP_RECORDS},
        {EncryptionFault::WRITE, DBKeys::PQGROUP_MONITORING},
        {EncryptionFault::WRITE, DBKeys::FLAGS},
        {EncryptionFault::WRITE, DBKeys::PQGROUP_REQUIRED},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_STATE},
        {EncryptionFault::COMMIT, {}},
    };
    for (size_t i = 0; i < faults.size(); ++i) {
        const auto path = m_path_root / fs::u8path(strprintf("monitoring-%d", i));
        auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
        auto& control = database->control;
        auto owner = std::make_unique<CWallet>(m_node.chain.get(), "group-only-monitor", std::move(database));
        {
            LOCK(owner->cs_wallet);
            owner->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
            BOOST_REQUIRE(owner->InitializeMercaturaPQWallet());
            BOOST_CHECK_EQUAL(owner->GetMercaturaPQKeyLocatorCount(), 0U);
            // Failure during first issuance must roll back the newly reserved
            // native monitoring anchor as well as the grouped range.
            control.fault = faults[i].first;
            control.record = faults[i].second;
            BOOST_CHECK(!owner->GetNewPQGroupDestination("failed"));
            BOOST_CHECK_EQUAL(owner->GetMercaturaPQKeyLocatorCount(), 0U);
            BOOST_CHECK_EQUAL(owner->GetMercaturaPQState().next_internal_index, 0U);
            BOOST_CHECK(owner->GetPQGroupScripts().empty());
            BOOST_CHECK(!owner->GetDatabase().MakeBatch()->Exists(DBKeys::PQGROUP_MONITORING));
        }
        const auto destination = owner->GetNewPQGroupDestination("verified");
        BOOST_REQUIRE(destination);
        BOOST_REQUIRE(owner->EncryptWallet(OLD_PASSPHRASE));
        BOOST_REQUIRE(owner->GetDatabase().MakeBatch()->Erase(DBKeys::PQGROUP_MONITORING));
        owner.reset();

        auto migration_database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
        auto& migration_control = migration_database->control;
        auto legacy = std::make_unique<CWallet>(m_node.chain.get(), "legacy-monitor", std::move(migration_database));
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        BOOST_REQUIRE(legacy->PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
        BOOST_CHECK(legacy->PQGroupAuthenticationPending());
        migration_control.fault = faults[i].first;
        // Migration only writes the certificate when its native anchor exists.
        migration_control.record = faults[i].first == EncryptionFault::WRITE
            ? DBKeys::PQGROUP_MONITORING : faults[i].second;
        BOOST_CHECK_THROW(legacy->Unlock(OLD_PASSPHRASE), std::runtime_error);
        BOOST_CHECK(legacy->IsLocked());
        BOOST_CHECK(!legacy->PQGroupUnlockFailed());
        BOOST_CHECK(legacy->PQGroupAuthenticationPending());
        BOOST_CHECK(!WITH_LOCK(legacy->cs_wallet, return legacy->HasMercaturaPQPlaintextSeed()));
        BOOST_CHECK(!legacy->GetDatabase().MakeBatch()->Exists(DBKeys::PQGROUP_MONITORING));
        BOOST_REQUIRE(legacy->Unlock(OLD_PASSPHRASE));
        BOOST_REQUIRE(legacy->Lock());
        legacy.reset();

        CWallet restarted(m_node.chain.get(), "migrated-monitor", OpenEncryptionDatabase(path));
        BOOST_REQUIRE(restarted.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
        BOOST_CHECK(restarted.IsLocked());
        BOOST_CHECK(!restarted.PQGroupAuthenticationPending());
        BOOST_CHECK(restarted.IsMine(*destination));
        BOOST_CHECK(!restarted.GetNewPQGroupDestination("locked"));
        LOCK(restarted.cs_wallet);
        BOOST_CHECK(!restarted.HasMercaturaPQPlaintextSeed());
        BOOST_CHECK_EQUAL(restarted.GetMercaturaPQKeyLocatorCount(), 1U);
        BOOST_CHECK_EQUAL(restarted.GetMercaturaPQState().next_internal_index, 1U);
        BOOST_CHECK(!restarted.GetDatabase().MakeBatch()->Exists(DBKeys::MERCATURA_PQ_SEED));
    }
}

// Capture every logical record, including unknown records, without exposing keys
// or seed material in test output.
static std::map<std::vector<std::byte>, std::vector<std::byte>> LogicalRecords(CWallet& wallet)
{
    auto batch = wallet.GetDatabase().MakeBatch();
    auto cursor = batch->GetNewCursor();
    DataStream key, value;
    std::map<std::vector<std::byte>, std::vector<std::byte>> records;
    while (cursor->Next(key, value) == DatabaseCursor::Status::MORE)
        records.emplace(std::vector<std::byte>{key.begin(), key.end()}, std::vector<std::byte>{value.begin(), value.end()});
    return records;
}

BOOST_FIXTURE_TEST_CASE(native_issuance_failure_is_atomic, AddressBookSetup)
{
    const std::vector<std::pair<EncryptionFault, std::string>> faults{
        {EncryptionFault::MAKE_BATCH_THROW, {}},
        {EncryptionFault::BEGIN, {}},
        {EncryptionFault::BEGIN_THROW, {}},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_STATE},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_STATE},
        {EncryptionFault::COMMIT, {}},
        // Inject before the real COMMIT; this does not model an ambiguous
        // exception after a successful durable commit.
        {EncryptionFault::COMMIT_THROW, {}},
        {EncryptionFault::ABORT_THROW, DBKeys::MERCATURA_PQ_STATE},
    };
    for (const bool encrypted : {false, true}) {
        for (const bool existing : {false, true}) {
            for (const bool internal : {false, true}) {
                for (size_t i = 0; i < faults.size(); ++i) {
                    const auto path = m_path_root / fs::u8path(strprintf("native-atomic-%d-%d-%d-%d", encrypted, existing, internal, i));
                    auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
                    auto& control = database->control;
                    auto owner = std::make_unique<CWallet>(m_node.chain.get(), "native-atomic", std::move(database));
                    CTxDestination issued, next, grouped;
                    std::vector<CScript> original_scripts;
                    {
                        LOCK(owner->cs_wallet);
                        owner->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
                        BOOST_REQUIRE(owner->InitializeMercaturaPQWallet());
                        if (existing) {
                            BOOST_REQUIRE(owner->GetNewMercaturaPQDestination(false));
                            BOOST_REQUIRE(owner->GetNewMercaturaPQDestination(true));
                        }
                        if (encrypted) {
                            BOOST_REQUIRE(owner->EncryptWallet(OLD_PASSPHRASE));
                            BOOST_REQUIRE(owner->Unlock(OLD_PASSPHRASE));
                        }
                        const auto state = owner->GetMercaturaPQState();
                        original_scripts = owner->GetMercaturaPQScriptPubKeys();
                        const auto before = LogicalRecords(*owner);
                        MercaturaPQKeyCommitment commitment;
                        BOOST_REQUIRE(owner->WithMercaturaPQMasterSeed([&](const CKeyingMaterial& seed) {
                            auto child = DeriveMercaturaPQChildSeed(std::span<const unsigned char, 32>{seed.data(), 32},
                                Params().GetConsensus().hashGenesisBlock, state.account, internal ? 1 : 0,
                                internal ? state.next_internal_index : state.next_external_index);
                            if (!child) return false;
                            mercaweave::KeyPair key(*child);
                            memory_cleanse(child->data(), child->size());
                            return ComputeMercaturaPQKeyCommitmentV1(commitment, key.pk);
                        }));
                        const CTxDestination expected{WitnessV2MercaturaPQ{uint256{std::span<const unsigned char>{commitment}}}};
                        control.fault = faults[i].first;
                        control.record = faults[i].second;
                        const bool throws = control.fault == EncryptionFault::MAKE_BATCH_THROW ||
                            control.fault == EncryptionFault::BEGIN_THROW || control.fault == EncryptionFault::WRITE_THROW ||
                            control.fault == EncryptionFault::COMMIT_THROW || control.fault == EncryptionFault::ABORT_THROW;
                        if (throws) BOOST_CHECK_THROW(owner->GetNewMercaturaPQDestination(internal), std::runtime_error);
                        else BOOST_CHECK(!owner->GetNewMercaturaPQDestination(internal));
                        BOOST_CHECK_EQUAL(control.hits, 1U);
                        BOOST_CHECK(LogicalRecords(*owner) == before);
                        BOOST_CHECK(owner->GetMercaturaPQScriptPubKeys() == original_scripts);
                        BOOST_CHECK(!owner->IsMine(expected));
                        BOOST_CHECK(!owner->GetMercaturaPQKeyLocator(commitment));
                        BOOST_CHECK(owner->ValidateMercaturaPQKeyLocators());
                        BOOST_CHECK_EQUAL(owner->GetMercaturaPQState().next_external_index, state.next_external_index);
                        BOOST_CHECK_EQUAL(owner->GetMercaturaPQState().next_internal_index, state.next_internal_index);
                        BOOST_CHECK_EQUAL(owner->HasEncryptionKeys(), encrypted);
                        BOOST_CHECK(!owner->IsLocked());
                        // Retry in the same process proves the transaction and write
                        // semaphore were released, and the failed index is reusable.
                        const auto retry = owner->GetNewMercaturaPQDestination(internal);
                        BOOST_REQUIRE(retry);
                        BOOST_CHECK(*retry == expected);
                        issued = *retry;
                        const auto following = owner->GetNewMercaturaPQDestination(internal);
                        BOOST_REQUIRE(following);
                        BOOST_CHECK(*following != issued);
                        next = *following;
                        BOOST_CHECK_EQUAL(owner->GetMercaturaPQState().next_external_index, state.next_external_index + (internal ? 0U : 2U));
                        BOOST_CHECK_EQUAL(owner->GetMercaturaPQState().next_internal_index, state.next_internal_index + (internal ? 2U : 0U));
                        // A subsequent certificate must reference a durable anchor.
                        const auto group = owner->GetNewPQGroupDestination("after-native-failure");
                        BOOST_REQUIRE(group);
                        grouped = *group;
                    }
                    owner.reset();
                    CWallet reloaded(m_node.chain.get(), "native-atomic-reloaded", OpenEncryptionDatabase(path));
                    bilingual_str error;
                    std::vector<bilingual_str> warnings;
                    BOOST_REQUIRE(reloaded.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
                    LOCK(reloaded.cs_wallet);
                    BOOST_CHECK_EQUAL(reloaded.IsLocked(), encrypted);
                    BOOST_CHECK(reloaded.IsMine(issued));
                    BOOST_CHECK(reloaded.IsMine(next));
                    BOOST_CHECK(reloaded.IsMine(grouped));
                    for (const auto& script : original_scripts) BOOST_CHECK(reloaded.IsMine(script));
                    BOOST_CHECK(reloaded.ValidateMercaturaPQKeyLocators());
                    if (encrypted) BOOST_REQUIRE(reloaded.Unlock(OLD_PASSPHRASE));
                    const auto after_restart = reloaded.GetNewMercaturaPQDestination(internal);
                    BOOST_REQUIRE(after_restart);
                    BOOST_CHECK(*after_restart != issued && *after_restart != next);
                }
            }
        }
    }
}

BOOST_FIXTURE_TEST_CASE(group_plaintext_sqlite_migration_boundaries, AddressBookSetup)
{
    const std::vector<std::pair<EncryptionFault, std::string>> faults{
        {EncryptionFault::NONE, {}},
        {EncryptionFault::BEGIN, {}},
        {EncryptionFault::WRITE, DBKeys::PQGROUP_MONITORING},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_STATE},
        {EncryptionFault::WRITE, DBKeys::VERSION},
        {EncryptionFault::WRITE, DBKeys::TX},
        {EncryptionFault::WRITE, DBKeys::ORDERPOSNEXT},
        {EncryptionFault::WRITE, DBKeys::FLAGS},
        {EncryptionFault::COMMIT, {}},
        {EncryptionFault::WRITE_THROW, DBKeys::PQGROUP_MONITORING},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_STATE},
        {EncryptionFault::COMMIT_THROW, {}},
    };
    for (size_t i = 0; i < faults.size(); ++i) {
        const auto path = m_path_root / fs::u8path(strprintf("plaintext-monitoring-%d", i));
        CTxDestination destination;
        {
            CWallet owner(m_node.chain.get(), "legacy-plaintext", OpenEncryptionDatabase(path));
            LOCK(owner.cs_wallet);
            owner.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
            BOOST_REQUIRE(owner.InitializeMercaturaPQWallet());
            const auto issued = owner.GetNewPQGroupDestination("legacy");
            BOOST_REQUIRE(issued);
            destination = *issued;
            auto batch = owner.GetDatabase().MakeBatch();
            BOOST_REQUIRE(batch->Erase(DBKeys::PQGROUP_MONITORING));
            BOOST_REQUIRE(batch->ErasePrefix((DataStream{} << DBKeys::MERCATURA_PQ_KEY_LOCATOR)));
            auto state = owner.GetMercaturaPQState();
            state.next_internal_index = 0;
            BOOST_REQUIRE(batch->Write(DBKeys::MERCATURA_PQ_STATE, state));
            BOOST_REQUIRE(batch->Write(DBKeys::VERSION, int{10000}));
            CMutableTransaction transaction;
            transaction.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
            transaction.vout.emplace_back(100, GetScriptForDestination(destination));
            CWalletTx wtx{MakeTransactionRef(transaction), TxStateInactive{}};
            wtx.nOrderPos = -1;
            BOOST_REQUIRE(WalletBatch(owner.GetDatabase()).WriteTx(wtx));
        }
        auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
        auto& control = database->control;
        auto legacy = std::make_unique<CWallet>(m_node.chain.get(), "plaintext", std::move(database));
        const auto before = LogicalRecords(*legacy);
        control.fault = faults[i].first;
        control.record = faults[i].second;
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        const auto result = legacy->PopulateWalletFromDB(error, warnings);
        if (faults[i].first != EncryptionFault::NONE) {
            BOOST_CHECK(result != DBErrors::LOAD_OK);
            BOOST_CHECK_EQUAL(control.hits, 1U);
            BOOST_CHECK(LogicalRecords(*legacy) == before);
            BOOST_CHECK(legacy->GetPQGroupScripts().empty());
            BOOST_CHECK_EQUAL(WITH_LOCK(legacy->cs_wallet, return legacy->GetMercaturaPQKeyLocatorCount()), 0U);
        } else {
            BOOST_REQUIRE(result == DBErrors::LOAD_OK);
            BOOST_CHECK(legacy->IsMine(destination));
        }
        legacy.reset();
        CWallet restarted(m_node.chain.get(), "restart", OpenEncryptionDatabase(path));
        BOOST_REQUIRE(restarted.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
        BOOST_CHECK(restarted.IsMine(destination));
        LOCK(restarted.cs_wallet);
        BOOST_CHECK_EQUAL(restarted.GetMercaturaPQKeyLocatorCount(), 1U);
        BOOST_CHECK_EQUAL(restarted.GetMercaturaPQState().next_internal_index, 1U);
        // No subsequent migration transaction or certificate regeneration.
        const auto after = restarted.GetNewMercaturaPQDestination(true);
        BOOST_REQUIRE(after);
        BOOST_CHECK_EQUAL(restarted.GetMercaturaPQState().next_internal_index, 2U);
    }
}

BOOST_FIXTURE_TEST_CASE(group_sqlite_authenticated_prefix_recovery, AddressBookSetup)
{
    for (int scenario = 0; scenario < 12; ++scenario) {
        const auto path = m_path_root / fs::u8path(strprintf("prefix-recovery-%d", scenario));
        CTxDestination destination;
        {
            CWallet owner(m_node.chain.get(), "prefix-owner", OpenEncryptionDatabase(path));
            LOCK(owner.cs_wallet);
            owner.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
            BOOST_REQUIRE(owner.InitializeMercaturaPQWallet());
            BOOST_REQUIRE(owner.GetNewPQGroupDestination("first"));
            WalletBatch batch(owner.GetDatabase());
            PQGroupMonitoring certificate;
            BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Read(DBKeys::PQGROUP_MONITORING, certificate));
            auto issued = owner.GetNewPQGroupDestination("appended");
            BOOST_REQUIRE(issued);
            destination = *issued;
            if (scenario == 0) {
                for (int address = 0; address < 64; ++address) {
                    const auto rollover = owner.GetNewPQGroupDestination("rollover");
                    BOOST_REQUIRE(rollover);
                    destination = *rollover;
                }
            }
            if (scenario == 1) certificate.signature[0] ^= 1;
            if (scenario == 2) certificate.public_key[0] ^= 1;
            BOOST_REQUIRE(batch.WritePQGroupMonitoring(certificate));
            PQGroupRecords records;
            BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Read(DBKeys::PQGROUP_RECORDS, records));
            if (scenario == 3) records.mac[0] ^= 1;
            if (scenario == 4) records.genesis[0] ^= 1;
            if (scenario == 3 || scenario == 4) BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Write(DBKeys::PQGROUP_RECORDS, records));
            if (scenario == 6 || scenario == 9) {
                records.issued[scenario == 6 ? 0 : 1].nonce[0] ^= 1;
                BOOST_REQUIRE(owner.WithMercaturaPQMasterSeed([&](const CKeyingMaterial& seed) {
                    records.mac = records.Authenticate(seed);
                    return true;
                }));
                BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Write(DBKeys::PQGROUP_RECORDS, records));
            }
            if (scenario == 7) BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Erase(DBKeys::PQGROUP_REQUIRED));
            if (scenario == 8) {
                auto cursor_batch = owner.GetDatabase().MakeBatch();
                DataStream prefix;
                prefix << DBKeys::MERCATURA_PQ_KEY_LOCATOR;
                auto cursor = cursor_batch->GetNewPrefixCursor(prefix);
                DataStream key, value;
                BOOST_REQUIRE(cursor->Next(key, value) == DatabaseCursor::Status::MORE);
                cursor.reset();
                MercaturaPQKeyLocator locator;
                value >> locator;
                ++locator.index;
                auto state = owner.GetMercaturaPQState();
                ++state.next_internal_index;
                BOOST_REQUIRE(cursor_batch->Write(DBKeys::MERCATURA_PQ_STATE, state));
                DataStream encoded_locator;
                encoded_locator << locator;
                BOOST_REQUIRE(cursor_batch->Write(std::span<const std::byte>{key}, std::span<const std::byte>{encoded_locator}));
            }
            if (scenario == 10) BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Erase(DBKeys::PQGROUP_RECORDS));
            if (scenario == 11) {
                BOOST_REQUIRE(owner.EncryptWallet(OLD_PASSPHRASE));
                BOOST_REQUIRE(batch.WritePQGroupMonitoring(certificate));
            }
            if (scenario == 5) BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Write(std::make_pair(DBKeys::TX, Txid{}), uint8_t{0}));
        }
        auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "recovered", OpenEncryptionDatabase(path));
        const auto before = LogicalRecords(*wallet);
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        const auto result = wallet->PopulateWalletFromDB(error, warnings);
        if (scenario != 0) {
            BOOST_CHECK(result != DBErrors::LOAD_OK);
            BOOST_CHECK(LogicalRecords(*wallet) == before);
        } else {
            BOOST_REQUIRE(result == DBErrors::LOAD_OK);
            BOOST_CHECK(wallet->IsMine(destination));
            BOOST_CHECK(LogicalRecords(*wallet) != before);
            wallet.reset();
            CWallet restarted(m_node.chain.get(), "recovered-again", OpenEncryptionDatabase(path));
            const auto migrated = LogicalRecords(restarted);
            BOOST_REQUIRE(restarted.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
            BOOST_CHECK(LogicalRecords(restarted) == migrated);
            BOOST_CHECK(restarted.IsMine(destination));
        }
    }
}

BOOST_FIXTURE_TEST_CASE(group_rollback_recovery_resets_cursor_atomically, AddressBookSetup)
{
    const std::vector<EncryptionFault> faults{
        EncryptionFault::WRITE, EncryptionFault::WRITE_THROW, EncryptionFault::COMMIT,
    };
    for (size_t i = 0; i < faults.size() * 2; ++i) {
        const auto path = m_path_root / fs::u8path(strprintf("rollback-cursor-%d", i));
        CTxDestination destination;
        {
            CWallet owner(m_node.chain.get(), "cursor-owner", OpenEncryptionDatabase(path));
            LOCK(owner.cs_wallet);
            owner.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
            BOOST_REQUIRE(owner.InitializeMercaturaPQWallet());
            BOOST_REQUIRE(owner.GetNewPQGroupDestination("certified"));
            PQGroupMonitoring certificate;
            BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Read(DBKeys::PQGROUP_MONITORING, certificate));
            const auto appended = owner.GetNewPQGroupDestination("rollback-appended");
            BOOST_REQUIRE(appended);
            destination = *appended;
            WalletBatch batch(owner.GetDatabase());
            if (i < faults.size()) {
                BOOST_REQUIRE(batch.WritePQGroupMonitoring(certificate));
            } else {
                BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Erase(DBKeys::PQGROUP_MONITORING));
            }
            CBlockLocator locator;
            locator.vHave.push_back(Params().GetConsensus().hashGenesisBlock);
            BOOST_REQUIRE(batch.WritePQGroupCatchup(locator));
        }
        auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
        auto& control = database->control;
        auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "cursor-recovery", std::move(database));
        const auto before = LogicalRecords(*wallet);
        control.fault = faults[i % faults.size()];
        control.record = faults[i % faults.size()] == EncryptionFault::COMMIT ? "" : "mercaturapqgroupcatchup";
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        BOOST_CHECK(wallet->PopulateWalletFromDB(error, warnings) != DBErrors::LOAD_OK);
        BOOST_CHECK_EQUAL(control.hits, 1U);
        BOOST_CHECK(LogicalRecords(*wallet) == before);
        BOOST_CHECK(wallet->GetPQGroupScripts().empty());
        wallet.reset();
        CWallet recovered(m_node.chain.get(), "cursor-retry", OpenEncryptionDatabase(path));
        BOOST_REQUIRE(recovered.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
        BOOST_CHECK(recovered.IsMine(destination));
        CBlockLocator locator;
        BOOST_REQUIRE(WalletBatch(recovered.GetDatabase()).ReadPQGroupCatchup(locator));
        BOOST_CHECK(locator.IsNull());
    }
}

BOOST_FIXTURE_TEST_CASE(group_monitoring_rejects_unpublished_native_locator, AddressBookSetup)
{
    const auto path = m_path_root / "unpublished-native-locator";
    CWallet owner(m_node.chain.get(), "unpublished-native", OpenEncryptionDatabase(path));
    LOCK(owner.cs_wallet);
    owner.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
    BOOST_REQUIRE(owner.InitializeMercaturaPQWallet());
    MercaturaPQKeyCommitment commitment;
    BOOST_REQUIRE(owner.WithMercaturaPQMasterSeed([&](const CKeyingMaterial& seed) {
        auto child = DeriveMercaturaPQChildSeed(std::span<const unsigned char, 32>{seed.data(), 32},
            Params().GetConsensus().hashGenesisBlock, 0, 0, 0);
        if (!child) return false;
        mercaweave::KeyPair key(*child);
        memory_cleanse(child->data(), child->size());
        return ComputeMercaturaPQKeyCommitmentV1(commitment, key.pk);
    }));
    // Model an unpublished locator left in memory after a native issuance error.
    // Its key derives correctly, but the authoritative counter never advanced.
    BOOST_REQUIRE(owner.LoadMercaturaPQKeyLocator(commitment, MercaturaPQKeyLocator{0, 0, 0}));
    BOOST_CHECK(!owner.ValidateMercaturaPQKeyLocators());
    const auto before = LogicalRecords(owner);
    BOOST_CHECK(!owner.GetNewPQGroupDestination("invalid-anchor"));
    BOOST_CHECK(LogicalRecords(owner) == before);
    BOOST_CHECK(owner.GetPQGroupScripts().empty());
}

BOOST_FIXTURE_TEST_CASE(group_recovery_commit_failure_disconnects_without_wallet_lock, AddressBookSetup)
{
    const auto path = m_path_root / "recovery-commit-failure";
    {
        CWallet owner(m_node.chain.get(), "recovery-owner", OpenEncryptionDatabase(path));
        LOCK(owner.cs_wallet);
        owner.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
        BOOST_REQUIRE(owner.InitializeMercaturaPQWallet());
        const auto destination = owner.GetNewPQGroupDestination("legacy");
        BOOST_REQUIRE(destination);
        CMutableTransaction transaction;
        transaction.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        transaction.vout.emplace_back(100, GetScriptForDestination(*destination));
        CWalletTx wtx{MakeTransactionRef(transaction), TxStateInactive{}};
        BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Write(std::make_pair(DBKeys::TX, Txid{}), wtx));
        BOOST_REQUIRE(owner.GetDatabase().MakeBatch()->Erase(DBKeys::PQGROUP_MONITORING));
    }
    auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
    auto& control = database->control;
    WalletContext context;
    context.chain = m_node.chain.get();
    context.args = m_node.args;
    control.fault = EncryptionFault::COMMIT;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto wallet = CWallet::LoadExisting(context, "recovery-failure", std::move(database), error, warnings);
    BOOST_CHECK(!wallet);
    BOOST_CHECK(!error.empty());
    CWallet inspected(m_node.chain.get(), "recovery-inspection", OpenEncryptionDatabase(path));
    BOOST_CHECK(!inspected.GetDatabase().MakeBatch()->Exists(DBKeys::PQGROUP_MONITORING));
}


BOOST_AUTO_TEST_CASE(wallet_flag_reporting_complete)
{
    for (unsigned int i = 0; i < 64; ++i) {
        const uint64_t flag = uint64_t{1} << i;

        if (flag & KNOWN_WALLET_FLAGS) {
            BOOST_CHECK_EQUAL(
                WALLET_FLAG_TO_STRING.count(WalletFlags{flag}),
                1U);
        }
    }

    BOOST_CHECK_EQUAL(
        WALLET_FLAG_TO_STRING.at(WALLET_FLAG_PQ_RECOVERY_PENDING),
        "pq_recovery_pending");

    // Recovery state must never be user-mutable.
    BOOST_CHECK_EQUAL(
        MUTABLE_WALLET_FLAGS & WALLET_FLAG_PQ_RECOVERY_PENDING,
        0U);

    BOOST_CHECK_EQUAL(
        STRING_TO_WALLET_FLAG.count("pq_recovery_pending"),
        0U);
}

BOOST_FIXTURE_TEST_CASE(portable_seed_restore_roundtrip, AddressBookSetup)
{
    CWallet source(
        m_node.chain.get(),
        "portable-source",
        OpenEncryptionDatabase(m_path_root / "portable-source"));

    WITH_LOCK(source.cs_wallet,
        source.SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS |
            WALLET_FLAG_BLANK_WALLET |
            WALLET_FLAG_LAST_HARDENED_XPUB_CACHED));

    BOOST_REQUIRE(WITH_LOCK(
        source.cs_wallet,
        return source.InitializeMercaturaPQWallet()));

    std::vector<CTxDestination> destinations;

    for (const bool internal : {false, false, false, true, true}) {
        const auto dest = source.GetNewMercaturaPQDestination(internal);
        BOOST_REQUIRE(dest);
        destinations.push_back(*dest);
    }

    const auto record = source.ExportMercaturaPQSeed();
    BOOST_REQUIRE(record);

    const auto next_receive =
        source.GetNewMercaturaPQDestination(false);
    const auto next_change =
        source.GetNewMercaturaPQDestination(true);

    BOOST_REQUIRE(next_receive);
    BOOST_REQUIRE(next_change);

    for (const bool encrypted : {false, true}) {
        const auto path = m_path_root /
            fs::u8path(strprintf("portable-restored-%d", encrypted));

        {
            CWallet restored(
                m_node.chain.get(),
                "portable-restored",
                OpenEncryptionDatabase(path));

            LOCK(restored.cs_wallet);

            restored.SetWalletFlag(
                WALLET_FLAG_DESCRIPTORS |
                WALLET_FLAG_BLANK_WALLET |
                WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

            if (encrypted) {
                BOOST_REQUIRE(restored.EncryptWallet(OLD_PASSPHRASE));
                BOOST_CHECK(!restored.RestoreMercaturaPQSeed(*record));
                BOOST_REQUIRE(restored.Unlock(OLD_PASSPHRASE));
            }

            BOOST_REQUIRE(restored.RestoreMercaturaPQSeed(*record));

            BOOST_CHECK(restored.PQRecoveryPending());
            BOOST_CHECK(!restored.IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET));
            BOOST_CHECK(restored.ValidateMercaturaPQKeyLocators());
            BOOST_CHECK_EQUAL(restored.GetMercaturaPQKeyLocatorCount(), 5U);

            const auto state = restored.GetMercaturaPQState();

            BOOST_CHECK_EQUAL(state.next_external_index, 3U);
            BOOST_CHECK_EQUAL(state.next_internal_index, 2U);

            for (const auto& dest : destinations) {
                BOOST_CHECK(restored.IsMine(dest));
            }

            const auto exported = restored.ExportMercaturaPQSeed();
            BOOST_REQUIRE(exported);
            BOOST_CHECK(*exported == *record);

            const auto before = LogicalRecords(restored);

            BOOST_CHECK(!restored.RestoreMercaturaPQSeed(*record));
            BOOST_CHECK(LogicalRecords(restored) == before);

            auto batch = restored.GetDatabase().MakeBatch();

            BOOST_CHECK_EQUAL(
                batch->Exists(DBKeys::MERCATURA_PQ_SEED),
                !encrypted);

            BOOST_CHECK_EQUAL(
                batch->Exists(DBKeys::MERCATURA_PQ_CRYPTED_SEED),
                encrypted);

            if (encrypted) {
                restored.Lock();
                BOOST_CHECK(!restored.ExportMercaturaPQSeed());
                BOOST_REQUIRE(restored.Unlock(OLD_PASSPHRASE));

                const auto unlocked = restored.ExportMercaturaPQSeed();
                BOOST_REQUIRE(unlocked);
                BOOST_CHECK(*unlocked == *record);
            }
        }

        {
            CWallet reloaded(
                m_node.chain.get(),
                "portable-reloaded",
                OpenEncryptionDatabase(path));

            bilingual_str error;
            std::vector<bilingual_str> warnings;

            BOOST_REQUIRE(
                reloaded.PopulateWalletFromDB(error, warnings) ==
                DBErrors::LOAD_OK);

            LOCK(reloaded.cs_wallet);

            BOOST_CHECK(reloaded.PQRecoveryPending());
            BOOST_CHECK_EQUAL(reloaded.IsLocked(), encrypted);
            BOOST_CHECK(reloaded.ValidateMercaturaPQKeyLocators());
            BOOST_CHECK_EQUAL(reloaded.GetMercaturaPQKeyLocatorCount(), 5U);

            for (const auto& dest : destinations) {
                BOOST_CHECK(reloaded.IsMine(dest));
            }

            if (encrypted) {
                BOOST_CHECK(!reloaded.ExportMercaturaPQSeed());
                BOOST_REQUIRE(reloaded.Unlock(OLD_PASSPHRASE));
            }

            const auto exported = reloaded.ExportMercaturaPQSeed();
            BOOST_REQUIRE(exported);
            BOOST_CHECK(*exported == *record);

            const auto receive =
                reloaded.GetNewMercaturaPQDestination(false);
            const auto change =
                reloaded.GetNewMercaturaPQDestination(true);

            BOOST_REQUIRE(receive);
            BOOST_REQUIRE(change);

            BOOST_CHECK(*receive == *next_receive);
            BOOST_CHECK(*change == *next_change);
        }
    }
}

BOOST_FIXTURE_TEST_CASE(portable_seed_restore_rejections, AddressBookSetup)
{
    CWallet target(
        m_node.chain.get(),
        "portable-rejections",
        OpenEncryptionDatabase(m_path_root / "portable-rejections"));

    LOCK(target.cs_wallet);

    target.SetWalletFlag(
        WALLET_FLAG_DESCRIPTORS |
        WALLET_FLAG_BLANK_WALLET |
        WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

    pqportable::SeedMetadata metadata;

    const auto& genesis = Params().GetConsensus().hashGenesisBlock;

    std::copy(genesis.begin(), genesis.end(), metadata.genesis.begin());

    // Synthetic test seed only. Never use real wallet secrets here.
    std::array<unsigned char, pqportable::SEED_SIZE> seed{};
    seed.fill(0x42);

    const auto valid = pqportable::EncodeSeed(metadata, seed);
    const auto before = LogicalRecords(target);

    auto corrupted = valid;
    corrupted.back() ^= 1;

    BOOST_CHECK(!target.RestoreMercaturaPQSeed(corrupted));
    BOOST_CHECK(LogicalRecords(target) == before);

    BOOST_CHECK(!target.RestoreMercaturaPQSeed(
        std::span<const unsigned char>{valid}.first(valid.size() - 1)));

    BOOST_CHECK(LogicalRecords(target) == before);

    auto wrong_network = metadata;
    wrong_network.genesis[0] ^= 1;

    BOOST_CHECK(!target.RestoreMercaturaPQSeed(
        pqportable::EncodeSeed(wrong_network, seed)));

    BOOST_CHECK(LogicalRecords(target) == before);

    auto excessive = metadata;
    excessive.next_external = 100000;
    excessive.next_internal = 1;

    BOOST_CHECK(!target.RestoreMercaturaPQSeed(
        pqportable::EncodeSeed(excessive, seed)));

    BOOST_CHECK(LogicalRecords(target) == before);
    BOOST_CHECK(!target.PQRecoveryPending());
    BOOST_CHECK(!target.ExportMercaturaPQSeed());
    BOOST_CHECK_EQUAL(target.GetMercaturaPQKeyLocatorCount(), 0U);

    BOOST_REQUIRE(target.InitializeMercaturaPQWallet());

    const auto initialized = LogicalRecords(target);

    BOOST_CHECK(!target.RestoreMercaturaPQSeed(valid));
    BOOST_CHECK(LogicalRecords(target) == initialized);
}

BOOST_FIXTURE_TEST_CASE(portable_seed_restore_atomic_failures, AddressBookSetup)
{
    pqportable::SeedMetadata metadata;

    const auto& genesis = Params().GetConsensus().hashGenesisBlock;

    std::copy(genesis.begin(), genesis.end(), metadata.genesis.begin());

    metadata.next_external = 2;
    metadata.next_internal = 2;

    std::array<unsigned char, pqportable::SEED_SIZE> seed{};
    seed.fill(0x73);

    const auto record = pqportable::EncodeSeed(metadata, seed);

    for (const bool encrypted : {false, true}) {
        const std::string seed_type = encrypted
            ? DBKeys::MERCATURA_PQ_CRYPTED_SEED
            : DBKeys::MERCATURA_PQ_SEED;

        const std::vector<std::pair<EncryptionFault, std::string>> faults{
            {EncryptionFault::MAKE_BATCH_THROW, {}},
            {EncryptionFault::BEGIN, {}},
            {EncryptionFault::BEGIN_THROW, {}},
            {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_STATE},
            {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_STATE},
            {EncryptionFault::WRITE, seed_type},
            {EncryptionFault::WRITE_THROW, seed_type},
            {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
            {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
            {EncryptionFault::WRITE, DBKeys::FLAGS},
            {EncryptionFault::WRITE_THROW, DBKeys::FLAGS},
            {EncryptionFault::COMMIT, {}},
            {EncryptionFault::COMMIT_THROW, {}},
            {EncryptionFault::ABORT_THROW, DBKeys::MERCATURA_PQ_STATE},
        };

        for (size_t i = 0; i < faults.size(); ++i) {
            const auto path = m_path_root /
                fs::u8path(strprintf(
                    "portable-restore-fault-%d-%d", encrypted, i));

            auto database = std::make_unique<EncryptionFaultDatabase>(
                OpenEncryptionDatabase(path));

            auto& control = database->control;

            auto target = std::make_unique<CWallet>(
                m_node.chain.get(),
                "portable-restore-fault",
                std::move(database));

            {
                LOCK(target->cs_wallet);

                target->SetWalletFlag(
                    WALLET_FLAG_DESCRIPTORS |
                    WALLET_FLAG_BLANK_WALLET |
                    WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

                if (encrypted) {
                    BOOST_REQUIRE(target->EncryptWallet(OLD_PASSPHRASE));
                    BOOST_REQUIRE(target->Unlock(OLD_PASSPHRASE));
                }

                const auto before = LogicalRecords(*target);

                control.fault = faults[i].first;
                control.record = faults[i].second;

                const bool throws =
                    control.fault == EncryptionFault::MAKE_BATCH_THROW ||
                    control.fault == EncryptionFault::BEGIN_THROW ||
                    control.fault == EncryptionFault::WRITE_THROW ||
                    control.fault == EncryptionFault::COMMIT_THROW ||
                    control.fault == EncryptionFault::ABORT_THROW;

                if (throws) {
                    BOOST_CHECK_THROW(
                        (void)target->RestoreMercaturaPQSeed(record),
                        std::runtime_error);
                } else {
                    BOOST_CHECK(!target->RestoreMercaturaPQSeed(record));
                }

                BOOST_CHECK_EQUAL(control.hits, 1U);
                BOOST_CHECK(LogicalRecords(*target) == before);
                BOOST_CHECK(!target->PQRecoveryPending());
                BOOST_CHECK(target->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET));
                BOOST_CHECK(!target->ExportMercaturaPQSeed());
                BOOST_CHECK_EQUAL(target->GetMercaturaPQKeyLocatorCount(), 0U);
                BOOST_CHECK_EQUAL(target->HasEncryptionKeys(), encrypted);
                BOOST_CHECK(!target->IsLocked());

                // Retry proves that the failed transaction was released.
                BOOST_REQUIRE(target->RestoreMercaturaPQSeed(record));

                BOOST_CHECK(target->PQRecoveryPending());
                BOOST_CHECK_EQUAL(target->GetMercaturaPQKeyLocatorCount(), 4U);

                const auto exported = target->ExportMercaturaPQSeed();
                BOOST_REQUIRE(exported);
                BOOST_CHECK(*exported == record);
            }

            target.reset();

            CWallet reloaded(
                m_node.chain.get(),
                "portable-fault-reloaded",
                OpenEncryptionDatabase(path));

            bilingual_str error;
            std::vector<bilingual_str> warnings;

            BOOST_REQUIRE(
                reloaded.PopulateWalletFromDB(error, warnings) ==
                DBErrors::LOAD_OK);

            LOCK(reloaded.cs_wallet);

            BOOST_CHECK(reloaded.PQRecoveryPending());
            BOOST_CHECK(reloaded.ValidateMercaturaPQKeyLocators());
            BOOST_CHECK_EQUAL(reloaded.GetMercaturaPQKeyLocatorCount(), 4U);

            if (encrypted) {
                BOOST_REQUIRE(reloaded.Unlock(OLD_PASSPHRASE));
            }

            const auto exported = reloaded.ExportMercaturaPQSeed();
            BOOST_REQUIRE(exported);
            BOOST_CHECK(*exported == record);
        }
    }
}


BOOST_FIXTURE_TEST_CASE(portable_seed_range_extension, AddressBookSetup)
{
    CWallet source(
        m_node.chain.get(),
        "portable-extension-source",
        OpenEncryptionDatabase(m_path_root / "portable-extension-source"));

    WITH_LOCK(source.cs_wallet,
        source.SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS |
            WALLET_FLAG_BLANK_WALLET |
            WALLET_FLAG_LAST_HARDENED_XPUB_CACHED));

    BOOST_REQUIRE(WITH_LOCK(
        source.cs_wallet,
        return source.InitializeMercaturaPQWallet()));

    std::vector<CTxDestination> destinations;

    for (const bool internal : {false, false, true}) {
        const auto dest = source.GetNewMercaturaPQDestination(internal);
        BOOST_REQUIRE(dest);
        destinations.push_back(*dest);
    }

    const auto old_record = source.ExportMercaturaPQSeed();
    BOOST_REQUIRE(old_record);

    for (const bool internal : {false, false, true, true}) {
        const auto dest = source.GetNewMercaturaPQDestination(internal);
        BOOST_REQUIRE(dest);
        destinations.push_back(*dest);
    }

    const auto expanded_record = source.ExportMercaturaPQSeed();
    BOOST_REQUIRE(expanded_record);

    for (const bool encrypted : {false, true}) {
        const auto path = m_path_root /
            fs::u8path(strprintf("portable-extension-%d", encrypted));

        {
            CWallet target(
                m_node.chain.get(),
                "portable-extension",
                OpenEncryptionDatabase(path));

            LOCK(target.cs_wallet);

            target.SetWalletFlag(
                WALLET_FLAG_DESCRIPTORS |
                WALLET_FLAG_BLANK_WALLET |
                WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

            if (encrypted) {
                BOOST_REQUIRE(target.EncryptWallet(OLD_PASSPHRASE));
                BOOST_REQUIRE(target.Unlock(OLD_PASSPHRASE));
            }

            BOOST_REQUIRE(target.RestoreMercaturaPQSeed(*old_record));
            BOOST_CHECK_EQUAL(target.GetMercaturaPQKeyLocatorCount(), 3U);

            for (size_t i = 0; i < destinations.size(); ++i) {
                BOOST_CHECK_EQUAL(target.IsMine(destinations[i]), i < 3);
            }

            const auto before = LogicalRecords(target);

            BOOST_CHECK(!target.ExtendMercaturaPQRecoveryRange(1, 1));
            BOOST_CHECK(!target.ExtendMercaturaPQRecoveryRange(2, 0));
            BOOST_CHECK(!target.ExtendMercaturaPQRecoveryRange(100000, 1));

            BOOST_REQUIRE(target.ExtendMercaturaPQRecoveryRange(2, 1));
            BOOST_CHECK(LogicalRecords(target) == before);

            {
                WalletRescanReserver reserver(target);
                BOOST_REQUIRE(reserver.reserve());
                BOOST_CHECK(!target.ExtendMercaturaPQRecoveryRange(4, 3));
            }

            BOOST_CHECK(LogicalRecords(target) == before);

            if (encrypted) {
                target.Lock();
                BOOST_CHECK(!target.ExtendMercaturaPQRecoveryRange(4, 3));
                BOOST_REQUIRE(target.Unlock(OLD_PASSPHRASE));
            }

            BOOST_REQUIRE(target.ExtendMercaturaPQRecoveryRange(4, 3));

            BOOST_CHECK(target.PQRecoveryPending());
            BOOST_CHECK(target.ValidateMercaturaPQKeyLocators());
            BOOST_CHECK_EQUAL(target.GetMercaturaPQKeyLocatorCount(), 7U);

            for (const auto& dest : destinations) {
                BOOST_CHECK(target.IsMine(dest));
            }

            const auto exported = target.ExportMercaturaPQSeed();
            BOOST_REQUIRE(exported);
            BOOST_CHECK(*exported == *expanded_record);
        }

        {
            CWallet reloaded(
                m_node.chain.get(),
                "portable-extension-reloaded",
                OpenEncryptionDatabase(path));

            bilingual_str error;
            std::vector<bilingual_str> warnings;

            BOOST_REQUIRE(
                reloaded.PopulateWalletFromDB(error, warnings) ==
                DBErrors::LOAD_OK);

            LOCK(reloaded.cs_wallet);

            BOOST_CHECK(reloaded.PQRecoveryPending());
            BOOST_CHECK(reloaded.ValidateMercaturaPQKeyLocators());
            BOOST_CHECK_EQUAL(reloaded.GetMercaturaPQKeyLocatorCount(), 7U);

            if (encrypted) {
                BOOST_REQUIRE(reloaded.Unlock(OLD_PASSPHRASE));
            }

            const auto exported = reloaded.ExportMercaturaPQSeed();
            BOOST_REQUIRE(exported);
            BOOST_CHECK(*exported == *expanded_record);

            for (const auto& dest : destinations) {
                BOOST_CHECK(reloaded.IsMine(dest));
            }
        }
    }
}


BOOST_FIXTURE_TEST_CASE(portable_seed_extension_atomic_failures, AddressBookSetup)
{
    pqportable::SeedMetadata metadata;
    const auto& genesis = Params().GetConsensus().hashGenesisBlock;
    std::copy(genesis.begin(), genesis.end(), metadata.genesis.begin());

    metadata.next_external = 1;
    metadata.next_internal = 1;

    std::array<unsigned char, pqportable::SEED_SIZE> seed{};
    seed.fill(0x84);

    const auto original = pqportable::EncodeSeed(metadata, seed);

    metadata.next_external = 3;
    metadata.next_internal = 2;

    const auto expanded = pqportable::EncodeSeed(metadata, seed);

    const std::vector<std::pair<EncryptionFault, std::string>> faults{
        {EncryptionFault::MAKE_BATCH_THROW, {}},
        {EncryptionFault::BEGIN, {}},
        {EncryptionFault::BEGIN_THROW, {}},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_STATE},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_STATE},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_KEY_LOCATOR},
        {EncryptionFault::WRITE, DBKeys::FLAGS},
        {EncryptionFault::WRITE_THROW, DBKeys::FLAGS},
        {EncryptionFault::COMMIT, {}},
        {EncryptionFault::COMMIT_THROW, {}},
        {EncryptionFault::ABORT_THROW, DBKeys::MERCATURA_PQ_STATE},
    };

    for (const bool encrypted : {false, true}) {
        for (size_t i = 0; i < faults.size(); ++i) {
            const auto path = m_path_root /
                fs::u8path(strprintf(
                    "portable-extension-fault-%d-%d", encrypted, i));

            auto database = std::make_unique<EncryptionFaultDatabase>(
                OpenEncryptionDatabase(path));

            auto& control = database->control;

            auto target = std::make_unique<CWallet>(
                m_node.chain.get(),
                "portable-extension-fault",
                std::move(database));

            {
                LOCK(target->cs_wallet);

                target->SetWalletFlag(
                    WALLET_FLAG_DESCRIPTORS |
                    WALLET_FLAG_BLANK_WALLET |
                    WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

                if (encrypted) {
                    BOOST_REQUIRE(target->EncryptWallet(OLD_PASSPHRASE));
                    BOOST_REQUIRE(target->Unlock(OLD_PASSPHRASE));
                }

                BOOST_REQUIRE(target->RestoreMercaturaPQSeed(original));

                const auto before = LogicalRecords(*target);

                control.fault = faults[i].first;
                control.record = faults[i].second;

                const bool throws =
                    control.fault == EncryptionFault::MAKE_BATCH_THROW ||
                    control.fault == EncryptionFault::BEGIN_THROW ||
                    control.fault == EncryptionFault::WRITE_THROW ||
                    control.fault == EncryptionFault::COMMIT_THROW ||
                    control.fault == EncryptionFault::ABORT_THROW;

                if (throws) {
                    BOOST_CHECK_THROW(
                        (void)target->ExtendMercaturaPQRecoveryRange(3, 2),
                        std::runtime_error);
                } else {
                    BOOST_CHECK(
                        !target->ExtendMercaturaPQRecoveryRange(3, 2));
                }

                BOOST_CHECK_EQUAL(control.hits, 1U);
                BOOST_CHECK(LogicalRecords(*target) == before);
                BOOST_CHECK(target->PQRecoveryPending());
                BOOST_CHECK(target->ValidateMercaturaPQKeyLocators());
                BOOST_CHECK_EQUAL(target->GetMercaturaPQKeyLocatorCount(), 2U);
                BOOST_CHECK_EQUAL(target->HasEncryptionKeys(), encrypted);
                BOOST_CHECK(!target->IsLocked());

                const auto unchanged = target->ExportMercaturaPQSeed();
                BOOST_REQUIRE(unchanged);
                BOOST_CHECK(*unchanged == original);

                BOOST_REQUIRE(
                    target->ExtendMercaturaPQRecoveryRange(3, 2));

                BOOST_CHECK(target->PQRecoveryPending());
                BOOST_CHECK_EQUAL(target->GetMercaturaPQKeyLocatorCount(), 5U);

                const auto exported = target->ExportMercaturaPQSeed();
                BOOST_REQUIRE(exported);
                BOOST_CHECK(*exported == expanded);
            }

            target.reset();

            CWallet reloaded(
                m_node.chain.get(),
                "portable-extension-fault-reloaded",
                OpenEncryptionDatabase(path));

            bilingual_str error;
            std::vector<bilingual_str> warnings;

            BOOST_REQUIRE(
                reloaded.PopulateWalletFromDB(error, warnings) ==
                DBErrors::LOAD_OK);

            LOCK(reloaded.cs_wallet);

            BOOST_CHECK(reloaded.PQRecoveryPending());
            BOOST_CHECK(reloaded.ValidateMercaturaPQKeyLocators());
            BOOST_CHECK_EQUAL(reloaded.GetMercaturaPQKeyLocatorCount(), 5U);

            if (encrypted) {
                BOOST_REQUIRE(reloaded.Unlock(OLD_PASSPHRASE));
            }

            const auto exported = reloaded.ExportMercaturaPQSeed();
            BOOST_REQUIRE(exported);
            BOOST_CHECK(*exported == expanded);
        }
    }
}


BOOST_AUTO_TEST_CASE(native_individual_pq_key_atomic_import)
{
    CWallet source(
        m_node.chain.get(),
        "individual-pq-source",
        OpenEncryptionDatabase(m_path_root / "individual-pq-source"));

    {
        LOCK(source.cs_wallet);
        source.SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS |
            WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

        BOOST_REQUIRE(source.InitializeMercaturaPQWallet());
    }

    const auto destination =
        source.GetNewMercaturaPQDestination(false);

    BOOST_REQUIRE(destination);

    const auto* pq =
        std::get_if<WitnessV2MercaturaPQ>(&*destination);

    BOOST_REQUIRE(pq);

    MercaturaPQKeyCommitment commitment{};
    std::copy(pq->begin(), pq->end(), commitment.begin());

    const auto record =
        source.ExportMercaturaPQPrivateKey(commitment);

    BOOST_REQUIRE(record);

    BOOST_CHECK_EQUAL(
        record->size(), pqportable::PRIVATE_KEY_RECORD_SIZE);

    // An existing deterministic key must not become an imported key.
    BOOST_CHECK(!source.ImportMercaturaPQPrivateKey(*record));

    const auto script = GetScriptForDestination(*destination);

    const std::vector<std::pair<EncryptionFault, std::string>> faults{
        {EncryptionFault::MAKE_BATCH_THROW, {}},
        {EncryptionFault::BEGIN, {}},
        {EncryptionFault::BEGIN_THROW, {}},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_IMPORTED_KEY},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_IMPORTED_KEY},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_IMPORTED_COUNT},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_IMPORTED_COUNT},
        {EncryptionFault::WRITE, DBKeys::FLAGS},
        {EncryptionFault::WRITE_THROW, DBKeys::FLAGS},
        {EncryptionFault::COMMIT, {}},
        {EncryptionFault::COMMIT_THROW, {}},
        {EncryptionFault::ABORT_THROW, DBKeys::MERCATURA_PQ_IMPORTED_KEY},
    };

    for (const bool encrypted : {false, true}) {
        for (size_t i = 0; i < faults.size(); ++i) {
            const auto path = m_path_root /
                fs::u8path(strprintf(
                    "individual-pq-fault-%d-%d", encrypted, i));

            auto database = std::make_unique<EncryptionFaultDatabase>(
                OpenEncryptionDatabase(path));

            auto& control = database->control;

            auto target = std::make_unique<CWallet>(
                m_node.chain.get(),
                "individual-pq-target",
                std::move(database));

            {
                LOCK(target->cs_wallet);

                target->SetWalletFlag(
                    WALLET_FLAG_DESCRIPTORS |
                    WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

                BOOST_REQUIRE(target->InitializeMercaturaPQWallet());

                if (encrypted) {
                    BOOST_REQUIRE(target->EncryptWallet(OLD_PASSPHRASE));
                    BOOST_REQUIRE(target->Unlock(OLD_PASSPHRASE));
                }

                const auto state = target->GetMercaturaPQState();
                const auto master_before = target->ExportMercaturaPQSeed();

                BOOST_REQUIRE(master_before);

                const auto before = LogicalRecords(*target);

                BOOST_CHECK(!target->IsMine(script));
                BOOST_CHECK(!target->HasMercaturaPQStandardKey(commitment));

                control.fault = faults[i].first;
                control.record = faults[i].second;

                const bool throws =
                    control.fault == EncryptionFault::MAKE_BATCH_THROW ||
                    control.fault == EncryptionFault::BEGIN_THROW ||
                    control.fault == EncryptionFault::WRITE_THROW ||
                    control.fault == EncryptionFault::COMMIT_THROW ||
                    control.fault == EncryptionFault::ABORT_THROW;

                if (throws) {
                    BOOST_CHECK_THROW(
                        (void)target->ImportMercaturaPQPrivateKey(*record),
                        std::runtime_error);
                } else {
                    BOOST_CHECK(
                        !target->ImportMercaturaPQPrivateKey(*record));
                }

                BOOST_CHECK_EQUAL(control.hits, 1U);
                BOOST_CHECK(LogicalRecords(*target) == before);
                BOOST_CHECK(!target->PQRecoveryPending());
                BOOST_CHECK(!target->IsMine(script));
                BOOST_CHECK_EQUAL(
                    target->GetMercaturaPQImportedKeyCount(), 0U);

                BOOST_CHECK(!target->IsWalletFlagSet(
                    WALLET_FLAG_PQ_IMPORTED_KEYS));

                // A failed transaction must not prevent a valid retry.
                BOOST_REQUIRE(
                    target->ImportMercaturaPQPrivateKey(*record));

                BOOST_CHECK(target->PQRecoveryPending());
                BOOST_CHECK(target->IsMine(script));
                BOOST_CHECK(target->HasMercaturaPQStandardKey(commitment));

                // Imported ownership is not deterministic authentication.
                BOOST_CHECK(!target->HasMercaturaPQKeyCommitment(commitment));
                BOOST_CHECK(!target->GetMercaturaPQKeyLocator(commitment));

                BOOST_CHECK_EQUAL(
                    target->GetMercaturaPQImportedKeyCount(), 1U);

                BOOST_CHECK(target->GetMercaturaPQState() == state);

                const auto master_after =
                    target->ExportMercaturaPQSeed();

                BOOST_REQUIRE(master_after);
                BOOST_CHECK(*master_after == *master_before);

                const auto exported =
                    target->ExportMercaturaPQPrivateKey(commitment);

                BOOST_REQUIRE(exported);
                BOOST_CHECK(*exported == *record);

                const auto after = LogicalRecords(*target);

                BOOST_CHECK(
                    !target->ImportMercaturaPQPrivateKey(*record));

                BOOST_CHECK(LogicalRecords(*target) == after);

                if (encrypted) {
                    BOOST_REQUIRE(target->Lock());

                    BOOST_CHECK(target->IsMine(script));
                    BOOST_CHECK(
                        !target->ExportMercaturaPQPrivateKey(commitment));

                    BOOST_REQUIRE(target->Unlock(OLD_PASSPHRASE));
                }
            }

            target.reset();

            CWallet reloaded(
                m_node.chain.get(),
                "individual-pq-reloaded",
                OpenEncryptionDatabase(path));

            bilingual_str error;
            std::vector<bilingual_str> warnings;

            BOOST_REQUIRE(
                reloaded.PopulateWalletFromDB(error, warnings) ==
                DBErrors::LOAD_OK);

            LOCK(reloaded.cs_wallet);

            BOOST_CHECK(reloaded.PQRecoveryPending());
            BOOST_CHECK(reloaded.IsMine(script));

            BOOST_CHECK_EQUAL(
                reloaded.GetMercaturaPQImportedKeyCount(), 1U);

            BOOST_CHECK(!reloaded.GetMercaturaPQKeyLocator(commitment));

            if (encrypted) {
                BOOST_CHECK(reloaded.IsLocked());

                BOOST_CHECK(
                    !reloaded.ExportMercaturaPQPrivateKey(commitment));

                BOOST_REQUIRE(reloaded.Unlock(OLD_PASSPHRASE));
            }

            const auto exported =
                reloaded.ExportMercaturaPQPrivateKey(commitment);

            BOOST_REQUIRE(exported);
            BOOST_CHECK(*exported == *record);
        }
    }
}

BOOST_AUTO_TEST_CASE(native_individual_pq_key_encryption_transition)
{
    const auto path = m_path_root / "individual-pq-encryption";

    MercaturaPQKeyCommitment commitment{};
    pqportable::SecureBytes portable_record;

    {
        CWallet target(
            m_node.chain.get(),
            "individual-pq-encryption",
            OpenEncryptionDatabase(path));

        LOCK(target.cs_wallet);

        target.SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS |
            WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

        BOOST_REQUIRE(target.InitializeMercaturaPQWallet());

        const auto destination =
            target.GetNewMercaturaPQDestination(false);

        BOOST_REQUIRE(destination);

        const auto* pq =
            std::get_if<WitnessV2MercaturaPQ>(&*destination);

        BOOST_REQUIRE(pq);

        std::copy(pq->begin(), pq->end(), commitment.begin());

        const auto record =
            target.ExportMercaturaPQPrivateKey(commitment);

        BOOST_REQUIRE(record);

        portable_record = *record;
    }

    const auto imported_path =
        m_path_root / "individual-pq-encryption-imported";

    {
        CWallet target(
            m_node.chain.get(),
            "individual-pq-encryption-imported",
            OpenEncryptionDatabase(imported_path));

        LOCK(target.cs_wallet);

        target.SetWalletFlag(
            WALLET_FLAG_DESCRIPTORS |
            WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);

        BOOST_REQUIRE(target.InitializeMercaturaPQWallet());

        BOOST_REQUIRE(
            target.ImportMercaturaPQPrivateKey(portable_record));

        BOOST_REQUIRE(target.EncryptWallet(OLD_PASSPHRASE));
        BOOST_CHECK(target.IsLocked());

        BOOST_CHECK(
            !target.ExportMercaturaPQPrivateKey(commitment));

        BOOST_REQUIRE(target.Unlock(OLD_PASSPHRASE));

        const auto exported =
            target.ExportMercaturaPQPrivateKey(commitment);

        BOOST_REQUIRE(exported);
        BOOST_CHECK(*exported == portable_record);

        BOOST_REQUIRE(target.Lock());
    }

    CWallet reloaded(
        m_node.chain.get(),
        "individual-pq-encryption-reloaded",
        OpenEncryptionDatabase(imported_path));

    bilingual_str error;
    std::vector<bilingual_str> warnings;

    BOOST_REQUIRE(
        reloaded.PopulateWalletFromDB(error, warnings) ==
        DBErrors::LOAD_OK);

    LOCK(reloaded.cs_wallet);

    BOOST_CHECK(reloaded.IsLocked());
    BOOST_CHECK(reloaded.PQRecoveryPending());

    BOOST_CHECK_EQUAL(
        reloaded.GetMercaturaPQImportedKeyCount(), 1U);

    BOOST_REQUIRE(reloaded.Unlock(OLD_PASSPHRASE));

    const auto exported =
        reloaded.ExportMercaturaPQPrivateKey(commitment);

    BOOST_REQUIRE(exported);
    BOOST_CHECK(*exported == portable_record);
}

// Exercise the complete pre-encryption inventory together. In particular, a
// failed imported-key write occurs after the master seed has been staged, and
// must roll back both without touching authenticated public recovery metadata.
BOOST_FIXTURE_TEST_CASE(mixed_pq_encryption_transition_failures, AddressBookSetup)
{
    CWallet donor{m_node.chain.get(), "donor", OpenEncryptionDatabase(m_path_root / "mixed-donor")};
    pqportable::SecureBytes individual;
    MercaturaPQKeyCommitment commitment{};
    {
        LOCK(donor.cs_wallet);
        donor.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
        BOOST_REQUIRE(donor.InitializeMercaturaPQWallet());
        const auto destination = donor.GetNewMercaturaPQDestination(false);
        BOOST_REQUIRE(destination);
        const auto& pq = std::get<WitnessV2MercaturaPQ>(*destination);
        std::copy(pq.begin(), pq.end(), commitment.begin());
        const auto exported = donor.ExportMercaturaPQPrivateKey(commitment);
        BOOST_REQUIRE(exported);
        individual = *exported;
    }

    const std::vector<std::pair<EncryptionFault, std::string>> faults{
        {EncryptionFault::NONE, {}},
        {EncryptionFault::BEGIN, {}},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_CRYPTED_SEED},
        {EncryptionFault::ERASE, DBKeys::MERCATURA_PQ_SEED},
        {EncryptionFault::WRITE, DBKeys::MERCATURA_PQ_IMPORTED_KEY},
        {EncryptionFault::WRITE_THROW, DBKeys::MERCATURA_PQ_IMPORTED_KEY},
        {EncryptionFault::COMMIT, {}},
        {EncryptionFault::COMMIT_THROW, {}},
        {EncryptionFault::REWRITE, {}},
    };
    for (size_t i = 0; i < faults.size(); ++i) {
        BOOST_TEST_CONTEXT("mixed transition fault " << i) {
            const auto path = m_path_root / fs::u8path(strprintf("mixed-transition-%d", i));
            auto database = std::make_unique<EncryptionFaultDatabase>(OpenEncryptionDatabase(path));
            auto& control = database->control;
            auto target = std::make_unique<CWallet>(m_node.chain.get(), "mixed", std::move(database));
            std::optional<CTxDestination> native, grouped;
            std::optional<pqportable::SecureBytes> seed;
            std::optional<std::vector<unsigned char>> groups;
            CBlockLocator before;
            bool had_cursor;
            const bool committed = faults[i].first == EncryptionFault::NONE || faults[i].first == EncryptionFault::REWRITE;
            {
                LOCK(target->cs_wallet);
                target->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
                BOOST_REQUIRE(target->InitializeMercaturaPQWallet());
                const auto native_destination = target->GetNewMercaturaPQDestination(false);
                BOOST_REQUIRE(native_destination);
                native = *native_destination;
                const auto destination = target->GetNewPQGroupDestination("mixed");
                BOOST_REQUIRE(destination);
                grouped = *destination;
                BOOST_REQUIRE(native);
                BOOST_REQUIRE(grouped);
                BOOST_REQUIRE(target->ImportMercaturaPQPrivateKey(individual));
                seed = target->ExportMercaturaPQSeed();
                groups = target->ExportMercaWeaveRecords();
                BOOST_REQUIRE(seed);
                BOOST_REQUIRE(groups);
                const auto flags = target->GetWalletFlags();
                had_cursor = WalletBatch(target->GetDatabase()).ReadPQGroupCatchup(before);
                control.fault = faults[i].first;
                control.record = faults[i].second;
                if (faults[i].first == EncryptionFault::WRITE_THROW || faults[i].first == EncryptionFault::COMMIT_THROW) {
                    BOOST_CHECK_THROW(target->EncryptWallet(OLD_PASSPHRASE), std::runtime_error);
                } else {
                    BOOST_CHECK_EQUAL(target->EncryptWallet(OLD_PASSPHRASE), faults[i].first == EncryptionFault::NONE);
                }
                BOOST_CHECK_EQUAL(control.hits, faults[i].first == EncryptionFault::NONE ? 0U : 1U);
                BOOST_CHECK_EQUAL(target->HasEncryptionKeys(), committed);
                BOOST_CHECK_EQUAL(target->IsLocked(), committed);
                BOOST_CHECK_EQUAL(target->GetWalletFlags(), flags);
                BOOST_CHECK(target->PQRecoveryPending());
                BOOST_CHECK(target->IsMine(*native));
                BOOST_CHECK(target->IsMine(*grouped));
                BOOST_CHECK(!target->PQGroupAuthenticationPending());
                {
                    auto batch = target->GetDatabase().MakeBatch();
                    BOOST_CHECK_EQUAL(batch->Exists(DBKeys::MERCATURA_PQ_SEED), !committed);
                    BOOST_CHECK_EQUAL(batch->Exists(DBKeys::MERCATURA_PQ_CRYPTED_SEED), committed);
                    MercaturaPQImportedKey imported;
                    BOOST_REQUIRE(batch->Read(std::make_pair(DBKeys::MERCATURA_PQ_IMPORTED_KEY, commitment), imported));
                    BOOST_CHECK_EQUAL(imported.encrypted, committed);
                }
                CBlockLocator after;
                BOOST_CHECK_EQUAL(WalletBatch(target->GetDatabase()).ReadPQGroupCatchup(after), had_cursor);
                BOOST_CHECK(after.vHave == before.vHave);
                if (committed) {
                    BOOST_CHECK(!target->HasMercaturaPQPlaintextSeed());
                    BOOST_CHECK(!target->ExportMercaturaPQSeed());
                    BOOST_CHECK(!target->ExportMercaturaPQPrivateKey(commitment));
                    BOOST_CHECK(!target->ExportMercaWeaveRecords());
                    BOOST_CHECK(!target->ResolveMercaturaPQChildSeed(commitment));
                    BOOST_CHECK(!target->Unlock(SecureString{"wrong"}));
                    BOOST_CHECK(target->IsLocked());
                    BOOST_CHECK(!target->ChangeWalletPassphrase(SecureString{"wrong"}, NEW_PASSPHRASE));
                    BOOST_CHECK(target->IsLocked());
                    BOOST_REQUIRE(target->ChangeWalletPassphrase(OLD_PASSPHRASE, NEW_PASSPHRASE));
                    BOOST_CHECK(target->IsLocked());
                    BOOST_CHECK(!target->Unlock(OLD_PASSPHRASE));
                    BOOST_REQUIRE(target->Unlock(NEW_PASSPHRASE));
                }
                const auto exported_seed = target->ExportMercaturaPQSeed();
                const auto exported_individual = target->ExportMercaturaPQPrivateKey(commitment);
                const auto exported_groups = target->ExportMercaWeaveRecords();
                BOOST_REQUIRE(exported_seed);
                BOOST_REQUIRE(exported_individual);
                BOOST_REQUIRE(exported_groups);
                BOOST_CHECK(*exported_seed == *seed);
                BOOST_CHECK(*exported_individual == individual);
                BOOST_CHECK(*exported_groups == *groups);
            }
            target.reset();
            CWallet reloaded{m_node.chain.get(), "mixed-reloaded", OpenEncryptionDatabase(path)};
            bilingual_str error;
            std::vector<bilingual_str> warnings;
            BOOST_REQUIRE(reloaded.PopulateWalletFromDB(error, warnings) == DBErrors::LOAD_OK);
            {
                LOCK(reloaded.cs_wallet);
                BOOST_CHECK_EQUAL(reloaded.IsLocked(), committed);
                BOOST_CHECK(reloaded.PQRecoveryPending());
                BOOST_CHECK(reloaded.IsMine(*native));
                BOOST_CHECK(reloaded.IsMine(*grouped));
                BOOST_CHECK(!reloaded.PQGroupAuthenticationPending());
                CBlockLocator cursor;
                BOOST_CHECK_EQUAL(WalletBatch(reloaded.GetDatabase()).ReadPQGroupCatchup(cursor), had_cursor);
                BOOST_CHECK(cursor.vHave == before.vHave);
                if (committed) BOOST_REQUIRE(reloaded.Unlock(NEW_PASSPHRASE));
                const auto exported_seed = reloaded.ExportMercaturaPQSeed();
                const auto exported_individual = reloaded.ExportMercaturaPQPrivateKey(commitment);
                const auto exported_groups = reloaded.ExportMercaWeaveRecords();
                BOOST_REQUIRE(exported_seed);
                BOOST_REQUIRE(exported_individual);
                BOOST_REQUIRE(exported_groups);
                BOOST_CHECK(*exported_seed == *seed);
                BOOST_CHECK(*exported_individual == individual);
                BOOST_CHECK(*exported_groups == *groups);
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
