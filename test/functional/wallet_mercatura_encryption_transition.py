#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Encrypt mixed native/imported/grouped ownership before and after recovery."""

from contextlib import closing
import csv
from decimal import Decimal
import os
import sqlite3
import subprocess
import sys

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


OLD = "disposable-phase5f-old"
NEW = "disposable-phase5f-new"


class EncryptionTransitionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = True
        self.rpc_timeout = 180
        self.extra_args = [["-mercaweaveheight=1", "-fallbackfee=0.01", "-keypool=5"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count, address):
        while count:
            batch = min(count, 10)
            self.generatetoaddress(self.nodes[0], batch, address)
            count -= batch
        self.nodes[0].syncwithvalidationinterfacequeue()

    def snapshot(self, wallet):
        return {
            "balance": wallet.getbalances(),
            "coins": sorted((c["txid"], c["vout"], c["amount"], c["scriptPubKey"])
                            for c in wallet.listunspent()),
            "history": sorted((t["txid"], t["category"], t.get("address", ""), t["amount"])
                              for t in wallet.listtransactions("*", 1000)),
        }

    def cursor(self, wallet, filename):
        wallet.backupwallet(str(filename))
        with closing(sqlite3.connect(filename)) as db:
            return db.execute("SELECT value FROM main WHERE key = ?",
                              (bytes([len("mercaturapqgroupcatchup")]) + b"mercaturapqgroupcatchup",)).fetchone()

    def locked_private_calls(self, wallet, native, individual, seed, key, groups, psbt, raw, directory):
        assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
        for method, args in (
            (wallet.exportpqseed, [str(directory / "forbidden.pqseed")]),
            (wallet.exportpqprivkey, [individual, str(directory / "forbidden.pqkey")]),
            (wallet.importpqprivkey, [str(key)]),
            (wallet.exportmercaweave, [str(directory / "forbidden.pqgroup")]),
            (wallet.importmercaweave, [str(groups)]),
            (wallet.getnewaddress, ["", "bech32m"]),
            (wallet.getnewaddress, ["", "mercaweave"]),
            (wallet.getrawchangeaddress, ["mercaweave"]),
            (wallet.extendpqrecoveryrange, [100, 100]),
            (wallet.walletprocesspsbt, [psbt]),
            (wallet.signrawtransactionwithwallet, [raw]),
        ):
            assert_raises_rpc_error(-13, "walletpassphrase", method, *args)
        assert_equal(wallet.getaddressinfo(native)["ismine"], True)
        assert_equal(wallet.getaddressinfo(individual)["ismine"], True)
        assert not list(directory.glob("forbidden.*"))

    def audit(self, names, secrets, directory):
        node = self.nodes[0]
        for name in names:
            filename = directory / f"audit-{name}.sqlite"
            node.get_wallet_rpc(name).backupwallet(str(filename))
            with closing(sqlite3.connect(filename)) as db:
                rows = db.execute("SELECT key, value FROM main").fetchall()
            types = [key[1:1 + key[0]] for key, _ in rows]
            assert b"mercaturapqseed" not in types
            assert b"mercaturapqcryptedseed" in types
            assert b"mercaturapqgrouprecords" in types
            assert b"mercaturapqgroupmonitoring" in types
            imported = [value for (key, value), kind in zip(rows, types)
                        if kind == b"mercaturapqimportedkey"]
            assert_equal(len(imported), 1)
            assert_equal(imported[0][4], 1)  # uint32 version, encrypted flag
            for secret in secrets:
                assert all(secret not in key and secret not in value for key, value in rows), "Secret in active record"
                assert secret not in filename.read_bytes(), "Secret in rewritten backup"
            # Include any live rollback journal/WAL files in this disposable
            # wallet directory. This is an observation, not secure-erasure proof.
            for path in (node.wallets_path / name).iterdir():
                if path.is_file():
                    data = path.read_bytes()
                    assert all(secret not in data for secret in secrets), "Secret in wallet file"
        log = (node.datadir_path / self.chain / "debug.log").read_bytes()
        for secret in secrets:
            assert secret not in log and secret.hex().encode() not in log, "Secret in debug log"

    def run_test(self):
        node = self.nodes[0]
        directory = node.datadir_path / "phase5f"
        directory.mkdir(mode=0o700)

        if os.name != "nt":
            if sys.platform == "darwin":
                subprocess.check_call([
                    "chmod", "-N", str(directory),
                ])
            directory.chmod(0o700)
        else:
            identity = subprocess.check_output(
                ["whoami", "/user", "/fo", "csv", "/nh"],
                text=True).strip()

            owner_sid = next(csv.reader([identity]))[1]

            subprocess.check_call([
                "icacls", str(directory),
                "/setowner", f"*{owner_sid}",
            ])

            subprocess.check_call([
                "icacls", str(directory),
                "/inheritance:r",
                "/grant:r", f"*{owner_sid}:(OI)(CI)F",
            ])

            self.log.info("Windows portable directory owner SID: %s", owner_sid)
            subprocess.check_call([
                "icacls", str(directory),
            ])

            subprocess.check_call([
                "powershell.exe", "-NoProfile", "-NonInteractive",
                "-Command",
                "$acl = Get-Acl -LiteralPath $env:MCA_TEST_PORTABLE_DIR; "
                "Write-Output $acl.Owner; Write-Output $acl.Sddl",
            ], env={**os.environ, "MCA_TEST_PORTABLE_DIR": str(directory)})

        for name in ("funder", "source", "donor"):
            node.createwallet(name, load_on_startup=True)
        funder = node.get_wallet_rpc("funder")
        source = node.get_wallet_rpc("source")
        donor = node.get_wallet_rpc("donor")
        mining = funder.getnewaddress()
        self.mine(101, mining)
        native = source.getnewaddress()
        grouped = [source.getnewaddress("", "mercaweave") for _ in range(2)]
        individual = donor.getnewaddress()
        seed = directory / "source.pqseed"
        key = directory / "individual.pqkey"
        groups = directory / "source.pqgroup"
        source.exportpqseed(str(seed))
        donor.exportpqprivkey(individual, str(key))
        source.exportmercaweave(str(groups))
        funding = funder.sendmany("", {address: Decimal("2") for address in [native, individual] + grouped})
        self.mine(1, mining)
        source.importpqprivkey(str(key))
        source.rescanblockchain()
        assert_equal(source.getbalance(), Decimal("8"))
        expected = self.snapshot(source)
        coins = source.listunspent()
        assert_equal(len(coins), 4)
        inputs = [{"txid": c["txid"], "vout": c["vout"]} for c in coins]
        outputs = {mining: Decimal("7.9")}
        raw = node.createrawtransaction(inputs, outputs)
        psbt = node.createpsbt(inputs, outputs)
        psbt = source.walletprocesspsbt(psbt, sign=False)["psbt"]
        assert_equal(source.walletprocesspsbt(psbt)["complete"], True)

        self.log.info("Encrypt completed mixed ownership; qualify private gates and public PSBT inspection")
        source.encryptwallet(OLD)
        assert_equal(self.snapshot(source), expected)
        self.locked_private_calls(source, native, individual, seed, key, groups, psbt, raw, directory)
        public = source.walletprocesspsbt(psbt, sign=False)
        assert_equal(public["complete"], False)
        assert_raises_rpc_error(-14, "incorrect", source.walletpassphrase, "wrong", 30)
        assert_raises_rpc_error(-14, "incorrect", source.walletpassphrasechange, "wrong", NEW)
        source.walletpassphrase(OLD, 1)
        self.wait_until(lambda: source.getwalletinfo()["unlocked_until"] == 0, timeout=10)
        self.locked_private_calls(source, native, individual, seed, key, groups, psbt, raw, directory)
        source.walletpassphrasechange(OLD, NEW)
        assert_raises_rpc_error(-14, "incorrect", source.walletpassphrase, OLD, 30)
        source.walletpassphrase(NEW, 600)
        assert_equal(source.walletprocesspsbt(psbt)["complete"], True)
        assert_equal(source.signrawtransactionwithwallet(raw)["complete"], True)
        for method, args, original, filename in (
            (source.exportpqseed, [], seed, directory / "after.pqseed"),
            (source.exportpqprivkey, [individual], key, directory / "after.pqkey"),
            (source.exportmercaweave, [], groups, directory / "after.pqgroup"),
        ):
            method(*args, str(filename))
            assert_equal(filename.read_bytes(), original.read_bytes())
        # Unload an unlocked wallet and prove authorization is not persisted.
        node.unloadwallet("source")
        node.loadwallet("source")
        source = node.get_wallet_rpc("source")
        assert_equal(source.getwalletinfo()["unlocked_until"], 0)
        self.wait_until(lambda: not source.getwalletinfo()["pq_group_catchup_pending"], timeout=30)
        assert_equal(self.snapshot(source), expected)

        self.log.info("Encrypt with native, individual, and authenticated grouped recovery pending")
        node.createwallet("pending", blank=True, load_on_startup=True)
        pending = node.get_wallet_rpc("pending")
        pending.importpqseed(str(seed))
        pending.importpqprivkey(str(key))
        pending.importmercaweave(str(groups))
        before = self.cursor(pending, directory / "cursor-before.sqlite")
        pending.encryptwallet(OLD)
        assert_equal(self.cursor(pending, directory / "cursor-encrypted.sqlite"), before)
        pending.walletpassphrasechange(OLD, NEW)
        assert_equal(self.cursor(pending, directory / "cursor-changed.sqlite"), before)
        for wallet in (source, pending):
            wallet.walletpassphrase(NEW, 600)
        self.restart_node(0)
        source = node.get_wallet_rpc("source")
        pending = node.get_wallet_rpc("pending")
        for wallet in (source, pending):
            assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
        # Source catchup provides a scheduler barrier: pending recovery must
        # still refuse the background worker and keep the original cursor.
        self.wait_until(lambda: not source.getwalletinfo()["pq_group_catchup_pending"], timeout=30)
        assert_equal(self.snapshot(source), expected)
        assert_equal(pending.getwalletinfo()["pq_recovery_pending"], True)
        assert_equal(pending.getwalletinfo()["pq_group_catchup_pending"], True)
        assert_equal(self.cursor(pending, directory / "cursor-restarted.sqlite"), before)
        for address in [native, individual] + grouped:
            assert_equal(pending.getaddressinfo(address)["ismine"], True)
        for method in (pending.getbalance, pending.getbalances, pending.listtransactions):
            assert_raises_rpc_error(-4, "recovery", method)
        # AvailableCoins deliberately withholds all spend candidates during
        # portable recovery; listunspent is not an authoritative balance RPC.
        assert_equal(pending.listunspent(), [])
        assert_raises_rpc_error(-13, "walletpassphrase", pending.rescanblockchain)
        pending.walletpassphrase(NEW, 600)
        assert_raises_rpc_error(-8, "full blockchain rescan", pending.rescanblockchain, 1)
        assert_equal(pending.getwalletinfo()["pq_recovery_pending"], True)
        pending.rescanblockchain()
        assert_equal(pending.getwalletinfo()["pq_recovery_pending"], False)
        assert_equal(pending.getwalletinfo()["pq_group_catchup_pending"], False)
        pending.walletlock()
        assert_equal(pending.getbalance(), Decimal("8"))
        assert pending.gettransaction(funding)["confirmations"] > 0
        assert_equal(pending.walletprocesspsbt(psbt, sign=False)["complete"], False)
        pending.walletpassphrase(NEW, 600)
        source.walletpassphrase(NEW, 600)
        for kind in ("bech32m", "mercaweave"):
            assert_equal(source.getnewaddress("", kind), pending.getnewaddress("", kind))
        assert_equal(pending.walletprocesspsbt(psbt)["complete"], True)
        assert_equal(pending.signrawtransactionwithwallet(raw)["complete"], True)
        source.walletlock()
        pending.walletlock()
        self.log.info("Audit active records, rewritten files, live journals, and logs using disposable secrets")
        self.audit(("source", "pending"), [seed.read_bytes()[64:96], key.read_bytes()[80:112]], directory)
        self.restart_node(0)
        pending = node.get_wallet_rpc("pending")
        self.wait_until(lambda: not pending.getwalletinfo()["pq_group_catchup_pending"], timeout=30)
        assert_equal(pending.getwalletinfo()["pq_recovery_pending"], False)
        assert_equal(pending.getwalletinfo()["unlocked_until"], 0)
        assert_equal(pending.getbalance(), Decimal("8"))


if __name__ == "__main__":
    EncryptionTransitionTest(__file__).main()
