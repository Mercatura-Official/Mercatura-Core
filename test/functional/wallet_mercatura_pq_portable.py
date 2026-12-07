#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license.

"""Native Mercatura PQ portable master seed recovery."""

import csv
import os
import stat
import subprocess
import struct
import sys

from decimal import Decimal

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class MercaturaPQPortableTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-fallbackfee=0.01"]]
        self.rpc_timeout = 120

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, address, count):
        while count:
            batch = min(count, 20)
            self.nodes[0].generatetoaddress(
                batch, address, called_by_framework=True)
            count -= batch

        self.nodes[0].syncwithvalidationinterfacequeue()

    def run_test(self):
        node = self.nodes[0]

        node.createwallet(wallet_name="portable_source")
        node.createwallet(wallet_name="portable_recipient")

        source = node.get_wallet_rpc("portable_source")
        recipient = node.get_wallet_rpc("portable_recipient")

        directory = node.datadir_path / "portable-secrets"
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
                "/inheritance:r",
                "/grant:r", f"*{owner_sid}:(OI)(CI)F",
            ])

        backup = directory / "master.pqseed"
        restored_backup = directory / "restored.pqseed"

        self.log.info("Exporting deterministic master seed")

        receive = source.getnewaddress()
        change = source.getrawchangeaddress()

        assert_equal(source.exportpqseed(str(backup)),
                     {"exported": True})

        original = backup.read_bytes()
        assert_equal(len(original), 144)

        if os.name != "nt":
            assert_equal(
                stat.S_IMODE(backup.stat().st_mode), 0o600)

        assert_raises_rpc_error(
            -4, "Existing destinations are never overwritten",
            source.exportpqseed, str(backup))

        assert_equal(backup.read_bytes(), original)

        # Reject hard-linked secret records on every platform.
        alias = directory / "hardlink.pqseed"
        os.link(backup, alias)

        try:
            assert_raises_rpc_error(
                -4, "Existing destinations are never overwritten",
                source.exportpqseed, str(alias))
        finally:
            alias.unlink()

        later_receive = source.getnewaddress()
        later_change = source.getrawchangeaddress()

        self.log.info("Creating historical funds after seed export")

        self.mine(receive, COINBASE_MATURITY + 1)

        source.sendmany("", {
            later_receive: Decimal("0.50"),
            later_change: Decimal("0.50"),
        })

        mining_address = recipient.getnewaddress()
        self.mine(mining_address, 1)

        expected_balance = source.getbalance()

        current_backup = directory / "current.pqseed"
        source.exportpqseed(str(current_backup))

        external_count, internal_count = struct.unpack_from(
            "<II", current_backup.read_bytes(), 56)

        self.log.info("Importing into an independent blank wallet")

        node.createwallet(
            wallet_name="portable_restored", blank=True)

        restored = node.get_wallet_rpc("portable_restored")

        if os.name == "nt":
            # An explicit read grant to the built-in Users
            # group must invalidate the protected file.
            subprocess.check_call([
                "icacls", str(backup),
                "/grant", "*S-1-5-32-545:R",
            ])

            try:
                assert_raises_rpc_error(
                    -4, "ownership, ACL or type",
                    restored.importpqseed, str(backup))
            finally:
                subprocess.check_call([
                    "icacls", str(backup),
                    "/remove:g", "*S-1-5-32-545",
                ])

        alias = directory / "import-hardlink.pqseed"
        os.link(backup, alias)

        try:
            assert_raises_rpc_error(
                -4, "Invalid portable file",
                restored.importpqseed, str(backup))
            assert_raises_rpc_error(
                -4, "Invalid portable file",
                restored.importpqseed, str(alias))
        finally:
            alias.unlink()

        if sys.platform == "darwin":
            self.log.info("Rejecting macOS extended ACLs")

            subprocess.check_call([
                "chmod", "+a", "everyone allow read", str(backup),
            ])

            try:
                assert_equal(
                    stat.S_IMODE(backup.stat().st_mode), 0o600)

                assert_raises_rpc_error(
                    -4, "Invalid portable file",
                    restored.importpqseed, str(backup))
            finally:
                subprocess.check_call([
                    "chmod", "-N", str(backup),
                ])

            subprocess.check_call([
                "chmod", "+a", "everyone allow list", str(directory),
            ])

            try:
                assert_raises_rpc_error(
                    -4, "Unsafe portable file directory",
                    restored.importpqseed, str(backup))
            finally:
                subprocess.check_call([
                    "chmod", "-N", str(directory),
                ])

        assert_equal(
            restored.importpqseed(str(backup)),
            {"imported": True, "pq_recovery_pending": True})

        assert_equal(
            restored.getwalletinfo()["pq_recovery_pending"], True)

        assert_equal(
            restored.getaddressinfo(receive)["ismine"], True)

        assert_equal(
            restored.getaddressinfo(change)["ismine"], True)

        assert_equal(
            restored.getaddressinfo(later_receive)["ismine"], False)

        assert_equal(
            restored.getaddressinfo(later_change)["ismine"], False)

        assert_raises_rpc_error(
            -4, "historical recovery pending",
            restored.getbalance)

        assert_raises_rpc_error(
            -8, "full blockchain rescan",
            restored.rescanblockchain, 1)

        assert_raises_rpc_error(
            -8, "full blockchain rescan",
            restored.rescanblockchain, 0, 1)

        self.log.info("Verifying pending recovery survives reload")

        node.unloadwallet("portable_restored")
        node.loadwallet("portable_restored")
        restored = node.get_wallet_rpc("portable_restored")

        assert_equal(
            restored.getwalletinfo()["pq_recovery_pending"], True)

        self.log.info("Extending both deterministic recovery ranges")

        assert_equal(
            restored.extendpqrecoveryrange(2, 2),
            {"pq_recovery_pending": True})

        assert_equal(
            restored.getaddressinfo(later_receive)["ismine"], True)

        assert_equal(
            restored.getaddressinfo(later_change)["ismine"], True)

        restored.rescanblockchain()
        restored.syncwithvalidationinterfacequeue()

        assert_equal(
            restored.getwalletinfo()["pq_recovery_pending"], False)

        assert_equal(
            restored.getreceivedbyaddress(later_receive),
            Decimal("0.50"))

        assert_equal(
            restored.getreceivedbyaddress(later_change),
            Decimal("0.50"))

        # Recover the actual complete range issued by the source.
        restored.extendpqrecoveryrange(
            external_count, internal_count)
        restored.rescanblockchain()

        assert_equal(restored.getbalance(), expected_balance)

        self.log.info("Verifying durable recovery completion")

        node.unloadwallet("portable_restored")
        node.loadwallet("portable_restored")
        restored = node.get_wallet_rpc("portable_restored")

        assert_equal(
            restored.getwalletinfo()["pq_recovery_pending"], False)

        assert_equal(restored.getbalance(), expected_balance)

        restored.exportpqseed(str(restored_backup))
        assert_equal(len(restored_backup.read_bytes()), 144)

        self.log.info("Qualifying encrypted portable recovery")

        passphrase = "disposable-portable-regtest-passphrase"

        node.createwallet(
            wallet_name="portable_encrypted",
            blank=True,
            passphrase=passphrase)

        encrypted = node.get_wallet_rpc("portable_encrypted")

        encrypted_backup = directory / "encrypted-export.pqseed"

        assert_raises_rpc_error(
            -13, "walletpassphrase",
            encrypted.importpqseed, str(current_backup))

        encrypted.walletpassphrase(passphrase, 600)

        assert_equal(
            encrypted.importpqseed(str(current_backup)),
            {"imported": True, "pq_recovery_pending": True})

        encrypted.walletlock()

        assert_raises_rpc_error(
            -13, "walletpassphrase",
            encrypted.exportpqseed, str(encrypted_backup))

        assert_raises_rpc_error(
            -13, "walletpassphrase",
            encrypted.extendpqrecoveryrange,
            external_count, internal_count)

        node.unloadwallet("portable_encrypted")
        node.loadwallet("portable_encrypted")

        encrypted = node.get_wallet_rpc("portable_encrypted")

        assert_equal(
            encrypted.getwalletinfo()["pq_recovery_pending"], True)

        encrypted.walletpassphrase(passphrase, 600)

        self.log.info("Qualifying positional and named CLI arguments")

        cli = node.cli("-rpcwallet=portable_encrypted")

        assert_equal(
            cli.extendpqrecoveryrange(
                external_count, internal_count),
            {"pq_recovery_pending": True})

        assert_equal(
            cli.extendpqrecoveryrange(
                external_count=external_count,
                internal_count=internal_count),
            {"pq_recovery_pending": True})

        encrypted.rescanblockchain()

        assert_equal(
            encrypted.getwalletinfo()["pq_recovery_pending"], False)

        assert_equal(encrypted.getbalance(), expected_balance)

        encrypted.exportpqseed(str(encrypted_backup))

        assert_equal(
            encrypted_backup.read_bytes(),
            current_backup.read_bytes())

        encrypted.walletlock()

        node.unloadwallet("portable_encrypted")

        self.log.info("Spending recovered funds using native PQ signing")

        destination = recipient.getnewaddress()

        txid = restored.sendtoaddress(
            destination, Decimal("0.10"))

        decoded = node.decoderawtransaction(
            restored.gettransaction(txid)["hex"])

        for txin in decoded["vin"]:
            witness = txin["txinwitness"]
            assert_equal(len(witness), 2)
            assert_equal(len(bytes.fromhex(witness[0])), 3309)
            assert_equal(len(bytes.fromhex(witness[1])), 1952)

        self.mine(mining_address, 1)

        assert_equal(
            recipient.getreceivedbyaddress(destination),
            Decimal("0.10"))

        assert restored.gettransaction(txid)["confirmations"] > 0

        self.log.info("Qualifying disconnected transaction descendants")

        # Ensure sufficient mature coinbase outputs remain.
        self.mine(mining_address, 2)

        coin = next(
            u for u in restored.listunspent()
            if u["spendable"] and
            "coinbase" in node.decoderawtransaction(
                restored.gettransaction(u["txid"])["hex"]
            )["vin"][0]
        )

        orphan_block = restored.gettransaction(
            coin["txid"])["blockhash"]

        fee = Decimal("0.10")
        parent_amount = coin["amount"] - fee

        parent_raw = node.createrawtransaction(
            [{"txid": coin["txid"], "vout": coin["vout"]}],
            {receive: parent_amount})

        signed = restored.signrawtransactionwithwallet(parent_raw)
        assert_equal(signed["complete"], True)

        parent = node.sendrawtransaction(signed["hex"])

        child_raw = node.createrawtransaction(
            [{"txid": parent, "vout": 0}],
            {receive: parent_amount - fee})

        signed = restored.signrawtransactionwithwallet(child_raw)
        assert_equal(signed["complete"], True)

        child = node.sendrawtransaction(signed["hex"])

        self.mine(mining_address, 1)

        assert restored.gettransaction(parent)["confirmations"] > 0
        assert restored.gettransaction(child)["confirmations"] > 0

        # Verify that both transactions have RPC-visible details
        # before testing their abandonment state.
        for candidate in (parent, child):
            details = restored.gettransaction(candidate)["details"]
            self.log.info(
                f"Before reorg: {candidate}, details={details}")

        if any(
            not restored.gettransaction(candidate)["details"]
            for candidate in (parent, child)
        ):
            self.log.info(
                "Making recovered receiving address explicit "
                "in the address book")
            restored.setlabel(receive, "portable-reorg-receive")

        for candidate in (parent, child):
            details = restored.gettransaction(candidate)["details"]
            assert details, (
                f"No RPC transaction details for {candidate}")
            assert_equal(
                [detail["abandoned"] for detail in details],
                [False] * len(details))

        before_reorg = directory / "before-reorg.pqseed"
        restored.exportpqseed(str(before_reorg))

        ext, internal = struct.unpack_from(
            "<II", before_reorg.read_bytes(), 56)

        restored.extendpqrecoveryrange(ext + 1, internal)

        assert_equal(
            restored.getwalletinfo()["pq_recovery_pending"], True)

        # Disconnect the coinbase and its dependent transactions
        # while the recovering wallet is unloaded.
        node.unloadwallet("portable_restored")

        node.invalidateblock(orphan_block)
        node.syncwithvalidationinterfacequeue()

        self.mine(mining_address, 2)

        node.loadwallet("portable_restored")
        restored = node.get_wallet_rpc("portable_restored")

        assert_equal(
            restored.getwalletinfo()["pq_recovery_pending"], True)

        restored.rescanblockchain()

        assert_equal(
            restored.getwalletinfo()["pq_recovery_pending"], False)

        for orphaned in (parent, child):
            tx = restored.gettransaction(orphaned)

            self.log.info(
                f"Recovered descendant: {orphaned}, "
                f"confirmations={tx['confirmations']}, "
                f"details={tx['details']}, "
                f"in_mempool={orphaned in node.getrawmempool()}")

            assert_equal(tx["confirmations"], 0)
            assert orphaned not in node.getrawmempool()
            assert tx["details"], (
                f"No RPC details for descendant {orphaned}")
            assert_equal(
                [detail["abandoned"] for detail in tx["details"]],
                [True] * len(tx["details"]))

        assert parent not in node.getrawmempool()
        assert child not in node.getrawmempool()

        # The disconnected coinbase and its descendants must
        # not exist in the active UTXO set.
        assert_equal(
            node.gettxout(coin["txid"], coin["vout"]), None)
        assert_equal(node.gettxout(parent, 0), None)
        assert_equal(node.gettxout(child, 0), None)

        node.unloadwallet("portable_restored")
        node.loadwallet("portable_restored")
        restored = node.get_wallet_rpc("portable_restored")

        for orphaned in (parent, child):
            tx = restored.gettransaction(orphaned)

            self.log.info(
                f"Recovered descendant: {orphaned}, "
                f"confirmations={tx['confirmations']}, "
                f"details={tx['details']}, "
                f"in_mempool={orphaned in node.getrawmempool()}")

            assert_equal(tx["confirmations"], 0)
            assert orphaned not in node.getrawmempool()
            assert tx["details"], (
                f"No RPC details for descendant {orphaned}")
            assert_equal(
                [detail["abandoned"] for detail in tx["details"]],
                [True] * len(tx["details"]))

        self.log.info("Rejecting embedded NUL filenames")

        invalid_filename = "portable-invalid\0suffix"

        assert_raises_rpc_error(
            -8, "NUL character",
            source.exportpqseed, invalid_filename)

        assert_raises_rpc_error(
            -8, "NUL character",
            restored.importpqseed, invalid_filename)

        self.log.info("Portable master seed recovery passed")


if __name__ == "__main__":
    MercaturaPQPortableTest(__file__).main()
