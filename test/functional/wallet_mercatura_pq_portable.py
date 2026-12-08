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
        self.extra_args = [["-fallbackfee=0.01", "-mercaweaveheight=0"]]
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

        self.log.info("Qualifying individual PQ private-key portability")

        individual_address = source.getnewaddress()
        individual_file = directory / "individual.pqkey"

        assert_equal(
            source.exportpqprivkey(
                individual_address, str(individual_file)),
            {"exported": True})

        individual_record = individual_file.read_bytes()
        assert_equal(len(individual_record), 160)

        assert_raises_rpc_error(
            -4, "",
            source.exportpqprivkey,
            individual_address, str(individual_file))

        assert_raises_rpc_error(
            -8, "NUL character",
            source.exportpqprivkey,
            individual_address, "invalid\0filename")

        assert_raises_rpc_error(
            -4, "already owned",
            source.importpqprivkey, str(individual_file))

        # Use an independent funding wallet with mature coinbase funds.
        self.log.info("Preparing independent individual-key funding wallet")

        node.createwallet(wallet_name="individual_funder")
        funder = node.get_wallet_rpc("individual_funder")

        funding_address = funder.getnewaddress()
        self.mine(funding_address, 101)

        funding_balance = funder.getbalance()

        self.log.info(
            f"Individual-key funding balance: {funding_balance} MCA")

        assert funding_balance >= Decimal("3.00")

        # Fund the address before either target wallet imports its key.
        funding_txid = funder.sendtoaddress(
            individual_address, Decimal("2.00"))

        self.mine(mining_address, 1)

        # Construct an authenticated but incorrect commitment.
        # This must fail even though the record's MAC is valid.
        import hmac

        malformed = bytearray(individual_record)
        malformed[48] ^= 1

        auth_key = hmac.digest(
            bytes(malformed[80:112]),
            b"Mercatura/PQPortable/PrivateKey/v1" +
            bytes(malformed[12:44]),
            "sha3_384")

        malformed[112:160] = hmac.digest(
            auth_key, bytes(malformed[:112]), "sha3_384")

        malformed_file = directory / "incorrect-commitment.pqkey"
        malformed_file.write_bytes(malformed)

        if os.name != "nt":
            malformed_file.chmod(0o600)
        else:
            # Python-created files may default to the Administrators owner.
            subprocess.check_call([
                "icacls", str(malformed_file),
                "/setowner", f"*{owner_sid}",
            ])
            subprocess.check_call([
                "icacls", str(malformed_file),
                "/inheritance:r",
                "/grant:r", f"*{owner_sid}:F",
            ])

        for encrypted_import in (False, True):
            name = (
                "individual_encrypted" if encrypted_import
                else "individual_plain"
            )

            passphrase = "individual-test-passphrase"

            if encrypted_import:
                node.createwallet(
                    wallet_name=name, passphrase=passphrase)
            else:
                node.createwallet(wallet_name=name)

            target = node.get_wallet_rpc(name)

            if encrypted_import:
                assert_raises_rpc_error(
                    -13, "",
                    target.importpqprivkey, str(individual_file))

                target.walletpassphrase(passphrase, 600)

            assert_equal(
                target.getaddressinfo(individual_address)["ismine"],
                False)

            assert_raises_rpc_error(
                -4, "Invalid native PQ private key recovery record",
                target.importpqprivkey, str(malformed_file))

            assert_equal(
                target.getaddressinfo(individual_address)["ismine"],
                False)

            master_before = directory / f"{name}-before.pqseed"
            master_after = directory / f"{name}-after.pqseed"

            target.exportpqseed(str(master_before))

            assert_equal(
                target.importpqprivkey(str(individual_file)),
                {"imported": True, "pq_recovery_pending": True})

            target.exportpqseed(str(master_after))

            assert_equal(
                master_before.read_bytes(),
                master_after.read_bytes())

            assert_equal(
                target.getaddressinfo(individual_address)["ismine"],
                True)

            assert_raises_rpc_error(
                -4, "already owned",
                target.importpqprivkey, str(individual_file))

            assert_raises_rpc_error(
                -4, "",
                target.getbalance)

            # Recovery-pending state must survive unloading.
            node.unloadwallet(name)
            node.loadwallet(name)

            target = node.get_wallet_rpc(name)

            assert_equal(
                target.getaddressinfo(individual_address)["ismine"],
                True)

            assert_raises_rpc_error(
                -4, "",
                target.getbalance)

            if encrypted_import:
                self.log.info(
                    "Verifying encrypted recovery requires unlock")

                assert_raises_rpc_error(
                    -13, "walletpassphrase",
                    target.rescanblockchain)

                assert_equal(
                    target.getwalletinfo()["pq_recovery_pending"],
                    True)

                target.walletpassphrase(passphrase, 600)

            target.rescanblockchain()

            assert_equal(
                target.getwalletinfo()["pq_recovery_pending"],
                False)

            assert_equal(
                target.getreceivedbyaddress(individual_address),
                Decimal("2.00"))

            assert_equal(target.getbalance(), Decimal("2.00"))

            if encrypted_import:
                target.walletpassphrase(passphrase, 600)

            exported = directory / f"{name}-exported.pqkey"

            assert_equal(
                target.exportpqprivkey(
                    individual_address, str(exported)),
                {"exported": True})

            assert_equal(exported.read_bytes(), individual_record)

            coins = [
                coin for coin in target.listunspent()
                if coin["txid"] == funding_txid
            ]

            assert_equal(len(coins), 1)

            coin = coins[0]
            spend_destination = recipient.getnewaddress()

            inputs = [{
                "txid": coin["txid"],
                "vout": coin["vout"],
            }]

            outputs = {
                spend_destination: Decimal("1.90"),
            }

            # Exercise ordinary raw signing.
            raw = node.createrawtransaction(inputs, outputs)
            signed = target.signrawtransactionwithwallet(raw)

            assert_equal(signed["complete"], True)

            decoded = node.decoderawtransaction(signed["hex"])
            witness = decoded["vin"][0]["txinwitness"]

            assert_equal(len(witness), 2)
            assert_equal(len(bytes.fromhex(witness[0])), 3309)
            assert_equal(len(bytes.fromhex(witness[1])), 1952)

            # Exercise the separate Standard PQ PSBT signing path.
            psbt = node.createpsbt(inputs, outputs)

            processed = target.walletprocesspsbt(psbt)

            assert_equal(processed["complete"], True)

            finalized = node.finalizepsbt(processed["psbt"])
            assert_equal(finalized["complete"], True)

            if encrypted_import:
                target.walletlock()

                assert_raises_rpc_error(
                    -13, "",
                    target.exportpqprivkey,
                    individual_address,
                    str(directory / "locked-export.pqkey"))

                # Both independent wallets have now demonstrated
                # signing capability. Broadcast only one spend.
                spend_txid = node.sendrawtransaction(finalized["hex"])
                self.mine(mining_address, 1)

                assert_equal(
                    target.gettransaction(spend_txid)["confirmations"],
                    1)

                assert_equal(target.getbalance(), Decimal("0.00"))

        self.log.info("Individual PQ private-key portability passed")

        # ============================================================
        # Mixed imported Standard PQ and MercaWeave authorization
        # ============================================================

        self.log.info("Qualifying mixed imported PQ and MercaWeave signing")

        node.createwallet(wallet_name="individual_mixed")
        mixed_wallet = node.get_wallet_rpc("individual_mixed")

        mixed_address = source.getnewaddress()
        mixed_file = directory / "mixed-imported.pqkey"

        source.exportpqprivkey(mixed_address, str(mixed_file))

        group0 = mixed_wallet.getnewmercaweaveaddress("mixed group zero")
        group1 = mixed_wallet.getnewmercaweaveaddress("mixed group one")

        assert_equal(
            mixed_wallet.getaddressinfo(group0)["pq_group_index"],
            mixed_wallet.getaddressinfo(group1)["pq_group_index"])

        mixed_funding = funder.sendmany("", {
            mixed_address: Decimal("2.00"),
            group0: Decimal("2.00"),
            group1: Decimal("2.00"),
        })

        self.mine(mining_address, 1)

        mixed_wallet.importpqprivkey(str(mixed_file))
        mixed_wallet.rescanblockchain()

        self.wait_until(
            lambda: not mixed_wallet.getwalletinfo()[
                "pq_group_catchup_pending"])

        assert_equal(mixed_wallet.getbalance(), Decimal("6.00"))

        mixed_coins = {
            coin["address"]: coin
            for coin in mixed_wallet.listunspent()
            if coin["txid"] == mixed_funding
        }

        assert_equal(
            set(mixed_coins),
            {mixed_address, group0, group1})

        mixed_inputs = [
            {
                "txid": mixed_coins[address]["txid"],
                "vout": mixed_coins[address]["vout"],
            }
            for address in (mixed_address, group0, group1)
        ]

        mixed_outputs = {
            recipient.getnewaddress(): Decimal("5.60"),
        }

        raw = node.createrawtransaction(
            mixed_inputs, mixed_outputs)

        signed = mixed_wallet.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)

        assert_equal(
            node.testmempoolaccept([signed["hex"]])[0]["allowed"],
            True)

        psbt = node.createpsbt(mixed_inputs, mixed_outputs)
        processed = mixed_wallet.walletprocesspsbt(psbt)
        assert_equal(processed["complete"], True)

        finalized = node.finalizepsbt(processed["psbt"])
        assert_equal(finalized["complete"], True)

        decoded = node.decoderawtransaction(finalized["hex"])

        stacks = [
            [bytes.fromhex(item) for item in vin["txinwitness"]]
            for vin in decoded["vin"]
        ]

        assert_equal(
            [len(item) for item in stacks[0]],
            [3309, 1952])

        assert_equal(
            sorted(len(stack) for stack in stacks),
            [2, 2, 3])

        assert any(
            len(stack) == 2 and len(stack[1]) == 4
            for stack in stacks)

        assert_equal(
            node.testmempoolaccept([finalized["hex"]])[0]["allowed"],
            True)

        mixed_txid = node.sendrawtransaction(finalized["hex"])
        self.mine(mining_address, 1)

        assert_equal(
            mixed_wallet.gettransaction(mixed_txid)["confirmations"],
            1)

        assert_equal(mixed_wallet.getbalance(), Decimal("0.00"))

        self.log.info("Mixed imported PQ and MercaWeave signing passed")

        # ============================================================
        # Independent imported keys overlapping deterministic recovery
        # ============================================================

        self.log.info("Qualifying deterministic and imported key overlap")

        node.createwallet(wallet_name="individual_overlap_source")
        overlap_source = node.get_wallet_rpc(
            "individual_overlap_source")

        overlap_seed = directory / "overlap-master.pqseed"
        overlap_source.exportpqseed(str(overlap_seed))

        initial_seed_record = overlap_seed.read_bytes()

        initial_external = int.from_bytes(
            initial_seed_record[56:60], "little")

        initial_internal = int.from_bytes(
            initial_seed_record[60:64], "little")

        overlap_addresses = [
            overlap_source.getnewaddress(),
            overlap_source.getnewaddress(),
        ]

        overlap_files = []

        for i, address in enumerate(overlap_addresses):
            filename = directory / f"overlap-{i}.pqkey"
            overlap_source.exportpqprivkey(address, str(filename))
            overlap_files.append(filename)

        overlap_funding = funder.sendmany("", {
            address: Decimal("2.00")
            for address in overlap_addresses
        })

        self.mine(mining_address, 1)

        node.createwallet(
            wallet_name="individual_overlap_target", blank=True)

        overlap = node.get_wallet_rpc("individual_overlap_target")

        overlap.importpqseed(str(overlap_seed))

        for filename in overlap_files:
            overlap.importpqprivkey(str(filename))

        overlap.rescanblockchain()

        assert_equal(overlap.getbalance(), Decimal("4.00"))

        # Recover the first imported key through deterministic extension.
        overlap.extendpqrecoveryrange(
            initial_external + 1, initial_internal)

        overlap.rescanblockchain()

        assert_equal(overlap.getbalance(), Decimal("4.00"))

        # Recover the second imported key through ordinary generation.
        assert_equal(
            overlap.getnewaddress(),
            overlap_addresses[1])

        assert_equal(overlap.getbalance(), Decimal("4.00"))

        coins = [
            coin for coin in overlap.listunspent()
            if coin["txid"] == overlap_funding
        ]

        assert_equal(len(coins), 2)

        assert_equal(
            len({(coin["txid"], coin["vout"]) for coin in coins}),
            2)

        node.unloadwallet("individual_overlap_target")
        node.loadwallet("individual_overlap_target")

        overlap = node.get_wallet_rpc("individual_overlap_target")

        assert_equal(overlap.getbalance(), Decimal("4.00"))

        for i, address in enumerate(overlap_addresses):
            exported = directory / f"overlap-reexport-{i}.pqkey"

            overlap.exportpqprivkey(address, str(exported))

            assert_equal(
                exported.read_bytes(),
                overlap_files[i].read_bytes())

        assert_equal(
            overlap.getnewaddress(),
            overlap_source.getnewaddress())

        self.log.info("Deterministic and imported key overlap passed")

        # ============================================================
        # Imported key database persistence and corruption rejection
        # ============================================================

        self.log.info("Qualifying imported key database protection")

        import sqlite3
        import shutil
        from contextlib import closing
        from test_framework.authproxy import JSONRPCException

        key_type = b"mercaturapqimportedkey"
        count_type = b"mercaturapqimportedcount"

        key_prefix = bytes([len(key_type)]) + key_type
        count_key = bytes([len(count_type)]) + count_type

        child_seed = individual_record[80:112]
        commitment = individual_record[48:80]

        plain_wallet = node.get_wallet_rpc("individual_plain")
        encrypted_wallet = node.get_wallet_rpc("individual_encrypted")

        plain_backup = directory / "individual-plain.sqlite"
        encrypted_backup = directory / "individual-encrypted.sqlite"

        plain_wallet.backupwallet(str(plain_backup))
        encrypted_wallet.backupwallet(str(encrypted_backup))

        def inspect_imported_record(filename, encrypted):
            with closing(sqlite3.connect(filename)) as db:
                rows = db.execute(
                    "SELECT key, value FROM main").fetchall()

            records = [
                (key, value) for key, value in rows
                if key.startswith(key_prefix)
            ]

            assert_equal(len(records), 1)

            key, value = records[0]

            assert_equal(key, key_prefix + commitment)

            assert_equal(
                int.from_bytes(value[:4], "little"), 1)

            assert_equal(value[4], int(encrypted))

            material_size = 48 if encrypted else 32

            assert_equal(value[5], material_size)
            assert_equal(len(value), 6 + material_size)

            counts = [
                value for key, value in rows
                if key == count_key
            ]

            assert_equal(counts, [b"\x01\x00\x00\x00"])

            if encrypted:
                assert all(
                    child_seed not in value
                    for _, value in rows
                ), "Plaintext imported child seed found in encrypted database"
            else:
                assert_equal(value[6:], child_seed)

            return key

        plain_key = inspect_imported_record(
            plain_backup, False)

        encrypted_key = inspect_imported_record(
            encrypted_backup, True)

        # Also inspect a wallet encrypted after plaintext import.
        plain_wallet.encryptwallet("individual-transition-passphrase")

        transition_backup = directory / "individual-transition.sqlite"

        plain_wallet.backupwallet(str(transition_backup))

        inspect_imported_record(transition_backup, True)

        plain_wallet.walletpassphrase(
            "individual-transition-passphrase", 600)

        transition_export = directory / "transition-reexport.pqkey"

        plain_wallet.exportpqprivkey(
            individual_address, str(transition_export))

        assert_equal(
            transition_export.read_bytes(),
            individual_record)

        plain_wallet.walletlock()

        self.log.info("Encrypted database record protection passed")

        # Corrupt only disposable copies of closed backup databases.
        # Never modify a loaded wallet database.

        def corrupt_copy(name, backup, operation):
            path = node.wallets_path / name
            path.mkdir()

            filename = path / "wallet.dat"
            shutil.copyfile(backup, filename)

            with closing(sqlite3.connect(filename)) as db, db:
                operation(db)

        def flip_byte(db, key, offset):
            row = db.execute(
                "SELECT value FROM main WHERE key=?", (key,)
            ).fetchone()

            assert row is not None

            value = bytearray(row[0])
            value[offset] ^= 1

            db.execute(
                "UPDATE main SET value=? WHERE key=?",
                (bytes(value), key))

        corruption_cases = (
            (
                "missing-key",
                lambda db: db.execute(
                    "DELETE FROM main WHERE key=?", (plain_key,))
            ),
            (
                "missing-count",
                lambda db: db.execute(
                    "DELETE FROM main WHERE key=?", (count_key,))
            ),
            (
                "incorrect-count",
                lambda db: db.execute(
                    "UPDATE main SET value=? WHERE key=?",
                    (b"\x02\x00\x00\x00", count_key))
            ),
            (
                "invalid-version",
                lambda db: flip_byte(db, plain_key, 0)
            ),
            (
                "invalid-seed",
                lambda db: flip_byte(db, plain_key, 6)
            ),
            (
                "invalid-encryption-state",
                lambda db: flip_byte(db, plain_key, 4)
            ),
        )

        for case, operation in corruption_cases:
            name = f"individual-corrupt-{case}"

            corrupt_copy(name, plain_backup, operation)

            assert_raises_rpc_error(
                -4, "Wallet loading failed",
                node.loadwallet, name)

            assert name not in node.listwallets()

            self.log.info(f"Rejected imported-key corruption: {case}")

        # Ciphertext corruption is authenticated when unlocking.
        name = "individual-corrupt-ciphertext"

        corrupt_copy(
            name, encrypted_backup,
            lambda db: flip_byte(db, encrypted_key, 6))

        node.loadwallet(name)
        corrupted = node.get_wallet_rpc(name)

        assert_equal(
            corrupted.getwalletinfo()["unlocked_until"], 0)

        try:
            corrupted.walletpassphrase(
                "individual-test-passphrase", 600)
        except JSONRPCException as error:
            assert error.error["code"] in (-14, -4), error.error
        else:
            raise AssertionError(
                "Corrupted imported ciphertext allowed wallet unlock")

        assert_equal(
            corrupted.getwalletinfo()["unlocked_until"], 0)

        assert_raises_rpc_error(
            -13, "",
            corrupted.exportpqprivkey,
            individual_address,
            str(directory / "corrupt-ciphertext-export.pqkey"))

        node.unloadwallet(name)

        self.log.info("Imported key database corruption rejection passed")
        self.log.info("Extended individual PQ security qualification passed")

        self.log.info("Qualifying authenticated MercaWeave portability")

        import hashlib
        import hmac

        node.createwallet(wallet_name="group_portable_source")
        grouped = node.get_wallet_rpc("group_portable_source")

        early_group = directory / "group-early.pqgroup"
        full_group = directory / "group-full.pqgroup"
        group_seed = directory / "group-master.pqseed"

        first = grouped.getnewmercaweaveaddress()
        grouped.exportmercaweave(str(early_group))
        grouped.exportpqseed(str(group_seed))

        # Exercise the 64-address rollover and all purpose domains.
        receive_addresses = [first] + [
            grouped.getnewmercaweaveaddress()
            for _ in range(64)
        ]

        change_address = grouped.getnewmercaweaveaddress(
            "", 7, "change")

        mining_group = grouped.getnewmercaweaveaddress(
            "", 7, "mining")

        other_account = grouped.getnewmercaweaveaddress(
            "", 4294967295, "receive")

        addresses = receive_addresses + [
            change_address, mining_group, other_account,
        ]

        assert_equal(len(set(addresses)), 68)

        assert_equal(
            grouped.getaddressinfo(receive_addresses[63])[
                "pq_address_index"], 63)

        assert_equal(
            grouped.getaddressinfo(receive_addresses[64])[
                "pq_address_index"], 0)

        assert_equal(
            grouped.getaddressinfo(receive_addresses[64])[
                "pq_group_index"], 1)

        assert_equal(
            grouped.exportmercaweave(str(full_group)),
            {"exported": True})

        raw_group = full_group.read_bytes()
        raw_seed = group_seed.read_bytes()

        # Independent serialization and authentication verification.
        assert_equal(raw_group[:8], b"MCAPQGRP")
        assert_equal(struct.unpack_from("<III", raw_group, 8),
                     (1, 1, 1))
        assert_equal(raw_group[20:52], raw_seed[12:44])
        assert_equal(raw_group[52], 68)
        assert_equal(len(raw_group), 53 + 68 * 1997 + 48)

        master = raw_seed[64:96]
        domain = b"Mercatura/PQGroupCWalletRecords/v1"

        assert_equal(
            hmac.new(master, domain + raw_group[12:-48],
                     hashlib.sha3_384).digest(),
            raw_group[-48:])

        assert_raises_rpc_error(
            -4, "authentication failed",
            recipient.importmercaweave, str(full_group))

        assert_raises_rpc_error(
            -4, "Existing destinations are never overwritten",
            grouped.exportmercaweave, str(full_group))

        # Create historical deposits before importing ownership.
        grouped_funding = funder.sendmany("", {
            receive_addresses[0]: Decimal("2.00"),
            receive_addresses[1]: Decimal("2.00"),
            receive_addresses[64]: Decimal("2.00"),
        })

        self.mine(mining_address, 1)

        for encrypted_group in (False, True):
            name = f"group-portable-target-{encrypted_group}"
            password = "disposable-group-portability-passphrase"

            node.createwallet(
                wallet_name=name,
                blank=True,
                passphrase=password if encrypted_group else "")

            target = node.get_wallet_rpc(name)

            if encrypted_group:
                target.walletpassphrase(password, 600)

            target.importpqseed(str(group_seed))

            # Corruption with an invalid MAC.
            damaged = bytearray(raw_group)
            damaged[-1] ^= 1

            # Corruption with a valid MAC but an invalid derived nonce.
            forged = bytearray(raw_group)
            forged[53 + 1997 - 1] ^= 1
            forged[-48:] = hmac.new(
                master, domain + forged[12:-48],
                hashlib.sha3_384).digest()

            # Wrong-network record.
            wrong_network = bytearray(raw_group)
            wrong_network[20] ^= 1

            # Trailing bytes and unsupported format version.
            wrong_version = bytearray(raw_group)
            wrong_version[8] = 2

            for suffix, contents in (
                ("mac", damaged),
                ("derived", forged),
                ("network", wrong_network),
                ("trailing", raw_group + b"\x00"),
                ("version", wrong_version),
            ):
                bad = directory / f"{name}-{suffix}.pqgroup"

                # Copy the protected file's platform-specific security
                # by creating it through the protected directory.
                with open(bad, "xb") as handle:
                    handle.write(contents)

                if os.name != "nt":
                    bad.chmod(0o600)
                else:
                    # Python-created files may default to the Administrators owner.
                    subprocess.check_call([
                        "icacls", str(bad),
                        "/setowner", f"*{owner_sid}",
                    ])
                    subprocess.check_call([
                        "icacls", str(bad),
                        "/inheritance:r",
                        "/grant:r", f"*{owner_sid}:F",
                    ])

                expected_error = (
                    "deterministic record verification failed"
                    if suffix == "derived" else
                    "authentication failed"
                    if suffix == "mac" else
                    "Invalid or wrong-network"
                )

                assert_raises_rpc_error(
                    -4, expected_error,
                    target.importmercaweave, str(bad))

            assert_equal(
                target.importmercaweave(str(early_group)),
                {"imported": True, "pq_recovery_pending": True})

            assert target.getaddressinfo(first)["ismine"]
            assert not target.getaddressinfo(
                receive_addresses[64])["ismine"]

            assert_equal(
                target.importmercaweave(str(full_group)),
                {"imported": True, "pq_recovery_pending": True})

            for address in addresses:
                info = target.getaddressinfo(address)
                assert info["ismine"]
                assert info["pq_group_authenticated"]

            assert_raises_rpc_error(
                -4, "reduce or conflict",
                target.importmercaweave, str(early_group))

            # The same forged record must also be rejected
            # by the existing authenticated range conflict check.
            assert_raises_rpc_error(
                -4, "reduce or conflict",
                target.importmercaweave,
                str(directory / f"{name}-derived.pqgroup"))


            assert_equal(
                target.getwalletinfo()["accounting_complete"], False)

            assert_raises_rpc_error(
                -4, "", target.getbalance)

            # Persistent recovery must survive unload/reload.
            node.unloadwallet(name)
            node.loadwallet(name)
            target = node.get_wallet_rpc(name)

            assert_equal(
                target.getwalletinfo()["pq_recovery_pending"], True)

            assert_equal(
                target.getwalletinfo()["pq_group_catchup_pending"], True)

            assert target.getaddressinfo(first)["ismine"]

            self.log.info(
                f"Qualifying pending grouped recovery across node restart: "
                f"encrypted={encrypted_group}")

            self.restart_node(0)
            node = self.nodes[0]

            # Node restart regenerates RPC authentication credentials.
            # Reacquire every wallet proxy used after the restart.
            for wallet_name in (
                    name, "portable_recipient", "group_portable_source"):
                if wallet_name not in node.listwallets():
                    node.loadwallet(wallet_name)

            target = node.get_wallet_rpc(name)
            recipient = node.get_wallet_rpc("portable_recipient")
            grouped = node.get_wallet_rpc("group_portable_source")

            info = target.getwalletinfo()
            assert_equal(info["pq_recovery_pending"], True)
            assert_equal(info["pq_group_catchup_pending"], True)
            assert_equal(info["accounting_complete"], False)

            assert_raises_rpc_error(-4, "", target.getbalance)

            for address in addresses:
                info = target.getaddressinfo(address)
                assert info["ismine"]
                assert info["pq_group_authenticated"]

            if encrypted_group:
                assert_raises_rpc_error(
                    -13, "",
                    target.importmercaweave, str(full_group))

                target.walletpassphrase(password, 600)

            target.rescanblockchain()

            assert_equal(
                target.getwalletinfo()["pq_recovery_pending"], False)

            assert_equal(
                target.getwalletinfo()["pq_group_catchup_pending"], False)

            assert_equal(
                target.getwalletinfo()["accounting_complete"], True)

            assert_equal(target.getbalance(), Decimal("6.00"))

            self.log.info(
                f"Qualifying completed grouped recovery across node restart: "
                f"encrypted={encrypted_group}")

            self.restart_node(0)
            node = self.nodes[0]

            # Node restart regenerates RPC authentication credentials.
            # Reacquire every wallet proxy used after the restart.
            for wallet_name in (
                    name, "portable_recipient", "group_portable_source"):
                if wallet_name not in node.listwallets():
                    node.loadwallet(wallet_name)

            target = node.get_wallet_rpc(name)
            recipient = node.get_wallet_rpc("portable_recipient")
            grouped = node.get_wallet_rpc("group_portable_source")

            # Startup deliberately marks grouped catchup pending
            # until the persisted cursor is reconciled with the active
            # chain. The background worker must complete this without
            # manual rescanning or access to private key material.
            assert_equal(
                target.getwalletinfo()["pq_recovery_pending"], False)

            if encrypted_group:
                assert_equal(
                    target.getwalletinfo()["unlocked_until"], 0)

            self.wait_until(
                lambda: not target.getwalletinfo()[
                    "pq_group_catchup_pending"],
                timeout=30)

            info = target.getwalletinfo()
            assert_equal(info["pq_recovery_pending"], False)
            assert_equal(info["pq_group_catchup_pending"], False)
            assert_equal(info["accounting_complete"], True)
            assert_equal(target.getbalance(), Decimal("6.00"))

            if encrypted_group:
                assert_equal(
                    target.getwalletinfo()["unlocked_until"], 0)

            self.log.info(
                f"Automatic grouped startup reconciliation passed: "
                f"encrypted={encrypted_group}")

            for address in addresses:
                info = target.getaddressinfo(address)
                assert info["ismine"]
                assert info["pq_group_authenticated"]

            if encrypted_group:
                target.walletpassphrase(password, 600)

            # Identical imports must not restart recovery.
            assert_equal(
                target.importmercaweave(str(full_group)),
                {"imported": True, "pq_recovery_pending": False})

            exported = directory / f"{name}-roundtrip.pqgroup"
            target.exportmercaweave(str(exported))
            assert_equal(exported.read_bytes(), raw_group)

            # Verify raw and PSBT signing using recovered group keys.
            coins = [
                coin for coin in target.listunspent()
                if coin["txid"] == grouped_funding
            ]

            assert_equal(len(coins), 3)

            inputs = [
                {"txid": coin["txid"], "vout": coin["vout"]}
                for coin in coins
            ]

            outputs = {recipient.getnewaddress(): Decimal("5.50")}

            unsigned = node.createrawtransaction(inputs, outputs)
            signed = target.signrawtransactionwithwallet(unsigned)

            assert signed["complete"]
            assert node.testmempoolaccept([signed["hex"]])[0]["allowed"]

            psbt = node.createpsbt(inputs, outputs)
            processed = target.walletprocesspsbt(psbt)
            assert processed["complete"]

            finalized = node.finalizepsbt(processed["psbt"])
            assert finalized["complete"]
            assert node.testmempoolaccept(
                [finalized["hex"]])[0]["allowed"]

            # Check next-address derivation without spending the
            # shared fixture deposits before the second restore.
            next_address = target.getnewmercaweaveaddress()

            if not encrypted_group:
                expected_next = grouped.getnewmercaweaveaddress()

            assert_equal(next_address, expected_next)

            if encrypted_group:
                # Both restores have now independently qualified
                # signing against the shared historical deposits.
                # Broadcast only after the final restore.
                spending_txid = node.sendrawtransaction(
                    finalized["hex"])

                self.mine(mining_address, 1)

                assert target.gettransaction(
                    spending_txid)["confirmations"] >= 1

                assert_equal(
                    target.getbalance(), Decimal("0.00"))

                target.walletlock()

            node.unloadwallet(name)

        self.log.info("Authenticated MercaWeave portability passed")




if __name__ == "__main__":
    MercaturaPQPortableTest(__file__).main()
