#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license.
"""Actual pruning, persistent incomplete grouped recovery, and local block reimport."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from decimal import Decimal
from pathlib import Path
import json
import sqlite3
import struct

from test_framework.address import address_to_scriptpubkey
from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COIN, CTxOut
from test_framework.p2p import MAGIC_BYTES
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy


class RecoveryPruneTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.uses_wallet = True
        self.wallet_names = [False, False]
        self.rpc_timeout = 240
        common = ["-mercaweaveheight=0", "-pqp2p=required", "-dnsseed=0", "-fixedseeds=0"]
        self.extra_args = [common + ["-fastprune=1", "-prune=1"], common]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def assert_accounting_complete(self, wallet, expected):
        info = wallet.getwalletinfo()
        recovery = info["mercaweave_recovery"]
        for field in (
            "authentication_pending",
            "authentication_failed",
            "catchup_pending",
            "catchup_in_progress",
        ):
            assert_equal(type(recovery[field]), bool)
        assert_equal(recovery["authentication_pending"],
                     info["pq_group_authentication_pending"])
        assert_equal(recovery["catchup_pending"],
                     info["pq_group_catchup_pending"])
        assert_equal(recovery["error"], info["pq_group_catchup_error"])
        assert_equal(recovery["authentication_failed"], False)

        if recovery["authentication_pending"]:
            status = "authentication_pending"
        elif recovery["catchup_in_progress"]:
            status = "catchup_in_progress"
        elif recovery["catchup_pending"]:
            status = "catchup_error" if recovery["error"] else "catchup_pending"
        else:
            status = "complete"
        assert_equal(recovery["status"], status)

        if expected or recovery["authentication_pending"]:
            assert "checkpoint_hash" not in recovery
            assert "checkpoint_height" not in recovery
        if "checkpoint_hash" in recovery:
            assert_equal(len(recovery["checkpoint_hash"]), 64)
            int(recovery["checkpoint_hash"], 16)
        if "checkpoint_height" in recovery:
            assert "checkpoint_hash" in recovery
            assert_equal(type(recovery["checkpoint_height"]), int)
            assert recovery["checkpoint_height"] >= 0
        assert_equal(type(info["accounting_complete"]), bool)
        assert_equal(info["accounting_complete"], expected)
        assert_equal(
            info["accounting_complete"],
            not info["pq_group_authentication_pending"]
            and not info["pq_group_catchup_pending"],
        )

    def accounting_errors(self, phase):
        def client(method):
            wallet = get_rpc_proxy(self.nodes[0].url.rstrip("/") + "/wallet/recover", 0, timeout=30)
            args = {"getreceivedbyaddress": [self.group], "getreceivedbylabel": [""], "gettransaction": [self.native_id]}.get(method, [])
            for _ in range(25):
                assert_raises_rpc_error(-4, "accounting incomplete", getattr(wallet, method), *args)
            return 25
        with ThreadPoolExecutor(max_workers=9) as pool:
            count = sum(pool.map(client, ["getbalance", "getbalances", "listtransactions", "listsinceblock", "getreceivedbyaddress", "getreceivedbylabel", "listreceivedbyaddress", "listreceivedbylabel", "gettransaction"]))
        self.log.info(f"PRUNED ACCOUNTING {phase}: clients=9 requests={count} expected_errors={count}")
        return count

    def run_test(self):
        node, archive = self.nodes
        node.createwallet("miner", load_on_startup=True)
        node.createwallet("recover", load_on_startup=True)
        miner, owner = node.get_wallet_rpc("miner"), node.get_wallet_rpc("recover")
        mining, native = miner.getnewaddress(), owner.getnewaddress()
        group = owner.getnewmercaweaveaddress()
        self.group = group
        self.assert_accounting_complete(miner, True)
        self.assert_accounting_complete(owner, True)
        password = "disposable-pruning-qualification"
        owner.encryptwallet(password)
        node.unloadwallet("recover")
        # Existing legacy migration fixture: remove only the public certificate
        # while the owned test database is closed, retaining authenticated ranges.
        with closing(sqlite3.connect(node.wallets_path / "recover" / "wallet.dat")) as db, db:
            keys = [k for k, in db.execute("SELECT key FROM main") if b"mercaturapqgroupmonitoring" in k]
            assert_equal(len(keys), 1)
            db.execute("DELETE FROM main WHERE key=?", (keys[0],))
        node.loadwallet("recover")
        owner = node.get_wallet_rpc("recover")
        assert owner.getwalletinfo()["pq_group_authentication_pending"]
        self.assert_accounting_complete(owner, False)
        template = node.getblocktemplate({"rules": ["segwit"]})
        coinbase = create_coinbase(template["height"])
        coinbase.vout = [
            CTxOut(2 * COIN, address_to_scriptpubkey(group)),
            CTxOut(template["coinbasevalue"] - 2 * COIN, address_to_scriptpubkey(mining)),
            CTxOut(0, CScript([OP_RETURN, bytes(65536)])),
        ]
        block = create_block(coinbase=coinbase, tmpl=template)
        add_witness_commitment(block)
        self.solve_mercatura_block(node, block)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(archive.submitblock(block.serialize().hex()), None)
        self.sync_all()
        receipt_hash = node.getblockhash(1)
        receipt_id = node.getblock(receipt_hash)["tx"][0]
        # Keep the known Standard PQ receipt in a different transaction. Merely
        # authenticating the grouped range must not discover the missing receipt
        # by inspecting an already-stored mixed transaction.
        template = node.getblocktemplate({"rules": ["segwit"]})
        native_coinbase = create_coinbase(template["height"])
        native_coinbase.vout = [CTxOut(COIN, address_to_scriptpubkey(native)),
                               CTxOut(template["coinbasevalue"] - COIN, address_to_scriptpubkey(mining))]
        native_block = create_block(coinbase=native_coinbase, tmpl=template)
        add_witness_commitment(native_block)
        self.solve_mercatura_block(node, native_block)
        assert_equal(node.submitblock(native_block.serialize().hex()), None)
        assert_equal(archive.submitblock(native_block.serialize().hex()), None)
        native_id = node.getblock(node.getblockhash(2))["tx"][0]
        self.native_id = native_id
        early_file = node.blocks_path / "blk00001.dat"
        assert early_file.exists()
        for _ in range(30):
            self.generatetoaddress(node, 10, mining)
        ordinary_expected = miner.getbalance()
        assert ordinary_expected > 0
        assert node.pruneblockchain(1) >= 1
        assert not early_file.exists()
        assert node.getblockchaininfo()["pruned"]
        assert_raises_rpc_error(-1, "pruned", node.getblock, receipt_hash, 0)
        owner.walletpassphrase(password, 120)
        owner.walletlock()
        def failed():
            info = owner.getwalletinfo()
            return not info["pq_group_authentication_pending"] and info["pq_group_catchup_pending"] and bool(info["pq_group_catchup_error"])
        self.wait_until(failed)
        self.assert_accounting_complete(owner, False)
        self.assert_accounting_complete(miner, True)
        assert owner.getaddressinfo(group)["pq_group_authenticated"]
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", owner.gettransaction, receipt_id)
        assert_raises_rpc_error(-4, "accounting incomplete", owner.gettransaction, native_id)
        # A rejected implicit sweep cannot mutate history, locks, or the mempool.
        before = (owner.getwalletinfo()["txcount"], owner.listlockunspent(), node.getrawmempool())
        opts = {"psbt": True, "fee_rate": Decimal("0.001")}
        assert_raises_rpc_error(-4, "accounting incomplete", owner.sendall, [mining], options=opts)
        assert_equal((owner.getwalletinfo()["txcount"], owner.listlockunspent(), node.getrawmempool()), before)
        # Explicit Standard PQ selection works despite unrelated pruned history.
        explicit = dict(opts, inputs=[{"txid": native_id, "vout": 0}])
        owner.walletpassphrase(password, 120)
        sweep = node.decodepsbt(owner.sendall([mining], options=explicit)["psbt"])
        owner.walletlock()
        assert_equal([(i["txid"], i["vout"]) for i in sweep["tx"]["vin"]], [(native_id, 0)])
        assert_equal(sum(o["value"] for o in sweep["tx"]["vout"]) + sweep["fee"], Decimal("1.00"))
        requests = self.accounting_errors("actual-pruning-failure")
        for phase in ("daemon-restart", "wallet-reload"):
            if phase == "daemon-restart":
                self.restart_node(0)
                self.connect_nodes(0, 1)
            else:
                node.unloadwallet("recover")
                node.loadwallet("recover")
            owner = node.get_wallet_rpc("recover")
            self.wait_until(failed)
            self.assert_accounting_complete(owner, False)
            self.assert_accounting_complete(node.get_wallet_rpc("miner"), True)
            assert_equal(owner.getwalletinfo()["unlocked_until"], 0)
            assert owner.getaddressinfo(group)["pq_group_authenticated"]
            requests += self.accounting_errors(phase)
            assert_equal(node.get_wallet_rpc("miner").getbalance(), ordinary_expected)
        # Reimport independently retained raw blocks through supported -loadblock.
        # P2P fetch of the pruned genesis hits an existing anti-DoS header-work
        # rejection in this build; do not weaken that protection for the test.
        history_file = Path(self.options.tmpdir) / "historical-blocks.dat"
        restored = []
        with history_file.open("wb") as output:
            for height in range(2):
                blockhash = archive.getblockhash(height)
                try:
                    node.getblock(blockhash, 0)
                except JSONRPCException as e:
                    assert_equal(e.error["code"], -1)
                    raw = bytes.fromhex(archive.getblock(blockhash, 0))
                    output.write(MAGIC_BYTES["regtest"] + struct.pack("<I", len(raw)) + raw)
                    restored.append(height)
        assert 1 in restored
        self.restart_node(0, self.extra_args[0] + [f"-loadblock={history_file}"])
        owner = node.get_wallet_rpc("recover")
        self.wait_until(lambda: not owner.getwalletinfo()["pq_group_catchup_pending"], timeout=120)
        assert_equal(owner.getwalletinfo()["pq_group_catchup_error"], "")
        self.assert_accounting_complete(owner, True)
        assert_equal(owner.getbalance(), Decimal("3.00"))
        assert_equal(owner.getbalances()["mine"]["trusted"], Decimal("3.00"))
        assert_equal(owner.getreceivedbyaddress(group), Decimal("2.00"))
        assert_equal(owner.getreceivedbyaddress(native), Decimal("1.00"))
        assert_equal(owner.getreceivedbylabel(""), Decimal("3.00"))
        assert_equal(owner.listreceivedbylabel()[0]["amount"], Decimal("3.00"))
        assert_equal(sum(row["amount"] for row in owner.listreceivedbyaddress()), Decimal("3.00"))
        assert_equal(owner.getreceivedbylabel("", 1000), Decimal("0.00"))
        assert_equal(owner.listreceivedbyaddress(1000), [])
        assert all(row["amount"] == 0 for row in owner.listreceivedbyaddress(1000, True))
        assert_equal(owner.gettransaction(native_id, True, True)["amount"], Decimal("1.00"))
        assert "decoded" in owner.gettransaction(native_id, True, True)
        # Both discovered ownership types must participate in the recovered sweep.
        owner.walletpassphrase(password, 120)
        sweep = node.decodepsbt(owner.sendall([mining], options=opts)["psbt"])
        assert_equal({(i["txid"], i["vout"]) for i in sweep["tx"]["vin"]}, {(native_id, 0), (receipt_id, 0)})
        assert_equal(sum(o["value"] for o in sweep["tx"]["vout"]) + sweep["fee"], Decimal("3.00"))
        owner.walletlock()
        self.assert_accounting_complete(owner, True)
        for history in (owner.listtransactions(), owner.listsinceblock()["transactions"]):
            for txid, amount in ((receipt_id, Decimal("2.00")), (native_id, Decimal("1.00"))):
                incoming = [t for t in history if t["txid"] == txid and t["confirmations"] > 0]
                assert_equal(sum((t["amount"] for t in incoming), Decimal(0)), amount)
        result = {"actual_pruning": True, "missing_receipt_height": 1, "restored_heights": restored, "restoration": "supported -loadblock",
                  "clients": 9, "incomplete_requests": requests, "expected_errors": requests,
                  "final_balance_MCA": "3.00", "receipt_txid": receipt_id, "native_txid": native_id, "history_rpc_checks": 4,
                  "restart_and_reload": True, "authenticated_locked_recovery": True}
        Path(self.options.tmpdir, "qualification.json").write_text(json.dumps(result, indent=2))
        self.log.info("ACTUAL PRUNING QUALIFICATION " + json.dumps(result, sort_keys=True))



if __name__ == "__main__":
    RecoveryPruneTest(__file__).main()
