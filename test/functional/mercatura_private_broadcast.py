#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.

"""Inspect, abort and relay signed native and grouped spends over a PQ proxy route."""

from decimal import Decimal

from test_framework.messages import CAddress
from test_framework.socks5 import start_socks5_server
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port


class MercaturaPrivateBroadcastTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.disable_autoconnect = False
        self.uses_wallet = True
        self.wallet_names = []
        self.proxy = None
        args = ["-pqp2p=required", "-mercaweaveheight=0", "-keypool=5"]
        self.extra_args = [args + ["-maxconnections=0"], args + ["-connect=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.proxy = start_socks5_server(lambda address, port: {
            "actual_to_addr": "127.0.0.1", "actual_to_port": p2p_port(1),
        } if address.endswith(".onion") else None)
        host, port = self.proxy.conf.addr
        self.extra_args[0] += ["-privatebroadcast=1", f"-onion={host}:{port}", "-test=addrman"]
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def shutdown(self):
        try:
            return super().shutdown()
        finally:
            if self.proxy:
                self.proxy.stop()

    def run_test(self):
        sender, recipient = self.nodes
        sender.createwallet("private")
        wallet = sender.get_wallet_rpc("private")
        native = wallet.getnewaddress()
        grouped = wallet.getnewaddress("", "mercaweave")
        for address in (native, grouped):
            self.generatetoaddress(sender, 1, address)
        for _ in range(10):
            self.generatetodescriptor(sender, 10, "raw(51)")
        self.disconnect_nodes(0, 1)
        sender.setnetworkactive(False)

        pending = set()
        for address in (native, grouped):
            utxo, = wallet.listunspent(1, 999, [address])
            raw = wallet.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}],
                                              [{native: utxo["amount"] - Decimal("0.50")}])
            signed = wallet.signrawtransactionwithwallet(raw)
            assert signed["complete"]
            txid = sender.sendrawtransaction(signed["hex"])
            assert_equal(sender.sendrawtransaction(signed["hex"]), txid)
            pending.add(txid)

        assert_equal(sender.getrawmempool(), [])
        snapshot = sender.getprivatebroadcastinfo()
        assert_equal({item["txid"] for item in snapshot["transactions"]}, pending)
        for item in snapshot["transactions"]:
            assert_equal(item["status"], "queued")
            assert_equal(item["attempts_remaining"], 32)
            assert_equal(item["peers"], [])

        first_batch, second_batch = sender.batch([
            {"jsonrpc": "2.0", "id": item, "method": "getprivatebroadcastinfo", "params": [1]}
            for item in (1, 2)
        ])
        assert_equal(len(first_batch["result"]["transactions"]), 1)
        assert_equal(second_batch["error"]["code"], -38)

        first = sender.getprivatebroadcastinfo(limit=1)
        second = sender.getprivatebroadcastinfo(limit=1, cursor=first["next_cursor"])
        assert "next_cursor" not in second
        assert_equal({first["transactions"][0]["txid"], second["transactions"][0]["txid"]}, pending)
        removed = first["transactions"][0]
        sender.abortprivatebroadcast(removed["wtxid"])
        assert_raises_rpc_error(-8, "cursor expired", sender.getprivatebroadcastinfo, 1, first["next_cursor"])
        assert_equal(sender.sendrawtransaction(removed["hex"]), removed["txid"])

        self.fill_node_addrman(node_index=0, address_types_to_add=[CAddress.NET_TORV3])
        sender.setnetworkactive(True)
        self.wait_until(lambda: set(recipient.getrawmempool()) == pending, timeout=180)
        mined, = self.generatetodescriptor(recipient, 1, "raw(51)", sync_fun=lambda: None)
        assert_equal(set(recipient.getblock(mined)["tx"][1:]), pending)
        sender.submitblock(recipient.getblock(mined, 0))
        sender.syncwithvalidationinterfacequeue()
        assert_equal(sender.getbestblockhash(), mined)
        assert_equal(sender.getprivatebroadcastinfo()["transactions"], [])


if __name__ == "__main__":
    MercaturaPrivateBroadcastTest(__file__).main()
