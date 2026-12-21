#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.

"""Recover index state when the coins database write is interrupted during a reorg."""

from http.client import RemoteDisconnected

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


INDEXES = ["-coinstatsindex=1", "-blockfilterindex=1", "-txindex=1", "-txospenderindex=1"]


class MercaturaIndexDurabilityTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def wait_indexes(self):
        node = self.nodes[0]

        def synced():
            entries = node.getindexinfo()
            height = node.getblockcount()
            return len(entries) == 4 and all(i["synced"] and i["best_block_height"] == height for i in entries.values())

        self.wait_until(synced)

    def compare_muhash(self):
        node = self.nodes[0]
        indexed = node.gettxoutsetinfo("muhash")
        scanned = node.gettxoutsetinfo("muhash", None, False)
        for name in ("bestblock", "height", "muhash", "total_amount", "txouts"):
            assert_equal(indexed[name], scanned[name])
        return indexed["bestblock"]

    def run_test(self):
        node = self.nodes[0]
        self.generatetodescriptor(node, 5, "raw(51)")
        self.restart_node(0, extra_args=INDEXES)
        self.wait_indexes()
        self.compare_muhash()

        stale = self.generatetodescriptor(node, 2, "raw(51)")
        self.wait_indexes()
        assert_equal(self.compare_muhash(), stale[-1])
        stale_filter = node.getblockfilter(stale[-1])
        stale_muhash = node.gettxoutsetinfo("muhash", stale[-1])["muhash"]
        self.restart_node(0, extra_args=INDEXES + ["-dbbatchsize=1", "-dbcrashratio=1"])
        node.invalidateblock(stale[0])
        replacement = self.generatetodescriptor(node, 3, "raw(52)")
        self.wait_indexes()
        try:
            node.gettxoutsetinfo("muhash")
        except (OSError, RemoteDisconnected, JSONRPCException):
            pass
        else:
            raise AssertionError("The partial coins database write did not terminate the node")
        self.wait_until(node.is_node_stopped)
        assert "Simulating a crash. Goodbye." in node.debug_log_path.read_text(encoding="utf8")

        self.start_node(0, extra_args=INDEXES)
        self.wait_indexes()
        assert_equal(self.compare_muhash(), replacement[-1])
        assert_equal(node.getblockfilter(stale[-1]), stale_filter)
        assert_equal(node.gettxoutsetinfo("muhash", stale[-1])["muhash"], stale_muhash)
        assert_equal(node.getblockheader(replacement[-1])["confirmations"], 1)
        assert_equal(node.getemissioninfo()["height"], node.getblockcount())


if __name__ == "__main__":
    MercaturaIndexDurabilityTest(__file__).main()
