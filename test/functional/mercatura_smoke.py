#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura developers
# Distributed under the MIT software license.

"""Basic Mercatura regtest node startup smoke test."""

import re

from test_framework.test_framework import BitcoinTestFramework


class MercaturaSmokeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]

        blockchain_info = node.getblockchaininfo()

        self.log.info("Verifying Mercatura regtest startup")
        assert blockchain_info["chain"] == "regtest"
        assert node.getblockcount() == 0

        genesis_hash = node.getblockhash(0)
        assert len(genesis_hash) == 64

        self.log.info(f"Mercatura regtest genesis: {genesis_hash}")
        self.test_maxconnections(node)

    def test_maxconnections(self, node):
        self.stop_node(0)
        node.assert_start_raises_init_error(
            extra_args=["-maxconnections=-1"],
            expected_msg="Error: -maxconnections must be greater or equal than zero",
        )
        with node.assert_debug_log(["Using at most 0 automatic connections"]):
            self.start_node(0, ["-maxconnections=0", "-listen=0", "-nobind"])
        self.stop_node(0)
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["the maximum supported"]):
            self.start_node(0, ["-maxconnections=2000"])
        self.stop_node(0, expected_stderr=re.compile(r"^$|Warning: Reducing -maxconnections from 2000 to \d+, because of system limitations\."))
        for requested, reported in [(2001, 2001), (4294967296, 4294967296), (10**30, 2**63 - 1)]:
            warning = f"Reducing -maxconnections from {reported} to 2000, the maximum supported."
            with node.assert_debug_log([warning]):
                self.start_node(0, [f"-maxconnections={requested}"])
            self.stop_node(0, expected_stderr=re.compile(re.escape(f"Warning: {warning}")))
        self.start_node(0)


if __name__ == "__main__":
    MercaturaSmokeTest(__file__).main()
