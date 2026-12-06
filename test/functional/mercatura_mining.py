#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura developers
# Distributed under the MIT software license.

"""Mercatura native regtest mining functional test."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time
import subprocess

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_process_error, assert_raises_rpc_error, get_rpc_proxy


class MercaturaMiningTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = True

    def test_maxtries(self, address):
        node = self.nodes[0]
        for method, blocks_name, output_name, destination in (
            ("generatetoaddress", "nblocks", "address", address),
            ("generatetodescriptor", "num_blocks", "descriptor", f"addr({address})"),
        ):
            rpc = getattr(self, method)
            cli = getattr(node.cli, method)
            # Zero requested blocks exercises parsing without large workloads.
            assert_equal(rpc(node, 0, destination), [])
            for budget in (0, 1, 1000000, 2**31 - 1, 2**31, 2**32 - 1, 2**63 - 1, 2**63, 2**64 - 1):
                assert_equal(rpc(node, 0, destination, budget), [])
                assert_equal(cli(0, destination, budget), [])
                assert_equal(cli(**{blocks_name: 0, output_name: destination, "maxtries": budget}), [])
            for budget in (-1, -100, -(2**31), -(2**31) - 1, 2**64, 1.5):
                assert_raises_rpc_error(-8, "maxtries", rpc, node, 0, destination, budget)
                assert_raises_rpc_error(-8, "maxtries", cli, 0, destination, budget)
                assert_raises_rpc_error(-8, "maxtries", cli, **{blocks_name: 0, output_name: destination, "maxtries": budget})
            assert_raises_rpc_error(-3, "", rpc, node, 0, destination, "invalid")
            assert_raises_process_error(1, "Error parsing JSON", cli, 0, destination, "invalid")
            assert_raises_process_error(1, "Error parsing JSON", cli, **{blocks_name: 0, output_name: destination, "maxtries": "invalid"})
            # Deterministic exhaustion: no hash trials and no new block.
            assert_equal(rpc(node, 1, destination, 0), [])

    def test_live_shutdown(self, address):
        node = self.nodes[0]
        for method, destination in (("generatetoaddress", address), ("generatetodescriptor", f"addr({address})")):
            height = node.getblockcount()
            # Each worker owns its HTTP connection. Twenty blocks bound total
            # work even if interruption regresses; the budget itself is UINT64_MAX.
            rpc = get_rpc_proxy(node.url, node.index, timeout=30)
            with ThreadPoolExecutor(max_workers=1) as executor:
                work = executor.submit(getattr(rpc, method), 20, destination, 2**64 - 1)
                try:
                    self.wait_until(lambda: node.getblockcount() > height, timeout=30, check_interval=0.01)
                    assert not work.done(), "generation finished before interruption was exercised"
                finally:
                    started = time.monotonic()
                    self.stop_node(0)
                elapsed = time.monotonic() - started
                hashes = work.result(timeout=15)
            assert 0 < len(hashes) < 20
            assert elapsed < 15, f"{method} shutdown took {elapsed:.3f}s"
            self.start_node(0)
            assert_equal(node.getblockcount(), height + len(hashes))
            assert_equal(node.getbestblockhash(), hashes[-1])
            self.log.info(f"LIVE INTERRUPTION {method}: completed_blocks={len(hashes)} shutdown_seconds={elapsed:.3f}; server stopped and persisted tip matches RPC result")

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Daemon informational commands do not initialize data or read config")
        info_dir = Path(self.options.tmpdir) / "early-info"
        info_dir.mkdir()
        bad_config = info_dir / "invalid.conf"
        bad_config.write_text("this-is-not-a-valid-config-line\n", encoding="utf8")
        missing = info_dir / "missing-datadir"
        for flag in ("-h", "-help", "-help-debug", "-version"):
            for datadir in (info_dir, missing):
                result = subprocess.run(node.binaries.node_argv() + [flag, f"-datadir={datadir}", f"-conf={bad_config}"],
                                        capture_output=True, text=True, check=False)
                assert_equal(result.returncode, 0)
                assert_equal(result.stderr, "")
                assert "Mercatura Core daemon version" in result.stdout
                assert not missing.exists()
                assert_equal(sorted(path.name for path in info_dir.iterdir()), ["invalid.conf"])
        # Normal startup still validates the directory and configuration.
        result = subprocess.run(node.binaries.node_argv() + [f"-datadir={missing}"], capture_output=True, text=True, check=False)
        assert_equal(result.returncode, 1)
        assert "Specified data directory" in result.stderr
        result = subprocess.run(node.binaries.node_argv() + [f"-datadir={info_dir}", f"-conf={bad_config}"], capture_output=True, text=True, check=False)
        assert_equal(result.returncode, 1)
        assert "Error reading configuration file" in result.stderr

        self.log.info("Creating Mercatura PQ mining wallet")
        node.createwallet(wallet_name="miner")
        wallet = node.get_wallet_rpc("miner")

        mining_address = wallet.getnewaddress()
        self.log.info(f"Mining address: {mining_address}")

        assert mining_address.startswith("mcrt1z")
        assert_equal(node.getblockcount(), 0)

        self.test_maxtries(mining_address)
        assert_equal(node.getblockcount(), 0)

        self.log.info("Mining first Mercatura block")
        block_hashes = self.generatetoaddress(node, 1, mining_address)

        assert_equal(len(block_hashes), 1)
        assert_equal(node.getblockcount(), 1)
        assert_equal(node.getbestblockhash(), block_hashes[0])

        first_block = node.getblock(block_hashes[0])
        assert_equal(first_block["height"], 1)
        assert_equal(first_block["confirmations"], 1)

        self.log.info("Mining second Mercatura block")
        second_hashes = self.generatetoaddress(node, 1, mining_address)

        assert_equal(len(second_hashes), 1)
        assert_equal(node.getblockcount(), 2)
        assert_equal(node.getbestblockhash(), second_hashes[0])

        first_block = node.getblock(block_hashes[0])
        assert_equal(first_block["confirmations"], 2)

        bounded = self.generatetoaddress(node, 1, mining_address, 1)
        assert len(bounded) <= 1
        assert_equal(node.getblockcount(), 2 + len(bounded))
        self.test_live_shutdown(mining_address)
        self.log.info("Mercatura native regtest mining passed")


if __name__ == "__main__":
    MercaturaMiningTest(__file__).main()
