#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura developers
# Distributed under the MIT software license.

"""Qualify Mercatura emission reporting against live chain state."""

from decimal import Decimal

from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class MercaturaEmissionInfoTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = False

    def check_snapshot(self, node):
        info = node.getemissioninfo()
        height = node.getblockcount()

        assert_equal(set(info), {
            "height", "bestblockhash", "phase", "current",
            "next", "bootstrap", "controller", "parameters",
        })

        assert_equal(info["height"], height)
        assert_equal(info["bestblockhash"], node.getbestblockhash())
        assert_equal(info["phase"], "genesis" if height == 0 else "bootstrap")

        current = info["current"]
        candidate = info["next"]
        bootstrap = info["bootstrap"]
        controller = info["controller"]
        params = info["parameters"]

        assert_equal(current["controller_initialized"], False)
        assert_equal(candidate["controller_initialized"], False)
        assert_equal(candidate["height"], height + 1)
        assert_equal(candidate["phase"], "bootstrap")

        assert type(candidate["subsidy"]) is int
        assert candidate["subsidy"] > 0
        assert_equal(candidate["at_floor"], False)
        assert_equal(candidate["at_ceiling"], False)

        assert_equal(params, {
            "adaptive_activation_height": 311041,
            "subsidy_floor": 23782,
            "subsidy_ceiling": 999999999999999999,
            "base_units_per_mca": 100,
            "short_ema_divisor": 4033,
            "long_ema_divisor": 103681,
            "controller_divisor": 840960,
            "d_plus_q48": "298750599",
            "d_minus_q48": "-536170157",
            "fraction_bits": 48,
        })

        assert_equal(bootstrap["first_height"], 1)
        assert_equal(bootstrap["midpoint_height"], 155520)
        assert_equal(bootstrap["last_height"], 311040)
        assert_equal(bootstrap["completed_blocks"], height)
        assert_equal(bootstrap["remaining_blocks"], 311040 - height)
        assert_equal(bootstrap["total_scheduled_issuance"], 2000000000000)
        assert type(bootstrap["scheduled_cumulative_issuance"]) is int

        if height == 0:
            assert_equal(current, {"controller_initialized": False})
            assert_equal(controller, {})
            assert_equal(bootstrap["scheduled_cumulative_issuance"], 0)
            assert_equal(candidate["subsidy"], 2378234)
        else:
            assert type(current["subsidy"]) is int
            assert current["subsidy"] > 0
            assert_equal(current["at_floor"], False)
            assert_equal(current["at_ceiling"], False)

            assert_equal(set(controller), {"s_q48", "l_q48"})

            for value in controller.values():
                assert type(value) is str
                assert_equal(str(int(value)), value)
                assert -(2**63) <= int(value) < 2**63

            stats = node.getblockstats(height, ["subsidy"])
            assert_equal(current["subsidy"], stats["subsidy"])

        template = node.getblocktemplate({"rules": ["segwit"]})

        assert_equal(template["height"], candidate["height"])
        assert_equal(template["previousblockhash"], info["bestblockhash"])
        assert_equal(template["subsidy"], candidate["subsidy"])

        return info

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Check RPC registration and help")
        assert "getemissioninfo" in node.help()
        help_text = node.help("getemissioninfo")

        for term in ("base units", "Q16.48", "circulating supply"):
            assert term in help_text

        assert_raises_rpc_error(
            -1, None, node.getemissioninfo, 1
        )

        self.log.info("Check genesis emission snapshot")
        snapshots = {0: self.check_snapshot(node)}

        self.log.info("Mine blocks and verify cumulative scheduled issuance")

        for height in range(1, 7):
            previous = snapshots[height - 1]

            self.generatetodescriptor(node, 1, "raw(51)")
            current = self.check_snapshot(node)

            assert_equal(current["height"], height)
            assert_equal(
                current["current"]["subsidy"],
                previous["next"]["subsidy"],
            )
            assert_equal(
                current["bootstrap"]["scheduled_cumulative_issuance"],
                previous["bootstrap"]["scheduled_cumulative_issuance"]
                + current["current"]["subsidy"],
            )

            snapshots[height] = current

        self.log.info("Verify active-chain rollback and reconsideration")

        rollback_hash = snapshots[4]["bestblockhash"]

        node.invalidateblock(rollback_hash)
        assert_equal(self.check_snapshot(node), snapshots[3])

        node.reconsiderblock(rollback_hash)
        assert_equal(self.check_snapshot(node), snapshots[6])

        self.log.info("Verify deterministic state reconstruction after restart")

        self.restart_node(0)
        assert_equal(self.check_snapshot(node), snapshots[6])

        self.log.info("Verify deterministic state reconstruction after reindex")

        self.restart_node(0, extra_args=["-reindex"])
        self.wait_until(lambda: node.getbestblockhash() ==
                        snapshots[6]["bestblockhash"])
        assert_equal(self.check_snapshot(node), snapshots[6])

        self.log.info("Verify protocol subsidy is independent of miner underclaim")

        template = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(template["transactions"], [])
        commanded = template["subsidy"]

        coinbase = create_coinbase(
            template["height"],
            script_pubkey=CScript([OP_TRUE]),
            nValue=0,
        )
        coinbase.vout[0].nValue = commanded - 1

        block = create_block(
            int(template["previousblockhash"], 16),
            coinbase,
            template["curtime"],
        )
        block.nVersion = template["version"]
        block.nBits = int(template["bits"], 16)

        solved = node.solvemercaturablock(block.serialize().hex())
        block.nNonce = solved["nonce"]

        assert_equal(node.submitblock(block.serialize().hex()), None)

        underclaimed = self.check_snapshot(node)
        assert_equal(underclaimed["height"], 7)
        assert_equal(underclaimed["current"]["subsidy"], commanded)
        assert_equal(
            underclaimed["bootstrap"]["scheduled_cumulative_issuance"],
            snapshots[6]["bootstrap"]["scheduled_cumulative_issuance"]
            + commanded,
        )

        accepted = node.getblock(node.getbestblockhash(), 2)
        claimed = sum(
            (output["value"] for output in accepted["tx"][0]["vout"]),
            Decimal("0"),
        )
        assert_equal(claimed, Decimal(commanded - 1) / Decimal(100))

        self.log.info("Verify underclaimed block state survives restart")

        self.restart_node(0)
        assert_equal(self.check_snapshot(node), underclaimed)

        self.log.info("Mercatura emission information qualification passed")


if __name__ == "__main__":
    MercaturaEmissionInfoTest(__file__).main()
