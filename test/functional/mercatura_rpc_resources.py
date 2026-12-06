#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license.
"""Verify native transaction resource reporting across RPC interfaces."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


RESOURCE_FIELDS = (
    "size",
    "capacity_bytes",
    "weight",
    "bip141_vsize",
)

CONTEXT_FIELDS = (
    "fee_size",
    "sigop_cost",
)


class MercaturaRPCResourcesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = True
        self.wallet_names = [False]
        self.extra_args = [[
            "-mercaweaveheight=0",
            "-connect=0",
            "-bytespersigop=20",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_raw_resources(self, decoded, raw):
        size = len(bytes.fromhex(raw))

        assert_equal(decoded["size"], size)
        assert_equal(decoded["vsize"], size)
        assert_equal(decoded["capacity_bytes"], size)
        assert_equal(
            decoded["bip141_vsize"],
            (decoded["weight"] + 3) // 4,
        )
        assert decoded["bip141_vsize"] < size

        for field in RESOURCE_FIELDS:
            assert_equal(type(decoded[field]), int)

        for field in CONTEXT_FIELDS:
            assert field not in decoded

    def compare_resources(self, actual, expected):
        for field in RESOURCE_FIELDS:
            assert_equal(actual[field], expected[field])
            assert_equal(type(actual[field]), int)

    def make_spend(self, node, wallet, utxos, recipient, fee):
        total = sum(u["amount"] for u in utxos)

        raw = node.createrawtransaction(
            [
                {"txid": u["txid"], "vout": u["vout"]}
                for u in utxos
            ],
            {recipient: total - fee},
        )

        psbt = node.converttopsbt(raw)
        signed = wallet.walletprocesspsbt(psbt)
        assert_equal(signed["complete"], True)

        finalized = node.finalizepsbt(signed["psbt"])
        assert_equal(finalized["complete"], True)

        return finalized["hex"]

    def check_spend(self, node, wallet, raw, mining_address,
                    bytes_per_sigop, expected_sigops):
        decoded = node.decoderawtransaction(raw)
        self.check_raw_resources(decoded, raw)

        expected_fee_size = (
            max(
                decoded["size"] * 4,
                expected_sigops * bytes_per_sigop,
            ) + 3
        ) // 4

        if bytes_per_sigop == 20:
            assert_equal(expected_fee_size, decoded["size"])
        else:
            assert expected_fee_size > decoded["size"]

        accepted = node.testmempoolaccept([raw])[0]
        assert accepted["allowed"], f"Transaction rejected: {accepted}"
        self.compare_resources(accepted, decoded)
        assert_equal(accepted["vsize"], expected_fee_size)
        assert_equal(accepted["fee_size"], expected_fee_size)
        assert "sigop_cost" not in accepted

        txid = node.sendrawtransaction(raw)
        assert_equal(txid, decoded["txid"])

        entry = node.getmempoolentry(txid)
        self.compare_resources(entry, decoded)
        assert_equal(entry["fee_size"], expected_fee_size)
        assert_equal(entry["vsize"], expected_fee_size)
        assert_equal(entry["sigop_cost"], expected_sigops)
        assert_equal(entry["ancestorsize"], expected_fee_size)
        assert_equal(entry["descendantsize"], expected_fee_size)

        verbose = node.getrawmempool(True)[txid]
        self.compare_resources(verbose, decoded)
        assert_equal(verbose["fee_size"], expected_fee_size)
        assert_equal(verbose["sigop_cost"], expected_sigops)

        assert_equal(node.getmempoolinfo()["bytes"], expected_fee_size)

        template = node.getblocktemplate({"rules": ["segwit"]})
        matches = [
            tx for tx in template["transactions"]
            if tx["txid"] == txid
        ]
        assert_equal(len(matches), 1)

        mining_tx = matches[0]
        self.compare_resources(mining_tx, decoded)
        assert_equal(mining_tx["fee_size"], expected_fee_size)
        assert_equal(mining_tx["sigop_cost"], expected_sigops)
        assert_equal(mining_tx["sigops"], expected_sigops)
        assert_equal(mining_tx["data"], raw)

        self.log.info(
            f"Resource parity: size={decoded['size']}, "
            f"weight={decoded['weight']}, "
            f"bip141_vsize={decoded['bip141_vsize']}, "
            f"fee_size={expected_fee_size}, "
            f"sigop_cost={expected_sigops}, "
            f"bytespersigop={bytes_per_sigop}"
        )

        blockhash = self.generatetoaddress(
            node, 1, mining_address
        )[0]

        assert_equal(node.getrawmempool(), [])

        confirmed = node.getrawtransaction(txid, True, blockhash)
        self.compare_resources(confirmed, decoded)

        block = node.getblock(blockhash, 2)
        block_tx = next(tx for tx in block["tx"] if tx["txid"] == txid)
        self.compare_resources(block_tx, decoded)

        self.wait_until(
            lambda: wallet.getwalletinfo()["accounting_complete"]
            and wallet.getwalletinfo()["scanning"] is False
        )
        wallet_tx = wallet.gettransaction(txid)
        assert_equal(wallet_tx["confirmations"], 1)

        for result in (confirmed, block_tx):
            for field in CONTEXT_FIELDS:
                assert field not in result

    def run_test(self):
        node = self.nodes[0]

        node.createwallet("resources", load_on_startup=True)
        wallet = node.get_wallet_rpc("resources")

        mining_address = wallet.getnewaddress()
        recipient = wallet.getnewaddress()

        self.log.info("Mining mature Standard PQ funds")
        for _ in range(10):
            self.generatetoaddress(node, 10, mining_address)
        self.generatetoaddress(node, 5, mining_address)

        self.log.info("Checking rejected transaction resource boundary")

        utxo = wallet.listunspent()[0]
        rejected_raw = self.make_spend(
            node, wallet, [utxo], recipient, Decimal("0.00")
        )
        rejected = node.testmempoolaccept([rejected_raw])[0]
        assert_equal(rejected["allowed"], False)

        for field in RESOURCE_FIELDS + CONTEXT_FIELDS + ("vsize",):
            assert field not in rejected

        for bytes_per_sigop in (20, 10000):
            if bytes_per_sigop != 20:
                self.restart_node(0, extra_args=[
                    "-mercaweaveheight=0",
                    "-connect=0",
                    f"-bytespersigop={bytes_per_sigop}",
                ])
                assert "resources" in node.listwallets()
                wallet = node.get_wallet_rpc("resources")

                self.log.info("Waiting for wallet accounting recovery")
                self.wait_until(
                    lambda: wallet.getwalletinfo()["accounting_complete"]
                    and wallet.getwalletinfo()["scanning"] is False
                )

            self.log.info(
                f"Checking Standard PQ at bytespersigop={bytes_per_sigop}"
            )

            utxo = wallet.listunspent()[0]
            raw = self.make_spend(
                node, wallet, [utxo], recipient, Decimal("0.20")
            )
            self.check_spend(
                node, wallet, raw, mining_address,
                bytes_per_sigop, 4,
            )

            self.log.info(
                f"Checking grouped PQ at bytespersigop={bytes_per_sigop}"
            )

            group_addresses = [
                wallet.getnewmercaweaveaddress("resource test", 7)
                for _ in range(2)
            ]

            funding_txids = []

            for address in group_addresses:
                utxo = next(
                    u for u in wallet.listunspent(1)
                    if u["address"] == mining_address
                )

                funding_raw = node.createrawtransaction(
                    [{"txid": utxo["txid"], "vout": utxo["vout"]}],
                    {
                        address: Decimal("10.00"),
                        recipient: utxo["amount"] - Decimal("10.20"),
                    },
                )

                psbt = node.converttopsbt(funding_raw)
                signed = wallet.walletprocesspsbt(psbt)
                assert_equal(signed["complete"], True)

                finalized = node.finalizepsbt(signed["psbt"])
                assert_equal(finalized["complete"], True)

                raw = finalized["hex"]
                accepted = node.testmempoolaccept([raw])[0]
                assert accepted["allowed"], f"Funding rejected: {accepted}"
                assert_equal(accepted["fees"]["base"], Decimal("0.20"))

                funding_txid = node.sendrawtransaction(raw)
                funding_txids.append(funding_txid)
                assert funding_txid in node.getrawmempool()

            funding_block = self.generatetoaddress(
                node, 1, mining_address
            )[0]

            block_txids = node.getblock(funding_block)["tx"]

            for funding_txid in funding_txids:
                assert funding_txid in block_txids

            assert_equal(node.getrawmempool(), [])

            self.wait_until(
                lambda: wallet.getwalletinfo()["accounting_complete"]
                and wallet.getwalletinfo()["scanning"] is False
            )

            group_utxos = wallet.listunspent(
                1, 9999999, group_addresses
            )
            assert_equal(len(group_utxos), 2)

            raw = self.make_spend(
                node, wallet, group_utxos,
                recipient, Decimal("0.20"),
            )

            # One grouped signature plus two authorized inputs.
            self.check_spend(
                node, wallet, raw, mining_address,
                bytes_per_sigop, 6,
            )

        self.log.info("All native transaction resource checks passed")


if __name__ == "__main__":
    MercaturaRPCResourcesTest(__file__).main()
