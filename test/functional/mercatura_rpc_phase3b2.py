#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license.
"""Localized raw combination, descriptor PSBT and block-statistics regressions."""
from decimal import Decimal
from test_framework.messages import tx_from_hex
from test_framework.psbt import PSBT, PSBT_IN_FINAL_SCRIPTWITNESS, PSBT_IN_NON_WITNESS_UTXO, PSBT_IN_WITNESS_UTXO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class Phase3B2Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = True
        self.wallet_names = [False]
        self.extra_args = [["-mercaweaveheight=0", "-connect=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("owner")
        wallet = node.get_wallet_rpc("owner")
        native = wallet.getnewaddress()
        group = [wallet.getnewmercaweaveaddress() for _ in range(2)]
        for count in [10] * 10 + [1]:
            self.generatetoaddress(node, count, native)
        descriptors = [node.getdescriptorinfo(f"addr({a})")["descriptor"] for a in [native] + group]
        funding = wallet.sendmany("", {a: Decimal("2.00") for a in [native] + group})
        self.generatetoaddress(node, 1, native)
        coins = {c["address"]: {"txid": c["txid"], "vout": c["vout"]}
                 for c in wallet.listunspent() if c["txid"] == funding}
        for addresses in ([native], group, [native] + group):
            unsigned = wallet.walletcreatefundedpsbt([coins[a] for a in addresses],
                [{native: Decimal("1.00")}], 0, {"add_inputs": False, "fee_rate": Decimal("0.001")})["psbt"]
            signed = wallet.walletprocesspsbt(unsigned, True, "DEFAULT", False, False)
            final_psbt = node.finalizepsbt(signed["psbt"], False)["psbt"]
            final = node.finalizepsbt(final_psbt)
            assert final["complete"]
            assert node.testmempoolaccept([final["hex"]])[0]["allowed"]
            raw = final["hex"]
            decoded = tx_from_hex(raw)
            unsigned_raw = decoded.serialize_without_witness().hex()
            broken = tx_from_hex(raw)
            broken.wit.vtxinwit[0].scriptWitness.stack = [b"invalid"]
            for variants in ([raw], [raw, raw], [unsigned_raw], [raw, unsigned_raw],
                             [broken.serialize().hex(), raw], [raw, broken.serialize().hex()]):
                assert_raises_rpc_error(-8, "native PQ", node.combinerawtransaction, variants)
            incompatible = tx_from_hex(raw)
            incompatible.nLockTime += 1
            assert_raises_rpc_error(-8, "same unsigned transaction", node.combinerawtransaction,
                                    [raw, incompatible.serialize().hex()])
            missing = tx_from_hex(raw)
            missing.vin[0].prevout.hash = 42
            assert_raises_rpc_error(-25, "Input not found", node.combinerawtransaction, [missing.serialize().hex()])
            for finalize in (False, True):
                for p in (unsigned, signed["psbt"], final_psbt):
                    result = node.descriptorprocesspsbt(p, descriptors, "DEFAULT", True, finalize)
                    expected = p in (final_psbt, signed["psbt"])
                    assert_equal(result["complete"], expected)
                    assert_equal("hex" in result, expected)
                    if expected:
                        assert node.testmempoolaccept([result["hex"]])[0]["allowed"]
                    if not finalize:
                        before, after = PSBT.from_base64(p), PSBT.from_base64(result["psbt"])
                        for a, b in zip(before.i, after.i):
                            assert_equal(a.map.get(PSBT_IN_FINAL_SCRIPTWITNESS), b.map.get(PSBT_IN_FINAL_SCRIPTWITNESS))
                invalid = PSBT.from_base64(final_psbt)
                witness = bytearray(invalid.i[0].map[PSBT_IN_FINAL_SCRIPTWITNESS])
                witness[-1] ^= 1
                invalid.i[0].map[PSBT_IN_FINAL_SCRIPTWITNESS] = bytes(witness)
                invalid.i[0].map.pop(bytes.fromhex("fc094d657263617475726102"), None)
                result = node.descriptorprocesspsbt(invalid.to_base64(), [], "DEFAULT", True, finalize)
                assert_equal(result["complete"], False)
                assert "hex" not in result
            if addresses != [native]:
                for key in (bytes.fromhex("fc0a4d65726361576561766503"),
                            bytes.fromhex("fc0a4d65726361576561766502")):
                    invalid = PSBT.from_base64(final_psbt)
                    target = next(i for i in invalid.i if key in i.map)
                    if key.endswith(b"\x03"):
                        del target.map[key]  # Missing anchor key.
                    else:
                        target.map[key] = (99).to_bytes(4, "little")
                    result = node.descriptorprocesspsbt(invalid.to_base64(), [])
                    assert_equal(result["complete"], False)
                    assert "hex" not in result
            missing = PSBT.from_base64(final_psbt)
            missing.tx.vin[0].prevout.hash = 42
            missing.g.map[0] = missing.tx.serialize_without_witness()
            missing.i[0].map.pop(PSBT_IN_WITNESS_UTXO, None)
            missing.i[0].map.pop(PSBT_IN_NON_WITNESS_UTXO, None)
            if addresses != [native]:
                assert_raises_rpc_error(-8, "complete prevout", node.descriptorprocesspsbt, missing.to_base64(), [])
            else:
                result = node.descriptorprocesspsbt(missing.to_base64(), [])
                assert_equal(result["complete"], False)
                assert "hex" not in result
        # Empty and ordinary blocks retain integer base-unit / serialized-byte statistics.
        empty_hash = self.generatetoaddress(node, 1, native)[0]
        empty = node.getblockstats(empty_hash)
        for field in ("mintxsize", "maxtxsize", "minfee", "maxfee", "total_out"):
            assert_equal(empty[field], 0)
        txid = wallet.sendtoaddress(group[0], Decimal("1.23"))
        raw = node.getrawtransaction(txid)
        size = len(bytes.fromhex(raw))
        blockhash = self.generatetoaddress(node, 1, native)[0]
        full = node.getblockstats(blockhash)
        selected = node.getblockstats(blockhash, ["mintxsize", "maxtxsize", "total_out", "minfee", "maxfee"])
        assert_equal(selected, {k: full[k] for k in selected})
        assert_equal(full["mintxsize"], size)
        assert_equal(full["maxtxsize"], size)
        assert_equal(full["minfee"], full["maxfee"])
        assert_equal(full["total_out"], sum(o.nValue for o in tx_from_hex(raw).vout))


if __name__ == '__main__':
    Phase3B2Test(__file__).main()
