#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license.
"""Native PSBT analysis: roles, verification, exact full-byte resource estimates."""
import json
from decimal import Decimal
from test_framework.messages import tx_from_hex
from test_framework.psbt import PSBT, PSBT_IN_FINAL_SCRIPTWITNESS, PSBT_IN_WITNESS_UTXO, PSBT_IN_NON_WITNESS_UTXO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class NativeAnalysisTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = True
        self.wallet_names = [False]
        self.extra_args = [["-mercaweaveheight=0", "-connect=0"]]

    def add_options(self, parser):
        parser.add_argument("--expect-original", action="store_true")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        n = self.nodes[0]
        n.createwallet("owner")
        w = n.get_wallet_rpc("owner")
        native = [w.getnewaddress() for _ in range(2)]
        groups = [w.getnewmercaweaveaddress(), w.getnewmercaweaveaddress(), w.getnewmercaweaveaddress("second", 1)]
        for count in [10] * 10 + [1]:
            self.generatetoaddress(n, count, native[0])
        funding = w.sendmany("", {a: Decimal("2.00") for a in native + groups})
        self.generatetoaddress(n, 1, native[0])
        coins = {c["address"]: {"txid": c["txid"], "vout": c["vout"]} for c in w.listunspent() if c["txid"] == funding}
        parts = []
        for label, addresses, group_count in (("pq1", native[:1], 0), ("pq2", native, 0),
                ("group1", groups[:2], 1), ("group2", groups, 2), ("mixed", native + groups, 2)):
            p = w.walletcreatefundedpsbt([coins[a] for a in addresses], [{native[0]: Decimal("1.00")}], 0,
                                        {"add_inputs": False, "fee_rate": Decimal("0.001")})["psbt"]
            signed = w.walletprocesspsbt(p, True, "DEFAULT", False, False)["psbt"]
            prepared = PSBT.from_base64(signed)
            for input_map in prepared.i:
                input_map.map.pop(bytes.fromhex("fc094d657263617475726102"), None)
                input_map.map.pop(bytes.fromhex("fc0a4d65726361576561766504"), None)
            p = prepared.to_base64()
            unsigned = n.analyzepsbt(p)
            if self.options.expect_original:
                assert_equal(unsigned["next"], "updater")
                assert "estimated_feerate" not in unsigned
                self.log.info("PRE_FIX %s %s", label, json.dumps(unsigned, default=str))
                continue
            assert_equal(unsigned["next"], "signer")
            assert all(i["next"] == "signer" for i in unsigned["inputs"])
            assert all(i["missing"]["native"] == ["group_signature" if a in groups else "signature"]
                       for i, a in zip(unsigned["inputs"], addresses))
            signed = w.walletprocesspsbt(p, True, "DEFAULT", False, False)["psbt"]
            signed_analysis = n.analyzepsbt(signed)
            assert_equal(signed_analysis["next"], "finalizer")
            finalized_psbt = n.finalizepsbt(signed, False)["psbt"]
            final_analysis = n.analyzepsbt(finalized_psbt)
            assert_equal(final_analysis["next"], "extractor")
            assert all(i["is_final"] for i in final_analysis["inputs"])
            raw = n.finalizepsbt(finalized_psbt)["hex"]
            tx = tx_from_hex(raw)
            size = len(bytes.fromhex(raw))
            vsize = (3 * len(tx.serialize_without_witness()) + size + 3) // 4
            fee = n.decodepsbt(p)["fee"]
            rate = Decimal(int(fee * 100 * 1000) // size) / 100
            for result in (unsigned, signed_analysis, final_analysis):
                assert_equal(result["estimated_fee_size"], size)
                assert_equal(result["estimated_vsize"], vsize)
                assert_equal(result["estimated_feerate"], rate)
                assert_equal(result["fee"], fee)
            assert n.testmempoolaccept([raw])[0]["allowed"]
            self.log.info("RESOURCE %s", json.dumps({"type": label, "inputs": len(addresses), "groups": group_count,
                "outputs": len(tx.vout), "estimated": unsigned["estimated_fee_size"], "actual": size,
                "vsize": vsize, "fee": str(fee), "rate": str(rate)}))
            self.log.info("RESPONSES %s %s", label, json.dumps({"unsigned": unsigned, "signed": signed_analysis, "final": final_analysis}, default=str))
            # Invalid final witness and invalid proprietary signature are errors, never extractor readiness.
            for source, final in ((signed, False), (finalized_psbt, True)):
                bad = PSBT.from_base64(source)
                key = PSBT_IN_FINAL_SCRIPTWITNESS if final else next(k for k in bad.i[0].map if isinstance(k, bytes) and k.endswith(b"\x02" if addresses[0] in native else b"\x04"))
                value = bytearray(bad.i[0].map[key])
                value[-1] ^= 1
                bad.i[0].map[key] = bytes(value)
                result = n.analyzepsbt(bad.to_base64())
                assert_equal(result["next"], "creator")
                assert "error" in result
                assert "estimated_fee_size" not in result
            bad = PSBT.from_base64(p)
            bad.i[0].map.pop(PSBT_IN_WITNESS_UTXO, None)
            bad.i[0].map.pop(PSBT_IN_NON_WITNESS_UTXO, None)
            result = n.analyzepsbt(bad.to_base64())
            assert_equal(result["next"], "updater")
            assert "fee" not in result and "estimated_fee_size" not in result
            self.log.info("INCOMPLETE %s %s", label, json.dumps(result, default=str))
            incomplete = PSBT.from_base64(p)
            requirement = bytes.fromhex("fc094d657263617475726101") if addresses[0] in native else bytes.fromhex("fc0a4d65726361576561766501")
            del incomplete.i[0].map[requirement]
            incomplete_result = n.analyzepsbt(incomplete.to_base64())
            assert_equal(incomplete_result["next"], "updater")
            assert "estimated_fee_size" not in incomplete_result
            if label in ("pq1", "group1"):
                parts.append(signed)
            # Analysis does not alter the original and needs no loaded wallet.
            assert_equal(n.analyzepsbt(p), unsigned)
            if label == "mixed":
                n.unloadwallet("owner")
                assert_equal(n.analyzepsbt(p), unsigned)
                n.loadwallet("owner")
        if not self.options.expect_original:
            joined = n.joinpsbts(parts)
            assert_equal(n.analyzepsbt(joined)["next"], "signer")
            signed = w.walletprocesspsbt(joined)["psbt"]
            raw = n.finalizepsbt(signed)["hex"]
            assert n.testmempoolaccept([raw])[0]["allowed"]
            n.sendrawtransaction(raw)
            self.generatetoaddress(n, 1, native[0])


if __name__ == '__main__':
    NativeAnalysisTest(__file__).main()
