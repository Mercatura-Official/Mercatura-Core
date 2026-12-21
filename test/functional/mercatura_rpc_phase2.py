#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license.
"""Pagination, simulation amounts, HD isolation and joined native PQ authorization."""
from decimal import Decimal
from test_framework.messages import tx_from_hex
from test_framework.psbt import PSBT
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class Phase2RPCTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 120
        self.uses_wallet = True
        self.wallet_names = [False]
        self.extra_args = [["-mercaweaveheight=0", "-connect=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("sender")
        node.createwallet("receiver")
        sender, receiver = node.get_wallet_rpc("sender"), node.get_wallet_rpc("receiver")
        native = sender.getnewaddress()
        groups = [sender.getnewmercaweaveaddress() for _ in range(3)]
        destination = receiver.getnewaddress()
        # Default wallets can retain classical compatibility descriptors. Their
        # BIP32 keys remain separate from the native PQ/grouped seed material.
        public = sender.gethdkeys()
        private = sender.gethdkeys(private=True)
        assert len(public) == len(private)
        assert all("xprv" not in entry for entry in public)
        assert all(("xprv" in entry) == entry["has_private"] for entry in private)
        # Bound individual mining RPCs for slower CI platforms.
        for _ in range(10):
            self.generatetoaddress(node, 10, native)
        self.generatetoaddress(node, 1, native)
        funding = sender.sendmany("", {address: Decimal("2.00") for address in groups + [native]})
        self.generatetoaddress(node, 1, native)
        coins = {c["address"]: {"txid": c["txid"], "vout": c["vout"]}
                 for c in sender.listunspent() if c["txid"] == funding and c["address"] in groups + [native]}
        assert_equal(len(coins), 4)
        # Real chain prevouts and both native ownership types; nothing simulated
        # below is broadcast. Dependency accounting must preserve exact cents.
        for address in (native, groups[0]):
            raw = node.createrawtransaction([coins[address]], [{destination: Decimal("1.23")}, {native: Decimal("0.76")}])
            assert_equal(sender.simulaterawtransaction([raw])["balance_change"], Decimal("-1.24"))
            assert_equal(receiver.simulaterawtransaction([raw])["balance_change"], Decimal("1.23"))
            decoded = node.decoderawtransaction(raw)
            dependent = node.createrawtransaction([{"txid": decoded["txid"], "vout": 0}], [{native: Decimal("1.22")}])
            assert_equal(sender.simulaterawtransaction([raw, dependent])["balance_change"], Decimal("-0.02"))
            assert_equal(receiver.simulaterawtransaction([raw, dependent])["balance_change"], Decimal("0.00"))
            for amount in (-1, 10**18, 2**63-1, -(2**63)):
                malformed = tx_from_hex(raw)
                malformed.vout[0].nValue = amount
                assert_raises_rpc_error(-8, "amount", sender.simulaterawtransaction, [malformed.serialize().hex()])
            assert_raises_rpc_error(-8, "same output", sender.simulaterawtransaction, [raw, raw])
        # Complete-wallet selection: explicit native/group inputs and mixed sweeps
        # retain exact amounts and do not broadcast when returning a PSBT.
        for selected in ([coins[native]], [coins[groups[0]]], list(coins.values())):
            options = {"psbt": True, "fee_rate": Decimal("0.001"), "inputs": selected}
            swept = node.decodepsbt(sender.sendall([destination], options=options)["psbt"])
            assert_equal({(i["txid"], i["vout"]) for i in swept["tx"]["vin"]},
                         {(i["txid"], i["vout"]) for i in selected})
            assert_equal(sum(o["value"] for o in swept["tx"]["vout"]) + swept["fee"], Decimal("2.00") * len(selected))
        # Empty explicit selection has its established no-input error, not auto-selection.
        assert_raises_rpc_error(-6, "Total value of UTXO pool", sender.sendall, [destination],
                                options={"psbt": True, "fee_rate": Decimal("0.001"), "inputs": []})
        # Two grouped inputs in one source, another grouped input with the same
        # group key in the other source, plus a Standard PQ input. Shuffling must
        # reindex group references and consolidate anchors before fresh signing.
        sources = []
        for addresses in ((groups[0], groups[1]), (groups[2], native)):
            funded = sender.walletcreatefundedpsbt([coins[a] for a in addresses], [{destination: Decimal("3.50")}], 0,
                                                  {"add_inputs": False, "fee_rate": Decimal("0.001")})
            sources.append(funded["psbt"])
        def check_unsigned_join(parts):
            joined = node.joinpsbts(parts)
            assert_equal(node.finalizepsbt(joined)["complete"], False)
            processed = sender.walletprocesspsbt(joined)
            assert processed["complete"]
            final = node.finalizepsbt(processed["psbt"])
            assert final["complete"]
            assert node.testmempoolaccept([final["hex"]])[0]["allowed"]

        check_unsigned_join(sources)  # Mixed unsigned Standard PQ/MercaWeave.
        group_only = sender.walletcreatefundedpsbt([coins[groups[2]]], [{destination: Decimal("1.50")}], 0,
                                                  {"add_inputs": False, "fee_rate": Decimal("0.001")})["psbt"]
        check_unsigned_join([sources[0], group_only])
        extra_native = next(c for c in sender.listunspent() if c["address"] == native and c["txid"] != funding)
        native_only = []
        for point in (coins[native], {"txid": extra_native["txid"], "vout": extra_native["vout"]}):
            native_only.append(sender.walletcreatefundedpsbt([point], [{destination: Decimal("0.50")}], 0,
                                                            {"add_inputs": False, "fee_rate": Decimal("0.001")})["psbt"])
        check_unsigned_join(native_only)
        signed = [sender.walletprocesspsbt(p, True, "DEFAULT", False, False) for p in sources]
        assert all(p["complete"] for p in signed)
        for _ in range(3):
            joined = node.joinpsbts([p["psbt"] for p in signed])
            # Original transaction signatures must not authorize the new join.
            assert_equal(node.finalizepsbt(joined)["complete"], False)
            parsed = PSBT.from_base64(joined)
            # Native proprietary signature keys: Mercatura subtype 2 and
            # MercaWeave subtype 4. Keep public keys/nonces for fresh signing.
            for input_map in parsed.i:
                assert bytes.fromhex("fc094d657263617475726102") not in input_map.map
                assert bytes.fromhex("fc0a4d65726361576561766504") not in input_map.map
            processed = sender.walletprocesspsbt(joined)
            assert processed["complete"]
            final = node.finalizepsbt(processed["psbt"])
            assert final["complete"]
            assert node.testmempoolaccept([final["hex"]])[0]["allowed"]
        txid = node.sendrawtransaction(final["hex"])
        self.generatetoaddress(node, 1, native)
        assert_equal(receiver.getbalance(), Decimal("7.00"))
        assert receiver.gettransaction(txid)["confirmations"] > 0
        history = receiver.listtransactions()
        assert_equal(len(history), 2)
        for count, skip in ((0, 0), (1, 0), (1, 1), (2, 0), (2, 2), (2**31-1, 1), (2**31-1, 2**31-1)):
            expected = list(reversed(list(reversed(history))[skip:skip+count]))
            assert_equal(receiver.listtransactions("*", count, skip), expected)
        # Representative daemon availability/funding coverage: preserve eligible
        # unconfirmed native grouped outputs and exclude their spent parents.
        pending_group = receiver.getnewmercaweaveaddress()
        pending_id = receiver.sendtoaddress(pending_group, Decimal("2.00"))
        unconfirmed = [c for c in receiver.listunspent(0, 9999999, [pending_group], True)
                       if c["txid"] == pending_id]
        assert_equal(len(unconfirmed), 1)
        assert_equal(unconfirmed[0]["amount"], Decimal("2.00"))
        point = {"txid": pending_id, "vout": unconfirmed[0]["vout"]}
        funded = receiver.walletcreatefundedpsbt([point], [{native: Decimal("1.00")}], 0,
                                                {"add_inputs": False, "fee_rate": Decimal("0.001")})
        decoded = node.decodepsbt(funded["psbt"])
        assert_equal([(i["txid"], i["vout"]) for i in decoded["tx"]["vin"]], [(point["txid"], point["vout"])])
        assert_equal(sum(o["value"] for o in decoded["tx"]["vout"]) + decoded["fee"], Decimal("2.00"))
        authorized = receiver.walletprocesspsbt(funded["psbt"])
        assert authorized["complete"]
        final_child = node.finalizepsbt(authorized["psbt"])
        assert node.testmempoolaccept([final_child["hex"]])[0]["allowed"]
        child_id = node.sendrawtransaction(final_child["hex"])
        assert_equal(node.gettxout(point["txid"], point["vout"], True), None)
        assert all(c["txid"] != pending_id for c in receiver.listunspent(0, 9999999, [pending_group], True))
        assert child_id in node.getrawmempool()
        repeated_group = receiver.getnewmercaweaveaddress()
        payments = [{repeated_group: Decimal("0.90")}, {destination: Decimal("0.80")},
                    {repeated_group: Decimal("0.70")}]
        funded = sender.walletcreatefundedpsbt([], payments, 0,
                                               {"changePosition": 1, "subtractFeeFromOutputs": [2]})
        assert_equal(funded["changepos"], 1)
        outputs = node.decodepsbt(funded["psbt"])["tx"]["vout"]
        assert_equal([(outputs[i]["scriptPubKey"]["address"], outputs[i]["value"]) for i in (0, 2, 3)],
                     [(repeated_group, Decimal("0.90")), (destination, Decimal("0.80")),
                      (repeated_group, Decimal("0.70") - funded["fee"])])
        signed = sender.walletprocesspsbt(funded["psbt"])
        assert signed["complete"]
        final_repeated = node.finalizepsbt(signed["psbt"])
        assert final_repeated["complete"]
        assert node.testmempoolaccept([final_repeated["hex"]])[0]["allowed"]
        self.log.info("PHASE2: native/group simulation exact cents; signed join invalidation, fresh mixed signing/finalization, mempool acceptance and mining; receiver=7.00 MCA")


if __name__ == "__main__":
    Phase2RPCTest(__file__).main()
