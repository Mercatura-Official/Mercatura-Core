#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license.
"""CLI account conversion and authoritative grouped account-domain validation."""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_process_error, assert_raises_rpc_error


class MercaWeaveRPCTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = True
        self.wallet_names = [False]
        self.extra_args = [["-mercaweaveheight=0", "-connect=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_cli()

    def assert_pq_capabilities(self, wallet, locked=False,
                               available=True, initialized=True):
        expected = {
            "signature_algorithm": "ML-DSA-65",
            "default_witness_version": 2,
            "native_wallet_initialized": initialized,
            "locked": locked,
            "standard_pq_available": available,
            "mercaweave_active": True,
            "mercaweave_available": available,
            "standard_pq_requires_unlock": available and locked,
            "mercaweave_requires_unlock": available and locked,
        }
        actual = wallet.getwalletinfo()["pq_capabilities"]
        assert_equal(actual, expected)
        for key, value in expected.items():
            assert_equal(type(actual[key]), type(value))

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("accounts")
        wallet = node.get_wallet_rpc("accounts")
        cli = node.cli("-rpcwallet=accounts")
        self.assert_pq_capabilities(wallet)

        node.createwallet(wallet_name="pq_blank", blank=True)
        self.assert_pq_capabilities(
            node.get_wallet_rpc("pq_blank"),
            available=False, initialized=False,
        )

        node.createwallet(
            wallet_name="pq_watch_only",
            disable_private_keys=True,
        )
        self.assert_pq_capabilities(
            node.get_wallet_rpc("pq_watch_only"),
            available=False, initialized=False,
        )
        # This positional CLI call fails before RPC-001 is fixed: the server
        # receives a string for its numeric account parameter.
        addresses = [cli.getnewmercaweaveaddress("a=b", 0)]
        for account in (7, 2**31 - 1, 2**32 - 1):
            addresses.append(cli.getnewmercaweaveaddress("positional", account))
            addresses.append(cli.getnewmercaweaveaddress(label="named=a=b", account=account))
        addresses += [cli.getnewmercaweaveaddress(), cli.getnewmercaweaveaddress(label="omitted=a=b")]
        # Mixed -named usage must retain a positional label containing '='.
        addresses.append(node.cli("-rpcwallet=accounts", "-named").getnewmercaweaveaddress("mixed=a=b", account=3, purpose="receive"))
        assert_equal(len(set(addresses)), len(addresses))
        for address in addresses:
            info = wallet.getaddressinfo(address)
            assert_equal(info["witness_version"], 3)
            assert info["ismine"] and info["pq_group_authenticated"]
        zero = wallet.getaddressinfo(addresses[0])
        for index, address in enumerate(addresses[7:9], start=1):
            default = wallet.getaddressinfo(address)
            assert_equal(default["pq_group_public_key"], zero["pq_group_public_key"])
            assert_equal(default["pq_address_index"], index)
        assert_equal(zero["labels"], ["a=b"])
        assert_equal(wallet.getaddressinfo(addresses[-1])["labels"], ["mixed=a=b"])
        for account in (-1, -100, 2**32):
            assert_raises_rpc_error(-8, "Account must fit uint32", wallet.getnewmercaweaveaddress, "", account)
            assert_raises_rpc_error(-8, "Account must fit uint32", cli.getnewmercaweaveaddress, "", account)
            assert_raises_rpc_error(-8, "Account must fit uint32", cli.getnewmercaweaveaddress, account=account)
        for account in (1.5, 2**64):
            assert_raises_rpc_error(-1, "JSON integer out of range", wallet.getnewmercaweaveaddress, "", account)
            assert_raises_rpc_error(-1, "JSON integer out of range", cli.getnewmercaweaveaddress, account=account)
        assert_raises_rpc_error(-3, "", wallet.getnewmercaweaveaddress, "", "invalid")
        assert_raises_process_error(1, "Error parsing JSON", cli.getnewmercaweaveaddress, "", "invalid")
        assert_raises_process_error(1, "Error parsing JSON", cli.getnewmercaweaveaddress, account="invalid")

        self.log.info("Checking encrypted MercaWeave capabilities")
        wallet.encryptwallet("phase4b-test-passphrase")
        self.assert_pq_capabilities(wallet, locked=True)

        assert_raises_rpc_error(
            -13, "wallet passphrase",
            wallet.getnewmercaweaveaddress,
        )

        wallet.walletpassphrase("phase4b-test-passphrase", 60)
        self.assert_pq_capabilities(wallet)

        address = wallet.getnewmercaweaveaddress("unlocked")
        assert_equal(wallet.getaddressinfo(address)["witness_version"], 3)

        wallet.walletlock()
        self.assert_pq_capabilities(wallet, locked=True)


if __name__ == "__main__":
    MercaWeaveRPCTest(__file__).main()
