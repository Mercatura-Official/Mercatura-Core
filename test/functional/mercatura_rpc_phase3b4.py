#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license.
"""Native submitblock concurrency and same-header/body attribution."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from threading import Barrier

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy


class SubmitBlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = False
        self.extra_args = [["-connect=0", "-checkblockindex=1", "-rpcthreads=4"]]

    def candidate(self, tag=0, overclaim=False):
        n = self.nodes[0]
        template = n.getblocktemplate({"rules": ["segwit"]})
        cb = create_coinbase(template["height"], script_pubkey=CScript([OP_TRUE]), nValue=0)
        cb.vin[0].scriptSig = CScript(bytes(cb.vin[0].scriptSig) + bytes(CScript([tag])))
        if overclaim:
            cb.vout[0].nValue = template["coinbasevalue"] + 1
        block = create_block(coinbase=cb, tmpl=template)
        add_witness_commitment(block)
        block.nNonce = n.solvemercaturablock(block.serialize().hex())["nonce"]
        return block

    @staticmethod
    def corrupt(block):
        bad = deepcopy(block)
        bad.vtx[0].vout[0].nValue += 1
        assert_equal(block.hash_hex, bad.hash_hex)
        assert block.serialize() != bad.serialize()
        return bad

    def parallel(self, blocks, allowed):
        gate = Barrier(len(blocks))
        n = self.nodes[0]
        def submit(block):
            rpc = get_rpc_proxy(n.url, n.index, timeout=120)
            gate.wait(timeout=20)
            return rpc.submitblock(block.serialize().hex())
        with ThreadPoolExecutor(max_workers=len(blocks)) as pool:
            futures = [pool.submit(submit, block) for block in blocks]
            results = [future.result(timeout=150) for future in futures]
        for result, categories in zip(results, allowed):
            assert result in categories, (result, categories)
        self.requests += len(blocks)
        self.categories.update("accepted" if result is None else result for result in results)
        self.scenarios += 1
        return results

    def run_test(self):
        n = self.nodes[0]
        self.requests, self.scenarios = 0, 0
        self.categories = Counter()
        valid = self.candidate()
        assert_equal(n.submitblock(valid.serialize().hex()), None)
        assert_equal(n.submitblock(valid.serialize().hex()), "duplicate")
        assert_equal(n.getbestblockhash(), valid.hash_hex)
        invalid = self.candidate(overclaim=True)
        assert_equal(n.submitblock(invalid.serialize().hex()), "bad-cb-amount")
        assert_equal(n.submitblock(invalid.serialize().hex()), "duplicate-invalid")
        assert_raises_rpc_error(-22, "Block decode failed", n.submitblock, "00")
        # CheckBlock mutation failures must not poison the valid header's index.
        for invalid_first in (False, True):
            block = self.candidate()
            bad = self.corrupt(block)
            if invalid_first:
                assert_equal(n.submitblock(bad.serialize().hex()), "bad-txnmrklroot")
            assert_equal(n.submitblock(block.serialize().hex()), None)
            assert_equal(n.submitblock(bad.serialize().hex()), "bad-txnmrklroot")
            assert_equal(n.getbestblockhash(), block.hash_hex)
        for _ in range(12):
            block = self.candidate()
            bad = self.corrupt(block)
            self.parallel([block, bad], [{None,"duplicate","inconclusive"},{"bad-txnmrklroot"}])
            assert_equal(n.getbestblockhash(), block.hash_hex)
            block = self.candidate()
            bad = self.corrupt(block)
            self.parallel([bad, block], [{"bad-txnmrklroot"},{None,"duplicate","inconclusive"}])
            assert_equal(n.getbestblockhash(), block.hash_hex)
        block = self.candidate()
        self.parallel([block]*4, [{None,"duplicate","inconclusive"}]*4)
        assert_equal(n.getbestblockhash(), block.hash_hex)
        left, right = self.candidate(0), self.candidate(1)
        self.parallel([left,right], [{None,"inconclusive"}]*2)
        assert n.getbestblockhash() in {left.hash_hex,right.hash_hex}
        assert n.getblock(left.hash_hex) and n.getblock(right.hash_hex)
        # Independently malformed candidates retain their own rejection category.
        a,b = self.corrupt(self.candidate(2)),self.corrupt(self.candidate(3))
        self.parallel([a,b],[{"bad-txnmrklroot"}]*2)
        final = self.candidate()
        assert_equal(n.submitblock(final.serialize().hex()), None)
        assert_equal(n.getbestblockhash(), final.hash_hex)
        assert_equal(n.getblockchaininfo()["blocks"],n.getblockcount())
        self.generatetodescriptor(n,1,"raw(51)")
        assert_equal(n.getblocktemplate({"rules":["segwit"]})["height"],n.getblockcount()+1)
        self.log.info("CONCURRENCY %s", json.dumps({"workers":4,"requests":self.requests,"scenarios":self.scenarios,
            "categories":dict(self.categories),"unexpected":0,"final_height":n.getblockcount()}))


if __name__ == '__main__':
    SubmitBlockTest(__file__).main()
