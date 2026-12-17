#!/usr/bin/env python3
"""A private regtest roster switches only after its signed update is mined."""
import hashlib
import secrets
import struct

from test_framework.key import ECKey
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, connect_nodes_bi


def new_issuer():
    key = ECKey()
    while not key.is_valid:
        key.set(secrets.token_bytes(32), True)
    return key


def signed_update(key, genesis, version, accounts, rule=1):
    body = b"VNR1" + struct.pack(">QQH", version, rule, len(accounts))
    body += b"".join(struct.pack(">Q", account) for account in accounts)
    prefix = ("VIN-CENT/REGTEST/MECO-ROSTER/v1/" + genesis).encode("ascii")
    return body + key.sign_ecdsa(hashlib.sha256(prefix + body).digest())


class RosterSwitch(RavenTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.key = new_issuer()
        self.extra_args = [
            ["-regtest", "-conf=xcoin.conf", "-dnsseed=0", "-connect=0",
             "-bind=127.0.0.1", "-assetindex=1", "-datacarriersize=524",
             "-vinregtestrosterpubkey=" + self.key.get_pubkey().get_bytes().hex()]
            for _ in range(self.num_nodes)
        ]

    def attest(self, payload):
        sender = self.nodes[0]
        raw = sender.createrawtransaction([], {"data": payload.hex()})
        funded = sender.fundrawtransaction(raw)
        signed = sender.signrawtransaction(funded["hex"])
        assert_equal(signed["complete"], True)
        return sender.sendrawtransaction(signed["hex"])

    def advance(self, target):
        sender = self.nodes[0]
        while sender.getblockcount() < target:
            batch = min(20, target - sender.getblockcount())
            assert_equal(len(sender.generate(batch)), batch)
            self.sync_all()
        assert_equal(sender.getbestblockhash(), self.nodes[1].getbestblockhash())

    def expect(self, draw, sequence, recorded, accounts):
        a, b = [node.getmecoroster(draw) for node in self.nodes]
        assert_equal(a, b)
        assert_equal(a["parent_hash"], self.nodes[0].getblockhash(draw - 1))
        assert_equal(a["draw_height"], draw)
        assert_equal(a["sequence"], str(sequence))
        assert_equal(a["recorded_height"], recorded)
        assert_equal(a["accounts"], [str(x) for x in accounts])

    def run_test(self):
        sender, receiver = self.nodes
        genesis = sender.getblockhash(0)
        sender.linkxaccount("testnode0", sender.getnewaddress())
        self.advance(110)
        self.expect(111, 0, 0, [])
        first = signed_update(self.key, genesis, 1, [10, 20])
        tx1 = self.attest(first)
        self.advance(111)
        assert tx1 in sender.getblock(sender.getbestblockhash())["tx"]
        self.expect(111, 0, 0, [])
        self.expect(112, 1, 111, [10, 20])
        self.advance(360)
        self.expect(361, 1, 111, [10, 20])
        self.advance(472)  # Even 361 blocks after acceptance, the list persists.
        self.expect(473, 1, 111, [10, 20])

        tx2 = self.attest(signed_update(self.key, genesis, 2, [20, 30], rule=2))
        self.expect(473, 1, 111, [10, 20])  # An unmined update changes nothing.
        self.advance(473)
        replacement = sender.getbestblockhash()
        assert tx2 in sender.getblock(replacement)["tx"]
        self.expect(473, 1, 111, [10, 20])
        self.expect(474, 2, 473, [20, 30])

        # Restore from disk and prove the detached update stops counting.
        self.restart_node(1, self.extra_args[1])
        assert_equal(receiver.getmecoroster()["sequence"], "2")
        receiver.invalidateblock(replacement)
        assert_equal(receiver.getmecoroster()["sequence"], "1")
        receiver.reconsiderblock(replacement)
        self.expect(474, 2, 473, [20, 30])
        # A stale replay, an unrelated key, and duplicate accounts cannot replace
        # the active list, even if their carrier transactions are confirmed.
        connect_nodes_bi(self.nodes, 0, 1)
        for invalid in [first, signed_update(new_issuer(), genesis, 3, [99]),
                        signed_update(self.key, genesis, 3, [30, 30])]:
            txid = self.attest(invalid)
            self.advance(sender.getblockcount() + 1)
            assert txid in sender.getblock(sender.getbestblockhash())["tx"]
            self.expect(sender.getblockcount() + 1, 2, 473, [20, 30])

        self.log.info("PASS: both nodes preserved list 1 past height 360, used it "
                      "for block 473 and switched to list 2 for block 474.")


if __name__ == "__main__":
    RosterSwitch().main()
