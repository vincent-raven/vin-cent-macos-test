#!/usr/bin/env python3
"""Two private daemons verify the threshold beacon and select from their own on-chain list."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from test_framework.util import assert_equal, assert_raises_rpc_error
from vin_meco_roster import RosterSwitch, signed_update


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def label(text):
    data = text.encode("ascii")
    assert len(data) < 253
    return bytes([len(data)]) + data


def raw_hash(display_hex):
    return bytes.fromhex(display_hex)[::-1]


def draw_context(genesis, parent, height, sequence, rule, accounts):
    # CHashWriter serializes uint256 in internal byte order and integers LE.
    assert len(accounts) < 253
    account_bytes = bytes([len(accounts)]) + b"".join(struct.pack("<Q", i) for i in accounts)
    root = hash256(label("VIN-CENT/REGTEST/SIGNED-ROSTER-DRAW/v1") + raw_hash(parent)
                   + struct.pack("<QQ", sequence, rule) + account_bytes)
    context = raw_hash(genesis) + root + struct.pack("<q", height)
    message = hash256(label("VIN-CENT/REPLAY-BEACON-ROUND/experiment-v1") + context)
    return root, context, message


def shares(message):
    fixture = Path(__file__).with_name("vin_draw_shares.cjs")
    return json.loads(subprocess.check_output(["node", str(fixture), message.hex()], timeout=90))


def selection(context, signature, accounts):
    seed = hash256(label("VIN-CENT/REPLAY-BEACON-SELECTION/experiment-v1")
                   + context + bytes.fromhex(signature))
    digest = hash256(label("VIN-CENT/BLOCKSMITH-ACCOUNT-V1") + seed + struct.pack("<I", 0))
    winner = sorted(accounts)[int.from_bytes(digest[:8], "little") % len(accounts)]
    return seed[::-1].hex(), str(winner)


class ThresholdRosterDraw(RosterSwitch):
    def set_test_params(self):
        super().set_test_params()
        self.committee = shares(bytes(32))["key"]
        for args in self.extra_args:
            args.append("-vinregtestcommitteepubkey=" + self.committee)

    def run_test(self):
        sender, receiver = self.nodes
        genesis = sender.getblockhash(0)
        sender.linkxaccount("testnode0", sender.getnewaddress())
        self.advance(110)
        groups = [[10, 20, 30], [40, 50, 60]]
        previous_signature = None
        for sequence, accounts in enumerate(groups, start=1):
            tx = self.attest(signed_update(self.key, genesis, sequence, accounts, rule=sequence))
            self.advance(sender.getblockcount() + 1)
            height = sender.getblockcount() + 1
            parent = sender.getbestblockhash()
            assert tx in sender.getblock(parent)["tx"]
            self.expect(height, sequence, height - 1, accounts)
            root, context, message = draw_context(genesis, parent, height, sequence, sequence, accounts)
            fixture = shares(message)
            assert_equal(fixture["key"], self.committee)
            proofs = fixture["triples"]
            assert_equal(len(proofs), 10)
            # Independently reconstructed quorums submitted to different daemons.
            sig_a, sig_b = proofs[0]["signature"], proofs[-1]["signature"]
            assert_equal(proofs[0]["signers"], [1, 2, 3])
            assert_equal(proofs[-1]["signers"], [3, 4, 5])
            assert_equal(sig_a, sig_b)
            a = sender.getmecodraw(height, sig_a)
            b = receiver.getmecodraw(height, sig_b)
            seed, winner = selection(context, sig_a, accounts)
            expected = {"draw_height": height, "parent_hash": parent, "roster_sequence": str(sequence),
                        "commitment": root[::-1].hex(), "seed": seed, "blocksmith_account": winner}
            assert_equal(a, expected)
            assert_equal(b, expected)
            assert int(winner) in accounts
            wrong_roster = draw_context(genesis, parent, height, sequence, sequence, [999])[2]
            bad_proofs = [fixture["insufficient"], fixture["wrongKey"],
                          shares(wrong_roster)["triples"][0]["signature"]]
            if previous_signature is not None:
                bad_proofs.append(previous_signature)
            for node in self.nodes:
                for sig in bad_proofs:
                    assert_raises_rpc_error(-8, "Invalid beacon", node.getmecodraw, height, sig)
            self.log.info("VERIFIED draw height=%d roster=%s node_A=%s node_B=%s seed=%s",
                          height, accounts, a["blocksmith_account"], b["blocksmith_account"], seed)
            if os.getenv("GITHUB_STEP_SUMMARY"):
                with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
                    summary.write(f"- Draw at block {height}, signed list {sequence}, accounts {accounts}. "
                                  f"Node A selected **{winner}**. Node B selected **{b['blocksmith_account']}**. "
                                  "All ten three-signer combinations agreed.\n")
            previous_signature = sig_a


if __name__ == "__main__":
    ThresholdRosterDraw().main()
