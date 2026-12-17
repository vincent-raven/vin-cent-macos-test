#!/usr/bin/env python3
"""Submit signed candidates for one private draw to two isolated validators."""
from test_framework.util import assert_equal
from vin_meco_draw import ThresholdRosterDraw, draw_context, selection, shares
from vin_meco_roster import signed_update


class ProducerAdmission(ThresholdRosterDraw):
    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 3
        self.extra_args.append(list(self.extra_args[0]))

    def run_test(self):
        builder, a, b = self.nodes
        accounts = [10, 20]
        owners = dict(zip(accounts, [a, b]))
        addresses = {account: node.getnewaddress() for account, node in owners.items()}
        assert addresses[10] != addresses[20]
        genesis = builder.getblockhash(0)
        builder.linkxaccount("testnode0", builder.getnewaddress())
        self.advance(110)
        txid = self.attest(signed_update(self.key, genesis, 1, accounts))
        self.advance(111)
        parent = builder.getbestblockhash()
        assert txid in builder.getblock(parent)["tx"]
        height = 112
        _, context, message = draw_context(genesis, parent, height, 1, 1, accounts)
        fixture = shares(message)
        assert_equal(fixture["key"], self.committee)
        beacon = fixture["triples"][0]["signature"]
        _, expected = selection(context, beacon, accounts)
        winner = int(expected)
        loser = next(account for account in accounts if account != winner)
        for validator in [a, b]:
            assert_equal(validator.getbestblockhash(), parent)
            assert_equal(validator.getmecodraw(height, beacon)["blocksmith_account"], expected)

        # Keep the unsigned template off both validators until admission is enabled.
        self.stop_node(2)
        self.stop_node(1)
        unsigned_hash, = builder.generate(1)
        unsigned = builder.getblock(unsigned_hash, 0)
        options = ["-vinregtestenforceparent=" + parent, "-vinregtestbeacon=" + beacon]
        options.extend(f"-vinregtestaccount{account}={address}" for account, address in addresses.items())
        for i in [1, 2]:
            self.start_node(i, self.extra_args[i] + options)
            assert_equal(self.nodes[i].getconnectioncount(), 0)
            assert_equal(self.nodes[i].getbestblockhash(), parent)

        def candidate(signer, claimed):
            return owners[signer].signregtestproducerblock(unsigned, str(claimed), addresses[signer])

        rejected = [(unsigned, "bad-vin-producer-proof"),
                    (candidate(loser, winner), "bad-vin-account-key"),
                    (candidate(loser, loser), "bad-vin-draw-winner")]
        accepted = candidate(winner, winner)
        for raw, reason in rejected:
            for validator in [a, b]:
                assert_equal(validator.submitblock(raw), reason)
                assert_equal(validator.getbestblockhash(), parent)
            self.log.info("VERIFIED both nodes rejected %s at height=%d", reason, height)

        accepted_hash = a.decodeblock(accepted)["hash"]
        for validator in [owners[winner], owners[loser]]:
            assert_equal(validator.getconnectioncount(), 0)
            assert_equal(validator.submitblock(accepted), None)
            assert_equal(validator.getblockcount(), height)
            assert_equal(validator.getbestblockhash(), accepted_hash)
        assert_equal(a.getbestblockhash(), b.getbestblockhash())
        self.log.info("VERIFIED both nodes accepted Blocksmith=%d height=%d block=%s",
                      winner, height, a.getbestblockhash())


if __name__ == "__main__":
    ProducerAdmission().main()
