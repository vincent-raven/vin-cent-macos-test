# QP account reward destinations

This implementation is an explicit opt-in regtest prototype.

## Ownership and records

VINR binds an account to a canonical receiving script. It contains no node
identity or private key. Records and updates are authenticated using the
configured QP issuer. Higher sequences supersede earlier records once their
effective height is reached. Disabled records do not revive older addresses.
Qualification and participation remain separate requirements.

## Selection and payouts

`-vinqppayoutheight` activates account-bound payouts and must be no earlier
than `-vinqpactivationheight`. Without it, the legacy payout path remains.

QP account selection and reward addresses use the same frozen cutoff.
Accounts without an enabled destination in that snapshot are excluded.
Address updates reach payouts when the frozen cutoff includes their records.
Additional nodes do not create additional account entries.

The existing total block subsidy is retained. The existing SplitReward rule
distributes it among selected accounts; remainder handling is retained and
fees go to the first selected account. Normal block fee/subsidy limits still
apply. Producer proofs remain mandatory, including current node authorization.

## Relay

Default carrier policy accepts canonical bounded VINR structure without
raising the general 83-byte limit. Relay is not issuer authentication.
Accepted-block admission verifies chain, issuer and update sequence.
Template package admission also checks reserved reward records.

## Focused regressions

Run one mode with Python:

    python3 src/test/vin_reward_run.py record
    python3 src/test/vin_reward_run.py admission
    python3 src/test/vin_reward_run.py payout
    python3 src/test/vin_reward_run.py policy

Each mode expects 12 checks. `--plan` prints commands without compiling.
`--source-root`, `--build-root` and `--library-root` can select a checkout,
configured build and matching library directory. Build output stays outside
the source checkout. Admission/payout modes require a wallet-enabled build.

## Verified evidence

- Step 854A: 12 record authentication, encoding and update checks.
- Step 855B: 12 real-receiver admission and branch-replay checks.
- Step 856: 12 account-bound payout checks without legacy beneficiary activity.
- Step 857: 12 carrier-policy checks.
- Step 858A: 6 funded peer-relay and receiver-restart checks.

The relay sample stayed unconfirmed and did not activate a reward address.
Full payout activation between daemon nodes is the next integration milestone.
The meCo issuing/sending service is separate and is not implemented here.

<!-- VIN_QP_ACCOUNT_PAYOUT_NETWORK_860B -->

## Two-daemon account payout milestone

Step 860B completed eight checks against the implementations preserved at
commit b05b776471ac98495760bc65183ff12970752199.

Fresh private producer and receiver daemons accepted signed qualification
and reward-address history. The receiver rejected a correctly producer-signed
block paying the wrong wallet without advancing its accepted tip.

Automatic production continued beyond the bootstrap participation expiry
using wallet-funded renewals and a separate authorized node key. Confirmed
account payouts retained the subsidy, split, remainder and first-recipient
fee rules. Activated blocks carried VINB without legacy heartbeat commitments.

A cold producer reconstructed reward state and resumed peer-accepted payouts.
A cold receiver restored the chain without a wallet or signing key.
Both private nodes stopped after verification.

This completes the tested account-payout integration milestone for explicit
opt-in regtest. Production activation, production authority policy and the
meCo qualification sender remain separate work. The evidence receipt is
VIN_QP_ACCOUNT_PAYOUT_NETWORK.json. The archived driver records the tested
procedure and retains its original build dependencies; it is not a portable
standalone runner.
