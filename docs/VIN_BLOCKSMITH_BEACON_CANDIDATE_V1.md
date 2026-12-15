# VIN-CENT Threshold Randomness Candidate V1

Status: design candidate only. NOT active consensus.

## Candidate

Evaluate a drand-style threshold BLS randomness beacon for
VIN-CENT's account-first Blocksmith lottery.

Use drand as a technical reference, not as a required external
network or centralized dependency.

## Security properties to test

- A valid quorum reconstructs one verifiable output for a
  specified round, message and collective public key.
- Different valid signing subsets cannot choose different outputs.
- Fewer than the required threshold cannot reconstruct the output.
- One offline participant cannot halt the network when a
  sufficient quorum remains available.
- An unavailable quorum must have explicitly defined handling.
- Signers must not be able to select alternative messages,
  keys or committee memberships to favor a draw.
- Withholding, censorship, reorganization and key compromise
  require separate adversarial testing.
- The randomness must remain unknown until after the relevant
  account-eligibility snapshot has been frozen.

## Separation of responsibilities

- Threshold participants produce randomness, not Blocksmith winners.
- VIN-CENT's account-first selection function chooses accounts.
- One qualified meCo account receives one lottery entry.
- Multiple authorized nodes never multiply account entries.
- VINB and current participation rules govern block production.
- Economic QP milestones govern rewarded Blocksmith count.
- Asset creation remains permissionless and independent of meCo.

## Open design questions

- How committee members are selected permissionlessly.
- Committee size, threshold, and rotation.
- Secure distributed key generation and key-share recovery.
- Early-chain bootstrap with few participating nodes.
- Missing quorum and prolonged network outage behavior.
- Timing, bandwidth, and transaction inclusion requirements.
- Cryptographic library choice and independent security review.
- Exact consensus seed format and chain binding.
- Behavior under reorganizations and adversarial withholding.

## Current build facts

- The existing secp256k1 archive supports ECDSA recovery.
- Schnorr and extrakeys modules exist in source but are not enabled.
- No threshold BLS implementation was identified in the build.
- No cryptographic dependency has been added.

## Next experiment

Model quorum availability, signing-subset independence,
withholding and committee capture assumptions.

This experiment must not claim cryptographic security merely
because a synthetic threshold simulation passes.

## References

- https://docs.drand.love/docs/specification/
- https://drand.love/docs/cryptography/
- https://www.rfc-editor.org/rfc/rfc9591.html

No thresholds, committee membership policy, bootstrap rules,
dependencies or final randomness protocol are selected here.
