# VIN-CENT Blocksmith Validator Contract V1

Status: non-enforcing integration design.
Starting checkpoint: fc3ca0e.
No production consensus activation.

## Purpose

Provide one independently verifiable Blocksmith authorization
path using existing VIN-CENT modules and a threshold BLS beacon.

## Trusted inputs

The validator must obtain or independently authenticate:

- Consensus genesis identity and policy version.
- Candidate block and its accepted parent index.
- The parent's accepted ancestry and historical block contents.
- Frozen eligibility cutoff and its branch-specific replay state.
- Beacon committee epoch and collective public key.
- The beacon round and complete verified threshold signature.
- The current parent participation state.
- Applicable Blocksmith winner count.

Untrusted callers must not choose substitute values for these inputs.

## Verification sequence

1. Confirm candidate height and parent relationship.
2. Reconstruct frozen eligibility from the accepted parent ancestry.
3. Reconstruct current qualification at the candidate parent.
4. Confirm frozen history predates beacon disclosure.
5. Authenticate the committee key and beacon policy epoch.
6. Verify the canonical threshold signature for this round.
7. Derive the account-first selection seed.
8. Select distinct eligible accounts using the frozen state.
9. Extract exactly one canonical VINB producer proof.
10. Confirm the proof's account is selected.
11. Confirm the proof's node is currently authorized and qualified.
12. Verify VINB signature, parent, height and candidate commitment.

Every failed check must reject the prototype verification.

## Explicit trust boundary

ReconstructParentBranch requires an independently accepted
historical BlockReader. It does not establish acceptance itself.

A successful replay of arbitrary caller-supplied blocks does not
authenticate those blocks as valid consensus history.

The current regtest QPID issuer is development-only.
Production issuer governance and key rotation are unresolved.

## Frozen versus current eligibility

Frozen participation determines which accounts entered the draw.
Current participation determines whether a selected account's
specific producing node may produce.

Late accounts cannot enter a previously frozen draw.
Revoked nodes cannot produce through an earlier authorization.
Additional nodes never create additional account tickets.

## Beacon constraints

Use a chain-authenticated collective public key.
Never accept a key supplied solely by the candidate producer.
Bind signature verification to genesis, epoch, round,
selection height and frozen eligibility commitment.

Different valid threshold quorums must reconstruct one output.
Missing quorum behavior must follow a separate consensus policy.

## Prototype boundaries

- No automatic fallback to a privileged producer.
- No external meCo API dependency during consensus validation.
- No modification to current XHB1 payouts or fork choice.
- No assumption that a passing prototype means production security.
- No final seed timing or committee parameters selected.
- No activation until distributed key generation, committee
  membership, bootstrap and recovery are separately specified.

## Next implementation

Create a non-enforcing verification module and standalone tests.
Use accepted branch fixtures and existing VINB replay tests.
Preserve original source, archives, binaries and running nodes.
