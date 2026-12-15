# VIN-CENT — Committee Decentralization Contract V1

Status: DESIGN ONLY — NON-ENFORCING
Checkpoint basis: 55133e9
Scope: Blocksmith beacon committee authorization and rotation

## 1. Objective

Replace permanent single-issuer control over VIN-CENT beacon
committee rotations with independently verifiable authorization.

The beacon committee supplies authenticated randomness for
account-first Blocksmith selection. It does not itself determine
which meCo accounts qualify.

One meCo account receives one Blocksmith lottery entry,
regardless of its number of profiles or authorized nodes.

## 2. Existing verified prototype

The isolated implementation currently demonstrates:

- VINP2 signed account/node authorizations.
- VINE signed participation evidence.
- Historical replay of frozen and current eligibility.
- VINB signed Blocksmith producer proofs.
- BLS beacon signature verification and seed derivation.
- VINK bootstrap-issuer-signed committee records.
- Epoch selection and signed historical committee rotation.
- Complete history-bound Blocksmith verification.

The permanent 60-check integration regression is:
src/test/vinblocksmith_history_bound_standalone.cpp

These modules are NOT enforcing block consensus.

## 3. Authority phases

### BOOTSTRAP

An independently trusted initial policy supplies:

- VIN-CENT genesis identity.
- Initial committee public key and activation interval.
- Bootstrap authorization issuer public key.
- Rules for eligibility, committee authorization and transitions.

Valid issuer-signed VINK records may authorize committee
rotations only while bootstrap authority is active.

Bootstrap authority is temporary, never an implicit fallback.

### TRANSITION

A deterministic activation rule switches from bootstrap
authorization to committee authorization.

The activation must be established through accepted chain
history and independently verifiable policy.

A mere count of 50 nodes is not enough to prove decentralized
control. Independent eligible accounts, healthy committee
participation and functioning threshold key generation matter.

The exact readiness conditions, activation rule and authority
handoff require additional design and testing.

### DECENTRALIZED

The original bootstrap issuer no longer has independent power
to authorize new committee keys.

Every rotation must be authorized by the previously established
authority under the applicable policy, and verified against
accepted chain history.

No candidate producer may introduce its own trusted committee
key or select a different authorization policy.

## 4. Cryptographic requirements

Each committee epoch needs:

- Chain and authorization-domain separation.
- Authenticated public key.
- Unique, deterministic epoch identity and sequence.
- Explicit activation and retirement heights.
- Source block and accepted-ancestry provenance.
- Non-overlapping consecutive activation intervals.
- An authenticated predecessor-to-successor authorization.
- Cryptographic validation of the BLS public key.
- The committee authorization rule applicable at issuance.

An aggregate BLS signature alone is insufficient unless the
associated committee public key and its authority are trusted.

Dealer-created threshold test shares are not distributed key
generation. DKG, participant authentication, share validation
and membership changes remain separate work.

## 5. Consensus safety requirements

- No gaps or overlapping committee intervals.
- No reverting to bootstrap authorization after handoff.
- No retroactive authorization of an already elapsed round.
- No issuer-controlled extension after bootstrap authority ends.
- No dependency on live meCo service for historical verification.
- No arbitrary seed or committee key supplied by a block producer.
- Reorganizations must reconstruct authority on the new parent.
- Missing history or invalid authorization must fail closed.
- Inability to form a quorum must not grant authority to a
  single privileged signer.

A prolonged quorum outage needs a separately specified
recovery policy; this document does not authorize fallback.

## 6. Ownership and distribution

VIN-CENT committee membership and its authorization policy
must be verified by VIN-CENT nodes independently.

meCo can supply signed account registrations and activity
evidence, but must not become the permanent committee
rotation authority solely by operating the social platform.

Node count and account count must not be confused:
one account may operate several nodes.

Anti-Sybil assumptions and independently qualifying accounts
must be evaluated before decentralization activation.

## 7. Proposed validation boundaries

A. Verify the accepted parent chain and historical blocks.

B. Reconstruct account participation at the frozen cutoff
   and current parent.

C. Reconstruct authorized committee epochs from accepted
   records according to the authority phase applicable
   to each record.

D. Resolve the authorized committee key for the selection
   height. Reject gaps, conflicts, unknown epochs or
   unauthorized transitions.

E. Verify the BLS beacon and derive the selection seed.

F. Select eligible accounts and verify the producing node's
   current authorization and signed VINB proof.

All rules must be deterministic across independent nodes.

## 8. Required tests before any consensus activation

1. Bootstrap authorization accepted only in bootstrap phase.
2. Valid signed handoff accepted at its exact activation.
3. Bootstrap issuer rejected after handoff.
4. Old committee cannot sign an unauthorized later rotation.
5. New committee cannot authorize an earlier epoch.
6. Two conflicting rotations cannot both be accepted.
7. Wrong-genesis and wrong-branch records are rejected.
8. Epoch gaps and overlaps reject authorization.
9. Incorrect, invalid or substituted BLS keys are rejected.
10. Reorganizations replay the correct authority chain.
11. Missing historical blocks fail closed.
12. Lost quorum does not restore privileged authorization.
13. Duplicate nodes from one account do not multiply votes.
14. Real threshold-share aggregation produces the key's
    expected verified signature.
15. Historical block and coinbase consensus checks remain
    valid before any new rules become enforcing.

## 9. Open design decisions — NOT IMPLEMENTED

- Deterministic decentralization-readiness thresholds.
- Committee membership selection and replacement rules.
- Whether authorization uses committee threshold signatures,
  account-level voting, or a combined policy.
- Epoch lengths and rotation notice periods.
- Distributed key generation and authenticated participants.
- Anti-Sybil requirements for committee membership.
- Permanent quorum loss and network recovery.
- Bootstrap-to-decentralized activation mechanism.
- Required activation version and upgrade coordination.
- Exact new VINK record version and wire format.

Existing VINK V1 signatures are bootstrap-issued.
They must not silently be reinterpreted as decentralized
committee authorizations.

## 10. Development boundary

This document authorizes no production deployment.

Do not alter the compiled daemon, server archive, existing
regtest nodes, consensus validation, coinbase payouts, or
block rewards based solely on this design.

Next implementation: isolated authority-phase state machine
and explicit handoff regression, before modifying VINK format
or integrating consensus.
