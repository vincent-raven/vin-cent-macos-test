# VIN-CENT Blocksmith Randomness — Design Contract V1

Status: design requirements only; not active consensus.
Starting checkpoint: 2db514b.

## Purpose

Maintain lottery-style Blocksmith selection with one entry per
qualified meCo account, regardless of authorized node count.

No return to conventional competitive mining is intended.

## Established evidence

- VIN-CENT reconstructs QPID authorization and signed participation.
- Replay-backed account-first selection works in isolated tests.
- Freezing eligibility before seed disclosure prevents late entry
  into the same draw.
- Eligibility snapshots must belong to the candidate parent branch.
- Current node qualification must be checked at production.
- VINB signatures bind the candidate and producer identity.
- A valid VINB signature can survive changes to nonce fields while
  the resulting block hash changes.
- The inherited X-Coin PoW difficulty check returns true.
- A producer-local one-block-per-slot limit is not a consensus rule.
- Equal-work fork choice currently prefers smaller block hashes.

## Security requirements

1. Only chain-verifiable QPID and activity evidence may qualify entries.
2. One distinct account receives at most one selection entry.
3. The frozen eligibility cutoff must precede seed disclosure.
4. The candidate parent must authenticate the complete relevant
   chain ancestry, including the eligibility snapshot and seed data.
5. Seed inputs and verification must be deterministic and public.
6. A proposer must not supply arbitrary entropy as a free input.
7. Nonce, timestamp, transaction, coinbase and signed-candidate
   variation must be included in the threat model.
8. Withholding blocks or randomness contributions must be considered.
9. Multiple eligible nodes must not create multiple account tickets.
10. Revoked or currently ineligible nodes cannot produce.
11. Reorganizations must independently reconstruct the applicable
    frozen eligibility and seed context.
12. Genesis and early-chain bootstrap rules must be explicit.
13. A selected account that cannot produce must have defined behavior;
    no arbitrary replacement or privileged fallback.
14. Rules must be verifiable by independent nodes without contacting
    meCo or another central service.
15. Any remaining manipulation advantage must be documented and
    tested against an explicit security target.

## Approaches requiring further evaluation

A. Delayed historical block hash:
   Simple and verifiable but manipulable by a producer that can
   choose among valid block hashes. Delay alone is insufficient.

B. Commit/reveal contributions:
   Could reduce unilateral control when independent contributors
   participate; requires rules for omitted, withheld and late reveals.
   Does not automatically eliminate last-revealer bias.

C. Publicly verifiable per-account random proofs:
   May permit independently verifiable selection, but needs stable
   registered keys, anti-key-grinding rules, eligibility timing,
   withholding analysis and a suitable cryptographic implementation.

D. Canonical block-field restrictions:
   Can reduce some variation but cannot alone prevent competing
   valid transaction sets or deliberately withheld blocks.

No mechanism is selected in this document.

## Consensus and reward separation

- Lottery authorization is separate from economic policy.
- QP economic milestones may change the number of reward recipients.
- Reward-recipient count need not equal block-producer count.
- A selected account may use any currently eligible authorized node
  according to final production rules.
- VINB must bind any final consensus-defined producer authority.
- The two-phase VIN economic policy remains independent.

## Next implementation sequence

1. Define an explicit adversarial model for candidate seed designs.
2. Prototype one or more seed designs in isolated fixtures.
3. Measure manipulation, withholding and reorganization behavior.
4. Select a policy only after its limitations are understood.
5. Add permanent regression tests.
6. Integrate into regtest consensus only with separately guarded work.

No seed length, offset, fallback, bootstrap or cryptographic
mechanism is finalized here.
