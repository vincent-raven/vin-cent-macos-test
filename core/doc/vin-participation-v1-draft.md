# VIN-CENT participation evidence v1 — design draft

Status: proposed isolated prototype. No consensus activation.
Existing VINHB, XHB1, block validity and payouts remain unchanged.

## Evidence statement
A separate signature domain: VIN-CENT/PARTICIPATION/v1.
The node signs a canonical encoding of:
- format version;
- genesis hash;
- meCo account ID and stable node ID;
- QPID authorization sequence and authorization digest;
- anchor height and anchor block hash.

Use the existing stable identity key. Define its exact relationship
to node ID from the existing identity implementation before coding.
Do not reuse VINHB signatures. Do not include social handles.

This proves a key signed a statement referencing a known block.
It does not prove continuous uptime, unique hardware, or meCo activity.

## Recording and admission
Evidence must be carried in accepted block data, with full bytes
available to validators. A hash reference alone is insufficient.
Transport encoding and resource limits remain to be specified.

For evidence included at height R:
- its anchor A must be an ancestor of the inclusion block;
- require 0 <= A < R and R - A <= L;
- use QPID reconstructed through the inclusion block's parent;
- require the referenced credential to be the current credential
  for that account/node pair and to authorize participation at R;
- verify genesis, all signed fields, and the stable-node signature.

L is a positive prototype parameter, not a production constant.
Same-block QPID registration cannot authorize same-block evidence.
Local receipt time and wall-clock freshness do not decide admission.

## Selection at height H
Initial prototype cutoff C = H - 1.
The evidence inclusion window is [max(1, H - W), C].
W is a positive prototype parameter.

Reconstruct QPID through C. A candidate node must have evidence
admitted in the window, and that evidence must reference the
current credential in this QPID state. That credential must also
authorize the node at H.

Authorization replacement, disabling, or expiry can therefore
remove eligibility. A replacement credential needs fresh evidence.
No future-dated credential scheduling is introduced by this draft.

Collect all qualifying evidence in the window, not a producer-picked
subset. Collapse repeated evidence to one account/node entry.
Sort entries by numeric account ID, then the existing uint160 order.
Reject conflicting node ownership. Group nodes by account.
Each account gets one ticket regardless of its node count.

## Commitment
Define a new domain and canonical serialization, separate from XHB1.
Bind the commitment to:
- version and genesis;
- selection height, cutoff height and cutoff block hash;
- W and L;
- QPID Root(H) computed from state reconstructed through C;
- entry count and sorted account/node/authorization-digest entries.

Every validator rebuilds this exact list from accepted ancestry.
A supplied list or root is never accepted as evidence of completeness.
Serialization, limits and test vectors must precede implementation.

## Reorganizations and empty sets
Use branch-specific QPID and evidence state.
Rebuild or undo state on disconnect; never carry orphan evidence forward.
An empty candidate set produces an explicit diagnostic outcome.
Fallback block production and activation behavior remain undecided.

## Prototype boundary and required checks
Build a pure evidence/state prototype before any block-validation hook.
Test field tampering, wrong genesis/key, stale and off-branch anchors,
window boundaries, expired/disabled/replaced credentials, duplicates,
multiple nodes per account, omitted and extra commitment entries,
different local caches, replayed history and branch reorganization.

Completeness means all qualifying evidence recorded in accepted ancestry.
It does not guarantee inclusion of every broadcast message.
Censorship handling, seed manipulation, empty-set policy, resource
limits, economic rules and production activation require later design.
