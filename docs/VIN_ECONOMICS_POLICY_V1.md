# VIN-CENT Economic Policy — Design V1

Status: architecture checkpoint; NOT active consensus.
Ticker: VIN.

## Purpose

VIN-CENT is designed for customizable recordkeeping and asset creation,
not artificial scarcity. The economic policy must support sustainable
circulation, spending, growing participation and long-term accessibility.

This document records requirements, not final monetary parameters.

## 1. Qualified Participation (QP)

- Derive QP from independently verified, replay-backed chain evidence.
- One qualifying meCo account counts once, regardless of node count.
- Registration alone does not establish qualifying participation.
- Determine economic tiers using sustained QP over completed periods.
- Apply bounded, deterministic changes at predetermined block heights.
- Economic QP measurement and lottery eligibility snapshots are distinct.

## 2. Blocksmith rewards

- Select Blocksmith accounts through the account-first lottery.
- Any currently qualifying authorized node of a selected account
  may produce, subject to final consensus validation rules.
- More QP may increase the number of rewarded Blocksmiths.
- Total block issuance and Blocksmith count are independent variables.
- Divide the applicable issuance among selected reward recipients
  using deterministic, independently verifiable rules.
- Avoid indefinite exponential or percentage-compounding issuance.

## 3. Issuance and burns

- Track actual protocol issuance and verifiable asset-creation burns.
- Demand from small creators and large vendors contributes to the
  network-wide aggregate; neither requires special economic treatment.
- Do not assume all lost VIN or voluntary burns can be measured.
- Arbitrary transfers to addresses do not prove permanent VIN loss.
- Track VIN units separately from other token or asset units.
- Target a modest positive issuance surplus relative to verified
  asset-creation demand, with a baseline Blocksmith reward.
- The surplus is a target, not a guarantee of true circulating supply.
- Prevent short-lived burns from producing runaway issuance.
- Use bounded adjustment steps, smoothing and a stability band.
- Do not allow direct unbounded minting in response to burns.

## 4. Adoption-sensitive tolerance

- Early adoption may feature unusually high creation/burn activity
  while new participants learn tokenization.
- Early surplus tolerance should be smaller and adjustments conservative.
- As sustained QP grows, the permitted surplus may rise modestly.
- Surplus allowances must be bounded, not compounded indefinitely.
- Define the precise QP thresholds, ceilings and responses after testing.
- Avoid oscillation between issuance and asset-creation burn prices.

## 5. Asset-creation economics

- Allow protocol asset creation and reissuance costs to evolve.
- Coordinate costs with QP milestones, usage and reward economics.
- Preserve spam prevention and practical enterprise-scale issuance.
- The inherited RVN-style fixed burn amounts are not final VIN values.
- All consensus cost changes must be verifiable from chain history.
- Existing VIN can circulate; daily burns need not equal daily issuance.

## 6. Observation and adjustment

Provisional cadence, subject to consensus design and simulation:

- Observe chain activity continuously per block.
- Publish daily summaries at 1,440-block intervals.
- Evaluate adjustments at 43,200-block intervals.
- Consider a rolling 90-day measurement window.
- Apply changes only at predetermined future block heights.
- Derive all inputs from finalized, branch-specific chain history.
- Define handling for reorganizations, bootstrap and empty QP.
- Never use wall-clock observations or outside APIs in consensus.
- Use exact integer arithmetic with defined rounding and bounds.

## 7. Public read-only interface

The economic state should be available to any independently operated
VIN-CENT node, with optional public HTTP API and block explorer support.

Candidate resources (names are illustrative, not implemented):

- /v1/economics/current
- /v1/economics/history
- /v1/economics/next-adjustment
- /v1/economics/asset-costs
- /v1/economics/participation

Publish where applicable:

- chain identifier, block height, block hash and epoch
- verified distinct QP accounts
- rewarded Blocksmith count and current subsidy
- observed asset operations and verified VIN burns
- issuance, measured net supply change and adopted surplus allowance
- current burn costs by asset type
- next evaluation height and effective height
- confirmed parameters versus provisional projections
- policy version and calculation provenance

The API reports consensus-derived information. It must never control
consensus or supply inputs to the consensus calculation.

## 8. meCo ticker and external consumers

- meCo may display current network economics in a compact ticker.
- Third-party wallets, websites and explorers may display the same data.
- Ticker data should be cacheable, versioned and independently verifiable.
- Clearly label provisional next-epoch projections.
- VIN-CENT monetary policy must not depend on meCo being online.
- No user account, profile or private wallet data is required to read it.

## 9. Parameters intentionally undecided

- QP milestone thresholds
- Number of Blocksmiths at each milestone
- Initial subsidy and baseline issuance
- Burn/issuance response curve
- Early and mature surplus percentages
- Per-epoch adjustment caps and stability band
- Absolute/relative supply-growth safeguards
- Asset burn costs and minimum values
- Exact observation, smoothing and adjustment periods
- Bootstrap, zero-QP and exceptional conditions
- Randomness mechanism and eligibility-freeze timing

All parameter values remain TBD. The provisional cadence in section 6
is for future evaluation and does not activate a monetary policy.

## 10. Implementation boundaries

- Preserve the current XHB1 system until explicitly superseded.
- Introduce a pure deterministic policy calculator first.
- Test alternative economic scenarios before choosing parameters.
- Validate identical outputs across independent replay of the chain.
- Implement public reporting separately from consensus enforcement.
- Do not change the current daemon, wallets, payouts or running nodes.

## 11. Two-phase economic development

### Phase A: Adoption and affordable asset creation

- Begin with predetermined Qualified Participation milestones.
- Progressively lower asset-creation costs as adoption grows.
- Increase rewarded Blocksmith count through QP milestones.
- Allow bounded issuance increases according to the initial policy.
- Favor simple, affordable asset pricing.
- Preserve spam prevention and namespace protections.
- Do not automatically activate burn-responsive monetary adjustments.

### Phase B: Demand-responsive monetary policy

- Transition only after deterministic maturity conditions are met.
- Candidate conditions include sustained QP and the targeted
  minimum subasset-creation price, provisionally 1 VIN.
- Final thresholds and the precise activation rule remain TBD.
- Use verified protocol asset burns as a monetary-policy input.
- Maintain baseline Blocksmith rewards and a bounded issuance surplus.
- Keep Blocksmith-count scaling based on sustained QP.
- Avoid automatic exponential issuance growth.
- Do not treat unmeasurable lost wallets or arbitrary transfers
  as independently verified burns.

### Permissionless asset creation

- VIN-CENT follows Ravencoin's permissionless asset-creation principle.
- Any wallet owner may create an available root asset namespace.
- No central gatekeeper or administrator approves asset creation.
- Creating an asset does not require a meCo account or login.
- Consensus enforces namespace uniqueness and ownership.
- Root asset ownership is controlled by the appropriate wallet keys.
- Do not inherit X-Coin's gated root-assignment requirement.
- Asset creation remains available independently of meCo.

### Asset pricing simplification

- Different inherited RVN asset prices are not automatically required.
- Prefer a small number of understandable pricing classes.
- Distinguish asset types only for justified technical,
  namespace-protection or anti-spam reasons.
- Root creation may carry a higher burn cost to discourage
  namespace squatting and spam.
- Root creation costs may decrease through QP milestones.
- Subassets should become progressively less expensive.
- The provisional maturity target for subassets is 1 VIN.
- High-volume unique records must remain affordable.
- Different minimum costs may be appropriate for different
  asset types if justified by network requirements.
- Do not assume every asset category must retain a distinct price.
- Final pricing and minimum values remain TBD.

### Transition safeguards

- Publish the active economic phase and pending transition publicly.
- Activation must be deterministic and independently verifiable.
- Avoid sudden reward or asset-cost discontinuities.
- Evaluate transitions using completed chain-history snapshots.
- The network API and meCo ticker must report the active phase.
- Monetary policy cannot depend on meCo being online.
- All monetary parameters and phase thresholds remain TBD.
