# Shared chain policy

CChainParams owns default-disabled qualification and economic profiles.
Every existing main, test and regtest constructor leaves these profiles
disabled. Existing regtest argument-based operation remains available.

## Qualification

The enabled qualification profile supplies activation height, fixed cutoff
or freeze depth, participation window, maximum anchor age, recipient count
and issuer public key. Local consensus arguments cannot replace these
values. The issuer receives full elliptic-curve validation.

Replay batch size remains a local operating option, bounded from 1 to
4096, with a default of 4096 for the enabled shared-profile path.

## Economics

The enabled economic profile supplies account-payout, issuance and burn
activation heights, authority public key, initial account milestones,
trusted economic bounds and minimum/maximum signed-update notice.

Profile validation enforces ordered activation heights, qualification
dependency, schedule bounds and supported recipient/stage limits.
Consumers fully validate the authority key and authenticate update records.

Accepted-parent economic replay uses the configured initial schedule,
bounds and notice periods. Its cache context binds those values and the
authority. Existing sequence, delayed activation and signed-lock rules
remain unchanged.

Wallet burn quotes, contextual asset admission, template package selection
and block connection consult the selected shared policy. Before scheduled
burn activation, inherited burn amounts and destinations remain in use.

## Completed verification

- Twelve isolated economic-profile parameter checks.
- Sixteen connected policy-reader, authority, notice and lock checks.
- Fifteen shared-profile wallet/assembler/receiver integration checks.
- Fifteen existing regtest argument-path integration checks.
- Fresh daemon build with matching objects and libraries.

The shared integration fixture enables both profiles only inside its
private process. It supplies the same profiles to selected wallet
parameters, clears local economic activation arguments and verifies
wallet-built transactions through actual mempool admission and block
connection. Its temporary fixed-to-rolling profile change is test setup.

The exact passing shared integration fixture is distributed as
src/test/vin_shared_economic_profile_standalone.cpp. Build commands,
fixtures and completed logs are preserved in the associated checkpoint.
No new permanent runner mode is introduced by this change.

## Activation limits

Verification includes in-process fixtures and a separate two-daemon test
using a fixed private regtest constructor. No existing network, genesis, address prefix,
port, launch authority or production economic schedule is changed.

Automatic production/publication remain explicit local operating options
and are supported on enabled shared qualification profiles as well as
existing regtest operation. Identity authorization retains its existing
separate rules and network restrictions. This change
alone does not create or activate a VIN launch network.

CChainParams layout changed; dependent objects must be freshly compiled.
Mixing earlier-layout objects with this implementation is unsupported.

## Shared-profile automatic-operation verification

Twelve private fixture checks cover publication permission, insufficient
fee cap, wallet broadcast permission, signed bounded-fee publication,
duplicate suppression, production opt-in, automatic participation renewals,
accepted account-node VINB proofs and stopping after renewal is disabled.

The fixture uses a synthetic non-regtest network label, shared profiles
and seeded private funds. It now calls the public StartProducer and
StopProducer functions. Four lifecycle cycles exercise idle operation,
automatic production and renewal, and stopping at ineligibility.
Repeated start and stop calls are also exercised.

StopProducer interrupts and joins its workers before destroying the thread
group. Five focused shutdown checks verify absent-group handling, live
status, completion of delayed worker cleanup, replacement-group shutdown
and repeated shutdown. Joining prevents shutdown from advancing while a
producer worker is still using its dependencies.

Shared-profile nodes stay out of legacy production when automatic
production is disabled. Publication retains its separate option, wallet
permissions, confirmed funding, node authorization and fee limit.

The automatic fixture configures its private recipient schedule to keep
its producer eligible while both test accounts remain active. This does
not select launch economic values.

The public lifecycle has been verified in private in-process fixtures.
A separate fixed-profile two-daemon test has also verified peer operation
and cold restart. No launch network is activated.

Fixtures:
- src/test/vin_shared_automatic_standalone.cpp
- src/test/vin_producer_shutdown_standalone.cpp

Both fixtures include lottery.cpp for their focused tests; their link
must omit the separate lottery object. No new permanent runner mode is
introduced.

## Fixed-profile two-node verification

Eight checks passed using copies of stopped private producer and receiver
fixtures. A separate test daemon fixed their public qualification and
economic settings in its private regtest constructor.

Local qualification/economic enforcement flags were disabled and local
consensus values cleared. Both roles restored the accepted checkpoint.
Automatic publication and production added peer-accepted VINB blocks and
multiple confirmed participation renewals.

The cold producer reconstructed shared policy and resumed production.
The isolated cold receiver restored the extended chain with its wallet
disabled and without a producer signing key. Disabling renewal caused
production to reach a stable peer-agreed stopping boundary.

Both copied nodes stopped with successful process exits. Original source
fixtures, repository artifacts and genesis backups remained unchanged.

The private constructor and its test daemon are retained only as external
test evidence. The constructor is not installed or committed. This result
does not select a launch network, launch authority, ports or address
prefixes. The network receipt is VIN_SHARED_PROFILE_NETWORK.json.
