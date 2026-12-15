# VIN development network identity

The explicitly selected -vindev network has its own identity. It is a
development network, not a VIN launch configuration.

## Development assignments

| Setting | Value |
| --- | --- |
| Selector | -vindev |
| Network name | vindev |
| Data subdirectory | vindev |
| Default RPC port | 28444 |
| Default peer port | 29444 |
| Peer message-start bytes | 56 49 4e 44 (VIND) |
| Public-key address version | 70 |
| Receiving-address prefix | V |
| Genesis time | 1795564800 |
| Genesis nonce | 1 |
| Genesis hash | b14b1075e1bdfdfa868cb2501afaf5664bc4dad9ae2aa9e5fc4f26df3a91bd5e |
| Genesis Merkle root | ebbc35d8a752c5ea58f113a4e878e6c708aa5c62ecd6995864ff44055c44891e |

The genesis timestamp text is:
VIN-CENT isolated development network - November 25, 2026

Runtime checks bind the pinned header hash and transaction Merkle
commitment even when assertions are disabled.

Network selectors are mutually exclusive. Main remains the default.
The inherited main, test and regtest identities remain unchanged.
Block-network selection resets its flags when selecting another network;
vindev uses the inherited regtest hashing-family selection.

## Address behavior

The destination encoder and wallet RPC produce V-prefixed public-key
receiving addresses. Version 70's complete payload/checksum range starts
with V. All ten inherited burn addresses are re-encoded while retaining
their underlying destination scripts.

Script-address, private-key and extended-key encodings inherit the
development base's test settings. These are not launch assignments.
No burn amount or asset-authorization rule changes here.

## Verification

- Ten selector, conflict and data-directory checks.
- Fifteen identity and pinned-genesis checks, with assertions disabled.
- Eight fresh-node checks using two vindev nodes and a regtest control.

Fresh-node checks cover the pinned genesis and data directories, actual
V-address wallet RPCs, same-network handshake, rejection of cross-network
message-start bytes, cold restart and successful process shutdown.

## Current scope

There are no fixed or DNS seeds. Standard transaction policy and locked
block-slot timing are selected. Shared qualification and economic profiles
remain disabled; development authorities and bootstrap history are not
configured by this change.

Blocksmith production on this new genesis has not been established.
This identity-only network test produced no blocks. Production and renewal
were previously verified on separate shared-profile private fixtures.

## Regression support

- src/test/vin_network_selector_standalone.cpp
- src/test/vin_network_identity_standalone.cpp

The focused fixtures include the implementation files they test, so their
links omit the corresponding separate implementation objects. The identity
fixture is tested with -DNDEBUG. No new permanent runner mode is introduced.

Completed commands and public evidence are preserved in the checkpoint
referenced by VIN_DEVELOPMENT_NETWORK.json.

## Verified development bootstrap with private shared profiles

A separate test daemon enabled shared qualification and economic profiles
only in its private VIN development constructor. Its public authority and
settings matched a freshly generated bootstrap bound to the pinned vindev
genesis. The committed development constructor remains default-disabled.

Eight completed network checks verified fresh wallet-disabled startup,
actual daemon acceptance of 104 bootstrap blocks, P2P synchronization of
the exact history, rejection of a correctly signed height-105 payout
violation with bad-vin-qp-payout, unchanged accepted tips, isolated cold
receiver recovery, and clean shutdown.

The private test clock followed the exported fixture history, and the
receiver used a persistent development peer connection. No automatic
production or participation renewal was tested on vindev in this run.
No launch authority or launch economic policy was activated.

The test daemon, exporter, public block history and completed evidence
were preserved outside temporary storage. Wallet databases, private keys
and RPC configuration files were excluded.

## Verified automatic operation on the private development profile

Nine completed two-daemon checks verified automatic Blocksmith production
on the new vindev genesis using the previously tested private shared
profiles. A copied producer wallet used generated bootstrap funds and its
authorized node key; the independent receiver had its wallet disabled.

The producer added at least eight peer-accepted blocks, confirmed multiple
participation renewals within the configured fee cap, and continued for
at least six further blocks after a cold restart. An isolated cold receiver
restored the extended chain. After renewal was disabled, production advanced
and then stopped at a peer-agreed boundary.

Every automatically accepted block retained its VINB proof and exact
5000 VIN subsidy plus transaction-fee accounting. Both copied processes
stopped cleanly. Original fixtures and protected artifacts were unchanged.

This result uses a private shared-profile constructor. The committed vindev
constructor remains default-disabled; no launch authority or launch
economic policy was activated. Public evidence was preserved without
wallet databases, private keys or RPC configuration files.

## Fresh committed development daemon verification

A fresh daemon build from commit
2cf8b018e335839d1a20d06fe16679be2481075f completed with new objects and
archives. No private constructor patch was applied.

Eight fresh-network checks passed with that executable: pinned vindev
genesis, independent wallet-disabled startup, V receiving addresses,
development peer handshake, inherited regtest identity and address
isolation, cross-network message-start rejection, cold development restart,
and clean shutdown with protected artifacts unchanged.

The executable, source, build records and runtime evidence were preserved
in permanent checkpoint directories. Generated wallets, keys and RPC
configurations were excluded from the public runtime evidence.
No blocks were produced and no shared profile was activated. The earlier
automatic-operation result remains a separate private-profile test.

## Generated development bootstrap workflow

A saved build plan generated a fresh 104-block vindev bootstrap using
development keys held in a separate private fixture directory. The tested
qualification and economic profile body, together with the exported public
authority, automatically generated a matching private daemon constructor.
No manual constructor editing was required.

The initial two-daemon run completed nine positive checks covering fresh
startup, bootstrap acceptance and P2P synchronization, signed payout
rejection, funded wallet preparation, automatic production, paid renewals,
producer restart and isolated receiver restart. Its stopping observation
was interrupted by the fixed fixture clock reaching the permitted slot
boundary; that full run did not complete.

Five focused checks then resumed on copies of the stopped private nodes
with additional clock headroom. Production advanced with renewal disabled,
then stopped with peer agreement, no new publication and no time-too-new
rejection. Accepted VINB blocks and exact subsidy-plus-fee accounting were
verified. The original full test body was not rerun.

The build plans, drivers, public bootstrap history, generated daemon and
runtime evidence remain in permanent checkpoints. Wallet databases,
private keys and RPC configurations are outside the public evidence.
The committed vindev constructor remains default-disabled. No launch
authority or launch economic policy was activated.

## Development profile generation tool

`src/test/vin_development_profile.py` generates a private chain-parameter
source file from public vindev bootstrap metadata and the preserved
bootstrap fixture. It does not compile, install or activate the result.

Supply `--chainparams`, `--metadata` and a new `--output` filename.
The default fixture is the adjacent
`vin_development_bootstrap_standalone.cpp`. The generator checks the pinned
development identity, enabled marker, compressed public-key encoding and
activation-height agreement. The generated C++ retains full curve and
policy validation. Existing output files and input files are not replaced.

Private keys are neither accepted nor read by this tool.

## Building a matching private development daemon

`src/test/vin_development_profile_build.py` accepts public bootstrap
`--metadata`, a compatible configured `--build-root`, and a new `--output`
directory. Use `--source-root` and `--repository-root` when working from
an exported checkout. Add `--plan` to inspect the commands without building.

The tool checks tracked production C++ compatibility with the configured
libraries, generates the private constructor through the permanent profile
generator, compiles that constructor, and links a separate daemon.
It reads no private keys, starts no nodes and installs nothing.

## One-command private development setup

`src/test/vin_development_setup.py` combines the permanent bootstrap runner
and matching-profile builder. Supply `--build-root`, a new public `--output`
directory, and a separate new `--private-runtime` directory. Exported
checkouts can also supply `--source-root` and `--repository-root`.

Add `--plan` to inspect the ordered commands without compiling or generating
keys. Actual execution creates the bootstrap first, then builds a daemon
from its public metadata. The final `setup-result.json` links both results
and records the daemon checksum.

This prepares development fixtures and a private-profile executable.
It does not start peers, enable production, install a daemon or activate
the committed network constructor.

## One-command setup network verification

The daemon produced by the one-command development setup passed eight
fresh two-node checks. Both wallet-disabled roles started at the pinned
vindev genesis. One accepted the complete 104-block generated bootstrap;
the other synchronized the exact history through P2P.

The receiver rejected the signed height-105 wrong-payout probe specifically
with bad-vin-qp-payout, while both accepted tips remained unchanged.
An isolated cold receiver restored the accepted bootstrap. Both processes
stopped cleanly, with repository, libraries and protected backups unchanged.

This verifies the executable and public history produced by the permanent
setup command. Automatic production was disabled in this particular run.
The committed vindev constructor remains default-disabled; no launch
authority or launch economic policy was activated.

## One-command setup automatic-operation verification

The daemon and bootstrap produced by the permanent one-command setup passed
nine private two-node automatic-operation checks. The copied producer wallet
recognized generated bootstrap funds; the independent receiver remained
wallet-disabled.

Automatic production added at least eight peer-accepted blocks and confirmed
multiple participation renewals within the configured fee cap. A cold
producer resumed production for at least six further blocks. An isolated cold
receiver restored the extended chain. Disabling renewal allowed further
production and then stopped it at a peer-agreed boundary.

The stopping observation retained at least twenty minutes of fixture clock
headroom and contained no time-too-new rejection. Every automatically
accepted block retained a VINB proof and exact 5000 VIN subsidy plus native
transaction-fee accounting.

Public evidence and executables are retained in permanent checkpoints.
Generated funding and node keys remain in separate private fixture
directories. Production and publication remain explicit local options;
the setup command itself starts no nodes.

This completes private development-setup verification. The committed vindev
constructor remains default-disabled. No launch authority or launch economic
policy was activated. Qt compilation and interface integration are separate
work.
