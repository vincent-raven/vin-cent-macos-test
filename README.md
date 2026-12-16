# VIN-CENT

<img src="assets/brand/vin-cent-coin.png" alt="VIN-CENT coin logo" width="144">

VIN-CENT is an open-source blockchain for creating tokens and keeping a shared record of what happens to them. A creator can issue tickets, coupons or rewards, choose how many exist, and decide whether more can be issued. VIN is the chain’s native token.

[Get the member node on meCo](https://dyov.io/vin-cent-setup.html) · [Browse the core source](core/) · [Read the core license](core/COPYING)

## Try the private test release

VIN-CENT v1.0.0 member-node downloads are available for Windows x64 and Ubuntu 24.04 on Intel or AMD 64-bit computers. The setup page walks you through linking your computer to meCo. You can close the browser while the node runs. Start enables automatic startup at computer sign-in, and Stop turns it off.

The member installers run on a private test network with peer connections and VIN minting disabled. The Mac installer is in development.

## Follow development

| Area | What the tests check |
| --- | --- |
| [Blocksmith selection](https://github.com/vincent-raven/vin-cent-macos-test/actions/workflows/vin-blocksmith.yml) | How registered nodes and participation records determine which accounts can be selected. Multiple nodes belonging to one account count as one account. |
| [Tokens and transactions](https://github.com/vincent-raven/vin-cent-macos-test/actions/workflows/vin-token-transactions.yml) | Issuance, transfers between wallets, ordinary VIN payments, ownership, and the rules for increasing or locking supply. |
| [Mac builds](https://github.com/vincent-raven/vin-cent-macos-test/actions/workflows/vin-mac-core.yml) | Build and installation checks for Intel and Apple silicon. |

[Browse the v1.0.0 core snapshot used for the token tests](https://github.com/vincent-raven/vin-cent-macos-test/tree/2924fb8fb6a18581d826db162456677466d0b27d/core)
