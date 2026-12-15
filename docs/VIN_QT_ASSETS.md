# VIN-CENT Qt assets

The wallet has a dedicated My assets page, expandable asset trees, search with ancestor context, and shared tree pickers in six asset controls. Synthetic parent folders are navigation only. Real asset actions retain the original wallet model row and canonical name.

VINDEV permits ordinary burn-funded main assets without an X session. Child issuance and reissuance require their actual ownership tokens. Inherited network authorization policies remain unchanged. The committed VINDEV constructor does not activate the private shared-profile test authority.

Economic activation heights enable policy resolution; schedule stages are selected by the qualified-account count from frozen accepted chain state. In the tested fixture, main issuance burns 500 VIN, subasset issuance 100 VIN, unique issuance 5 VIN, and reissuance 100 VIN. The fixture's 80 VIN subasset stage requires at least three qualified accounts. These are development test values.

## Standalone Qt regressions

With Qt 5 development packages, QtTest, pkg-config and a C++ compiler:

```sh
python3 src/test/vin_qt_asset_run.py --output /absolute/path/outside-the-source/qt-asset-tests
```

The runner builds and executes 32 offscreen checks covering tree structure, exact selection across refreshes, picker actions, search and ownership-token identity. It creates no wallets or node processes and refuses existing or source-overlapping output directories.

`src/test/vin_asset_root_standalone.cpp` preserves fourteen structural issuance checks. It requires the matching configured backend compile/link inputs; it is distributed as a standalone fixture, not added to the Qt-only runner. Structural checks alone do not establish contextual or peer acceptance.

## Completed integration evidence

Private two-peer tests verified ordinary main issuance, subassets, unique assets, reissuance, owner-token rejection and cold recovery. The initial child test stopped on an incorrect 80 VIN expectation; four completed positive checks were retained and eight focused continuation checks passed using the correct 100 VIN rate.

The Qt-created QTMAINTEST issuance of ten units was accepted and confirmed by both private peers. Its burn was 500 VIN and its fee was 350550 atoms, verified against exact native inputs and outputs.

Transaction: `2b4f263e395d8fd940eaa3c94adae55b914d65b407db573dd672a821388f4785`

Block: `794685c351c5958412e8de298277208b2396e5a6bde4ae2341c9cee2668cbdb5`

Qt was reopened with production and renewal paused. Public evidence excludes wallet databases, private keys and RPC configurations. These results do not constitute launch activation.

## Out-of-tree locale resources

The locale resource recipe resolves compiled translations in the build directory. It uses the canonical 85-entry resource list and installs generated C++ only after resource compilation and filtering succeed. This avoids empty locale source files and missing locale initializer symbols in separate builds.

## Optional currency selector

The legacy currency selector is initialized as an optional null pointer. Currency-setting callbacks update the selector only when it exists, including wallet-disabled node startup.
