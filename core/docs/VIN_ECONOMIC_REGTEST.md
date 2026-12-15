# Regtest economic and wallet integration

Opt-in regtest schedules support signed updates, activation notice, schedule locking, parent-bound issuance and burns, and wallet burn quotes.

The development schedules are not approved launch economics. Amounts retain eight decimal places. The owner-policy option retains parent ownership checks and the ordinary root-creation restriction.

Runner: python3 src/test/vin_economic_run.py MODE --build-root BUILD --library-root BUILD/src --output EXTERNAL_OUTPUT
Use --plan to inspect commands. Exported trees may use --source-root TREE --repository-root CHECKOUT.

Modes: burn-admission (12), wallet-quotes (12), wallet-reissue (7), wallet-owner (15), rpc (11).

Five build plans were verified. The RPC mode freshly compiled 36 units and passed 11 checks. Other fixture bodies retain prior passing evidence.

Fixtures seed private funds and parent assets. RPC tests invoke the handler directly without HTTP. This does not claim mined funding, a Qt build, production activation, or meCo issuer integration. VNEC relay and integrated economic restart/reorg tests remain separate work.

Economic relay policy regression
--------------------------------
The economic runner also supports relay-policy: fourteen canonical carrier
checks, compiling only the current policy implementation and its fixture.
It uses the configured build's libraries and does not start a daemon.

    python3 src/test/vin_economic_run.py relay-policy --build-root /absolute/configured-build --library-root /absolute/configured-build/src --output /absolute/new-test-output

Use --plan to print the build commands without compilation. Issuer
authentication, activation and lock enforcement remain separate from
structural relay policy.

RPC asset expiry regression
---------------------------
The rpc-expiry mode runs five script-decoding assertions without starting
a daemon: issuance, owner output, reissuance, plain transfer and a transfer
with an explicit expiry. Missing optional expiry must decode as absent or
zero; an encoded expiry must retain its exact value.

    python3 src/test/vin_economic_run.py rpc-expiry --build-root /absolute/configured-build --library-root /absolute/configured-build/src --output /absolute/new-test-output

This mode compiles only core_write.cpp and the focused fixture.

## Development bootstrap export

The `development-bootstrap` mode builds the permanent development bootstrap
fixture and verifies 104 accepted bootstrap blocks. These are block
acceptance checks, not the CHECKS footer used by the other regression modes.

Both `--output` and `--private-runtime` are required. They must be separate,
outside source and configured-build directories. The private runtime must
not already exist. Add `--plan` to display the commands without compiling
or generating keys.

A successful execution writes `bootstrap-result.json`, `test.log` and
public block exports beneath `public-fixtures` in the output directory.
Generated node and funding keys remain only in the separate private
runtime. This mode starts no daemons and does not activate a network.
