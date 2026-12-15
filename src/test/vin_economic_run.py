#!/usr/bin/env python3
"""Run one focused economic regression outside the source checkout."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

FIXTURES = {'burn-admission': 'vin_economic_burn_admission_standalone.cpp', 'wallet-quotes': 'vin_economic_wallet_quotes_standalone.cpp', 'wallet-reissue': 'vin_economic_wallet_reissue_standalone.cpp', 'wallet-owner': 'vin_economic_wallet_owner_standalone.cpp', 'rpc': 'vin_economic_asset_rpc_standalone.cpp', 'relay-policy': 'vin_economic_relay_policy_standalone.cpp', 'rpc-expiry': 'vin_economic_rpc_expiry_standalone.cpp', 'development-bootstrap': 'vin_development_bootstrap_standalone.cpp'}
EXPECTED_CHECKS = {'burn-admission': 12, 'wallet-quotes': 12, 'wallet-reissue': 7, 'wallet-owner': 15, 'rpc': 11, 'relay-policy': 14, 'rpc-expiry': 5, 'development-bootstrap': None}

def snapshot(root):
    result = {}
    for path in sorted((root / "src").rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        mode = path.stat().st_mode
        if path.suffix in {".a", ".o", ".so", ".lo", ".la"} or \
                ".so." in path.name or mode & 0o111:
            result[str(path.relative_to(root))] = [
                hashlib.sha256(path.read_bytes()).hexdigest(), mode]
    return result


def verify_bootstrap(runtime, output, task, fixture, executable):
    def require(ok, message):
        if not ok:
            raise RuntimeError(message)

    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    exports = runtime / "exports"
    metadata_path = exports / "metadata.json"
    metadata = json.loads(metadata_path.read_text())
    genesis = "b14b1075e1bdfdfa868cb2501afaf5664bc4dad9ae2aa9e5fc4f26df3a91bd5e"
    require(metadata.get("network") == "vindev" and
            metadata.get("genesis") == genesis,
            "Bootstrap network identity differs")
    enabled = metadata.get("shared_profiles")
    require(type(enabled) in (int, bool) and enabled == 1,
            "Bootstrap shared profile is not enabled")
    for name, value in {
        "qualification_activation": 105,
        "payout_activation": 105,
        "amount_activation": 121,
        "burn_activation": 121,
        "height": 104,
    }.items():
        require(type(metadata.get(name)) is int and metadata[name] == value,
                "Bootstrap setting differs: " + name)
    require(re.fullmatch(r"0[23][0-9a-f]{64}",
                         metadata.get("issuer", "")) is not None,
            "Bootstrap public authority encoding differs")
    history = metadata.get("history")
    require(isinstance(history, list) and len(history) == 104,
            "Expected 104 bootstrap history entries")
    public_files = {}
    seen = set()
    for height, row in enumerate(history, 1):
        require(row.get("height") == height and
                row.get("file") == f"block-{height}.hex",
                "Bootstrap history order or filename differs")
        block_hash = row.get("hash", "")
        require(re.fullmatch(r"[0-9a-f]{64}", block_hash) is not None and
                block_hash not in seen,
                "Invalid or duplicate bootstrap hash")
        seen.add(block_hash)
        path = exports / row["file"]
        require(bool(bytes.fromhex(path.read_text().strip())),
                "Empty bootstrap block")
        public_files[path.name] = digest(path)
    require(history[-1]["hash"] == metadata.get("tip"),
            "Bootstrap history tip differs")
    submissions = re.findall(
        r"^INFO: submission processed=1 failed=0 script-valid=1 active=1$",
        output, re.MULTILINE
    )
    require(len(submissions) == 104 and
            "EXPORTED BLOCKS: 104" in output and
            "EXPORT FAILURE:" not in output,
            "Bootstrap receiver-submission evidence is incomplete")
    require(re.search(
        r"UpdateTip: new best=" + metadata["tip"] + r" height=104\b",
        output
    ) is not None, "Accepted bootstrap tip is absent from the log")
    probe = exports / "wrong-payout-105.hex"
    require(bool(bytes.fromhex(probe.read_text().strip())),
            "Signed payout probe export is missing")
    public_files[probe.name] = digest(probe)
    for name in ("node.key", "funding.wif"):
        path = exports / name
        require(path.is_file() and path.stat().st_size > 0 and
                path.stat().st_mode & 0o777 == 0o600,
                "Private fixture file or permissions differ: " + name)
    require(exports.stat().st_mode & 0o777 == 0o700,
            "Private export directory permissions differ")

    public = task / "public-fixtures"
    for name, value in public_files.items():
        shutil.copy2(exports / name, public / name)
        require(digest(public / name) == value,
                "Preserved public export differs")
    shutil.copy2(metadata_path, public / "metadata.json")
    require(digest(public / "metadata.json") == digest(metadata_path),
            "Preserved public metadata differs")
    result = {
        "mode": "development-bootstrap",
        "accepted_bootstrap_blocks": 104,
        "genesis": genesis,
        "tip": metadata["tip"],
        "authority_public_key": metadata["issuer"],
        "metadata": str(public / "metadata.json"),
        "metadata_sha256": digest(public / "metadata.json"),
        "public_exports": str(public),
        "public_export_hashes": public_files,
        "private_runtime": str(runtime),
        "private_exports": str(exports),
        "fixture_sha256": digest(fixture),
        "binary": str(executable),
        "binary_sha256": digest(executable),
        "test_log_sha256": digest(task / "test.log"),
        "in_process_receiver_tested": True,
        "daemon_peer_tested": False,
        "private_keys_archived_with_public_evidence": False,
    }
    (task / "bootstrap-result.json").write_text(
        json.dumps(result, indent=2) + "\n"
    )
    print("VERIFIED ACCEPTED BOOTSTRAP BLOCKS: 104", flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=FIXTURES)
    parser.add_argument("--source-root", type=Path,
                        default=Path(__file__).resolve().parents[2])
    parser.add_argument("--build-root", type=Path)
    parser.add_argument("--library-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--repository-root", type=Path)
    parser.add_argument("--private-runtime", type=Path)
    args = parser.parse_args()
    root = args.source_root.resolve()
    repository = (args.repository_root or root).resolve()
    configured = (args.build_root or root).resolve()
    library_root = (args.library_root or configured / "src").resolve()
    if args.mode == "development-bootstrap":
        if args.output is None or args.private_runtime is None:
            raise RuntimeError("Bootstrap mode requires --output and --private-runtime")
        public = args.output.resolve()
        private = args.private_runtime.resolve()
        def overlaps(first, second):
            return first == second or first in second.parents or second in first.parents
        if overlaps(public, private):
            raise RuntimeError("Private runtime and public output must be separate")
        for protected in (root, repository, configured, library_root):
            if overlaps(public, protected) or overlaps(private, protected):
                raise RuntimeError("Bootstrap output overlaps source or build inputs")
        if args.private_runtime.is_symlink() or private.exists():
            raise RuntimeError("Private bootstrap runtime must be a new directory")
    elif args.private_runtime is not None:
        raise RuntimeError("--private-runtime is only for development-bootstrap")
    helper_path = root / "src/test/vin_qp_regtest_run.py"
    spec = importlib.util.spec_from_file_location("vin_reward_settings", helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    compiler, flags, libraries, unused = helper.build_settings(configured)
    compiler = shlex.split(compiler) if isinstance(compiler, str) else list(compiler)
    flags = ["-I" + str(root / "src")] + list(flags)
    mapped = []
    for value in libraries:
        if not value.startswith("-") and Path(value).suffix in {
                ".a", ".o", ".la", ".so"}:
            path = Path(value)
            if not path.is_absolute():
                path = configured / "src" / path
            try:
                relative = path.relative_to(configured / "src")
                path = library_root / relative
            except ValueError:
                pass
            if not path.is_file():
                raise RuntimeError("Missing configured library: " + str(path))
            value = str(path)
        mapped.append(value)
    libraries = mapped
    fixture = root / "src/test" / FIXTURES[args.mode]
    if args.mode == "relay-policy":
        units = [("policy", root / "src/policy/policy.cpp"),
                 ("harness", fixture)]
    elif args.mode == "rpc-expiry":
        units = [("core-write", root / "src/core_write.cpp"),
                 ("harness", fixture)]
    else:
        units = [
            ("fixture", root / "src/test/test_raven.cpp"),
            ("wallet-fixture", root / "src/wallet/test/wallet_test_fixture.cpp"),
            ("validation", root / "src/validation.cpp"),
            ("builder", root / "src/miner.cpp"),
            ("lottery", root / "src/lottery.cpp"),
            ("harness", fixture),
        ] + [(p.stem, p) for p in helper.module_paths(root)]
        if args.mode == "rpc":
            units.append(("rpc", root / "src/rpc/rawtransaction.cpp"))
    if len({label for label, path in units}) != len(units):
        raise RuntimeError("Duplicate compilation units")
    for label, path in units:
        if not path.is_file():
            raise RuntimeError("Missing source: " + str(path))
    if args.plan:
        task = (args.output or
                Path(tempfile.gettempdir()) / ("vin-economic-plan-" + args.mode)).resolve()
    else:
        task = (args.output.resolve() if args.output else
                Path(tempfile.mkdtemp(prefix="vin-economic-" + args.mode + ".")))
        if task == root or root in task.parents:
            raise RuntimeError("Build output must be outside the source checkout")
        if args.output:
            task.mkdir(parents=True, exist_ok=False)
    commands = []
    objects = []
    for label, path in units:
        obj = task / "build" / (label + ".o")
        commands.append(("compile-" + label,
                         compiler + flags + ["-c", str(path), "-o", str(obj)]))
        objects.append(str(obj))
    executable = task / "build/economic-test"
    commands.append(("link", compiler + ["-pthread"] + objects + libraries +
                     ["-o", str(executable)]))
    runtime = (args.private_runtime.resolve()
               if args.mode == "development-bootstrap"
               else task / "runtime")
    invocation = [str(executable)]
    if args.mode not in ("relay-policy", "rpc-expiry"):
        invocation.append(str(runtime))
        match = re.search(r"argc\s*!=\s*(\d+)", fixture.read_text())
        if not match or int(match.group(1)) not in (2, 3):
            raise RuntimeError("Unknown fixture argument contract")
        if int(match.group(1)) == 3:
            invocation.append("corrected")
    plan = {
        "mode": args.mode, "expected_checks": EXPECTED_CHECKS[args.mode],
        "units": [{"label": label, "path": str(path)} for label, path in units],
        "commands": [{"label": label, "argv": command}
                     for label, command in commands],
        "test": invocation,
    }
    if args.mode == "development-bootstrap":
        plan["expected_accepted_bootstrap_blocks"] = 104
        plan["private_runtime"] = str(runtime)
    if args.plan:
        print(json.dumps(plan, indent=2))
        return 0
    if task == repository or repository in task.parents:
        raise RuntimeError("Build output must be outside the repository")
    before = (snapshot(root), snapshot(repository))
    def git(*items):
        return subprocess.check_output(
            ["git", *items], cwd=repository, text=True).strip()
    checkpoint = (git("rev-parse", "HEAD"), git("status", "--porcelain"))
    try:
        (task / "build").mkdir()
        if args.mode == "development-bootstrap":
            runtime.mkdir(parents=True, mode=0o700)
        else:
            runtime.mkdir()
        (runtime / "home").mkdir()
        (runtime / "tmp").mkdir()
        (task / "public-fixtures").mkdir()
        (task / "plan.json").write_text(json.dumps(plan, indent=2))
        for label, command in commands:
            with (task / (label + ".log")).open("wb") as log:
                process = subprocess.Popen(command, cwd=root / "src",
                                           stdout=log, stderr=subprocess.STDOUT)
                while True:
                    try:
                        code = process.wait(timeout=20)
                        break
                    except subprocess.TimeoutExpired:
                        print("INFO:", label, "running", flush=True)
            print(label.upper(), "EXIT CODE:", code, flush=True)
            if code:
                raise RuntimeError(label + " failed; inspect " + str(task))
        env = dict(os.environ, HOME=str(runtime / "home"),
                   TMPDIR=str(runtime / "tmp"))
        result = subprocess.run(invocation, cwd=root / "src", env=env,
                                text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        (task / "test.log").write_text(result.stdout)
        print(result.stdout, end="", flush=True)
        if args.mode == "development-bootstrap":
            if result.returncode:
                raise RuntimeError("Bootstrap exporter failed; inspect " + str(task))
            verify_bootstrap(runtime, result.stdout, task, fixture, executable)
        elif result.returncode or not re.search(
                rf"^CHECKS: {EXPECTED_CHECKS[args.mode]}$", result.stdout, re.MULTILINE) or not re.search(
                r"^FAILURES: 0$", result.stdout, re.MULTILINE):
            raise RuntimeError("Regression failed; inspect " + str(task))
        return 0
    finally:
        if (snapshot(root), snapshot(repository)) != before or checkpoint != (
                git("rev-parse", "HEAD"), git("status", "--porcelain")):
            raise RuntimeError("Source checkout or existing artifacts changed")
        print("DIAGNOSTICS:", task, flush=True)

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        raise SystemExit("STOP: " + str(error))
