#!/usr/bin/env python3
"""Run one focused reward regression outside the source checkout."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

FIXTURES = {
    "record": "vin_reward_record_standalone.cpp",
    "admission": "vin_reward_admission_standalone.cpp",
    "payout": "vin_reward_payout_standalone.cpp",
    "policy": "vin_reward_policy_standalone.cpp",
}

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

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=FIXTURES)
    parser.add_argument("--source-root", type=Path,
                        default=Path(__file__).resolve().parents[2])
    parser.add_argument("--build-root", type=Path)
    parser.add_argument("--library-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    root = args.source_root.resolve()
    configured = (args.build_root or root).resolve()
    library_root = (args.library_root or configured / "src").resolve()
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
    if args.mode == "record":
        units = [("vinreward", root / "src/vinreward.cpp"),
                 ("harness", fixture)]
    elif args.mode == "policy":
        units = [("policy", root / "src/policy/policy.cpp"),
                 ("vinreward", root / "src/vinreward.cpp"),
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
    if len({label for label, path in units}) != len(units):
        raise RuntimeError("Duplicate compilation units")
    for label, path in units:
        if not path.is_file():
            raise RuntimeError("Missing source: " + str(path))
    if args.plan:
        task = (args.output or
                Path(tempfile.gettempdir()) / ("vin-reward-plan-" + args.mode)).resolve()
    else:
        task = (args.output.resolve() if args.output else
                Path(tempfile.mkdtemp(prefix="vin-reward-" + args.mode + ".")))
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
    executable = task / "build/reward-test"
    commands.append(("link", compiler + ["-pthread"] + objects + libraries +
                     ["-o", str(executable)]))
    runtime = task / "runtime"
    invocation = [str(executable)]
    if args.mode in ("admission", "payout"):
        invocation.append(str(runtime))
        match = re.search(r"argc\s*!=\s*(\d+)", fixture.read_text())
        if not match or int(match.group(1)) not in (2, 3):
            raise RuntimeError("Unknown fixture argument contract")
        if int(match.group(1)) == 3:
            invocation.append("corrected")
    elif args.mode == "policy":
        invocation.extend([
            str(root / "src/test/data/vin_evidence_relay_registration.hex"),
            str(root / "src/test/data/vin_evidence_relay_evidence.hex"),
            str(task / "public-fixtures"),
        ])
    plan = {
        "mode": args.mode, "expected_checks": 12,
        "units": [{"label": label, "path": str(path)} for label, path in units],
        "commands": [{"label": label, "argv": command}
                     for label, command in commands],
        "test": invocation,
    }
    if args.plan:
        print(json.dumps(plan, indent=2))
        return 0
    before = snapshot(root)
    def git(*items):
        return subprocess.check_output(
            ["git", *items], cwd=root, text=True).strip()
    checkpoint = (git("rev-parse", "HEAD"), git("status", "--porcelain"))
    try:
        (task / "build").mkdir()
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
        if result.returncode or not re.search(
                r"^CHECKS: 12$", result.stdout, re.MULTILINE) or not re.search(
                r"^FAILURES: 0$", result.stdout, re.MULTILINE):
            raise RuntimeError("Regression failed; inspect " + str(task))
        return 0
    finally:
        if snapshot(root) != before or checkpoint != (
                git("rev-parse", "HEAD"), git("status", "--porcelain")):
            raise RuntimeError("Source checkout or existing artifacts changed")
        print("DIAGNOSTICS:", task, flush=True)

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        raise SystemExit("STOP: " + str(error))
