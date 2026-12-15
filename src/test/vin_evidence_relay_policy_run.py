#!/usr/bin/env python3
"""Run the ten VINE relay-policy checks against a configured QP build.
Usage: python3 src/test/vin_evidence_relay_policy_run.py --build-dir BUILD
The included signed transactions are public synthetic regtest fixtures.
No node is started and no repository build outputs are written.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

def plan(root, build, output):
    spec = importlib.util.spec_from_file_location(
        "vin_evidence_build_settings",
        root / "src/test/vin_qp_regtest_run.py")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    compiler, flags, link_flags, _ = helper.build_settings(build)
    compiler = shlex.split(compiler) if isinstance(compiler, str) else list(compiler)
    makefile = (build / "src/Makefile").read_text()
    values = {}
    for line in makefile.splitlines():
        match = re.match(
            r"^([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::=|\?=|=)[ \t]*(.*)$",
            line)
        if match:
            values[match.group(1)] = match.group(2).strip()

    def expand_variable(name, stack=()):
        if name in stack:
            raise RuntimeError("Recursive configured variable: " + name)
        if name not in values:
            raise RuntimeError("Missing configured variable: " + name)
        value = values[name]
        token = re.compile(r"\$\(([^()]+)\)|\$\{([^{}]+)\}")
        def substitute(match):
            return expand_variable(
                match.group(1) or match.group(2), stack + (name,))
        value = token.sub(substitute, value)
        if "$" in value:
            raise RuntimeError("Unsupported configured path expression: " + name)
        return value

    srcdir = Path(expand_variable("srcdir"))
    if not srcdir.is_absolute():
        srcdir = build / "src" / srcdir
    srcdir = srcdir.resolve()
    includes = [
        "-I" + str(root / "src"),
        "-I" + str(root / "src/policy"),
        "-I" + str(srcdir),
        "-I" + str(srcdir / "leveldb/include")
    ]
    policy_object = output / "policy.o"
    harness_object = output / "policy-test.o"
    executable = output / "policy-test"
    commands = [
        ("compile-policy", [
            *compiler, *includes, *flags,
            "-c", str(root / "src/policy/policy.cpp"),
            "-o", str(policy_object)]),
        ("compile-harness", [
            *compiler, *includes, *flags,
            "-c", str(root / "src/test/vin_evidence_relay_policy_standalone.cpp"),
            "-o", str(harness_object)]),
        ("link-policy-test", [
            *compiler, "-pthread", str(harness_object), str(policy_object),
            *link_flags, "-o", str(executable)])
    ]
    return commands, executable

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", required=True,
                        help="Configured build containing QP dependency libraries")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    build = Path(args.build_dir).resolve()
    output = Path(tempfile.mkdtemp(prefix="vin-evidence-relay-policy."))
    print("DIAGNOSTICS: " + str(output), flush=True)
    commands, executable = plan(root, build, output)
    fixtures = root / "src/test/data"
    commands.append(("test-policy", [
        str(executable),
        str(fixtures / "vin_evidence_relay_registration.hex"),
        str(fixtures / "vin_evidence_relay_evidence.hex")]))
    for label, command in commands:
        (output / (label + ".command.json")).write_text(
            json.dumps(command, indent=2) + "\n")
        log = output / (label + ".log")
        with log.open("w") as stream:
            result = subprocess.run(
                command, cwd=build / "src", stdout=stream,
                stderr=subprocess.STDOUT, timeout=600)
        print(label.upper() + " EXIT CODE: " + str(result.returncode), flush=True)
        text = log.read_text(errors="replace")
        if result.returncode or label == "test-policy":
            print(text, flush=True)
        if result.returncode:
            return 1
        if label == "test-policy":
            if not (re.search(r"(?m)^CHECKS: 10$", text)
                    and re.search(r"(?m)^FAILURES: 0$", text)):
                print("FAIL: Unexpected assertion totals")
                return 1
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print("STOP: " + str(error), file=sys.stderr)
        raise SystemExit(1)
