#!/usr/bin/env python3
"""Compile and run the standalone VIN Qt asset regressions."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys

TESTS = (
    ("vin_asset_tree_standalone.cpp", 12),
    ("vin_asset_selection_standalone.cpp", 8),
    ("vin_asset_picker_standalone.cpp", 12),
)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path,
                        default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve()
    fixtures = Path(__file__).resolve().parent
    output = args.output.resolve()
    if any(output == p or output.is_relative_to(p)
           or p.is_relative_to(output) for p in (source, fixtures)):
        raise RuntimeError("Output must be separate from source and fixtures")
    if output.exists():
        raise RuntimeError("Output already exists")
    compiler = shlex.split(os.environ.get("CXX", "c++"))
    if not compiler or not shutil.which(compiler[0]):
        raise RuntimeError("C++ compiler is unavailable")
    flags = shlex.split(subprocess.check_output(
        ["pkg-config", "--cflags", "--libs", "Qt5Widgets", "Qt5Test"],
        text=True))
    headers = (
        source / "src/qt/vinassettree.h",
        source / "src/qt/vinassetselection.h",
        source / "src/qt/vinassetcombobox.h",
    )
    for path in headers:
        if not path.is_file():
            raise RuntimeError("Required header missing: " + str(path))
    for name, _ in TESTS:
        if not (fixtures / name).is_file():
            raise RuntimeError("Fixture missing: " + name)
    os.umask(0o077)
    output.mkdir(parents=True, exist_ok=False)
    environment = os.environ.copy()
    environment["QT_QPA_PLATFORM"] = "offscreen"
    results = []
    for name, expected in TESTS:
        binary = output / Path(name).stem
        command = compiler + [
            "-std=c++11", "-fPIC", "-no-pie",
            "-I" + str(source / "src/qt"),
            "-I" + str(source / "src"),
            str(fixtures / name), "-o", str(binary),
        ] + flags
        (output / (name + ".command.json")).write_text(
            json.dumps(command, indent=2) + "\n")
        with (output / (name + ".compile.log")).open("w") as log:
            subprocess.run(command, check=True,
                           stdout=log, stderr=subprocess.STDOUT, timeout=180)
        completed = subprocess.run(
            [str(binary)], env=environment, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        (output / (name + ".test.log")).write_text(completed.stdout)
        print(completed.stdout, end="", flush=True)
        if (completed.returncode != 0 or
                ("CHECKS: " + str(expected)) not in completed.stdout or
                "FAILURES: 0" not in completed.stdout):
            raise RuntimeError("Regression failed: " + name)
        results.append({
            "fixture": name, "checks": expected,
            "fixture_sha256": hashlib.sha256(
                (fixtures / name).read_bytes()).hexdigest(),
        })
    result = {
        "tests": results, "checks": sum(n for _, n in TESTS),
        "failures": 0, "source": str(source),
        "header_sha256": {
            str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in headers
        },
        "wallet_or_node_operations": False,
    }
    (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("TOTAL CHECKS:", result["checks"])
    print("FAILURES: 0")

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("STOP:", error, file=sys.stderr)
        sys.exit(1)
