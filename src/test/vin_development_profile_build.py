#!/usr/bin/env python3
"""Build a private vindev-profile daemon from public bootstrap metadata."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

sys.dont_write_bytecode = True

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def overlaps(first, second):
    return first == second or first in second.parents or second in first.parents

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path,
                        default=Path(__file__).resolve().parents[2])
    parser.add_argument("--repository-root", type=Path)
    parser.add_argument("--build-root", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    source = args.source_root.resolve()
    repository = (args.repository_root or source).resolve()
    configured = args.build_root.resolve()
    metadata_path = args.metadata.resolve()
    output = args.output.resolve()
    require(not output.exists(), "Output must be a new directory")
    for protected in (source, repository, configured):
        require(not overlaps(output, protected),
                "Output overlaps source, repository or configured build")

    source_probe = (
        ".PHONY: vin-development-profile-source-dir\n"
        "vin-development-profile-source-dir:\n"
        "\t$(info VIN_PROFILE_SOURCE=$(abspath $(srcdir)))\n"
        "\t@:\n"
    )
    probe = subprocess.run(
        ["make", "--no-print-directory", "-s",
         "-f", "Makefile", "-f", "-",
         "vin-development-profile-source-dir"],
        cwd=configured / "src", input=source_probe,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    require(probe.returncode == 0,
            "Configured source lookup failed: " + probe.stderr[-2000:])
    locations = [
        line.split("=", 1)[1]
        for line in probe.stdout.splitlines()
        if line.startswith("VIN_PROFILE_SOURCE=")
    ]
    require(len(locations) == 1 and bool(locations[0]),
            "Configured source lookup is ambiguous")
    configured_src = Path(locations[0]).resolve()
    require(configured_src.is_dir(), "Configured source directory is missing")
    require(not overlaps(output, configured_src.parent),
            "Output overlaps configured source")

    tracked = subprocess.check_output(
        ["git", "-C", str(repository), "ls-files", "-z", "--", "src"]
    ).decode().split("\0")
    inputs = {}
    for name in tracked:
        if not name or Path(name).suffix not in (".cpp", ".h"):
            continue
        if "test" in Path(name).parts[1:]:
            continue
        current = source / name
        built = configured_src.parent / name
        require(current.is_file() and built.is_file(),
                "Production build input missing: " + name)
        value = digest(current)
        require(value == digest(built),
                "Fresh compatible libraries required; source differs: " + name)
        inputs[name] = value
    require(bool(inputs), "No tracked production C++ inputs found")

    generator_path = source / "src/test/vin_development_profile.py"
    fixture = source / "src/test/vin_development_bootstrap_standalone.cpp"
    spec = importlib.util.spec_from_file_location(
        "vin_private_profile_generator", generator_path
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    metadata = json.loads(metadata_path.read_text())
    generated = generator.generate(
        (source / "src/chainparams.cpp").read_text(),
        fixture.read_text(), metadata
    )

    base_command = [
        sys.executable, str(source / "src/test/vin_economic_run.py"),
        "wallet-owner", "--source-root", str(source),
        "--repository-root", str(repository),
        "--build-root", str(configured),
        "--output", str(output / "planning-only"), "--plan",
    ]
    base = json.loads(subprocess.check_output(
        base_command, cwd=source / "src", text=True
    ))
    candidates = [
        item["argv"] for item in base["commands"]
        if item["label"] == "compile-harness"
    ]
    require(len(candidates) == 1, "Configured compiler slot is ambiguous")
    compile_command = list(candidates[0])
    require("-c" in compile_command and "-o" in compile_command,
            "Configured compile command differs")
    generated_path = output / "generated-chainparams.cpp"
    obj = output / "chainparams.o"
    compile_command[compile_command.index("-c")+1] = str(generated_path)
    compile_command[compile_command.index("-o")+1] = str(obj)

    dry_command = [
        "make", "-n", "V=1",
        "-W", str(configured_src / "chainparams.cpp"), "xcoind",
    ]
    dry = subprocess.check_output(
        dry_command, cwd=configured / "src", text=True
    )
    candidates = []
    for line in dry.replace("\\\n", " ").splitlines():
        if "--mode=link" not in line:
            continue
        tokens = shlex.split(line)
        if "-o" in tokens and \
           Path(tokens[tokens.index("-o")+1]).name == "xcoind":
            candidates.append(tokens)
    require(len(candidates) == 1, "Configured daemon link is ambiguous")
    link = candidates[0]
    positions = [
        index for index, value in enumerate(link)
        if value.endswith((".a", ".la"))
    ]
    require(bool(positions), "Configured archive boundary is missing")
    link.insert(min(positions), str(obj))
    daemon = output / "bin/xcoind-vindev-profile"
    link[link.index("-o")+1] = str(daemon)
    plan = {
        "source_root": str(source),
        "repository_root": str(repository),
        "build_root": str(configured),
        "metadata": str(metadata_path),
        "metadata_sha256": digest(metadata_path),
        "fixture_sha256": digest(fixture),
        "generator_sha256": digest(generator_path),
        "generated_source": str(generated_path),
        "generated_source_sha256":
            hashlib.sha256(generated.encode()).hexdigest(),
        "compatible_production_files": len(inputs),
        "genesis": metadata["genesis"],
        "authority_public_key": metadata["issuer"],
        "daemon": str(daemon),
        "commands": [
            {"label": "compile-chainparams",
             "argv": compile_command, "cwd": str(source / "src")},
            {"label": "link-daemon",
             "argv": link, "cwd": str(configured / "src")},
            {"label": "version",
             "argv": [str(daemon), "--version"], "cwd": str(output)},
        ],
        "private_keys_required": False,
        "node_startups": 0,
    }
    if args.plan:
        print(json.dumps(plan, indent=2))
        return 0

    output.mkdir(parents=True, exist_ok=False)
    (output / "bin").mkdir()
    generated_path.write_text(generated)
    (output / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    (output / "configured-link-plan.log").write_text(dry)
    for item in plan["commands"]:
        label, command = item["label"], item["argv"]
        (output / (label + ".command.json")).write_text(
            json.dumps(command, indent=2) + "\n"
        )
        with (output / (label + ".log")).open("wb") as log:
            process = subprocess.Popen(
                command, cwd=item["cwd"],
                stdout=log, stderr=subprocess.STDOUT
            )
            while True:
                try:
                    code = process.wait(timeout=20)
                    break
                except subprocess.TimeoutExpired:
                    print("INFO:", label, "running", flush=True)
        print(label.upper(), "EXIT CODE:", code, flush=True)
        require(code == 0, label + " failed; inspect " + str(output))
    for name, value in inputs.items():
        require(digest(source / name) == value,
                "Production source changed: " + name)
    require(digest(metadata_path) == plan["metadata_sha256"] and
            digest(fixture) == plan["fixture_sha256"] and
            digest(generator_path) == plan["generator_sha256"],
            "Generation input changed")
    require(digest(generated_path) == plan["generated_source_sha256"],
            "Generated source changed")
    result = dict(plan)
    result["daemon_sha256"] = digest(daemon)
    result["compilation_units"] = 1
    result["installed"] = False
    (output / "result.json").write_text(
        json.dumps(result, indent=2) + "\n"
    )
    print("PRESERVED DAEMON:", daemon, flush=True)
    print("DIAGNOSTICS:", output, flush=True)
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        raise SystemExit("STOP: " + str(error))
