#!/usr/bin/env python3
"""Create a private development bootstrap and its matching daemon."""
import argparse
import hashlib
import json
from pathlib import Path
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
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--private-runtime", type=Path, required=True)
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    source = args.source_root.resolve()
    repository = (args.repository_root or source).resolve()
    configured = args.build_root.resolve()
    output = args.output.resolve()
    private = args.private_runtime.resolve()
    require(not output.exists() and not args.output.is_symlink(),
            "Public output must be a new directory")
    require(not private.exists() and not args.private_runtime.is_symlink(),
            "Private runtime must be a new directory")
    require(not overlaps(output, private),
            "Public output and private runtime must be separate")
    for protected in (source, repository, configured):
        require(not overlaps(output, protected) and
                not overlaps(private, protected),
                "Setup output overlaps source or configured build")

    common = [
        "--source-root", str(source),
        "--repository-root", str(repository),
        "--build-root", str(configured),
    ]
    bootstrap_output = output / "bootstrap"
    profile_output = output / "profile"
    metadata = bootstrap_output / "public-fixtures/metadata.json"
    bootstrap_command = [
        sys.executable, str(source / "src/test/vin_economic_run.py"),
        "development-bootstrap", *common,
        "--output", str(bootstrap_output),
        "--private-runtime", str(private),
    ]
    profile_command = [
        sys.executable,
        str(source / "src/test/vin_development_profile_build.py"),
        *common, "--metadata", str(metadata),
        "--output", str(profile_output),
    ]
    preview = subprocess.run(
        [*bootstrap_command, "--plan"],
        cwd=source / "src", text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    require(preview.returncode == 0,
            "Bootstrap plan failed: " + preview.stderr[-3000:])
    bootstrap_plan = json.loads(preview.stdout)
    require(bootstrap_plan["expected_accepted_bootstrap_blocks"] == 104,
            "Unexpected bootstrap completion contract")
    plan = {
        "purpose": "private-vindev-setup",
        "source_root": str(source),
        "repository_root": str(repository),
        "build_root": str(configured),
        "public_output": str(output),
        "private_runtime": str(private),
        "bootstrap_build_plan": bootstrap_plan,
        "steps": [
            {"label": "bootstrap", "argv": bootstrap_command,
             "result": str(bootstrap_output / "bootstrap-result.json")},
            {"label": "profile", "argv": profile_command,
             "result": str(profile_output / "result.json")},
        ],
        "profile_plan_resolved_after_bootstrap": True,
        "node_startups": 0,
    }
    if args.plan:
        print(json.dumps(plan, indent=2))
        return 0

    output.mkdir(parents=True, exist_ok=False)
    (output / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    for step in plan["steps"]:
        label, command = step["label"], step["argv"]
        (output / (label + ".command.json")).write_text(
            json.dumps(command, indent=2) + "\n"
        )
        with (output / (label + ".log")).open("wb") as log:
            process = subprocess.Popen(
                command, cwd=source / "src",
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
        require(Path(step["result"]).is_file(),
                "Step result missing: " + label)

    bootstrap_path = Path(plan["steps"][0]["result"])
    profile_path = Path(plan["steps"][1]["result"])
    bootstrap = json.loads(bootstrap_path.read_text())
    profile = json.loads(profile_path.read_text())
    require(bootstrap["accepted_bootstrap_blocks"] == 104 and
            bootstrap["in_process_receiver_tested"] is True,
            "Bootstrap execution contract differs")
    require(profile["metadata_sha256"] == bootstrap["metadata_sha256"] and
            profile["genesis"] == bootstrap["genesis"] and
            profile["authority_public_key"] == bootstrap["authority_public_key"],
            "Profile does not match its generated bootstrap")
    require(Path(bootstrap["private_runtime"]) == private,
            "Generated private runtime differs")
    daemon = Path(profile["daemon"])
    require(digest(daemon) == profile["daemon_sha256"],
            "Generated daemon checksum differs")
    result = {
        "genesis": bootstrap["genesis"],
        "authority_public_key": bootstrap["authority_public_key"],
        "accepted_bootstrap_blocks": 104,
        "bootstrap_result": str(bootstrap_path),
        "bootstrap_result_sha256": digest(bootstrap_path),
        "profile_result": str(profile_path),
        "profile_result_sha256": digest(profile_path),
        "public_exports": bootstrap["public_exports"],
        "metadata": bootstrap["metadata"],
        "private_runtime": str(private),
        "daemon": str(daemon),
        "daemon_sha256": profile["daemon_sha256"],
        "private_keys_archived_with_public_evidence": False,
        "daemon_peer_tested": False,
        "node_startups": 0,
        "installed": False,
    }
    (output / "setup-result.json").write_text(
        json.dumps(result, indent=2) + "\n"
    )
    print("PRESERVED DAEMON:", daemon, flush=True)
    print("PUBLIC OUTPUT:", output, flush=True)
    print("PRIVATE FIXTURE:", private, flush=True)
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        raise SystemExit("STOP: " + str(error))
