"""Build and run the private regtest QP fixture without modifying project artifacts."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()

def artifacts():
    result = {}
    for p in sorted((ROOT / "src").rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        mode = p.stat().st_mode
        if (p.suffix in {".a", ".o", ".so", ".lo", ".la"}
                or ".so." in p.name or mode & 0o111):
            result[str(p.relative_to(ROOT))] = (sha(p), mode)
    return result

def build_settings(root):
    logical = re.sub(r"\\\r?\n", " ", (root / "src/Makefile").read_text())
    variables = {}
    for line in logical.splitlines():
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*([:+?]?=)\s*(.*)$", line)
        if not match:
            continue
        name, operator, value = match.groups()
        if operator == "+=":
            variables[name] = variables.get(name, "") + " " + value
        elif operator != "?=" or name not in variables:
            variables[name] = value

    def expand(name, stack=()):
        require(name not in stack, "Circular build variable: " + name)
        value = variables.get(name, "")
        def substitute(match):
            key = match.group(1) or match.group(2)
            require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key),
                    "Unsupported make expression: " + key)
            return expand(key, stack + (name,))
        value = re.sub(r"\$\(([^()]*)\)|\$\{([^{}]*)\}", substitute, value)
        require("$(" not in value and "${" not in value,
                "Unresolved build expression: " + name)
        return value

    cxx = shlex.split(expand("CXX"))
    require(cxx and shutil.which(cxx[0]), "Configured compiler unavailable")
    compiler = shutil.which(cxx[0])
    flags = cxx[1:]
    for name in ("DEFS", "DEFAULT_INCLUDES", "CPPFLAGS", "AM_CPPFLAGS",
                 "RAVEN_INCLUDES", "AM_CXXFLAGS", "CXXFLAGS"):
        flags += shlex.split(expand(name))
    flags = [x for x in flags
             if not re.fullmatch(r"-O[0-9sgfast]*|-g[0-9]*", x)]
    flags += [
        "-O0", "-g0", "-ffunction-sections", "-fdata-sections",
        "-I" + str(root / "src"),
        "-I" + str(root / "src/config"),
        "-I" + str(root / "src/leveldb/include"),
    ]

    def archive(token):
        if not token.endswith(".la"):
            return token
        path = root / "src" / token
        require(path.is_file(), "Libtool metadata missing: " + token)
        match = re.search(r"^old_library='([^']+)'$", path.read_text(), re.M)
        require(match, "Static archive unspecified: " + token)
        candidates = [path.parent / ".libs" / match[1],
                      path.parent / match[1]]
        selected = next((p for p in candidates if p.is_file()), None)
        require(selected, "Static archive missing: " + token)
        return str(selected)

    libraries = [archive(x) for x in shlex.split(expand("xcoind_LDADD"))]
    require(libraries, "Configured link libraries missing")
    link_flags = [
        "-Wl,--gc-sections", "-Wl,--start-group", *libraries,
        "-Wl,--end-group", *shlex.split(expand("LIBS")),
    ]
    library_sources = set()
    for name in variables:
        if re.fullmatch(r"libraven_\w+_a_SOURCES", name):
            library_sources.update(shlex.split(expand(name)))
    def _vin_resolve_paths(values, library_inputs=False):
        base = Path(root).resolve() / "src"
        def absolute(value):
            path = Path(value)
            return str(path if path.is_absolute() else (base / path).resolve())
        result = []
        values = list(values)
        i = 0
        options = {"-I", "-isystem", "-iquote", "-idirafter",
                   "-include", "-imacros", "-L"}
        while i < len(values):
            value = values[i]
            if value in options:
                require(i + 1 < len(values), "Incomplete configured path")
                result.extend([value, absolute(values[i + 1])])
                i += 2
                continue
            if value.startswith("-I") and len(value) > 2:
                value = "-I" + absolute(value[2:])
            elif value.startswith("-L") and len(value) > 2:
                value = "-L" + absolute(value[2:])
            elif value.startswith("-isystem") and len(value) > len("-isystem"):
                value = "-isystem" + absolute(value[len("-isystem"):])
            elif library_inputs and not value.startswith("-") and \
                    Path(value).suffix in {".a", ".o", ".la", ".so"}:
                value = absolute(value)
            result.append(value)
            i += 1
        return result
    flags = _vin_resolve_paths(flags)
    link_flags = _vin_resolve_paths(link_flags, True)
    return compiler, flags, link_flags, library_sources

def _module_paths_before_economics(root):
    modules = set()
    for pattern in ("vinpulse*.cpp", "vinparticipation*.cpp", "vinproducer*.cpp"):
        modules.update((root / "src").glob(pattern))
    for name in (
        "vinqpid.cpp", "vinselection.cpp", "vinblocksmithvalidator.cpp",
        "vinblocksmithbranchvalidator.cpp", "vinblocksmithreplayvalidator.cpp",
        "vinqpregtest.cpp", "vinreward.cpp", "vinrewardchain.cpp",
    ):
        path = root / "src" / name
        require(path.is_file(), "Required module missing: " + name)
        modules.add(path)
    return sorted(modules)

def main():
    import sys
    require(sys.argv[1:] in ([], ["--scheduler"], ["--admission"], ["--rolling"], ["--replay-cache"], ["--incremental"]),
            "Usage: python3 src/test/vin_qp_regtest_run.py [--scheduler|--admission|--rolling|--replay-cache|--incremental]")
    scheduler = sys.argv[1:] == ["--scheduler"]
    admission = sys.argv[1:] == ["--admission"]
    rolling = sys.argv[1:] == ["--rolling"]
    replay_cache = sys.argv[1:] == ["--replay-cache"]
    incremental = sys.argv[1:] == ["--incremental"]
    expected_checks = 13 if replay_cache else (10 if (admission or rolling or incremental) else (7 if scheduler else 11))
    fixture_name = (
        "vin_qp_autoproducer_standalone.cpp" if scheduler
        else "vin_qp_regtest_standalone.cpp")
    if admission:
        fixture_name = "vin_qp_record_admission_standalone.cpp"
    if rolling:
        fixture_name = "vin_qp_rolling_cutoff_standalone.cpp"
    if replay_cache:
        fixture_name = "vin_qp_replay_cache_standalone.cpp"
    if incremental:
        fixture_name = "vin_qp_incremental_replay_standalone.cpp"
    print("MODE: " + ("autonomous scheduler" if scheduler
                      else "producer/receiver"), flush=True)
    task = Path(tempfile.mkdtemp(prefix="vin-qp-regression."))
    source, build = task / "source", task / "build"
    source.mkdir()
    build.mkdir()
    baseline = artifacts()
    def git(*args):
        return subprocess.check_output(
            ["git", *args], cwd=ROOT, text=True).strip()
    checkpoint = git("rev-parse", "HEAD")
    status = git("status", "--porcelain", "--untracked-files=all")

    def verify():
        require(artifacts() == baseline, "Project artifacts changed")
        require(git("rev-parse", "HEAD") == checkpoint, "Git HEAD changed")
        require(git("status", "--porcelain", "--untracked-files=all") == status,
                "Repository status changed")

    def run(label, command, env=None, timeout=900):
        log = task / (label + ".log")
        (task / (label + ".command.json")).write_text(
            json.dumps(command, indent=2) + "\n")
        with log.open("w") as output:
            result = subprocess.run(
                command, cwd=ROOT / "src", env=env,
                stdout=output, stderr=subprocess.STDOUT, timeout=timeout)
        print(label.upper() + " EXIT CODE: " + str(result.returncode), flush=True)
        text = log.read_text(errors="replace")
        if result.returncode:
            print(text[-24000:], flush=True)
            raise RuntimeError(label + " failed")
        return text

    try:
        compiler, flags, libraries, unused = build_settings(ROOT)
        if scheduler:
            validation = ROOT / "src/validation.cpp"
            lottery = ROOT / "src/lottery.cpp"
        else:
            adapter = runpy.run_path(
                str(ROOT / "src/test/vin_qp_regtest_instrument.py"))
            validation = source / "validation-test.cpp"
            lottery = source / "lottery-test.cpp"
            validation.write_text(adapter["instrument"](
                "validation", (ROOT / "src/validation.cpp").read_text()))
            lottery.write_text(adapter["instrument"](
                "lottery", (ROOT / "src/lottery.cpp").read_text()))
        units = [
            ("fixture", ROOT / "src/test/test_raven.cpp"),
            ("wallet-fixture", ROOT / "src/wallet/test/wallet_test_fixture.cpp"),
            ("validation", validation),
            ("builder", ROOT / "src/miner.cpp"),
            ("lottery", lottery),
            ("harness", ROOT / "src/test" / fixture_name),
        ]
        units += [(p.stem, p) for p in module_paths(ROOT)]
        objects = []
        for label, path in units:
            output = build / (label + ".o")
            run("compile-" + label, [
                compiler, *flags, "-c", str(path), "-o", str(output)])
            objects.append(str(output))
        executable = build / "qp-regtest"
        run("link", [
            compiler, "-pthread", *objects, *libraries,
            "-o", str(executable)])
        verify()
        runtime = task / "runtime"
        runtime.mkdir()
        (runtime / "home").mkdir()
        (runtime / "tmp").mkdir()
        env = os.environ.copy()
        env["HOME"] = str(runtime / "home")
        env["TMPDIR"] = str(runtime / "tmp")
        output = run(
            "test", [str(executable), str(runtime), *(["corrected"] if (admission or rolling or replay_cache or incremental) else [])], env=env, timeout=180)
        print(output, end="" if output.endswith("\n") else "\n", flush=True)
        require(re.findall(r"^CHECKS: (\d+)$", output, re.M) == [str(expected_checks)],
                "Assertion count mismatch")
        require(re.findall(r"^FAILURES: (\d+)$", output, re.M) == ["0"],
                "Runtime failures")
        require(len(re.findall(r"^PASS: ", output, re.M)) == expected_checks
                and not re.search(r"^FAIL:", output, re.M),
                "Passing assertions not confirmed")
        print("=== CHECK COMPLETE — QP REGTEST REGRESSION ===", flush=True)
        return 0
    finally:
        verify()
        print("DIAGNOSTICS: " + str(task), flush=True)


def module_paths(root):
    paths = list(_module_paths_before_economics(root))
    additional = [
        root / "src/assets/assets.cpp",
        root / "src/consensus/tx_verify.cpp",
        root / "src/vineconomics.cpp",
        root / "src/vineconomicupdates.cpp",
        root / "src/vineconomicwire.cpp",
        root / "src/vineconomicchain.cpp",
        root / "src/vineconomicburn.cpp",
    ]
    for path in additional:
        if path not in paths:
            paths.append(path)
    return paths

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        raise SystemExit("STOP: " + str(error))
