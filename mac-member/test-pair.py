"""Run the installed client's protocol with a disposable profile and local transport."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

MOCK = r"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
assert args[0] == "-q" and "-L" not in args and "--location" not in args
assert args[-1] == "https://dyov.io/vin-regtest-device.php"
assert args[args.index("--data-binary")+1] == "@-"
assert args[args.index("--user-agent")+1] == "VIN-CENT-Node/1.0.0"
data = json.load(sys.stdin)
assert set(data) == {"action", "credential"}
assert data["action"] in ("status","request") and data["credential"] not in args
import re
assert re.fullmatch("[a-f0-9]{64}", data["credential"])
stub = Path(os.environ["FIXTURE"])
import hashlib
fingerprint=hashlib.sha256(data["credential"].encode()).hexdigest()
if stub.exists():
    assert stub.read_text() == fingerprint
else:
    stub.write_text(fingerprint)
mode = os.environ["REPLY"]
if mode == "bad": print("redirect\n302",end="")
elif mode == "linked": print('{"linked":true,"account_id":"1"}\n200',end='')
elif mode == "invalid": print('{"linked":"yes","account_id":"1"}\n200',end='')
elif data["action"] == "request": print('{"linked":false,"code":"ABCDE12345","expires_in":600}\n200',end='')
else: print('{"linked":false}\n200',end='')
"""

def test(root, original):
    mock = root / "mock-curl"
    mock.write_text(MOCK)
    mock.chmod(0o700)
    live = original.read_text()
    assert live.count("'/usr/bin/curl'") == 1
    client = root / "pair-client"
    client.write_text(live.replace("'/usr/bin/curl'", repr(str(mock))))
    client.chmod(0o700)
    def run(action, expected, mode="unlinked", user="one", fail=False):
        args = dict(os.environ, HOME=str(root/user), FIXTURE=str(root/(user+".sha")), REPLY=mode)
        r = subprocess.run([str(client),action], env=args, text=True, capture_output=True, timeout=10)
        assert (r.returncode != 0) == fail, (action, r.returncode, r.stderr)
        assert expected in r.stderr if fail else r.stdout.strip() == expected, action

    run("cached", "unlinked")
    assert not (root/"one.sha").exists()
    run("request", "code ABCDE-12345")
    run("status", "unlinked")
    run("status", "linked 1", "linked")
    run("cached", "linked 1")
    run("request", "linked 1", "linked")
    run("status", "HTTP 302", "bad", fail=True)
    run("status", "Unexpected reply", "invalid", fail=True)
    run("cached", "linked 1")
    run("status", "unlinked")
    run("cached", "unlinked")
    run("request", "code ABCDE-12345", user="two")
    assert (root/"one.sha").read_bytes() != (root/"two.sha").read_bytes()
    key = next((root/"one").rglob("dyov.io.credential"))
    assert key.stat().st_mode & 0o077 == 0 and key.parent.stat().st_mode & 0o077 == 0
    key.write_bytes(b"damaged")
    run("request", "damaged", fail=True)
    assert key.read_bytes() == b"damaged"

with tempfile.TemporaryDirectory() as td:
    test(Path(td), Path(sys.argv[1]))
print("PASS - first link, approved account, identity on reopen, separate users, revoked link and error handling")
