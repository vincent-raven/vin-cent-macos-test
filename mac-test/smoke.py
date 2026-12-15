from pathlib import Path
import json, os, socket, subprocess, sys, time

bin_dir, stage = map(Path, sys.argv[1:])
if os.geteuid() == 0:
    sys.exit("STOP - run the node as a regular user")
data = stage / "node-data"
data.mkdir(mode=0o700)
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
shared = ["-regtest", f"-datadir={data}", f"-rpcport={port}"]
cli = [str(bin_dir / "vin-cent-cli"), *shared, "-rpcconnect=127.0.0.1", "-rpcclienttimeout=3"]

def rpc(method):
    return subprocess.run([*cli, method], capture_output=True, text=True, timeout=8)

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

with (stage / "daemon.log").open("wb") as log:
    node = subprocess.Popen([str(bin_dir / "vin-centd"), *shared, "-daemon=0", "-server=1",
        "-rpcbind=127.0.0.1", "-listen=0", "-connect=0", "-dnsseed=0", "-listenonion=0",
        "-disablewallet=1"], stdout=log, stderr=log)
    try:
        deadline = time.monotonic() + 90
        while True:
            require(node.poll() is None, "daemon exited during startup")
            reply = rpc("getblockchaininfo")
            if reply.returncode == 0:
                break
            require(time.monotonic() < deadline, "RPC startup timeout: " + reply.stderr.strip())
            time.sleep(1)
        chain = json.loads(reply.stdout)
        require(chain["chain"] == "regtest" and chain["blocks"] == 0, "unexpected chain or height")
        reply = rpc("getmecoqualification")
        require(reply.returncode == 0, reply.stderr)
        notice = json.loads(reply.stdout)
        require(notice["notice_verified"] is False and notice["eligible_accounts_for_notice"] == 0,
                "unexpected qualification without a notice")
        reply = rpc("stop")
        require(reply.returncode == 0, reply.stderr)
        require(node.wait(timeout=30) == 0, "unclean daemon exit")
        print("PASS - installed CLI reached private regtest; qualification RPC and clean shutdown verified")
    except Exception:
        log.flush()
        for path in [stage / "daemon.log", data / "regtest/debug.log"]:
            if path.is_file():
                print("\n".join(path.read_text(errors="replace").splitlines()[-20:]), file=sys.stderr)
        raise
    finally:
        if node.poll() is None:
            node.terminate()
            try:
                node.wait(timeout=10)
            except subprocess.TimeoutExpired:
                node.kill()
                node.wait()
