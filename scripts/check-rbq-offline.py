"""Process-level acceptance fixture. Only writes synthetic, private temporary data."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

binary = sys.argv[1] if len(sys.argv) > 1 else "target/debug/rbq"
repository = "00000000-0000-0000-0000-000000000001"
item = ("--domain", "0123456789abcdef0123456789abcdef", "piece:abc")


def run(root, command, *args, data=b"", apply=False, fail=False):
    result = subprocess.run([binary, *(["--apply"] if apply else []), "offline",
                             "--directory", root, "--repository", repository, command, *args],
                            input=data, capture_output=True, timeout=30)
    assert (result.returncode != 0) == fail, result.stderr
    if not fail:
        return result.stdout if command == "get" else json.loads(result.stdout)


def put(root, body, parent=None):
    options = ["--parent", parent] if parent else []
    receipt = run(root, "put", *item, *options, data=body, apply=True)
    assert receipt["payload_sha256"] == hashlib.sha256(body).hexdigest()
    pin = receipt["binding"]["sha256"]
    assert run(root, "get", *item, "--pin", pin) == body
    return pin


with tempfile.TemporaryDirectory() as left, tempfile.TemporaryDirectory() as right:
    run(left, "inspect", *item, fail=True)
    run(left, "put", *item, data=b"not stored", fail=True)
    assert not list(Path(left).iterdir())
    first = put(left, b"West pier inspection")
    sync = ("sync", "--peer", right)
    assert run(left, *sync, apply=True)["after"] == "in-sync"
    assert run(right, "get", *item, "--pin", first) == b"West pier inspection"
    a = put(left, b"Replace hinge", first)
    b = put(right, b"Inspect hinge again", first)
    result = run(left, *sync, apply=True)
    assert result["before"] == "diverged" and result["after"] == "in-sync"
    for root in (left, right):
        info = run(root, "inspect", *item)
        assert info["complete"] and {h["sha256"] for h in info["heads"]} == {a, b}
        assert run(root, "get", *item, "--pin", a) == b"Replace hinge"
        assert run(root, "get", *item, "--pin", b) == b"Inspect hinge again"
    repeat = run(left, *sync, apply=True)
    assert repeat["pushed"] == repeat["pulled"] == 0
    print(json.dumps({"heads": [a,b], "sync":result, "repeat":repeat}))

# The supervisor owns a distinct store. Use a short-lived scoped grant only.
import os
import secrets
import socket
import time

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    left, right = path / "left", path / "right"
    left.mkdir()
    right.mkdir()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    addr = f"127.0.0.1:{port}"
    token = "rbs_" + secrets.token_hex(32)
    cred = path / "client"
    cred.write_text(token)
    cred.chmod(0o600)
    config = path / "config.json"
    config.write_text(json.dumps({"bind": addr, "instances": [
        {"id": repository, "kind": "rebekah", "root": str(path/"remote")}],
        "clients":[{"instance":repository,"write":True,"credential_file":str(cred)}]}))
    supervisor = Path(binary).resolve().with_name("rebsync-supervisor")
    def start():
        env = {"REBSYNC_SUPERVISOR_CONFIG":str(config), "RBQ_HOST_TOKEN":"rbm_"+secrets.token_hex(32)}
        proc = subprocess.Popen([supervisor],env=env)
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("supervisor stopped")
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=.1):
                    return proc
            except OSError:
                time.sleep(.02)
        proc.terminate()
        proc.wait()
        raise RuntimeError("supervisor timeout")

    os.environ["RBQ_REPLICA_ENDPOINT"] = f"http://{addr}/api/rbq/{repository}"
    os.environ["RBQ_REPLICA_TOKEN"] = "rbs_"+secrets.token_hex(32)
    body = secrets.token_bytes(600000).hex().encode()
    pin = put(left,body)
    proc = start()
    try:
        run(left,"sync","--enrolled",apply=True,fail=True)
        os.environ["RBQ_REPLICA_TOKEN"] = token
        assert run(left,"sync","--enrolled",apply=True)["after"] == "in-sync"
    finally:
        proc.terminate()
        proc.wait()
    next_pin = put(left,b"Offline revision",pin)
    run(left,"sync","--enrolled",apply=True,fail=True)
    proc = start()
    try:
        assert run(left,"sync","--enrolled",apply=True)["after"] == "in-sync"
        assert run(right,"sync","--enrolled",apply=True)["after"] == "in-sync"
        assert run(right,"get",*item,"--pin",pin) == body
        assert run(right,"get",*item,"--pin",next_pin) == b"Offline revision"
        print("Supervisor restart and scoped HTTP replication passed")
    finally:
        proc.terminate()
        proc.wait()
