#!/usr/bin/env python3
"""Exercise real RBQ -> worker IPC, using only a disposable local repository."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

def main():
    rbq, worker = (Path(p).resolve(strict=True) for p in sys.argv[1:3])
    with tempfile.TemporaryDirectory(prefix="rbq-stream-") as directory:
        root = Path(directory)
        source = root / "source"
        source.mkdir()
        data = bytes(range(256)) * 600
        (source / "payload.bin").write_bytes(data)
        repo = root / "repository"
        password = root / "password"
        password.write_text("public-fixture-only\n")
        password.chmod(0o600)
        env = dict(os.environ, RESTIC_REPOSITORY=str(repo), RESTIC_PASSWORD_FILE=str(password))
        for key in ("RESTIC_PASSWORD", "RESTIC_PASSWORD_COMMAND", "RESTIC_REPOSITORY_FILE"):
            env.pop(key, None)
        def restic(*args):
            return subprocess.check_output(["restic", *args], env=env, timeout=120)
        restic("init")
        restic("backup", str(source), "--tag", "stream-fixture")
        rows = json.loads(restic("snapshots", "--json"))
        assert len(rows) == 1
        snapshot = rows[0]["id"]
        listings = [json.loads(row) for row in restic("ls", "--json", snapshot).splitlines()]
        files = [row for row in listings if row.get("type") == "file"]
        assert len(files) == 1 and files[0]["path"].endswith("/payload.bin")
        grant = "a" * 32
        config = root / "grant.json"
        config.write_text(json.dumps({
            "schema": "rbq.rustic-stream-grant.v1", "grant": grant,
            "repository": str(repo), "password_file": str(password),
            "snapshot": snapshot, "path": files[0]["path"].lstrip("/"),
        }))
        config.chmod(0o600)
        offset, length = 11, 90000
        expected = data[offset:offset+length]
        digest = hashlib.sha256(expected).hexdigest()
        def call(target, *, wanted_grant=grant, wanted_digest=digest, wanted_length=length):
            return subprocess.run([
                str(rbq), "--json", "stream-read", "--worker", str(worker),
                "--grant-file", str(config), "--grant", wanted_grant,
                "--offset", str(offset), "--length", str(wanted_length),
                "--sha256", wanted_digest, "--into", str(target), "--timeout-seconds", "30",
            ], capture_output=True, timeout=40)
        target = root / "restored-range"
        response = call(target)
        assert response.returncode == 0, response.stderr.decode(errors="replace")
        assert target.read_bytes() == expected
        report = json.loads(response.stdout)
        assert report["sha256"] == digest and report["length"] == length
        assert call(target).returncode != 0
        assert target.read_bytes() == expected
        for label, kwargs in [
            ("wrong-digest", {"wanted_digest": "f" * 64}),
            ("wrong-grant", {"wanted_grant": "b" * 32}),
            ("out-of-range", {"wanted_length": len(data)+1}),
        ]:
            bad = root / label
            assert call(bad, **kwargs).returncode != 0, label
            assert not bad.exists(), label
        print("Real RBQ/Rustic IPC: exact range, wrong grant, wrong hash, out of range, no clobber")

if __name__ == "__main__":
    main()
