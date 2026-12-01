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
        def call(target, *, wanted_grant=grant, wanted_digest=digest, wanted_length=length, policy_args=()):
            return subprocess.run([
                str(rbq), "--json", "stream-read", "--worker", str(worker),
                "--grant-file", str(config), "--grant", wanted_grant,
                "--offset", str(offset), "--length", str(wanted_length),
                "--sha256", wanted_digest, "--into", str(target), "--timeout-seconds", "30",
                *policy_args,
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
        # Select a different policy: one 90,000-byte frame instead of two.
        grant_data = json.loads(config.read_text())
        grant_data["framing"] = {"metadata_bytes": 2048, "data_bytes": 131072, "range_bytes": 200000}
        config.write_text(json.dumps(grant_data))
        custom = root / "custom-policy"
        args = ("--frame-data-bytes", "131072", "--frame-metadata-bytes", "2048",
                "--range-budget-bytes", "200000")
        response = call(custom, policy_args=args)
        assert response.returncode == 0, response.stderr.decode(errors="replace")
        assert custom.read_bytes() == expected
        mismatch = root / "mismatched-policy"
        assert call(mismatch).returncode != 0
        assert not mismatch.exists()
        print("Real RBQ/Rustic IPC: exact range, wrong grant/hash/range, no clobber, custom framing")

if __name__ == "__main__":
    main()
