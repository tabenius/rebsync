from argparse import Namespace
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import publish_binaries as pb


def git(repo, *args):
    return subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def commit_manifest(repo, text, message):
    (repo / 'Cargo.toml').write_text(text)
    git(repo, 'add', 'Cargo.toml')
    git(repo, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', message)
    return git(repo, 'rev-parse', 'HEAD')


def executable(path, version):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'#!/bin/sh\necho "\033[1mtool\033[0m {version}"\n')
    path.chmod(0o755)
    return path


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.head = Path(self.tmp.name)
        self.repo = self.head / 'demo'
        self.repo.mkdir()
        git(self.repo, 'init', '-q')
        self.old = commit_manifest(self.repo, '[package]\nname = "demo-cli"\nversion = "0.2.0"\n', 'v0.2.0')
        self.new = commit_manifest(self.repo, '[package]\nname = "demo-cli"\nversion = "0.2.1"\n', 'v0.2.1')
        self.tool = {'name': 'demo', 'version': '0.2.0', 'rev': self.old[:7], 'repo': 'demo',
                     'remote': 'https://example.invalid/demo', 'package': 'demo-cli', 'bin': 'demo',
                     'install_path': '~/.local/bin/demo', 'installed': []}
        self.args = Namespace(frog_db=self.head / 'missing.db', build=False, dry_run=True,
                              republish=False, rbq='rbq')
        self.evidence = []
        patches = [patch.object(pb, 'HEAD', self.head), patch.object(pb, 'run_json', self.fake_json)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)

    def fake_json(self, argv, cwd=None):
        # Frog's model contract refuses repo operations; WeftMark answers.
        if argv[0] == 'weftmark':
            return {'ok': True, 'evidence': self.evidence}
        return None

    def built(self, version='0.2.0'):
        return executable(self.repo / 'target' / 'release' / 'demo', version)

    def attest(self, path, commit, state='passed', claimed=None):
        """Evidence as WeftMark records an `--attest` run: only the stdout digest."""
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        line = pb.attestation_line(self.tool, claimed or self.old, sha)
        self.evidence.append({'id': 'ev1', 'state': state, 'bound_commit_sha': commit,
                              'stdout_digest': hashlib.sha256(line.encode()).hexdigest()})


class PublishBinariesTests(Fixture):
    def test_attest_prints_canonical_line_the_matcher_recomputes(self):
        binary = self.built()
        spec = self.head / 'spec.toml'
        spec.write_text('[[tool]]\n' + ''.join(f'{k} = {json.dumps(v)}\n' for k, v in self.tool.items()))
        out = io.StringIO()
        with patch('sys.stdout', out):
            self.assertEqual(pb.main(['--spec', str(spec), '--attest', 'demo', '--frog-db', str(self.head / 'none.db')]), 0)
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        self.assertEqual(out.getvalue(), pb.attestation_line(self.tool, self.old, sha))
        self.assertEqual(json.loads(out.getvalue())['commit'], self.old)

    def test_pins_rev_not_moved_head_and_uses_frog_cargo_rule(self):
        self.built()
        plan = pb.plan_tool(self.tool, self.args, set())
        self.assertEqual(plan['commit'], self.old)
        self.assertEqual(plan['repo_via'], 'head checkout')
        self.assertEqual(plan['chosen']['origin'], 'frog cargo rule')
        argv = plan['argv']
        self.assertIn(f'https://example.invalid/demo@{self.old}', argv)
        self.assertIn(f'git checkout {self.old} && cargo build --release --locked -p demo-cli --bin demo', argv)

    def test_refuses_version_not_declared_at_rev(self):
        self.tool['version'] = '0.2.1'
        with self.assertRaisesRegex(pb.Refusal, 'declares 0.2.0, not 0.2.1'):
            pb.plan_tool(self.tool, self.args, set())

    def test_workspace_inherited_version(self):
        sha = commit_manifest(self.repo, '[workspace.package]\nversion = "0.3.0"\n'
                              '[package]\nname = "demo-cli"\nversion.workspace = true\n', 'ws')
        self.assertEqual(pb.cargo_version_at(self.repo, sha, 'demo-cli'), '0.3.0')

    def test_rejects_binary_reporting_other_version(self):
        self.built('0.2.1')
        with self.assertRaisesRegex(pb.Refusal, 'no ready binary'):
            pb.plan_tool(self.tool, self.args, set())

    def test_weftmark_evidence_is_provenance_and_other_commit_is_refusal(self):
        binary = self.built()
        self.attest(binary, self.old)
        plan = pb.plan_tool(self.tool, self.args, set())
        self.assertEqual(plan['chosen']['weftmark'], ['ev1'])
        self.assertIn('provenance: weftmark evidence ev1', plan['argv'][-2])
        self.evidence[0]['bound_commit_sha'] = self.new
        with self.assertRaisesRegex(pb.Refusal, 'no ready binary'):
            pb.plan_tool(self.tool, self.args, set())

    def test_failed_evidence_is_ignored(self):
        binary = self.built()
        self.attest(binary, self.new, state='failed')
        self.assertEqual(pb.plan_tool(self.tool, self.args, set())['chosen']['weftmark'], [])

    def test_differing_ready_binaries_refuse(self):
        self.built()
        other = executable(self.head / 'bin' / 'demo', '0.2.0')
        other.write_text(other.read_text() + '# different\n')
        self.tool['installed'] = [str(other)]
        with self.assertRaisesRegex(pb.Refusal, 'differ'):
            pb.plan_tool(self.tool, self.args, set())

    def test_already_published_skips_unless_republish(self):
        binary = self.built()
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        already = {('demo', '0.2.0', digest)}
        self.assertTrue(pb.plan_tool(self.tool, self.args, already)['action'].startswith('skip'))
        self.args.republish = True
        self.assertEqual(pb.plan_tool(self.tool, self.args, already)['action'], 'publish')

    def test_frog_archive_registry_is_read_only_fallback(self):
        import sqlite3
        db = self.head / 'archive.db'
        with sqlite3.connect(db) as conn:
            conn.execute('CREATE TABLE repos(name, repo_key, repo_path)')
            conn.execute('CREATE TABLE repo_artifacts(repo_path, path_hint)')
            conn.execute('INSERT INTO repos VALUES(?,?,?)', ('demo', 'git:x', str(self.repo)))
            conn.execute('INSERT INTO repo_artifacts VALUES(?,?)', (str(self.repo), str(self.head / 'out')))
        executable(self.head / 'out' / 'release' / 'demo', '0.2.0')
        self.args.frog_db = db
        plan = pb.plan_tool(self.tool, self.args, set())
        self.assertEqual(plan['repo_via'], 'frog archive')
        self.assertEqual(plan['chosen']['origin'], 'frog archive')

    def test_env_file_parsing_never_echoes_values(self):
        path = self.head / 'r2.env'
        path.write_text('# c\nexport A="x y"\nB=z\n')
        self.assertEqual(pb.load_env_file(path), {'A': 'x y', 'B': 'z'})
        path.write_text('not a pair secretvalue\n')
        with self.assertRaises(pb.Refusal) as caught:
            pb.load_env_file(path)
        self.assertNotIn('secretvalue', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
