#!/usr/bin/env python3
"""Publish ready-compiled tool binaries into the rbq binaries layer with pinned provenance.

For each tool in publish-binaries.toml:

1. Resolve the source checkout through Frog (`frog whereis`), falling back to
   the archived read-only Frog registry, then to the head checkout.
2. Pin `rev` to a full commit and refuse when Cargo.toml at that commit does
   not declare `version`; the checkout's current HEAD is never recorded.
3. Find ready-compiled candidates: Frog artifact hints (`frog repo artifacts`,
   else the archived registry, else Frog's Cargo rule `<workdir>/target`) and
   the declared installed paths. A candidate must be executable and report
   `version` from `--version`.
4. Ask WeftMark for passed evidence of this exact attestation: a run of
   `publish_binaries.py --attest TOOL` whose stdout digest equals the SHA-256
   of the canonical attestation line (tool, version, commit, binary SHA-256).
   Matching evidence bound to another commit is a refusal, not a warning.
5. Skip tools whose (tool, version, sha256) is already published unless
   --republish, then call `rbq binaries publish` with credentials loaded into
   the child environment only.

Nothing is built unless --build is given; builds run in a detached worktree
under /srv/ragbaz/tmp at the pinned commit.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC = ROOT / 'scripts' / 'publish-binaries.toml'
HEAD = Path('/srv/ragbaz/src/vendors/ragbaz/head')
FROG_ARCHIVE_DB = HEAD / 'AGENTS.db'
BUILD_ROOT = Path('/srv/ragbaz/tmp/publish-binaries')
ENV_FILE = Path.home() / '.config' / 'rbq' / 'r2-s3.env'
ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')


class Refusal(Exception):
    pass


def run(argv, cwd=None, env=None, check=True, timeout=60):
    return subprocess.run([str(a) for a in argv], cwd=cwd, env=env, check=check,
                          capture_output=True, text=True, timeout=timeout)


def run_json(argv, cwd=None):
    """Run a --json CLI; return its object, or None when it is absent or refuses."""
    try:
        result = run(argv, cwd=cwd, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict) or payload.get('ok') is False:
        return None
    return payload


def load_specs(path):
    tools = tomllib.loads(Path(path).read_text()).get('tool', [])
    required = ('name', 'version', 'rev', 'repo', 'remote', 'package', 'bin', 'install_path')
    for tool in tools:
        missing = [key for key in required if not tool.get(key)]
        if missing:
            raise Refusal(f"{tool.get('name', '?')}: missing {', '.join(missing)} in {path}")
    return tools


def load_env_file(path):
    """KEY=VALUE lines, optionally `export`ed and quoted; values never echoed."""
    env = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        line = line.removeprefix('export ').strip()
        key, sep, value = line.partition('=')
        if not sep or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', key.strip()):
            raise Refusal(f'{path}: unparseable line (value not shown)')
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '\'"':
            value = value[1:-1]
        env[key.strip()] = value
    return env


# --- Frog -----------------------------------------------------------------

def archive_rows(db, query, params):
    if not Path(db).exists():
        return []
    uri = f'file:{Path(db).resolve()}?mode=ro&immutable=1'
    try:
        with sqlite3.connect(uri, uri=True) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute(query, params)]
    except sqlite3.Error:
        return []


def resolve_repo(tool, frog_db=FROG_ARCHIVE_DB):
    payload = run_json(['frog', '--json', 'whereis', tool['repo']])
    path = payload and (payload.get('path') or payload.get('repo_path'))
    if path:
        return Path(path), 'frog whereis'
    rows = archive_rows(frog_db, 'SELECT repo_path FROM repos WHERE name = ? OR repo_key = ?',
                        (tool['repo'], tool['repo']))
    if rows and Path(rows[0]['repo_path']).is_dir():
        return Path(rows[0]['repo_path']), 'frog archive'
    fallback = HEAD / tool['repo']
    if fallback.is_dir():
        return fallback, 'head checkout'
    raise Refusal(f"{tool['name']}: cannot locate repo {tool['repo']!r} via frog or {HEAD}")


def frog_artifact_hints(tool, repo_path, frog_db=FROG_ARCHIVE_DB):
    payload = run_json(['frog', '--json', 'repo', 'artifacts', tool['repo']])
    if payload is not None:
        return [Path(a['path_hint']) for a in payload.get('artifacts', [])], 'frog repo artifacts'
    rows = archive_rows(frog_db, 'SELECT path_hint FROM repo_artifacts WHERE repo_path = ?',
                        (str(repo_path),))
    if rows:
        return [Path(r['path_hint']) for r in rows], 'frog archive'
    # Frog's Cargo detector records `<workdir>/target` for every build target.
    return [repo_path / 'target'], 'frog cargo rule'


def expand_hint(hint, tool):
    if hint.is_file():
        return [hint] if hint.name == tool['bin'] else []
    target = tool.get('target')
    names = [hint / target / 'release' / tool['bin']] if target else []
    return names + [hint / 'release' / tool['bin']]


# --- Git / Cargo ------------------------------------------------------------

def pin_revision(repo_path, rev):
    try:
        return run(['git', '-C', repo_path, 'rev-parse', '--verify', f'{rev}^{{commit}}']).stdout.strip()
    except subprocess.CalledProcessError:
        raise Refusal(f'{repo_path}: revision {rev!r} not found (fetch tags?)') from None


def cargo_version_at(repo_path, commit, package):
    """Version of `package` at `commit`, following version.workspace = true."""
    files = run(['git', '-C', repo_path, 'ls-tree', '-r', '--name-only', commit]).stdout.split()
    manifests = {}
    for name in files:
        if name == 'Cargo.toml' or name.endswith('/Cargo.toml'):
            text = run(['git', '-C', repo_path, 'show', f'{commit}:{name}']).stdout
            try:
                manifests[name] = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
    workspace = manifests.get('Cargo.toml', {}).get('workspace', {}).get('package', {})
    for manifest in manifests.values():
        pkg = manifest.get('package', {})
        if pkg.get('name') == package:
            version = pkg.get('version')
            if isinstance(version, dict) and version.get('workspace'):
                version = workspace.get('version')
            return version
    raise Refusal(f'{repo_path}@{commit[:12]}: no Cargo package named {package!r}')


# --- Candidates ---------------------------------------------------------------

def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def reports_version(path, version):
    try:
        result = run([path, '--version'], check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    text = ANSI.sub('', result.stdout + result.stderr)
    return re.search(rf'(?<![\w.]){re.escape(version)}(?![\w.])', text) is not None


def attestation_line(tool, commit, sha):
    """Canonical `--attest` output; WeftMark records only its stdout digest."""
    return json.dumps({'schema': 'rbq.binary-attestation.v1', 'tool': tool['name'],
                       'version': tool['version'], 'commit': commit, 'sha256': sha},
                      sort_keys=True, separators=(',', ':')) + '\n'


def weftmark_evidence(repo_path):
    """stdout sha256 hex -> passed WeftMark evidence records with that output."""
    payload = run_json(['weftmark', '--repo', repo_path, '--json', '--no-pager', 'evidence', 'list'])
    found = {}
    for record in (payload or {}).get('evidence', []):
        digest = record.get('stdout_digest')
        if record.get('state') == 'passed' and isinstance(digest, str):
            found.setdefault(digest, []).append(record)
    return found


def find_candidates(tool, repo_path, commit, frog_db=FROG_ARCHIVE_DB):
    hints, hint_source = frog_artifact_hints(tool, repo_path, frog_db)
    paths = []
    for hint in hints:
        paths += [(p, hint_source) for p in expand_hint(hint, tool)]
    paths += [(Path(p).expanduser(), 'installed') for p in tool.get('installed', [])]
    evidence = weftmark_evidence(repo_path)
    candidates, seen = [], set()
    for path, origin in paths:
        real = path.resolve()
        if real in seen or not real.is_file() or not os.access(real, os.X_OK):
            continue
        seen.add(real)
        if not reports_version(real, tool['version']):
            candidates.append({'path': str(path), 'origin': origin, 'rejected': 'version mismatch'})
            continue
        sha = sha256_file(real)
        expected = hashlib.sha256(attestation_line(tool, commit, sha).encode()).hexdigest()
        records = evidence.get(expected, [])
        bound = {r.get('bound_commit_sha') for r in records}
        candidate = {'path': str(path), 'origin': origin, 'sha256': sha,
                     'weftmark': [r['id'] for r in records if r.get('bound_commit_sha') == commit]}
        if bound - {commit}:
            candidate['rejected'] = f"weftmark binds this attestation to {', '.join(sorted(b[:12] for b in bound - {commit} if b))}"
        candidates.append(candidate)
    return candidates


def choose(candidates):
    usable = [c for c in candidates if 'rejected' not in c]
    digests = {c['sha256'] for c in usable}
    if len(digests) > 1:
        raise Refusal('ready binaries with the same version differ: '
                      + '; '.join(f"{c['path']}={c['sha256'][:12]}" for c in usable))
    # Prefer WeftMark-attested, then installed (what actually runs), then Frog hints.
    usable.sort(key=lambda c: (not c['weftmark'], c['origin'] != 'installed'))
    return usable[0] if usable else None


# --- Build fallback -----------------------------------------------------------

def build_command(tool, commit):
    return (f"git checkout {commit} && cargo build --release --locked "
            f"-p {tool['package']} --bin {tool['bin']}")


def build(tool, repo_path, commit):
    tree = BUILD_ROOT / f"{tool['name']}-{commit[:12]}"
    if not tree.exists():
        BUILD_ROOT.mkdir(parents=True, exist_ok=True)
        run(['git', '-C', repo_path, 'worktree', 'add', '--detach', tree, commit])
    argv = ['cargo', 'build', '--release', '--locked', '-p', tool['package'], '--bin', tool['bin']]
    if tool.get('target'):
        argv += ['--target', tool['target']]
    subprocess.run(argv, cwd=tree, check=True)
    out = tree / 'target' / (tool.get('target') or '') / 'release' / tool['bin']
    if not reports_version(out, tool['version']):
        raise Refusal(f"{out}: built binary does not report {tool['version']}")
    return {'path': str(out), 'origin': 'built', 'sha256': sha256_file(out), 'weftmark': []}


# --- rbq ----------------------------------------------------------------------

def published(rbq='rbq'):
    payload = run_json([rbq, 'binaries', 'list', '--json', '--no-fetch']) or {}
    return {(t['tool'], t['version'], t['sha256'])
            for snap in payload.get('snapshots', []) for t in snap.get('tools', [])}


def publish_argv(tool, commit, candidate, rbq='rbq'):
    provenance = (f"weftmark evidence {', '.join(candidate['weftmark'])}" if candidate['weftmark']
                  else f"declared rev {tool['rev']}")
    note = (f"{tool['name']} {tool['version']} from {tool['remote']}@{commit}; "
            f"binary found via {candidate['origin']}; provenance: {provenance}")
    argv = [rbq, 'binaries', 'publish', candidate['path'],
            '--tool', tool['name'], '--version', tool['version'],
            '--source', f"{tool['remote']}@{commit}",
            '--build-command', build_command(tool, commit),
            '--install-path', tool['install_path'],
            '--note', note, '--json']
    if tool.get('target'):
        argv[4:4] = ['--target', tool['target']]
    return argv


def plan_tool(tool, args, already):
    repo_path, repo_source = resolve_repo(tool, args.frog_db)
    commit = pin_revision(repo_path, tool['rev'])
    declared = cargo_version_at(repo_path, commit, tool['package'])
    if declared != tool['version']:
        raise Refusal(f"{tool['name']}: Cargo.toml at {commit[:12]} declares {declared}, "
                      f"not {tool['version']}; fix rev or version")
    candidates = find_candidates(tool, repo_path, commit, args.frog_db)
    chosen = choose(candidates)
    if chosen is None:
        if not args.build:
            raise Refusal(f"{tool['name']}: no ready binary reports {tool['version']}; "
                          'rerun with --build to compile the pinned commit')
        chosen = None if args.dry_run else build(tool, repo_path, commit)
    plan = {'tool': tool['name'], 'version': tool['version'], 'repo': str(repo_path),
            'repo_via': repo_source, 'commit': commit, 'candidates': candidates, 'chosen': chosen}
    if chosen is None:
        plan['action'] = 'build'
    elif (tool['name'], tool['version'], chosen['sha256']) in already and not args.republish:
        plan['action'] = 'skip: already published (use --republish to record corrected provenance)'
    else:
        plan['action'] = 'publish'
        plan['argv'] = publish_argv(tool, commit, chosen, args.rbq)
    return plan


def attest(args):
    tools = [t for t in load_specs(args.spec) if t['name'] == args.attest]
    if not tools:
        print(f'unknown tool: {args.attest}', file=sys.stderr)
        return 2
    args.build, args.dry_run, args.republish = False, True, True
    try:
        plan = plan_tool(tools[0], args, set())
    except Refusal as refusal:
        print(str(refusal), file=sys.stderr)
        return 1
    sys.stdout.write(attestation_line(tools[0], plan['commit'], plan['chosen']['sha256']))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--spec', type=Path, default=DEFAULT_SPEC)
    parser.add_argument('--tool', action='append', help='only these tools (repeatable)')
    parser.add_argument('--env-file', type=Path, default=ENV_FILE)
    parser.add_argument('--frog-db', type=Path, default=FROG_ARCHIVE_DB,
                        help='read-only Frog registry used when the Frog CLI refuses repo operations')
    parser.add_argument('--rbq', default='rbq')
    parser.add_argument('--dry-run', action='store_true', help='plan only; never publish or build')
    parser.add_argument('--build', action='store_true', help='compile the pinned commit when no ready binary exists')
    parser.add_argument('--republish', action='store_true', help='publish even if the digest is already listed')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--attest', metavar='TOOL',
                        help='verify TOOL and print its canonical attestation line (run under `weftmark evidence run`)')
    args = parser.parse_args(argv)
    if args.attest:
        return attest(args)

    tools = load_specs(args.spec)
    if args.tool:
        unknown = set(args.tool) - {t['name'] for t in tools}
        if unknown:
            parser.error(f"unknown tool(s): {', '.join(sorted(unknown))}")
        tools = [t for t in tools if t['name'] in args.tool]
    already = published(args.rbq)
    plans, failed = [], False
    for tool in tools:
        try:
            plans.append(plan_tool(tool, args, already))
        except Refusal as refusal:
            plans.append({'tool': tool['name'], 'action': 'refused', 'reason': str(refusal)})
            failed = True

    if not args.dry_run and any(p['action'] == 'publish' for p in plans):
        env = dict(os.environ, **load_env_file(args.env_file))
        for plan in plans:
            if plan['action'] != 'publish':
                continue
            result = subprocess.run(plan['argv'], env=env, capture_output=True, text=True)
            plan['exit_code'] = result.returncode
            try:
                plan['result'] = json.loads(result.stdout)
            except json.JSONDecodeError:
                plan['result'] = result.stdout.strip()
            if result.returncode:
                plan['stderr'] = result.stderr.strip()[-2000:]
                failed = True

    if args.json:
        print(json.dumps({'ok': not failed, 'dry_run': args.dry_run, 'tools': plans}, indent=2))
    else:
        for plan in plans:
            print(f"{plan['tool']}: {plan['action']}")
            if 'reason' in plan:
                print(f"  {plan['reason']}")
                continue
            print(f"  source  {plan['repo']} (via {plan['repo_via']}) @ {plan['commit']}")
            for c in plan['candidates']:
                mark = f"rejected: {c['rejected']}" if 'rejected' in c else (
                    'weftmark ' + ','.join(c['weftmark']) if c['weftmark'] else 'no weftmark evidence')
                print(f"  found   {c['path']} [{c['origin']}] {c.get('sha256', '')[:12]} {mark}")
            if plan.get('argv'):
                print(f"  {'would run' if args.dry_run else 'ran'}  {shlex.join(plan['argv'])}")
            if 'exit_code' in plan:
                print(f"  exit    {plan['exit_code']} {plan.get('stderr', '')}")
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
