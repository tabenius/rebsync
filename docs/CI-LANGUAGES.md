# CI languages: GitHub Actions and Forgejo Actions (with code)

A companion to [ADELE.md](https://github.com/tabenius/rebsync/blob/main/docs/ADELE.md) and
[PRIOR-ART.md](https://github.com/tabenius/rebsync/blob/main/docs/PRIOR-ART.md). It answers
the question raised by `rbq ci build`: what is the thing we are actually talking to when
we say `ci build`? The answer is a workflow language in YAML, and the two dialects we
meet in this fleet are GitHub Actions and Forgejo Actions. They are deliberately similar,
and the differences are where the design has to be careful.

Status: reference notes. No claim that every feature is supported by every runner.

## The shared idea, in one sentence

A workflow is a YAML file in the repository that says when to run (`on:`), where
to run (`runs-on:`), and what to do (`steps:`). Each step is either a `run:` shell
snippet or a `uses:` reference to a reusable action. That is the whole model. Everything
else — matrices, caching, artifacts, permissions, secrets — is an elaboration of those
four keys.

## GitHub Actions: a minimal workflow

File: `.github/workflows/ci.yml`

```yaml
name: Rust
on: [push, pull_request]

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with:
          components: rustfmt, clippy
      - run: cargo fmt --all --check
      - run: cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
      - run: cargo test --workspace --locked
```

Read this as a sentence: on a push or pull request, run one job called `check` on a
GitHub-hosted Ubuntu machine; check out the code; install a Rust toolchain with rustfmt
and clippy; then run three shell commands. The repository's own
[`.github/workflows/ci.yml`](https://github.com/tabenius/rebsync/blob/main/.github/workflows/ci.yml)
is exactly this shape, with more jobs (`component`, `unit-core-portable`, `core-wasm`).

### The keys, one by one

- `name:` — a label shown in the UI. Optional.
- `on:` — the events that start the workflow. Short form `on: [push, pull_request]`;
  long form adds filters:
  ```yaml
  on:
    push:
      branches: [main]
      paths: ['crates/**']
    pull_request:
    workflow_dispatch:        # a human presses a button in the UI
      inputs:
        kind:
          description: 'What to build'
          required: true
          default: 'akka'
  ```
  `workflow_dispatch` is the event `rbq ci build` uses: it is the only trigger that
  can be started deliberately, on demand, with an input.
- `jobs:` — named units of work. Jobs run in parallel unless `needs:` links them:
  ```yaml
  jobs:
    build:
      runs-on: ubuntu-latest
      steps: [...]
    publish:
      needs: build
      if: github.ref == 'refs/heads/main'
      runs-on: ubuntu-latest
      steps: [...]
  ```
- `runs-on:` — the runner label. `ubuntu-latest` means a GitHub-hosted VM. A
  self-hosted runner is `runs-on: [self-hosted, linux]`; Forge uses labels such as
  `docker` for its own runners.
- `steps:` — an ordered list. `uses:` invokes a reusable action at a version tag or
  SHA; `with:` supplies its inputs. `run:` executes a shell script. `name:` labels the
  step in logs. `env:` and `if:` attach environment and a condition:
  ```yaml
  - name: Gate on CI
    if: ${{ failure() }}
    run: echo "previous step failed"
  ```

### Expressions and contexts

Anything in `${{ ... }}` is evaluated by the workflow engine before the step runs.
The objects it can see are contexts: `github`, `needs`, `secrets`, `inputs`, `vars`,
`matrix`, `steps`, `env`. Examples:

```yaml
- run: echo "commit ${{ github.sha }} by ${{ github.actor }}"
- uses: actions/upload-artifact@v4
  with:
    name: draft-${{ github.sha }}
    path: Draft.html
```

`github.sha` is the commit the workflow was started for. This is the value the Adele
phrase `git head` refers to when `ci build: git head as: #akka` is sent.

### Matrix, artifacts, caching

```yaml
jobs:
  test:
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-latest, windows-latest]
        rust: [stable, beta]
    steps:
      - uses: actions/checkout@v4
      - uses: Swatinem/rust-cache@v2
      - run: cargo test --locked
      - uses: actions/upload-artifact@v4
        with:
          name: test-${{ matrix.os }}-${{ matrix.rust }}
          path: target/
```

A matrix multiplies one job into many. `upload-artifact` stores bytes for a later job;
`download-artifact` fetches them. An artifact here is a *blob store*, not the typed
artifact in `ARTIFACT-DSL.md` — worth keeping the words distinct.

### Secrets, permissions, OIDC

```yaml
permissions:
  contents: read
  id-token: write          # allow OIDC; no long-lived key is stored

jobs:
  publish:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@v4
      - run: ./scripts/publish.sh
        env:
          OWNER_TOKEN: ${{ secrets.PIECES_OWNER_TOKEN }}
```

A secret is injected as an environment variable; it never appears in the workflow
file. `permissions:` restricts the token the workflow itself receives. The principle
is the same as Adele's `credential:` — name a scope, never a value — but the enforcement
lives in the vendor's server, not in your fleet directory.

### Reusable workflows and composite actions

```yaml
jobs:
  release:
    uses: tabenius/rebsync/.github/workflows/ci.yml@main
    with:
      target: akka
    secrets: inherit
```

A reusable workflow is called from another workflow. A composite action is a local
bundle of steps declared in `action.yml`. These are the two ways a fleet gets reusable
ci vocabulary; they correspond roughly to an Adele pack.

## Forgejo Actions: the same language, a different owner

Forgejo forked the GitHub Actions syntax, so nearly all of the above reads the same.
The differences are where the trust lives.

File: `.forgejo/workflows/ci.yml` (if that directory exists, it wins; otherwise Forgejo
falls back to `.github/workflows/`)

```yaml
name: Rust
on:
  push:
    branches: [main]
  workflow_dispatch:

jobs:
  check:
    runs-on: docker          # a label declared by a local Forgejo runner
    steps:
      - uses: actions/checkout@v4
      - run: cargo test --locked
```

Read it the same way, with one change: you own the runner and you own the action
cache. `docker` is not a label GitHub defines; it is a label a local Forgejo Runner
advertised to its server. That is why `rbq ci build` prefers Forge when Forge is present:
the build then runs on infrastructure in the fleet, with the repo and the runner under
the same authority.

### What is different in practice

| Concern | GitHub Actions | Forgejo Actions |
|---|---|---|
| Workflow directory | `.github/workflows/` | `.forgejo/workflows/` (falls back to `.github/workflows/`) |
| Runners | GitHub-hosted (`ubuntu-latest`) or self-hosted | self-hosted Forgejo Runner you register; labels like `docker` |
| Actions | GitHub Marketplace, `actions/*` | a separate, instance-controlled action set; no automatic Marketplace |
| Contexts | `github.*`, `secrets.*`, `vars.*` | compatible contexts; `forgejo.*` names the local instance |
| Artifacts/CAS | vendor-hosted blob store | the instance's storage; can be local |
| Dispatch API | `POST /repos/{o}/{r}/actions/workflows/{id}/dispatches` | `POST /api/v1/repos/{o}/{r}/actions/workflows/{id}/dispatches` |

The compatibility is high enough that a workflow can often be copied unchanged. The
governance is entirely different: with Forgejo the runner, the logs and the artifact
store are yours, which is what makes a local-first `rbq ci build` meaningful.

## From `ci build` to the dispatch call

Neither system has a command literally named `build`. Both have **workflow dispatch**:
"start this workflow on this ref, with these inputs". That is what the message means.

GitHub:

```bash
curl -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/vnd.github+json" \
  https://api.github.com/repos/tabenius/rebsync/actions/workflows/ci.yml/dispatches \
  -d '{"ref":"main","inputs":{"kind":"akka"}}'
```

Forgejo:

```bash
curl -X POST \
  -H "Authorization: token $TOKEN" \
  https://forgejo.ragbaz.cc/api/v1/repos/tabenius/rebsync/actions/workflows/ci.yml/dispatches \
  -d '{"ref":"main","inputs":{"kind":"akka"}}'
```

The tool's job is to turn the CLI sentence into the right request:

```text
rbq ci build
  → ci               "receiver: configured CI infrastructure, Forge first then GitHub"
  → build            "unary message: dispatch the build workflow (apply by default)"
  → repo = current directory's Git origin + HEAD
  → POST /.../actions/workflows/ci.yml/dispatches
  → receipt: { status, run_url, ref, sha, infrastructure, timestamp }
```

There is a catch worth recording: a dispatch endpoint starts a run and answers `204`;
it does not hand back a run URL. A receipt therefore has to *find* the new run (by
comparing the list of recent runs before and after) or report `run_url: null` with the
status. This is exactly the kind of thing a receipt object should make visible, not
paper over with a guessed link.

## Why this belongs next to Adele

The workflow languages are themselves prior art, and they are the reason `ci build`
is a thin verb rather than a new language:

1. **YAML is the plan, not the program.** It describes the desired steps; the engine
   executes them. Adele's `plan`/`apply` split and `rbq tell` transcript are the same
   posture at the CLI level.
2. **`workflow_dispatch` is a message port.** You send one named event with inputs;
   the receiver decides what that means. This is ARexx's named port again, now over
   HTTPS.
3. **The artifact is the handoff.** In Actions that is an uploaded blob; in this
   fleet it is a typed artifact with a digest and a receipt. The vocabulary must not
   be confused.
4. **`github.sha` is `git head`.** The link between `rbq ci build` and the Adele
   example `ci build: git head as: #akka` is a single commit identifier. Pin it and
   the whole statement becomes verifiable.
5. **Two dialects, one receiver name.** A configured `ci` object resolves to a Forgejo
   instance or GitHub, and the message selector `build` is the same. The differences
   belong in the adapter, not in every caller. That is the mediator pattern again.

## `kind` as an unbound variable (the Makefile analogy)

In Makefile terms, `build` is a target and `kind` is a variable:

```make
# kind has no assignment here: it is unbound
build:
	./scripts/build.sh --kind $(kind)
```

`make build` passes an empty value; `make build kind=akka` binds it. The makefile
*declares* the variable by using it, but does not bind it. Binding happens at the call
site or in the environment.

The workflow equivalent is a `workflow_dispatch` input with **no `default:`**:

```yaml
# .forgejo/workflows/ci.yml
on:
  workflow_dispatch:
    inputs:
      kind:
        description: 'Build target'
        required: true
        type: choice
        options: [akka, wasm]
        # no default: -> the workflow leaves kind unbound
jobs:
  build:
    runs-on: docker
    steps:
      - run: ./scripts/build.sh --kind ${{ inputs.kind }}
```

The dispatch body is the `make kind=akka` part:

```json
{ "ref": "main", "inputs": { "kind": "akka" } }
```

Three consequences matter for `rbq ci build`:

1. The absence of `default:` is the declaration of unboundness. Adding
   `default: akka` would bind it in the workflow, and a dispatch with no `inputs`
   would work.
2. The API does not publish the input schema. GitHub's
   `GET /repos/{o}/{r}/actions/workflows` returns only id, name, path and state; the
   declared inputs live in the YAML file. This is one concrete reason `rbq ci build`
   reads the repo from the current directory: it can inspect
   `.forgejo/workflows/ci.yml` (or `.github/workflows/ci.yml`) locally, before sending
   anything, and discover that `kind` is required and unbound.
3. A bound receiver makes the message unary again. If `kind` is declared unbound
   in the workflow but bound in rbq's `ci` configuration, then `ci build` is a valid
   unary message: the receiver `ci` carries the binding, like an object with a slot,
   and rbq supplies `inputs.kind` when it dispatches. The CLI spelling can be
   `rbq ci build` (config supplies `akka`) or `rbq ci build --kind akka` (call site
   supplies it). If neither supplies it, the honest answer is a refusal, not an
   empty string.

So there are two legitimate designs, and they correspond exactly to the Makefile
distinction:

| Where `kind` is bound | Makefile | Adele | CLI |
|---|---|---|---|
| In the workflow | `kind ?= akka` / `kind = akka` | config on `ci` | `rbq ci build` |
| At the call site | `make build kind=akka` | `ci build: #akka` | `rbq ci build --kind akka` |
| Nowhere | unbound variable | incomplete message | refuse with a named reason |

A correction to the earlier note: `build` is unary only in the first row. When `kind`
is genuinely unbound and unsupplied, `ci build` is not a complete message and rbq
should say so rather than dispatch an empty input.

## Open questions for implementation

1. Which workflow file does `build` dispatch when a repo has several? Default to
   `ci.yml`, with `--workflow` to override, and refuse when `ci.yml` does not exist.
2. Does `build` wait for the run to finish, or only dispatch? The Adele example later
   calls `build await`, so `build` alone should dispatch and answer a future/receipt;
   `await` is separate.
3. Where does the token come from? `credential:` names a scope in rbq's store; never
   a value in YAML, shell history, or the receipt.
4. Forge detection: presence of a configured Forge URL and a reachable runner label,
   not merely a file on disk. A stale Forge config should fall back to GitHub with a
   visible note in the transcript.
5. Should the receipt include the `workflow_dispatch` input `kind` (e.g. `#akka`) so
   a later `rbq ci status` can check that the right build ran?
