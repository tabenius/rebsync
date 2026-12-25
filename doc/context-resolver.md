# Context resolver: component-owned discovery

`rbq context` joins observations from existing components. It never dispatches,
persists choices, edits configuration or grants authority.

## Owners, not another settings file

| Fact | Authority and transport |
|---|---|
| rbq settings and fleet root | existing rbq `load_config`; existing `--config` |
| repository names, identities and checkouts | shared `repo_registry` / `NativeHost`, exactly as `rbq repo` |
| Frog model access | existing `--source frog:api`, `frog:URL`, `frog:unix:PATH` adapter |
| Frog CLI access | existing default `--source frog`, `--frog-binary`, workspace options |
| CI endpoints | `forge --json ci context`, projecting Forge's existing endpoint registry |
| CI placement | same command with `--online`, delegating to Forge's existing placement reader |
| current commit and branch | local Git, observed afresh |
| workflow candidates | existing local Actions filenames, not a workflow-input parser |

No `.rbq/context.json`, user `context.json`, `--context-file`, `--fleet-config`,
or endpoint override is consumed. The original prototype Settings type was removed.
Existing context JSON files are left untouched but ignored. An inherited
`RBQ_CONTEXT_FILE` causes an explicit unresolved migration notice rather than being
silently treated as session context. No new persistent configuration keys were added.

```sh
rbq context --workflow ci.yml --dry-run -vv
rbq context --source frog:api --workflow ci.yml --non-interactive --json
rbq context --repo /workspaces/ws2 --workflow ci.yml --require-kind --kind akka
RBQ_REPO=/workspaces/ws2 rbq context --interactive
rbq context --online --workflow ci.yml --json
```

These are source-build commands until the new binary is installed.

## Resolution and scope

Repository selection: `--repo` > inherited `RBQ_REPO` > enclosing checkout of the
current directory. If no selection exists, interactive mode offers registry
checkouts; a sole checkout is a displayed suggestion, not an unattended selection.
A selected but unavailable checkout never falls back to another repository.

Identity and path must agree with exactly one checkout from the requested discovery
sources. Unavailable registry sources, absent identities and ambiguity fail closed.
Directory-only discovery is available explicitly via the existing `--source dir:PATH`;
it reports the existing local identity rules, not a claim of model registration.
Frog API local projection is scoped to the selected checkout if no scan root was
supplied. Frog CLI discovery retains the existing repo-list/whereis protocol.

Existing repo-discovery arguments are shared, not copied: source, depth, exclusions,
Frog executable/workspace/root and timeout options. Default source remains `frog`
for compatibility with `rbq repo`. Use `frog:api` for direct model-server access.
Frog always uses its existing configured model authority; the resolver never touches
the archived legacy database.

CI selection: explicit `--ci local|github|both` > observed Forge placement with
`--online`. Without `--online`, Forge reports its configured endpoint preference:
local first, GitHub if local is absent. This is **not** endpoint health or repository
placement. In online mode, unavailable placement never becomes a fallback destination.
All selected endpoint URLs come from Forge, including loopback HTTP/API paths.

Forge is found through `--forge-binary` / `RBQ_FORGE_BINARY`, otherwise PATH.
When not installed, the existing rbq `fleet.root` locates
`artifacts/Forge/ci/forge_ci.py`; rbq calls its same `context` parser through Python.
An installed but incompatible/broken Forge does not silently select a second tool.
No endpoint file is parsed by rbq and no credential is copied into its output.

There is no unattended workflow-name default. Interactive mode lists local YAML
files and offers the sole file as an Enter default. For local Forge,
`.forgejo/workflows` wins when present, otherwise `.github/workflows`; GitHub uses
`.github/workflows`. `both` requires a filename present for both providers.
The workflow must be supplied non-interactively. Target kind is required only with
`--require-kind`; workflow-dispatch input requirements are not yet inferred.

## Interaction, dry-run and explanation

Normal and dry-run modes are read-only; dry-run is an explicit output marker.
Normal terminal mode asks for missing choices; `--json` defaults to non-interactive.
`--interactive` explicitly enables terminal questions; `--non-interactive` never asks.
Prompts and traces use stderr. EOF, cancellation and invalid values do not imply
consent. Choices are not saved and no shell context is created.

`-v` explains component observations and selected values; `-vv` includes shadowed
candidates. JSON schema `rbq.context.v2` includes `fields`, `candidates`, `observations`,
`observed_at`, `unresolved`, `dry_run`, `locally_resolved`, and `limitations`.
`ready` was removed: context resolution is not dispatch readiness.

Exit 0 means the required local bindings resolved. Exit 2 means missing, ambiguous
or unavailable context. Invalid invocation/configuration and unexpected I/O errors
use the normal nonzero CLI error path.

## Explicit remaining limits

- The resolver does not prove grants, service health, remote commit availability,
  workflow_dispatch support, input defaults or accepted target kinds.
- Offline mode means **no Forge placement query**, not zero communication:
  Frog may contact its configured model server.
- `--online` placement currently inherits Forge's GitHub dependency and timeout
  behaviour; it is not an offline dispatcher or a health probe.
- A GitHub origin is parsed only to address the existing Forge placement API;
  it does not replace repository identity or authorise an upload.
- No durable cross-component cache or replay exists. Observations are timestamped,
  but there is no shared snapshot transaction across Git, Frog and Forge.
