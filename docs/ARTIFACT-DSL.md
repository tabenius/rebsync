# Artifact DSL (draft, for discussion)

Status: sketch. No parser, no schema file in the repository yet. This document
proposes a language; it does not claim an implementation.

Companion: [ADELE.md](https://github.com/tabenius/rebsync/blob/main/docs/ADELE.md) — the statement language that says *who is told*
about an artifact, and in what order.

## Purpose

One declarative file that says *what is built from what, with which renderer,
into which outputs, and where it may be published* — so that a document render
is as reproducible, inspectable and refusable as a `git` bundle or an OCI
artifact.

The trigger is concrete: `rbq render --meta sci-tufte Draft.md` today is a
one-off command with flags. The same intent, written down, should survive the
session, the machine and the year, and should describe the publish step with
the same care as the render step.

## Non-goals

- Not a build system. No targets, no dependency graph, no phony rules, no shell.
- Not a templating language. No loops, no conditionals, no expressions.
- Not a publication policy. It *names* a target and a consent posture; the
  target still enforces its own rules, and rbq still holds the credentials.
- Not a recipient mechanism. Who receives a link, and what they may do with it,
  belongs to Pieces, not here.

If a task needs branching, it needs a program, and the honest answer is a
reviewed script with a recorded digest — not a DSL that grows into one.

## Two places to say it

**External**, beside the work:

```
draft/
  Draft.md
  Artifactfile          # optional; artifact.yaml and .ragbaz/artifact.yaml also found
```

**Internal**, in the document's own front matter, which the renderer already
reads:

```yaml
---
schema: ragbaz.document/1
document: {title: Short links for Pieces}
artifact:
  publish:
    target: pieces
    share: {mode: short, expires: 3h}
---
```

Resolution order, highest first: command line, `Artifactfile`, front matter,
built-in defaults. `rbq artifact show` prints the resolved manifest annotated
with the origin of every field, the same way `rbq config` reports field origins.
A document that carries its own intent should not need a second file; a
collection that shares one intent needs the external file.

## Shape

```yaml
schema: ragbaz.artifact/1
name: draft

source:
  path: Draft.md
  sha256: dfbdebea2d958e2cd97953bb5cb37ab17c66bc34f7218e1bf7c4d62fbfc3973f

render:
  meta: sci-tufte
  image: ~/.local/ragbaz/artifacts/render.oci
  contract: ragbaz.render-container/1
  options:
    toc: true
    numbers: true

outputs:
  - path: Draft.html
    mode: "0600"

publish:
  - target: pieces
    credential: pieces:owner
    share:
      mode: long          # long | short
      expires: 3h         # short only
    audience:
      identity: none      # none | pseudonymous
      tracking: none      # none only, for now

provenance:
  record: true            # write <output>.provenance.json
```

### Keys

| Key | Meaning | Refusal |
|---|---|---|
| `schema` | Exact dialect. Unknown values are refused, never guessed. | required |
| `name` | Stable identifier for plans and records; `[a-z0-9-]{1,64}`. | required |
| `source.path` | One file, relative to the manifest. No globs, no directories. | required |
| `source.sha256` | If present, a changed source refuses the build. | optional |
| `render.meta` | Renderer surface; default `sci-tufte`. | required |
| `render.image` | OCI archive or image reference. | required |
| `render.contract` | Contract the image must advertise. | required |
| `render.options` | Closed key set per surface; unknown keys refused. | optional |
| `outputs[]` | Explicit list. No implicit outputs, no ambient writes. | ≥1 |
| `outputs[].mode` | File mode for the written artifact. | optional |
| `publish[]` | Named targets, in order. Empty means "render only". | optional |
| `publish[].credential` | Name in the rbq credential store. Never a value. | required |
| `publish[].share.mode` | `long` or `short`. | required |
| `publish[].share.expires` | Short links only; must be an advertised class. | conditional |
| `audience.identity` | What the artifact reveals about its author. | default `none` |
| `audience.tracking` | `none` today; anything else needs an explicit future dialect. | default `none` |

## Semantics

**Dry run is the default.** Like a bare `rbq` invocation, `rbq artifact` plans
and prints; nothing is rendered, written or published without `--apply`. A plan
is a value: it lists the artifact digest, the exact argv handed to the container,
the mounted paths, the files that would be written and the URLs that would be
requested.

**Refusal is a first-class outcome.** Refusals are data, not crashes, and each
one names its cause: `source-drift`, `image-missing`, `contract-mismatch`,
`option-unknown`, `credential-missing`, `share-unsupported`, `expiry-not-offered`.
`--json` emits them with a stable code.

**Exit codes.** `0` applied (or planned, clean), `64` usage, `65` artifact
refused, `66` input missing, `69` publish refused or unauthenticated, `74` write
failure, `1` backend unavailable.

**Nothing ambient.** No directory walking, no implicit inclusion of images or
sources, no environment interpolation except an allowlist (`RBQ_*`, `HOME`,
`XDG_*`), no network during render, no writes outside `outputs[]` and the
provenance sidecar.

**Atomic outputs.** Write to a temporary file in the destination directory and
rename; a refused or interrupted render leaves the previous output untouched.

**Publish is host-side.** The renderer container runs with `--network=none`.
Publishing happens after a successful render, in rbq, with the credential named
by `publish[].credential`. A URL is printed only after a 2xx response; a 4xx
prints the refusal and exits non-zero with no URL.

**Identity of an artifact.** `sha256` over a canonical object of `schema`,
`source.sha256`, image digest, `render.meta`, `render.options` and output paths.
No timestamps, no hostnames, no absolute paths. Two machines that agree on those
inputs agree on the digest, and the provenance sidecar carries it beside the
actual render digest the renderer reports.

**Short links are validated, not invented.** `share.expires` must be one of the
classes the target advertises (`10m, 30m, 1h, 2h, 6h, 3d` in the current sketch
for `t.ragbaz.cc`). If the target does not offer short links at all, `mode:
short` is refused rather than downgraded to `long`.

## Worked example

`draft/Artifactfile` for the document this came from:

```yaml
schema: ragbaz.artifact/1
name: draft
source: {path: Draft.md}
render: {meta: sci-tufte, image: ~/.local/ragbaz/artifacts/render.oci,
         contract: ragbaz.render-container/1}
outputs: [{path: Draft.html, mode: "0600"}]
publish:
  - target: pieces
    credential: pieces:owner
    share: {mode: short, expires: 3h}
    audience: {identity: none, tracking: none}
```

Commands, and what each touches:

```
rbq artifact plan                 # digest, argv, mounts, URLs; writes nothing
rbq artifact apply                # render; then publish if publish[] is present
rbq artifact apply --render-only  # stop after outputs[], ignore publish[]
rbq artifact show                 # resolved manifest with field origins
rbq artifact verify               # re-check digests and sidecar; no build
```

`rbq render` remains the one-off shortcut: same runner, same contract check,
no manifest on disk. The DSL is what you write when the intent should outlive
the command.

## The same shape for non-documents

The reason to keep `kind` out of the top level is that the shape survives
without it — an image build is `source` (a repository and commit), `render`
(a builder image and argv) and `outputs` (an OCI archive):

```yaml
schema: ragbaz.artifact/1
name: rbq-render
source: {git: tabenius/ragbaz-common, commit: 0fdff6ed603a7bced20ac6f317ed08fbd305b184}
render: {builder: node@sha256:8e12e31d…, argv: [node, /opt/render/build.mjs]}
outputs: [{path: ~/.local/ragbaz/artifacts/render.oci}]
```

That is deliberately the least-specified part of this draft: the point is only
that the vocabulary does not need a second dialect for "artifact" in the OCI
sense. Whether `source.git` and `builder` belong here, or whether `rbq oci
build` keeps them in a container recipe, is an open question, not a decision.

## Validation rules

Must refuse:

- a `source.path` that is not a regular file, or that leaves the manifest's directory;
- `outputs[]` that escape the manifest's directory unless the path is explicitly absolute;
- an `outputs[].path` equal to any `source.path`;
- `share.expires` with `share.mode: long`;
- `credential` containing anything that looks like a token;
- unknown keys, at any level (fail closed, always).

Should warn:

- `source.sha256` absent (unpinned but permitted);
- `render.image` given as a mutable tag rather than a digest or an archive with a sidecar;
- an output path that already exists with a different digest than the record.

## Open questions

1. Does the front-matter form need a `schema` of its own, or does it inherit
   `ragbaz.document/1` and use a reserved `artifact:` key?
2. Should `outputs[]` name a `format` (`html`, `pdf`) or does `render.meta`
   already determine it? Today the surface determines the format, so `format`
   would be redundant — but it is also the honest place to say "this is the PDF".
3. Is `publish[]` ordered and all-or-nothing, or best-effort with per-target
   results? The draft assumes ordered, stop-on-first-refusal.
4. Where does a Pieces owner token live in rbq? It is minted once by
   `POST /api/pieces` and never returned again, so the store needs a named
   credential with a sealed value, not a config flag.
5. Does `verify` need to re-render, or is comparing source and renderer digests
   enough to call an artifact intact? Re-rendering proves more and costs more.
6. Do collections need `includes:`? If yes, it is a dependency graph, and the
   earlier "not a build system" claim needs revisiting.
