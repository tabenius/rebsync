# Adele — statements to a fleet (draft)

Status: design sketch. No parser, no resolver, no mediator runtime. Companion to
[ARTIFACT-DSL.md](https://github.com/tabenius/rebsync/blob/main/docs/ARTIFACT-DSL.md), which describes *what* an artifact is; Adele
describes *who is told about it*.

Named for Adele Goldberg, who wrote down Smalltalk so the rest of us could use
it. The language borrows four things from Smalltalk and refuses the rest.

## The bet

Smalltalk's real invention was not syntax. It was that **everything is reached the same way**: a receiver, a message, an answer. A window, a file, a number, a
remote service — one form. Adele keeps that uniformity and applies it to a
fleet where the receiver may be on another machine, behind another protocol, or
not running at all.

Four inheritances:

1. **One message form** — unary, binary, keyword; no special syntax per service.
2. **Blocks** — deferred statements, so conditions, retries and compensation are
   values rather than control keywords.
3. **Failures are objects** — raised, caught, inspected, re-raised, recorded.
4. **Reflection** — an object can be asked what it responds to, and a statement
   can be explained before it is sent.

Four refusals:

1. No class hierarchy to program in. Types exist to validate, not to inherit.
2. No image, no mutable global state. A script runs to completion and exits.
3. No `perform:` with a computed selector. Every message is visible in the text.
4. No shell escape. If a thing cannot be expressed as a message, it needs a
   mediator, and mediators are reviewed.

## Nouns

Values are ordinary objects. Literals cover the common cases:

| Literal | Example | Type |
|---|---|---|
| string | `'Draft.md'` | Text |
| symbol | `#sci-tufte` | Symbol (late-bound name) |
| number | `3600`, `0.5` | Number |
| duration | `3h`, `10m`, `1d` | Delta |
| timestamp | `@2026-12-03T09:00Z` | Instant |
| path | `~/draft/Draft.md` | File |
| url | `url: 'https://ragbaz.cc'` | URL |
| array | `{ a. b. c }` | Array |
| dictionary | `{ #share -> #short. #expires -> 3h }` | Map |
| block | `[ :x | x render ]` | Block |

Beyond literals, nouns come from three places: **local objects** (file, folder,
workspace, repository, process), **artifacts** (a rendered document, an OCI
archive, a bundle), and **remote objects** reached through a mediator (a piece,
a task, a session, a model). Nothing else. If you need a fourth kind, it is a
mediator.

```smalltalk
draft := file: 'Draft.md'.              "local: a File object"
html  := draft render: #sci-tufte.      "an Artifact, produced by a mediator"
html path.                              "answered: ~/draft/Draft.html"
html receipt sha256.                    "the render digest, not a guess"
```

Unary messages bind tightest, then binary, then keyword — as in Smalltalk, and
as in arithmetic everywhere else. Keyword messages chain naturally:

```smalltalk
pieces publish: html share: #short expires: 3h.
```

Cascades send several messages to one receiver without repeating it:

```smalltalk
pieces publish: html
    share: #short;
    expires: 3h;
    audience: #none.
```

## Answers, and the difference between dry and real

Every statement answers an object. `it` is the answer of the previous statement,
so a long script does not need invented names:

```smalltalk
draft := file: 'Draft.md'.
draft render: #sci-tufte.
it publish: #pieces.          "the artifact just rendered"
it shorten: 3h.
it url.                       "https://t.ragbaz.cc/a1b2c3"
```

Sends that leave the machine are **statements to the fleet**, and they are
dry by default. `rbq tell release.adele` prints a transcript with each resolved
receiver and endpoint and sends nothing; `--apply` sends. The transcript is
itself a value: `--json` emits it with the same receipt shape the real run
would produce, so a plan can be diffed against an execution.

## Failures

Failures are objects with reasons, not exit codes with prose:

- `Refused` — the receiver declined and said why (`drift`, `contract-mismatch`, `expired`)
- `Denied` — no credential, or not in scope
- `Unreachable` — the fleet has no live endpoint
- `Partial` — some receivers answered, some did not

```smalltalk
[ draft render: #sci-tufte ]
    on: Refused do: [ :why | Transcript show: why reason. why raise ].
```

`ensure:` always runs, including on refusal, which is where compensation lives:

```smalltalk
published := OrderedCollection new.
[ docs each: [ :doc | published add: (pieces publish: doc) ] ]
    on: Refused do: [ :why |
        published reverseDo: [ :p | p revoke ].
        why raise ]
    ensure: [ Transcript show: 'publish attempt closed' ].
```

## More than one actor at a time

Smalltalk had processes and semaphores; Adele has three combinators and a
deadline, and nothing else:

- `fork` — start one statement, answer a future.
- `gather:` — map a block over a collection concurrently, answer in order.
- `race:` — first accepted answer wins, the rest are revoked.
- `deadline:` — a duration after which a future refuses with `Expired`.

```smalltalk
renders := docs gather: [ :doc | renderer render: doc as: #sci-tufte ].
build := ci build: git head as: #akka.
build deadline: 25m.
build await.
```

Order is preserved by `gather:`; refusal is not. If one element refuses, the
collection answers a `Partial`, and the caller decides whether that is fatal.

## Mediators

A mediator adapts a foreign protocol to the one message form. It is a reviewed
file in the fleet, not a script the author writes per document:

```smalltalk
"mediators/pieces.adele"
mediator named: #pieces kind: #rest base: 'https://pieces.ragbaz.cc'
    credential: #'pieces:owner'
    map: #publish   to: #POST path: '/api/pieces'
        body: [ :artifact | { #source -> artifact source.
                              #title  -> artifact title.
                              #theme  -> artifact theme } ]
        answer: [ :reply | Piece id: reply id token: reply token ]
    map: #shorten   to: #POST path: '/api/pieces/{id}/share'
        body: [ :piece :delta | { #version -> piece version.
                                  #expiresIn -> delta } ]
        answer: [ :reply | Link url: reply url expires: reply expiresAt ]
    map: #revoke    to: #DELETE path: '/api/pieces/{id}'
        body: [ :piece | { #version -> piece version } ].
```

The same declaration shape covers the other transports, because the differences
belong in the mediator, not in every script:

```smalltalk
"GraphQL: one endpoint, a query and a mutation."
mediator named: #dash kind: #graphql base: 'https://dash.ragbaz.cc/graphql'
    credential: #'dash:operator'
    map: #openTasks to: #query as: '
        query($limit: Int) { tasks(state: OPEN, first: $limit) { id title } }'
        answer: [ :data | data tasks ]
    map: #close to: #mutation as: '
        mutation($id: ID!) { closeTask(id: $id) { id state } }'
        variables: [ :task | { #id -> task id } ].

"MCP: tools are messages; the tool schema is the argument contract."
mediator named: #mneme kind: #mcp endpoint: 'https://mneme.ragbaz.cc/mcp'
    tool: #search arguments: [ :q | { #query -> q. #limit -> 20 } ]
    tool: #fetch  arguments: [ :id | { #id -> id } ].

"OCI: an archive is a callable object."
mediator named: #renderer kind: #oci archive: '~/ragbaz/artifacts/render.oci'
    contract: 'ragbaz.render-container/1'
    map: #render   to: #run with: [ :doc :meta | #('--input' doc path '--meta' meta) ]
        mounts: [ :doc | { doc folder } ]
    map: #inspect  to: #run with: [ : | #('--version') ].
```

`#rest`, `#graphql`, `#mcp` and `#oci` are the kinds Adele ships with. A new
kind is a new mediator kind, which is a change to rbq — reviewed, versioned and
visible — not something a document can introduce.

Because a mediator declares its messages, reflection is cheap and honest:

```smalltalk
pieces respondsTo: #publish.        "true"
pieces describe: #publish.          "selector, arguments, transport, refusal codes"
fleet where: #renderer.             "{ #local -> #oci. #remote -> 'oci://akka-3' }"
```

## The fleet is a directory, not a configuration file

`#pieces` is a name, not a URL. Resolution order is explicit and its answer is
visible in the transcript:

1. a mediator file named in the script's folder;
2. the fleet directory (which host runs `pieces`, per environment);
3. refusal — Adele never guesses an endpoint.

```smalltalk
fleet resolve: #pieces.             "{ #base -> 'https://pieces.ragbaz.cc'. #scope -> #publish }"
fleet where: #renderer.             "every live endpoint, local or remote"
```

This is what makes a script portable: moving a service changes the directory,
not the document.

## A more complicated example

Six actors: a workspace, a Git repository, a renderer, CI, a registry and a
publisher. Three documents, one gate, one reviewer, a compensation path.

```smalltalk
"A release: render three documents, gate on CI, publish, notify one reviewer."

release := #draft-pipeline-0.2.0.
docs := { 'Draft.md'. 'ADELE.md'. 'STATEMENTS.md' } asFiles.
git at: #rebsync.

"1. Refuse early if the tree is not what we think it is."
(git status) isClean ifFalse: [ Refused signal: 'dirty workspace' ].

"2. Render in parallel. Each render is isolated; none can fetch."
renders := docs gather: [ :doc | renderer render: doc as: #sci-tufte ].
renders each: [ :r | r receipt accepted ifFalse: [ Refused signal: r receipt reason ] ].

"3. Gate on the same commit, with a deadline. A red build stops the release."
build := ci build: git head as: #akka.
build deadline: 25m.
build await rejected ifTrue: [ Refused signal: 'ci red: ' , build url ].

"4. Push images only after the gate; a failed push is not a soft failure."
images := renders gather: [ :r | registry push: r as: release ].

"5. Publish. If any publish refuses, revoke the ones that succeeded."
published := OrderedCollection new.
[ renders with: images do: [ :r :img |
      | piece |
      piece := pieces publish: r as: release image: img.
      published add: piece.
      weftmark record: piece receipt as: release ] ]
  on: Refused do: [ :why |
      published reverseDo: [ :p | p revoke ].
      why raise ].

"6. One short link for the reviewer, an expiry the server advertises, and a note."
short := published first shorten: 3h.
post to: #reviewer
     subject: 'Draft pipeline ' , release
     body: 'Ready: ' , short url , ' (expires ' , short expires , ')'.

"7. The script's answer is the receipts, not a paragraph."
{ #release -> release. #receipts -> (published collect: [ :p | p receipt ]) }.
```

What the transcript shows under `rbq tell release.adele` (dry):

```
resolve  #renderer -> oci-archive:~/ragbaz/artifacts/render.oci (contract ok)
resolve  #ci       -> https://ci.ragbaz.cc (akka, scope build:write)
plan     render   Draft.md      --meta sci-tufte   -> 1767f6ef…
plan     render   ADELE.md      --meta sci-tufte   -> —
plan     render   STATEMENTS.md --meta sci-tufte   -> —
refuse   build    #rebsync@<sha> is dirty; nothing was sent
```

`--apply` sends; the refund path only runs where a send actually happened.

## Receipts

Every statement that leaves the machine answers a receipt: what was sent, where,
with which credential scope, what came back, and a digest over the pair. That
is the object WeftMark records and the object Nostoi can verify later. A
receipt is never prose and never a URL without a status.

```smalltalk
r := pieces publish: html.
r accepted.      "true"
r code.          "201"
r url.           "'https://pieces.ragbaz.cc/0x…/draft'"
r digest.        "sha256 over request + response, no timestamps"
r consent.       "{ #identity -> #none. #tracking -> #none }"
```

## Prior art, and what it changes

Adele is not the first attempt at "a small text that makes several systems do a
thing together". The families below were checked against it; each contributes
one idea and one warning.

### Trigger and action

IFTTT, Zapier, Make, Power Automate, Apple Shortcuts, Huginn, Home Assistant
automations.

The unit is an applet: **one trigger, one action, no state**. It is legible to
people who will never write a script, and it stops there — multi-step means
paid tiers, filters, and a visual editor that hides ordering. Huginn and Home
Assistant show the ceiling: the moment you need a condition on another object,
the applet either grows into a graph or grows a YAML dialect with code in it.

Adele takes the legibility, not the model: an **applet** is a fleet object that
is exactly *one trigger and one statement*, and its statement is Adele. Same
semantics, smaller surface, no second language.

```smalltalk
on: (pieces event: #expired) do: [ :link |
    post to: link sender message: 'Your link expired; request a new one.' ].
```

### Ops automation

StackStorm calls itself IFTTT for ops: **sensors, triggers, rules, actions, workflows**,
shipped as *packs*, with ChatOps and a rule language that is YAML around a small
expression syntax. Rundeck offers runbooks with per-job ACLs and options; Sensu
offers event pipelines. StackStorm is the closest existing thing to what Adele is
for, and its packs are the closest existing thing to mediators.

The warning: rule files that mix YAML structure with an embedded expression
language become two languages with one debugger.

### Visual dataflow

Node-RED, n8n, Make's scenario canvas, Max and Pd, Scratch, LabVIEW, Quartz
Composer.

Messages in, messages out, wiring on screen. Node-RED's `msg` object is
Smalltalk's answer under another name, and Home Assistant's Node-RED add-on
shows how far it scales. But the graph is the source of truth, so every change
is a canvas diff, and generated JSON is the real program.

Adele keeps the graph as an **output**: `rbq tell --graph` emits the plan as a
Mermaid or JSON graph for Dash, so a person can see the shape. The text remains
the thing that is reviewed.

### DAG and asset orchestrators

Airflow, Dagster, Prefect, Argo Workflows, Tekton, Step Functions.

Dagster's lesson is the important one: orchestrate **assets**, not tasks. Name
the artifact, type it, keep its lineage; the tasks that produce it are
replaceable. Airflow's XCom is the counter-lesson — an opaque blob passed
between tasks, which is exactly what a receipt must never be.

That is the split this project already made: `Artifactfile` defines the asset,
`WeftMark` records the lineage, and Adele sends statements about it.

### Durable execution

Temporal and Cadence, the emerging Restate and DBOS, and the older BPMN
tradition with explicit compensation events in Camunda and Zeebe.

The lesson: a long-running intention needs a **journal**, an **idempotency key**
and a **compensation**, or it will be re-run by hand and half-applied. The cost:
a cluster and a replay model. rbq will not become a workflow server.

Adele therefore borrows the semantics at CLI scale: every outbound statement
carries an idempotency key derived from release, selector and artifact digest;
receipts are the journal; `rbq tell --resume <journal>` re-sends only statements
without an accepted receipt. No daemon, no replay of local code.

### Embeddable host languages

Tcl, Rexx and especially ARexx on the Amiga, AppleScript, Lua, PowerShell and
Emacs Lisp.

ARexx is the sharpest precedent for the whole design: applications opened named
**ports**, and a script addressed a port by name, sent a command string, and got
a reply — inter-process messaging with late binding of the receiver, on a
1980s home computer. AppleScript is the same idea with a dictionary: `tell
application "Finder"` works because the application publishes its terminology,
and it fails with a named error when the object does not exist. PowerShell's
lesson is that the pipeline should carry **objects**, not text.

Adele's `tell`, its mediator declarations and `describe:` are those three ideas
in one form. The warning is AppleScript's: when every application writes its own
dialect and its own dictionary version, `tell` becomes ambiguous. Hence packs
are versioned, and a pack version, not the script, decides what a selector means.

### Message passing and actors

Smalltalk, Erlang and OTP, Akka.

Send a message, do not call a function; supervise, do not retry blindly; accept
at-least-once and make the receiver idempotent. Adele's refusal taxonomy is the
supervision vocabulary (`Refused`, `Denied`, `Unreachable`, `Partial`) without a
supervision tree, because the fleet directory already knows what is alive.

### Plan, apply, converge

Terraform, Ansible, Nix.

`plan` is a reviewable artifact and `apply` is the only thing that mutates;
modules are idempotent; inputs are pinned by digest. This is already rbq's
posture and this repository's container practice. Adele's transcript is a plan,
and the sidecar digest is the pin.

### What no family gets right, and therefore what Adele refuses

| Refused | Because |
|---|---|
| YAML with embedded shell | two languages, one debugger (GitHub Actions, Jenkins Groovy) |
| Connector as authority | the vendor decides what may be said (Zapier, Power Automate) |
| Visual-only source of truth | canvas diffs, generated JSON as the real program |
| Opaque handoff blobs | XCom; a receipt must be inspectable and signed |
| Retry without idempotency | duplicate publishes, duplicate mail |
| `perform:` with computed selectors | unreviewable dispatch, invisible in the text |
| A server that must be running | the fleet is a directory, not a scheduler |

### The concrete additions this suggests

1. **`on:` entry** — a script may begin at an event, but the body is statements.
2. **Applets** — one trigger, one statement, stored as a fleet object.
3. **Idempotency keys** — derived, not authored; `--resume` uses them.
4. **`compensate:`** — an explicit inverse list beside `ensure:`, so a saga can
   be read without tracing blocks.
5. **`--graph`** — a generated view for Dash, never the source.
6. **Versioned packs** — a mediator pack has a version and a dictionary, and
   `describe:` answers from both.

```smalltalk
"An applet is this, and nothing more."
on: (ci event: #failed) do: [ :build |
    dash openTask: 'CI red: ' , build repository
         because: build url
         owner: #rebsync ].
```

## Appendix: Reading Smalltalk in ten minutes (for Adele)

This is the key to the examples above. Adele borrows Smalltalk’s message form, not its whole world.

### The one rule
Everything is a **message**: a receiver, a selector, arguments. No keywords, no reserved words, no `if`/`while`/`return` statements built into syntax. Control flow is messages sent to booleans/blocks.

Read aloud: “receiver — selector with arguments”.

### Three message shapes
| Shape | Written | Reads |
|---|---|---|
| unary | `draft path` | “draft, give me your path” |
| binary | `'a' , 'b'` | “a, concatenate b” |
| keyword | `pieces publish: html share: #short` | “pieces, publish html share short …” (one message; selector is `publish:share:`) |

### Precedence (important)
Unary binds tightest, then binary, then keyword. Within the same level: **left to right** (no arithmetic precedence). Example:
```smalltalk
2 + 3 squared      "11  (squared binds to 3)"
2 + 3 * 4          "20  ((2+3)*4), not 14"
ci build: git head as: #akka
"one keyword message build:as: with args (git head) and #akka"
```
If you meant “as: sent to head”, write `(git head as: #akka)`.

### Notation
```smalltalk
x := 5.              ":= assign; = equality; == identity"
'text'               "string; '' to escape a quote"
#sci-tufte           "symbol (interned name)"
{ 1. 2. 3 }          "array built by evaluating each"
[ :x | x * 2 ]       "block; run with value:"
Transcript show: 'hi'; cr.   "cascade with ;"
```
Last expression’s value is the script’s answer (no `return`).

### Control flow is messages
```smalltalk
x > 0 ifTrue: [ ... ] ifFalse: [ ... ]
[i <= n] whileTrue: [ i := i + 1 ]
[ risky ] on: Refused do: [ :why | ... ]
[ work ] ensure: [ cleanup ]
```

### How to read the earlier example
```smalltalk
draft := file: 'Draft.md'.
html  := draft render: #sci-tufte.
html path.
html receipt sha256.
```
- Line 1: assign to `draft` the result of message `file:` with `'Draft.md'` (receiver implicit = script folder in Adele). “The file Draft.md here.”
- Line 2: send `render:` to `draft` with symbol `#sci-tufte`. Store artifact in `html`.
- Line 3: unary `path` on `html`.
- Line 4: unary chain `(html receipt) sha256` — receipt’s digest (last value is the answer).

### Adele departures (so you don’t get surprised)
1. Receiverless keywords like `file: ...` are an Adele convenience (implicit workspace); real Smalltalk needs a receiver.
2. `it` means “previous statement’s answer” (REPL habit), not core Smalltalk.
3. Literals `3h`, `@2026-12-03T09:00Z`, `~/...` are Adele; in Smalltalk you’d use constructors like `Duration hours: 3`.
4. Named failures `Refused`, `Denied`, ... are Adele’s vocabulary layered on Smalltalk’s `on:do:`/`ensure:`.

## Grammar, in full

```ebnf
script     = statement { "." statement } [ "." ] ;
statement  = expression [ cascade ] ;
cascade    = { ";" message } ;
expression = primary { unary | binary arg | keyword arg } ;
primary    = literal | symbol | identifier | block | "(" expression ")" ;
block      = "[" [ "|" identifier { identifier } "|" ] { statement "." } "]" ;
binary     = operator arg ;
keyword    = identifier ":" arg ;
identifier = letter { letter | digit | "-" } ;
symbol     = "#" ( identifier | "'" text "'" ) ;
```

That is the whole language. Anything that needs more is a mediator, not a
keyword.

## Where it lives

```
draft/
  Draft.md
  Artifactfile            # what the artifact is (ARTIFACT-DSL.md)
  release.adele           # who is told, and in what order (this file)
mediators/
  pieces.adele
  renderer.adele
```

```sh
rbq tell release.adele            # transcript, nothing sent
rbq tell release.adele --apply    # send, print receipts
rbq ask fleet where: #renderer    # one question, one answer
rbq ask pieces describe: #publish # what this fleet's pieces accepts
```

## Boundaries

- Adele cannot publish anything the manifest does not describe; the manifest
  cannot publish anything Adele does not send. Two files, two questions.
- No recipient mechanics, no inbox, no expiry notices. Those belong to Pieces.
- No loops with mutable state beyond `each:`, `gather:` and `with:do:` — if a
  script needs a counter, it needs a queue object, and that is a mediator.
- No secrets in scripts: `credential:` names a scope in rbq's store, never a value.

## Open questions

1. Is `it` worth the ambiguity, or should every intermediate value be named?
2. Do mediators belong in the script's folder, in the fleet, or both with a
   precedence rule? The draft says folder first, which makes a script portable
   but a folder authoritative.
3. Should `gather:` refuse fast (first refusal cancels the rest) or collect all
   receipts before answering `Partial`? The draft collects.
4. Are receipts signed by the receiver, or only digested by the sender? Signing
   is the stronger claim and needs a key the fleet already has.
5. Does `#shorten` belong on `Piece`, or on a `Link` service that may one day
   be shared by more than Pieces?
6. What is the audit story for a dry run — should `rbq tell` write the plan
   receipt too, so "we intended this" is also evidence?
