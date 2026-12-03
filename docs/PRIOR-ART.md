# Prior art with code (draft)

A companion to [ADELE.md](https://github.com/tabenius/rebsync/blob/main/docs/ADELE.md) and
[ARTIFACT-DSL.md](https://github.com/tabenius/rebsync/blob/main/docs/ARTIFACT-DSL.md): what
the neighbouring systems actually look like, what each one teaches, and what it
would cost to copy it. Every section ends with the Adele equivalent, so the
comparison is concrete rather than atmospheric.

Read this as a map of borrowed parts, not a claim of novelty. The last section
is about that.

## Durable execution

### Temporal (TypeScript)

```ts
import { proxyActivities } from '@temporalio/workflow';
import type * as activities from './activities';

const { renderDocument } = proxyActivities<typeof activities>({
  startToCloseTimeout: '5 minutes',
  retry: { maximumAttempts: 3 },
});

export async function release(docs: string[]): Promise<string[]> {
  return Promise.all(docs.map((doc) => renderDocument(doc)));
}
```

The engine records every activity result, replays the workflow from that history
after a crash, and retries with the same idempotency key. This is the best
existing answer to "the publish half-succeeded". Cost: a server, a database, and
a programming model where determinism is a rule you can break by accident.

### AWS Step Functions (Amazon States Language)

```json
{
  "StartAt": "Render",
  "States": {
    "Render":  { "Type": "Task", "Resource": "arn:aws:lambda:eu-north-1:1:function:render", "Next": "Publish" },
    "Publish": { "Type": "Task", "Resource": "arn:aws:lambda:eu-north-1:1:function:publish",
                 "Retry": [{ "ErrorEquals": ["Refused"], "MaxAttempts": 2 }], "End": true }
  }
}
```

Same idea without code: states, transitions, retries, catch. Cost: the state
machine is JSON, and everything it can say is what the vendor's states allow.

**Adele equivalent**

```smalltalk
renders := docs gather: [ :doc | renderer render: doc as: #sci-tufte ].
build deadline: 25m.
build await.
```

Borrowed: the deadline, the retry budget, the journal. Refused: the server.

## Assets and DAGs

### Dagster

```python
from dagster import asset

@asset
def draft_markdown() -> str:
    return Path("Draft.md").read_text()

@asset(deps=[draft_markdown])
def draft_html() -> None:
    subprocess.run(["rbq", "render", "Draft.md"], check=True)
```

Assets are named, typed and given lineage; the tasks that produce them are
replaceable, and the UI shows what is stale. This is the closest thing to
`Artifactfile` in a mainstream tool.

### Airflow

```python
with DAG("release", schedule=None, start_date=datetime(2026, 12, 1)) as dag:
    render  = PythonOperator(task_id="render",  python_callable=render_draft)
    publish = PythonOperator(task_id="publish", python_callable=publish_piece)
    render >> publish
```

Tasks and edges, with XCom as the handoff — an opaque blob stored in the
metadata database. Useful at cluster scale, useless as evidence.

### Argo Workflows

```yaml
templates:
  - name: render
    inputs:
      parameters: [{ name: doc }]
    container:
      image: localhost/ragbaz-render:0fdff6e
      args: ["--input", "{{inputs.parameters.doc}}", "--meta", "sci-tufte"]
```

Kubernetes-native, artifact passing through object storage, and a container per
step — which is exactly the shape of the renderer we just built, minus the
cluster.

**Adele equivalent**

```smalltalk
renders := docs gather: [ :doc | renderer render: doc as: #sci-tufte ].
```

Borrowed: artifacts as first-class, typed values. Refused: XCom-style blobs;
our handoff is a receipt with digests.

## Operations automation

### StackStorm

```yaml
name: ci_failed
pack: ci
trigger:
  type: core.st2.webhook
  parameters: { url: ci }
criteria:
  trigger.body.state: { pattern: failed }
action:
  ref: chatops.post_message
  parameters: { message: "CI red: {{trigger.body.url}}" }
```

Sensors, triggers, rules, actions, workflows, shipped as packs: the closest
existing system to this design, including ChatOps and a credentialed action
registry. Its rule language is YAML around a template expression, which is also
its weakness.

### Rundeck

```yaml
- name: render-draft
  project: drafts
  options:
    - name: doc
      required: true
  sequence:
    commands:
      - exec: rbq render ${option.doc}
```

Runbooks with per-job ACLs, options and a web UI: the operational ancestor of
"a command with a credential scope".

**Adele equivalent**

```smalltalk
on: (ci event: #failed) do: [ :build |
    dash openTask: 'CI red: ' , build repository because: build url ].
```

Borrowed: packs, credentials as scopes, ChatOps. Refused: YAML with an embedded
expression language.

## Trigger and action

### IFTTT

No code. Two form fields per applet: *if this* (a service event) *then that* (a
service action), with the service's own fields as ingredients. Huginn is the
self-hosted equivalent with agents and connections; Home Assistant's automations
are the same shape with YAML:

```yaml
automation:
  - alias: "CI failed"
    trigger: { platform: webhook, webhook_id: ci }
    condition: [{ condition: template, value_template: "{{ trigger.json.state == 'failed' }}" }]
    action:  [{ service: notify.ops, data: { message: "CI red" } }]
```

Legible, and it stops at one condition. The moment two objects must agree, this
becomes a template language.

**Adele equivalent**

```smalltalk
on: (ci event: #failed) do: [ :build | post to: #ops message: build url ].
```

Borrowed: the applet as a unit a non-programmer can read. Refused: the applet as
the *only* unit.

## Visual dataflow

### Node-RED

```json
[
  { "id": "in",  "type": "http in", "url": "/render", "method": "post", "wires": [["fn"]] },
  { "id": "fn",  "type": "function", "func": "msg.payload = { doc: msg.payload.doc };\nreturn msg;", "wires": [["out"]] },
  { "id": "out", "type": "http response", "wires": [] }
]
```

`msg` is an object passed along wires — Smalltalk's answer under another name —
and Home Assistant users wire it to their house. Cost: the canvas is the source
of truth, so review means reading generated JSON.

### n8n

```json
{ "nodes": [
    { "name": "Render",  "type": "n8n-nodes-base.executeCommand", "parameters": { "command": "rbq render Draft.md" } },
    { "name": "Publish", "type": "n8n-nodes-base.httpRequest",    "parameters": { "url": "https://pieces.ragbaz.cc/api/pieces", "method": "POST" } }
  ],
  "connections": { "Render": { "main": [[{ "node": "Publish", "type": "main", "index": 0 }]] } } }
```

The same trade at a different price: hundreds of connectors, and a workflow that
is JSON.

**Adele equivalent**

```smalltalk
rbq tell --graph release.adele   "emits the plan as a graph; the text is the source"
```

Borrowed: visible shape, message objects. Refused: the graph as the authority.

## Convergence and plan/apply

### Terraform

```hcl
resource "terraform_data" "render" {
  triggers_replace = [filesha256("Draft.md")]
  provisioner "local-exec" {
    command = "rbq render Draft.md"
  }
}
```

Declare the end state, diff it, apply the diff, keep a state file. The plan is a
reviewable artifact and the state file is evidence. This is the strongest
validation of rbq's own "bare invocation is a dry run".

### Ansible

```yaml
- hosts: localhost
  tasks:
    - name: Render the draft
      ansible.builtin.command:
        cmd: rbq render Draft.md
        creates: Draft.html
```

Idempotence expressed as "creates this file", which is exactly the wrong level
of abstraction for a render that must be redone when the source changes.

### Kubernetes controller

```go
if !equality.Semantic.DeepEqual(current.Spec, desired.Spec) {
    if err := r.Update(ctx, desired); err != nil {
        return ctrl.Result{}, err
    }
}
```

Reconcile forever, converge to the declared state. Beautiful for long-lived
resources, wrong for "tell Pieces about this piece now".

**Adele equivalent**

```smalltalk
rbq tell release.adele            "plan"
rbq tell release.adele --apply    "converge, with receipts"
```

Borrowed: plan is an artifact; apply is the only mutation. Refused: a daemon
that reconciles on its own schedule.

## Hosts and embedding languages

### Tcl

```tcl
set html [exec rbq render Draft.md]
puts "rendered: $html"
```

Everything is a string, every command is extensible, and the language exists to
be embedded in something else. Expect then turns it into conversation:

```tcl
spawn rbq render Draft.md
expect eof
```

### ARexx (Amiga)

```rexx
/* A statement to a named port, and its reply. */
ADDRESS 'PIECES.1'
'PUBLISH Draft.html SHARE SHORT EXPIRES 3H'
say RESULT
```

Named ports, late binding, a reply code: inter-process messaging designed for
people who wanted to script other programs, in 1987. This is the closest
historical match to `tell`.

### AppleScript

```applescript
tell application "Finder" to open (POSIX file "/srv/users/xyzzy/draft/Draft.html" as alias)
```

`tell` plus a published dictionary: the application declares its objects and
verbs, and the script is written in that vocabulary. It fails with a named error
when the object does not exist. Its tragedy is dialect fragmentation: every
application's dictionary drifts, and `tell` becomes ambiguous.

### Lua (inside Neovim)

```lua
local out = vim.fn.system({ "rbq", "render", "Draft.md" })
if vim.v.shell_error ~= 0 then error(out) end
```

A small core, an embedding API, and a host that provides the objects. The
lesson is discipline about size.

### PowerShell

```powershell
Get-ChildItem *.md | ForEach-Object { & rbq render $_.FullName } | Select-Object -Unique
```

The pipeline carries objects, not text. Compared with a POSIX shell, this is the
difference between parsing `ls` and holding a file.

### Emacs Lisp

```elisp
(shell-command-to-string "rbq render Draft.md")
```

A live, mutable environment where every editor action is a function call: proof
that uniformity is powerful, and that an image is a deployment problem.

**Adele equivalent**

```smalltalk
draft := file: 'Draft.md'.
draft render: #sci-tufte.
```

Borrowed: `tell`, dictionaries as mediators, objects in the pipeline, a small
core. Refused: dialect drift, string-only values, `perform:`.

## Message passing

### Erlang

```erlang
{ok, Pid} = pieces:start_link(),
Pid ! {publish, <<"Draft.html">>},
receive
    {published, Url} -> Url
after 5000 -> timeout
end.
```

Send, do not call; match on the reply; supervise the process, not the call.

### Akka (Scala)

```scala
val renderer = context.actorOf(Renderer.props(), "renderer")
renderer ! Render(path = "Draft.md", meta = "sci-tufte")
```

The JVM's version of the same, with supervision trees and at-least-once
delivery. Our CI already speaks this dialect.

### Smalltalk

```smalltalk
| html |
html := Draft renderAs: #sciTufte.
Transcript show: html url; cr.
```

Illustrative rather than literal API: keywords, cascades, blocks,
`on:do:`, `ensure:` — the grammar this design borrows wholesale.

### MCP (JSON-RPC)

```json
{ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": { "name": "search", "arguments": { "query": "short links" } } }
```

A modern mediator protocol: a tool list with schemas, calls with arguments,
results with content. The mediator declaration in Adele is a thin, reviewable
projection of exactly this.

**Adele equivalent**

```smalltalk
pieces publish: html share: #short expires: 3h.
```

Borrowed: message send, reply matching, at-least-once. Refused: mailboxes and
supervision trees inside a CLI.

## Capability links and idempotency

Two features usually described as modern, both older than the web:

```bash
# A URL that is a capability with an expiry.
aws s3 presign s3://bucket/draft.html --expires-in 10800
```

```bash
# Retry the same request without duplicating the effect.
curl -X POST https://pieces.ragbaz.cc/api/pieces \
     -H "Idempotency-Key: draft-0.2.0-draft.md-1767f6ef"
```

Pre-signed URLs, magic links, one-time secrets, JWT `exp`: the short-link idea in
the Draft is a *combination* of these — expiry shorter than the long link,
refusal instead of fallback, and anonymity preserved on the expiry page — not a
new mechanism.

## The incumbents everyone forgets

```make
Draft.html: Draft.md
	rbq render $<
```

```just
render doc="Draft.md":
    rbq render {{doc}}
```

```ini
# systemd timer
[Timer]
OnCalendar=Mon..Fri 09:00
```

```cron
0 9 * * 1-5  rbq tell morning.adele
```

Make has been a dependency graph with timestamps since 1976; cron has been a
trigger/action system since 1975; systemd timers add the calendar and the
journal. Any design that claims to replace them must say what it does that they
cannot: name a remote receiver, carry a credential scope, record a receipt.

## Is any of this new

No, and the table is short enough to be embarrassing:

| Adele | Oldest ancestor |
|---|---|
| receiver, selector, answer | Smalltalk, 1972; Simula before it |
| `tell` a named service | ARexx ports, 1987; AppleScript, 1993 |
| late-bound names and a directory | DNS SRV, 1996; Erlang registered names |
| blocks, `on:do:`, `ensure:` | Smalltalk, 1976; Lisp conditions, 1980s |
| plan, then apply | Terraform, 2014; `make -n`, 1976 |
| idempotency keys | Stripe, 2017; database upserts, long before |
| journal and resume | write-ahead logs, 1970s; durable execution, 2018 |
| receipts as lineage | accounting, then event sourcing |
| mediators | device drivers; AppleScript dictionaries; MCP, 2024 |
| artifact as a typed value | Dagster assets, 2018; Nix derivations, 2003 |
| capability link with expiry | pre-signed URLs, 2006; magic links |
| offline, pinned renderer container | Nix, 2003; `docker run`, 2013 |

What is arguably ours is the **position**, not the parts:

1. The service directory is the user's own fleet, not a vendor's connector
   catalogue — so a statement can be refused for lack of scope, and the refusal
   is the user's to read.
2. Receipts are recorded as lineage on the sender's side, so "we told them" is
   evidence rather than a log line.
3. Anonymity and expiry are properties of the link itself, not of the account.
4. The renderer is a self-proving, offline artifact, so the words "it rendered
   here" mean the same thing next year.

Everything else is selection: which four ideas from fifty years of practice to
keep, and which to refuse loudly.

## What this changes in the design

Three edits that follow from writing this down:

- Say **plan** and **apply** everywhere; a "dry run" is a plan artifact, and it
  should be recordable (`--plan-out`).
- Say **receipt** rather than "result"; a result without a digest is a rumour.
- Say **pack** rather than "mediator kind"; a pack has a version, a dictionary
  and a credential scope, and `describe:` answers from all three.
