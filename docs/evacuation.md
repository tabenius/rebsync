# Evacuation policy and interruptible preservation

Status: portable, deterministic read-only planner. No disaster detection,
automatic activation, data collection, network writes, key export, or
retention changes. The operator provides a private classified inventory and
an explicitly authorized destination. Plans and receipts are private metadata.

## Threat and objective

The interruption horizon is unknown. Maximize the recoverable intellectual
value of completed prefixes, not just throughput, bytes copied, newest
mtime, or a successful backup exit. Treat absence of evidence as unknown.
Don't destroy local copies or loosen protection to improve evacuation speed.

## Classify by multiple axes, not a single file extension

| Axis | Meaning |
|---|---|
| Class | contract, decision, original, evidence, source, build recipe, derived, cache |
| Recoverability | irreplaceable, difficult, reproducible, disposable |
| Fidelity | exact original, lossless encoded representation, lossy derivative, semantic summary |
| Exact required | no lossy or semantic replacement can satisfy this unit |
| Utility | standalone, progressive (requires preceding semantic units), dependency-only |
| Owner importance | ordinal 1–100, declared not inferred from size or extension |
| Urgency | ordinal 0–3; time-sensitive usefulness |
| Rebuild minutes | bounded planning estimate, not proof or monetary value |
| Confidentiality | private or public, plus explicit destination authorization |

Contracts, ontologies, semantic vocabularies, schemas, decision records,
design rationale and original source may carry more unique knowledge than a
large rebuildable binary. But the only copy of a binary can be irreplaceable:
class and recoverability are separate. A build recipe, pinned dependencies,
toolchain identities, fixtures and instructions may be indispensable
prerequisites. Preserve original bytes for exact evidence, signatures,
contracts and source. An owner-approved summary can be useful on its own
but cannot be silently promoted to equivalence or satisfy an exact
dependency. Model original, summary and derivative as distinct units with
explicit provenance; this v1 planner does not generate transformations
or validate losslessness/meaning. A transfer digest identifies actual
representation bytes; lossless original reconstruction must be validated
by the executor before a delivery counts as verified.

## Semantic units versus transport fragments

A standalone unit is independently useful. A progressive unit extends a
previous useful semantic prefix; declare required predecessor IDs (e.g.
ontology core, extensions, examples). A dependency-only unit is useful in
a requested closure, not counted as a goal itself. Non-useful fragments of
a binary or encrypted archive do not count as a successful partial recovery.
Use separate explicit units for independently interpretable pages, graph
subsets or progressive media; do not infer semantic usability from chunks.
Transport fragmentation is only a way to deliver an exact representation;
it does not alter its identity or prove semantic completeness.

## Transport and protection

A request models one destination and one conservative opportunity window:
available payload bytes and milliseconds, estimated sustained bytes/s,
max fragment payload, per-fragment overhead, verified restart-resumption
capability, and protection (public only, trusted recipient, sealed verified).
Estimates omit protocol bytes unless the caller reserves them in the budget,
and do not model contention, power, parallel paths or stochastic failure.
A nonresumable transport cannot schedule units above the declared fragment
limit. A resumable transport may divide them into fragments but the unit
is not marked delivered until the exact representation and its required
fidelity verify. Private bytes require explicit recipient authorization and
a compatible protection profile; these are trusted input assertions, NOT
proof of ACLs or encryption. Never use public mode as fallback for private
data. Keys/recovery shares require separate operator-controlled policy;
never place raw credentials in this inventory.

## Deterministic v1 scheduling

Validate identities, bounds, exact requirements and the dependency DAG;
reject cycles, unknown or duplicate dependencies. Verify supplied prior
delivery identity against unit and authorization scope; external receipt
authentication, freshness and destination binding belong to the caller.
For each non-dependency-only goal evaluate its remaining transitive closure,
even if the goal bytes already arrived. Disallow unauthorized or incompatible
nodes; require the entire remaining closure to fit the chosen opportunity.
Choose highest tier = max(class tier, recoverability tier), then urgency,
then marginal owner value per estimated millisecond, tie-break by opaque
ID. Class tiers: contract/decision 4, original/evidence 3, source/build recipe
2, derived 1, cache 0. Recoverability: irreplaceable 4, difficult 3,
reproducible 1, disposable 0. Value = importance * 100 plus mode-specific
rebuild estimate (lifeboat zero; balanced min(minutes,1440)/60; continuity
min(minutes,525600)). These are policy defaults, not scientific weights.
Schedule remaining closure in deterministic topological order. Recalculate
marginal closure after each choice to account for shared dependencies.
This is a greedy heuristic, not a proof of optimality or a stochastic
survival model. It prioritizes completing feasible goals rather than
spending the entire available window on useless incomplete closures.
If the interruption is earlier than the selected horizon, even a selected
closure may not finish. Use independently useful smaller units to improve
prefix survival. Multiple horizons can be compared by rerunning the plan;
actual verified receipts, not predicted steps, drive subsequent replanning.

## Contracts and CLI

- [request schema](../contracts/evacuation-request.v1.schema.json)
- [plan schema](../contracts/evacuation-plan.v1.schema.json)
- [synthetic example](../contracts/evacuation-request.v1.example.json)

```sh
rbq --json evacuate contracts/evacuation-request.v1.example.json
```

This command reads only the supplied JSON, performs no config or store
initialization, and emits an ordered private plan. --apply is rejected.
All steps are estimates. No transmission, deletion, or receipt signing.

## Next implementation gates

- Owner-provided artifact graphs and explicit alternatives with independent
  verification and semantic acceptance rules (including loss budgets).
- Verified per-fragment receipt, transfer checkpoint and lease contracts;
  bind destination, representation, range, session and authenticated witness.
- Adaptive multi-destination scheduling: power, storage, reliability, varying
  bandwidth, latency, offline USB, local peer, R2; avoid correlated failures.
- Durable evacuation manifest and minimal recovery bootstrap (contract
  versions, interpretation rules, roots, expected identities, signatures,
  separate recoverable key access). Prioritize the manifest itself.
- Interrupted recovery experiments and multi-objective optimization:
  expected prefix utility, robust scenario/minimax regret, fairness across
  independent knowledge domains. Use measured transport performance, never
  fabricate failure probabilities. User overrides remain authoritative.
- Explicit authorization/activation, executor preflight, real verified
  progress, resumable transfer, independent restoration and witnessed
  checkpoints. No automatic GC or policy downgrade during emergency.

## Interrupted delivery and prefix utility

Verified delivery records explicitly bind destination, unit, original identity
and transfer identity. Exact and lossless deliveries require the caller's
original-byte verification assertion; lossy/semantic deliveries assert
representation verification only. The caller must independently authenticate
evidence and authorization. Partial records bind the same destination,
unit and exact transfer identity, a session, verified contiguous prefix
length/digest and receipt digest. A compatible resumable transport may
credit only that prefix; other transports restart the unit. This is a
planning input contract, not implementation of remote fragment verification,
durable staging or restart-resume. Partial bytes never count as a usable
goal. Non-contiguous partials are not yet modeled.

Each step reports the newly usable goals conditional on verified completion.
Already usable goals and forecast newly usable goals are separate; an
unfulfilled goal may already have its own bytes at the destination but lack
required dependencies. Compare completed prefixes of one schedule for
different interruption horizons, or rerun with a changed budget and actual
receipts. No survival probability is fabricated.
