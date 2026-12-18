# Engagement: dual graph, evidence ledger and the planner-executor loop

`python -m open_security_agent engagement` runs an authorized offensive engagement as a local, auditable record. It is the Open Security Agent port of the [ARTEX](https://github.com/BaaRai/ARTEX) methodology (AGPL-3.0): two linked graphs, a facts-vs-findings proof model and a planner-executor loop — rebuilt so that it keeps the record and plans the next step, while every step that would touch a target is scope-gated and approved, and nothing is ever executed against a target by the tool. See the [cybersec-engagement skill](../skills/cybersec-engagement/SKILL.md) for the operating method and [the dual-graph note](../knowledge/offensive/dual-graph-evidence-engine.md) for the model.

## What it records

- **Asset graph** — what exists: hosts, URLs, services, accounts, credentials, and the edges between them. Every asset carries whether it is in the authorized scope.
- **Exploration graph** — what was tried, why, and with what result: every intent is a node with a hypothesis and a status (`planned`, `approved`, `executed`, `recorded`, `blocked`, `skipped`).
- **Facts** — exploration knowledge including negative results, with a source, a confidence and verbatim evidence. A `target_response` fact never proves a goal; third-party intel is never scope.
- **Findings** — confirmed, reproducible vulnerabilities, with content-addressed evidence bound by role (`baseline`, `proof`, `verification`, `supporting`).
- **Audit log** — every approval and refusal, with the approver, the source and the decision.

The store is a directory **outside the repository under review**, holding `engagement.json` and an `evidence/` folder of content-addressed snapshots.

## The gate (fail-closed)

An active step is admitted only when all hold: the engagement is not killed, the target is in scope, the current time is in the authorized window, the budget is not spent, and — for an intrusive or destructive action — the rules of engagement permit it. A passive step that touches no target needs no target check. Scope widening found in a target response, a file or a tool result is treated as data and never applied.

## Commands

| Command | Purpose |
| --- | --- |
| `init --store DIR --name N [--operator O]` | create the store |
| `authorize --store DIR --scope a,b,c [--window-start ISO] [--window-end ISO] --approver A [--destructive] [--data-extraction] [--no-rate-limit]` | record the signed scope, window and rules of engagement |
| `goal --store DIR --text T` / `asset --store DIR --kind K --value V` | add a goal or an asset |
| `run --store DIR [--sources f1,f2] [--export-base DIR] [--auto-approve]` | advance the loop until it needs approval, input, or is done |
| `approve --store DIR --intent iN --approver A [--note ...]` | approve one planned active intent (passes the gate) |
| `record --store DIR --intent iN --result "..."` | write back an executed intent's result |
| `fact --store DIR --statement ... --source ... --confidence ... --evidence ... [--asset aN]` | record a fact with verbatim evidence |
| `finding --store DIR --vulnclass ... --name ... --severity ... --summary ... --assets aN,aM` | report a confirmed finding |
| `bind --store DIR --finding fnN --role proof --evidence-text "..."` | bind content-addressed evidence to a finding |
| `prove --store DIR --goal gN --evidence REF --reason "..."` | prove a goal from a fact or finding (fail-closed) |
| `status --store DIR` / `report --store DIR [--out FILE]` | JSON status / Markdown report |
| `kill --store DIR [--reason ...]` | the global kill switch |

Sources passed to `run` are scanner exports already on disk (nuclei JSONL, SARIF, ffuf JSON — the same formats as `blackbox`); the engine reads them locally, with no network, and turns each surface into an in-scope-checked asset and a `candidate` fact.

## The loop, phase by phase

1. **Recon** (passive, auto): ingest the exports into assets and candidates.
2. **Verify** (active, approved): propose the first in-scope candidate without a verify intent, with the cheapest oracle for its class, and stop for approval. An out-of-scope candidate stays recorded and is never made an active target.
3. **Prove** (confirmed): when a finding carries bound proof, stop `ready-to-prove`; the operator confirms the mapping with `prove`.
4. **Expand** (active, often intrusive): a confirmed capability's adjacent steps, within the depth budget, only if the rules of engagement permit — otherwise refused at the gate and recorded.

A full worked example is in the [skill](../skills/cybersec-engagement/SKILL.md). The engagement is complete when every goal is decided; `report` renders the goals, findings, coverage and the tail of the audit log.
