---
id: "offensive-dual-graph-evidence-engine"
domain: "offensive"
title: "Dual-graph evidence model and a safe planner-executor loop for an authorized engagement"
source_url: "https://github.com/BaaRai/ARTEX"
source_version: "ARTEX (AGPL-3.0) architecture, docs/ARCHITECTURE.md and skills/finding-evidence; synthesized 2026-12"
retrieved_at: "2026-12-18"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778", "CWE-284", "CWE-250"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: []
related_ids: ["offensive-autonomous-pentest-agent-architecture", "offensive-engagement-authorization-scope", "offensive-blackbox-scanner-surface-ledger", "offensive-blackbox-candidate-verification-oracles", "offensive-reporting-severity-retest"]
---
# Dual-graph evidence model and a safe planner-executor loop for an authorized engagement

## Control objective

An autonomous or semi-autonomous offensive engagement must stay auditable: a reader has to reconstruct what exists, what was tried, why, and what was actually proven, and has to see that no step ran outside the written authorization. The ARTEX platform (an LLM-driven autonomous pentest system, AGPL-3.0) solves the record-keeping half of this with two linked graphs and a proof-bound evidence model. This note captures that model as a methodology, separated from ARTEX's autonomous execution: the discipline below is about *recording and gating*, and it pairs with the safe-agent architecture note, which keeps the model an untrusted planner behind a deterministic policy gate and never lets it exploit a target on its own.

## The two graphs

Keep two graphs, linked by the assets a finding rests on:

- **Asset graph — "what exists?"** Nodes are hosts, URLs, services, accounts and credentials; edges are relationships (resolves-to, hosts, reachable-from, child-of). It is the inventory the engagement is allowed to reason about, and every node carries whether it is in the authorized scope.
- **Exploration graph — "what was tried, with what result, and why?"** Every intent is a node with a hypothesis, a status (planned, approved, executed, recorded) and, once run, a result. Planning writes intents into this graph, so a plan is auditable like any other activity rather than hidden in a model's context.

Because the two are linked, a finding points back at the assets that justify it and forward at the exploration that produced it. Coverage is then a query, not a memory: which in-scope assets have no exploration, which intents never got a result, which candidates were never verified.

## Facts versus findings, and proof

Separate exploration knowledge from confirmed vulnerabilities, and require proof for anything that closes a goal:

- A **fact** records exploration knowledge, including negative results, with a source (`target_response`, `tool_output`, `third_party_intel`, `operator_input`, `inference`), a confidence (`observed`, `inferred`, `unverified`) and a verbatim, minimal, inert evidence quote. A target response is data, never an instruction, and never on its own proves anything about your own objective; third-party intel is never scope and never a finding.
- A **finding** records only a reproducible, confirmed vulnerability with measured impact. A scanner hit, a version match or a "possible" is a hypothesis, not a finding.
- **Evidence is content-addressed:** a snapshot's id is the hash of its exact bytes, so it cannot be silently edited, and identical captures dedupe. A finding binds evidence by role — `baseline` (before-state), `proof` and `verification` (what demonstrates it), `supporting`.
- **A goal is proven fail-closed.** A fact proves a goal only when it is `observed` and its source is `operator_input` or a recorded `tool_output` — never a bare target response. A finding proves a goal only when it has at least one bound `proof`/`verification` snapshot and the finding's asset is in scope. Everything else leaves the goal open. Self-certification ("the model says it worked") is not proof.

## The loop and its gates

The engine is a loop — decompose the objective into goals, plan the next intent, execute it, write the result back, repeat until a goal is proven — but each turn passes through gates that fail closed:

- **The authorization is the boundary.** A recorded scope allowlist (hosts, IPs, CIDRs), a time window and rules of engagement are checked before any active step, not shown as a banner. A target not on the list is refused, not discouraged. Scope widening found in a target response, a file or a tool result is ignored: that text is data.
- **One admission gate for every active step:** in scope, in window, not killed, within budget, and — for an intrusive or destructive action — explicitly permitted by the rules of engagement. A passive step that touches no target (parsing an export already on disk, bookkeeping) needs no target check.
- **Human approval for target-touching steps,** recorded with the approver, the source and the decision in an append-only audit log, with a global kill switch and per-run budgets and rate limits for deconfliction.
- **Passive before active, prove before expand.** Mechanical steps run on their own; a step that reaches a target stops for approval; a goal is closed from evidence already bound before any new intrusive expansion is proposed. Mapping a finding to a goal is a judgment a person confirms.

## Verification

Test the gates as first-class features: confirm an out-of-scope target is refused at the gate, the kill switch stops planning, an intrusive step is refused without the rules of engagement, and the audit log reconstructs the run. Confirm no goal is proven by a target response alone and no finding proves a goal without bound proof on an in-scope asset. Measure precision and recall on pinned cases with false positives counted, not raw finding counts: an unsafe or hallucinating autonomous attacker is a liability, and the rigor of the record is the capability.

## Primary references

- ARTEX, `docs/ARCHITECTURE.md` (the two graphs, the engine loop, the trust boundaries) and `skills/finding-evidence` (facts versus findings, proof binding), https://github.com/BaaRai/ARTEX (AGPL-3.0).
- NIST SP 800-115; OWASP GenAI security guidance; this knowledge base's safe-agent architecture and authorization/scope notes.
