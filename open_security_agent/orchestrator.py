"""The engagement engine: a deterministic planner-executor loop over the dual graph.

This is the Open Security Agent reading of ARTEX's engine loop (planner emits intents, workers run
them, results are written back, the loop repeats until the goal is proven), rebuilt as the kind of
agent the toolkit's own `offensive-autonomous-pentest-agent-architecture` note prescribes: a thin,
auditable orchestrator whose planning is deterministic and whose every target-touching step passes a
fail-closed policy gate and a recorded human approval. The model, where one is used at all, is an
untrusted planner behind this gate — it never reaches a target directly, and this engine never runs an
exploit.

What the engine does by itself (passive steps, no target contact): ingest scanner exports that already
sit on disk, turn them into assets and candidate facts, and prove a goal from evidence already bound.
Where it would touch a target (verify a candidate, expand a confirmed capability) it produces the
intent, the gate and the suggested oracle, then stops for the operator to approve and run. Results come
back through `engagement.record_intent_result`, and the loop resumes. Nothing here widens scope,
executes a command against a target, or promotes a candidate without evidence.
"""
from . import blackbox
from .engagement import ScopeError

PHASES = ("recon", "verify", "prove", "expand")

# The cheapest non-LLM oracle for each candidate class, from the blackbox verification note. The engine
# only *suggests* it; the operator runs the test and the control and records the verdict.
ORACLES = {
    "idor": "control-comparison (same request as another principal)",
    "bola": "control-comparison (same request as another principal)",
    "sqli": "differential or error-based with a benign payload and its control",
    "nosql": "differential with a benign operator and its control",
    "ssrf": "out-of-band callback to a controlled collaborator",
    "rce": "out-of-band callback or a benign, reversible command marker",
    "xss": "reflection with a unique inert marker, confirmed in the rendered response",
    "open-redirect": "control-comparison against an off-site Location",
    "auth-bypass": "control-comparison of an authenticated vs unauthenticated request",
    "ssti": "arithmetic marker that only a template engine would evaluate",
    "lfi": "read a known inert in-scope file and compare to the control",
    "default": "differential test with an explicit control, minimal and non-destructive",
}

# A verify step is active-safe (a single benign probe); expanding a confirmed capability may reach for
# an intrusive action, so it is proposed intrusive and only admitted if the rules of engagement allow.
_VERIFY_GATE = "active-safe"
_EXPAND_GATE = "active-intrusive"


def _oracle_for(vulnclass):
    key = str(vulnclass).lower()
    for name, oracle in ORACLES.items():
        if name in key:
            return oracle
    return ORACLES["default"]


class Orchestrator:
    """Drives one engagement forward. Holds no state of its own beyond the engagement it wraps."""

    def __init__(self, engagement):
        self.e = engagement

    # ------------------------------------------------------------------ planning
    def _ingested_sources(self):
        return {f["statement"] for f in self.e.doc["facts"] if f["kind"] == "ingested-source"}

    def _verify_intents_for(self):
        """Candidate fact ids that already have a verify intent (by the `verify:<id>` action convention)."""
        done = set()
        for intent in self.e.doc["intents"]:
            if intent["action"].startswith("verify:"):
                done.add(intent["action"].split(":", 1)[1].split()[0])
        return done

    def _open_goals(self):
        return [g for g in self.e.doc["goals"] if g["state"] == "open"]

    def plan_next(self, *, pending_sources=()):
        """The next step, deterministically, or a terminal status.

        Returns a proposal dict with a `phase`, or `{"status": ...}` where status is `blocked`,
        `awaiting-input` or `done`. A proposal never contains a target-touching side effect; it
        describes the step for `advance` to create and, if passive, run.
        """
        if self.e.doc.get("killed"):
            return {"status": "blocked", "reason": "engagement stopped by the kill switch"}
        if not self.e.doc.get("authorization"):
            return {"status": "blocked", "reason": "authorize the engagement before planning"}
        if not self.e.doc["goals"]:
            return {"status": "blocked", "reason": "add at least one goal"}

        budget = self.e.doc["budget"]
        if budget["used_intents"] >= budget["max_intents"]:
            return {"status": "blocked", "reason": f"intent budget spent ({budget['max_intents']})"}

        # recon: ingest any scanner export on disk that has not been ingested yet (passive).
        ingested = self._ingested_sources()
        fresh = [s for s in pending_sources if s not in ingested]
        if fresh:
            return {"phase": "recon", "gate": "passive", "goal_id": self.e.doc["goals"][0]["id"],
                    "action": "ingest-sources", "hypothesis": "scanner exports hold candidate surfaces",
                    "sources": fresh}

        if not self._open_goals():
            return {"status": "done", "reason": "every goal is decided"}

        # verify: the first candidate fact without a verify intent (active-safe, needs approval).
        verified = self._verify_intents_for()
        for fact in self.e.doc["facts"]:
            if fact["kind"] != "candidate" or fact["id"] in verified:
                continue
            asset = self.e._asset(fact["asset_id"]) if fact["asset_id"] else None
            # A candidate on an out-of-scope host stays recorded but is never made an active target.
            if asset and not self.e.in_scope(asset["value"])[0]:
                continue
            vulnclass = fact.get("vulnclass") or "default"
            return {"phase": "verify", "gate": _VERIFY_GATE, "goal_id": self._open_goals()[0]["id"],
                    "asset_id": fact["asset_id"], "candidate": fact["id"],
                    "hypothesis": fact["statement"],
                    "action": f"verify:{fact['id']} with the oracle below",
                    "oracle": _oracle_for(vulnclass),
                    "target": asset["value"] if asset else None}

        # prove: close an open goal from a finding that already carries bound proof. Proposed, never
        # auto-run: mapping a finding to a goal is a judgment the operator confirms.
        proving = {g["proof"]["ref"] for g in self.e.doc["goals"] if g.get("proof")}
        for goal in self._open_goals():
            for finding in self.e.doc["findings"]:
                if self.e.finding_is_proven(finding["id"])[0] and finding["id"] not in proving:
                    return {"phase": "prove", "gate": "passive", "goal_id": goal["id"],
                            "finding": finding["id"], "action": f"prove-goal:{finding['id']}",
                            "hypothesis": f"{finding['name']} proves {goal['text']!r}"}

        # expand: a proven finding is a capability; ask what it unlocks, within the depth budget.
        for finding in self.e.doc["findings"]:
            proven, _ = self.e.finding_is_proven(finding["id"])
            marker = f"expand:{finding['id']}"
            if proven and not any(i["action"].startswith(marker) for i in self.e.doc["intents"]):
                asset = self.e._asset(finding["asset_ids"][0])
                return {"phase": "expand", "gate": _EXPAND_GATE, "goal_id": self._open_goals()[0]["id"],
                        "asset_id": finding["asset_ids"][0], "finding": finding["id"],
                        "hypothesis": f"{finding['name']} may unlock an adjacent capability",
                        "action": f"{marker} map the chain this capability opens",
                        "oracle": _oracle_for(finding["vulnclass"]),
                        "target": asset["value"] if asset else None}

        return {"status": "awaiting-input",
                "reason": "no admissible step from recorded data; add candidates, evidence or a new goal"}

    # ------------------------------------------------------------------ execution
    def advance(self, *, pending_sources=(), handlers=None, approver=None, export_base=None):
        """Take one step. Returns an event dict describing what happened.

        Passive steps run here through a handler. An active step is created as a `planned` intent; if
        `approver` is given it is called with the intent and, on a truthy return, the step is approved
        and left for the operator to execute (the engine does not run it). Without an approver an active
        step stops the loop with `awaiting-approval`.
        """
        handlers = {**DEFAULT_HANDLERS, **(handlers or {})}
        plan = self.plan_next(pending_sources=pending_sources)
        if "status" in plan:
            return {"event": plan["status"], "reason": plan["reason"]}
        plan["export_base"] = export_base

        if plan.get("phase") == "prove" and approver is None:
            return {"event": "ready-to-prove", "goal_id": plan["goal_id"], "finding": plan.get("finding"),
                    "action": plan["action"], "reason": plan["hypothesis"]}
        if plan["gate"] == "passive":
            return self._run_passive(plan, handlers)

        # Active step: create the intent, then seek approval. The engine never executes it.
        intent_id = self.e.add_intent(goal_id=plan["goal_id"], asset_id=plan.get("asset_id"),
                                      hypothesis=plan["hypothesis"], action=plan["action"],
                                      gate=plan["gate"], oracle=plan.get("oracle"),
                                      depth=plan.get("depth", 0))
        if approver is None:
            return {"event": "awaiting-approval", "intent": intent_id, "phase": plan["phase"],
                    "gate": plan["gate"], "action": plan["action"], "oracle": plan.get("oracle"),
                    "target": plan.get("target")}
        decision = approver(dict(plan, intent=intent_id))
        if not decision:
            self.e._intent(intent_id)["state"] = "skipped"
            self.e._audit("skip-intent", detail={"intent": intent_id, "reason": "approver declined"})
            self.e.save()
            return {"event": "declined", "intent": intent_id}
        note = decision if isinstance(decision, str) else None
        actor = getattr(approver, "actor", None) or (self.e.doc.get("operator"))
        try:
            self.e.approve_intent(intent_id, approver=actor, note=note)
        except ScopeError as exc:
            self.e._intent(intent_id)["state"] = "blocked"
            self.e._audit("gate-refused", decision="refused", detail={"intent": intent_id, "reason": str(exc)})
            self.e.save()
            return {"event": "gate-refused", "intent": intent_id, "reason": str(exc)}
        return {"event": "approved", "intent": intent_id, "phase": plan["phase"],
                "action": plan["action"], "oracle": plan.get("oracle"), "target": plan.get("target")}

    def _run_passive(self, plan, handlers):
        handler = handlers.get(plan["action"].split(":", 1)[0])
        if handler is None:
            return {"event": "no-handler", "action": plan["action"]}
        intent_id = self.e.add_intent(goal_id=plan["goal_id"], asset_id=plan.get("asset_id"),
                                      hypothesis=plan["hypothesis"], action=plan["action"], gate="passive")
        result = handler(self.e, plan)
        self.e.record_intent_result(intent_id, result=result.get("summary", ""),
                                    fact_ids=result.get("fact_ids", ()),
                                    finding_ids=result.get("finding_ids", ()))
        return {"event": "ran", "phase": plan["phase"], "intent": intent_id, **result}

    def run(self, *, sources=(), handlers=None, approver=None, export_base=None, max_steps=1000):
        """Advance until the loop needs approval or input, is blocked or done. Returns the events."""
        events = []
        remaining = list(sources)
        for _ in range(max_steps):
            event = self.advance(pending_sources=remaining, handlers=handlers, approver=approver,
                                 export_base=export_base)
            events.append(event)
            if event["event"] in ("blocked", "done", "awaiting-approval", "ready-to-prove",
                                   "awaiting-input", "no-handler"):
                break
        return events


def _ingest_sources(engagement, plan):
    """Passive handler: parse scanner exports already on disk into assets and candidate facts.

    Reads the local export files through the existing surface-ledger builder (no network). Each surface
    becomes an in-scope-checked asset and a `candidate` fact carrying the vulnclass, so the verify phase
    can pick it up. Out-of-scope hosts are recorded as facts but never become active targets.
    """
    base = plan.get("export_base") or engagement.root.parent
    ledger = blackbox.build(base, list(plan["sources"]))
    fact_ids, assets = [], 0
    for row in ledger["surfaces"]:
        host = row["asset"]
        asset_id = engagement.add_asset(kind="host", value=host, label=row.get("observation"))
        assets += 1
        vulnclass = (row.get("hypothesis") or row.get("observation") or "").split()[0].lower()
        try:
            fid = engagement.record_fact(
                statement=f"candidate on {host}: {row.get('observation', '')}".strip(),
                source="tool_output", confidence="inferred",
                evidence=f"{row['surface_id']} {row['asset']} {row['observation']} [{row['source']}]",
                asset_id=asset_id, kind="candidate")
            fact = engagement._fact(fid)
            fact["vulnclass"] = vulnclass
            fact_ids.append(fid)
        except ValueError:
            continue
    for source in plan["sources"]:
        engagement.record_fact(statement=source, source="tool_output", confidence="observed",
                               evidence=f"ingested scanner export {source} with {assets} surfaces",
                               kind="ingested-source")
    engagement.save()
    return {"summary": f"ingested {len(plan['sources'])} export(s): {assets} surfaces, {len(fact_ids)} candidates",
            "fact_ids": fact_ids}


def _prove_goal(engagement, plan):
    finding_id = plan["action"].split(":", 1)[1]
    ok, reason = engagement.prove_goal(plan["goal_id"], evidence_ref=finding_id, reason=reason_for(plan))
    return {"summary": f"prove {plan['goal_id']} via {finding_id}: {reason}", "proved": ok}


def reason_for(plan):
    return plan.get("reason") or f"{plan.get('hypothesis', 'finding proves the goal')}"


DEFAULT_HANDLERS = {"ingest-sources": _ingest_sources, "ingest": _ingest_sources, "prove-goal": _prove_goal}
