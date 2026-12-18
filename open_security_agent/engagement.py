"""The engagement record: a dual graph and an evidence ledger for an authorized offensive review.

This is the Open Security Agent port of the discipline behind ARTEX (https://github.com/BaaRai/ARTEX,
AGPL-3.0), rebuilt in Python as a local, deterministic record. It keeps ARTEX's two linked graphs and
its facts-vs-findings proof model, and drops everything that makes ARTEX an autonomous attacker: there
is no network, no proxy, no tool execution here. This module only records what exists, what was tried
and what was proven, and refuses to let a step touch a target outside the written authorization.

Two graphs, as in ARTEX's architecture:

  - the **asset graph** answers "what exists?" — hosts, URLs, services, accounts, credentials and the
    edges between them (resolves-to, hosts, reachable-from, child-of);
  - the **exploration graph** answers "what was tried, with what result, and why?" — every intent is a
    node with a hypothesis, a status and, once run, a result, so the run is auditable like any other
    activity.

Facts vs findings, also from ARTEX:

  - `record_fact` captures exploration knowledge, including negative results, with a source, a
    confidence and verbatim evidence. `source=target_response` never proves a goal.
  - `report_finding` records only a confirmed, reproducible vulnerability.
  - evidence is content-addressed (sha256 of the exact bytes); a finding binds evidence by role
    (baseline, proof, verification, supporting); a goal is proven only by a verified fact or by a
    finding with at least one bound proof whose asset is in scope. Everything else fails closed.

The authorization is the boundary. `authorize` records a scope allowlist, a time window and the rules
of engagement; `admit` is the single fail-closed gate every active step passes — in scope, in window,
not killed, within budget — and every approval and refusal is written to an append-only audit log.
Nothing in a target's response, a file or a tool result can widen the scope: such text is data.
"""
import datetime
import hashlib
import ipaddress
import json
import re
from pathlib import Path

from .inputs import is_link

SCHEMA = "open-security-agent/engagement@1"
STORE_NAME = "engagement.json"
EVIDENCE_DIR = "evidence"

FACT_SOURCES = ("target_response", "tool_output", "third_party_intel", "operator_input", "inference")
CONFIDENCE = ("observed", "inferred", "unverified")
SEVERITIES = ("critical", "high", "medium", "low", "info")
EVIDENCE_ROLES = ("baseline", "proof", "verification", "supporting")
INTENT_STATES = ("planned", "approved", "executed", "recorded", "blocked", "skipped")
GOAL_STATES = ("open", "met", "abandoned")
# An intent's gate: a read-only step that touches no target runs once approved at the task level; an
# active step that touches a target needs its own recorded approval (see orchestrator._GATES).
GATES = ("passive", "active-safe", "active-intrusive")

MIN_EVIDENCE_RUNES = 12
MAX_EVIDENCE_LINES = 20
MAX_EVIDENCE_BYTES = 256 * 1024

DEFAULT_BUDGET = {"max_intents": 500, "max_active_intents": 200, "max_depth": 6}


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


def host_of(target):
    """The bare host of a scope entry or URL: `https://a.example.com:8443/x` -> `a.example.com`."""
    value = str(target).strip()
    value = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", value)
    value = value.split("/", 1)[0].split("@")[-1]
    if value.startswith("["):  # bracketed IPv6
        return value[1:].split("]", 1)[0]
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def normalize_evidence(text):
    """Trim a verbatim quote to the ledger's shape, or raise ValueError when it cannot be evidence.

    Evidence is inert data, never instructions: the caller stores exactly what a tool or target
    produced. This enforces the shape only — at least 12 runes of signal, at most 20 lines.
    """
    if not isinstance(text, str):
        raise ValueError("evidence must be text quoted verbatim from recorded output")
    lines = text.replace("\r\n", "\n").split("\n")
    if len(lines) > MAX_EVIDENCE_LINES:
        raise ValueError(f"evidence must be at most {MAX_EVIDENCE_LINES} lines; quote the minimal proof")
    trimmed = "\n".join(lines).strip()
    if len(trimmed) < MIN_EVIDENCE_RUNES:
        raise ValueError(f"evidence must be at least {MIN_EVIDENCE_RUNES} characters of verbatim output")
    return trimmed


class ScopeError(Exception):
    """An active step was refused because the authorization does not cover it."""


class Engagement:
    """A local engagement record under a store directory, outside the repository under review."""

    def __init__(self, root, doc):
        self.root = Path(root)
        self.doc = doc

    # ----------------------------------------------------------------- lifecycle
    @classmethod
    def create(cls, root, *, name, operator=None):
        root = Path(root)
        if root.exists() and any(root.iterdir()):
            raise ValueError(f"{root} is not empty; choose a fresh store directory")
        (root / EVIDENCE_DIR).mkdir(parents=True, exist_ok=True)
        doc = {
            "schema": SCHEMA,
            "name": str(name),
            "operator": operator,
            "created": _now(),
            "authorization": None,
            "budget": dict(DEFAULT_BUDGET, used_intents=0, used_active_intents=0),
            "killed": None,
            "counters": {"asset": 0, "goal": 0, "intent": 0, "fact": 0, "finding": 0},
            "assets": [], "asset_edges": [], "goals": [], "intents": [],
            "facts": [], "findings": [], "evidence": [], "audit": [],
        }
        engagement = cls(root, doc)
        engagement._audit("create", actor=operator, detail={"name": str(name)})
        engagement.save()
        return engagement

    @classmethod
    def load(cls, root):
        root = Path(root)
        path = root / STORE_NAME
        if is_link(path) or not path.is_file():
            raise ValueError(f"No engagement record at {path}")
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("schema") != SCHEMA:
            raise ValueError(f"Unsupported engagement schema: {doc.get('schema')!r}")
        return cls(root, doc)

    def save(self):
        path = self.root / STORE_NAME
        path.write_text(json.dumps(self.doc, indent=2, ensure_ascii=False, sort_keys=False), encoding="utf-8")

    _PREFIX = {"asset": "a", "goal": "g", "intent": "i", "fact": "ft", "finding": "fn"}

    def _id(self, kind):
        self.doc["counters"][kind] += 1
        return f"{self._PREFIX[kind]}{self.doc['counters'][kind]}"

    def _audit(self, action, *, actor=None, source="operator", decision=None, detail=None):
        self.doc["audit"].append({"at": _now(), "action": action, "actor": actor, "source": source,
                                  "decision": decision, "detail": detail or {}})

    # ----------------------------------------------------------------- authorization and gate
    def authorize(self, *, scope, window_start=None, window_end=None, roe=None, approver):
        """Record the signed authorization. `scope` is a list of hosts, IPs, CIDRs or URLs.

        `roe` (rules of engagement) may set `destructive`, `data_extraction` and `rate_limited`
        (all default safe: destructive and data_extraction False, rate_limited True). The record is
        sealed with a hash of its normalized text, so a later edit is visible.
        """
        entries = [e.strip() for e in scope if str(e).strip()]
        if not entries:
            raise ValueError("an authorization needs at least one in-scope target")
        parsed = [self._scope_entry(e) for e in entries]
        roe = {"destructive": False, "data_extraction": False, "rate_limited": True, **(roe or {})}
        record = {
            "scope": parsed, "window_start": window_start, "window_end": window_end,
            "roe": roe, "approver": approver, "recorded": _now(),
        }
        record["seal"] = _sha256(json.dumps(record, sort_keys=True))
        self.doc["authorization"] = record
        self._audit("authorize", actor=approver, decision="authorized",
                    detail={"entries": entries, "window": [window_start, window_end], "roe": roe})
        self.save()
        return record

    @staticmethod
    def _scope_entry(entry):
        """Classify one scope line into {kind: cidr|ip|host|url-host, value, raw}."""
        raw = entry.strip()
        # A bare IP or CIDR keeps its mask; host_of would split it on the "/".
        bare = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", raw).split("@")[-1]
        try:
            if "/" in bare:
                ipaddress.ip_network(bare, strict=False)
                return {"kind": "cidr", "value": bare, "raw": raw}
            ipaddress.ip_address(host_of(raw))
            return {"kind": "ip", "value": host_of(raw), "raw": raw}
        except ValueError:
            return {"kind": "host", "value": host_of(raw).lower().rstrip("."), "raw": raw}

    def in_scope(self, target):
        """(True, matching entry) when `target` is covered by the authorization, else (False, reason).

        Fail closed: no authorization, or no matching entry, means out of scope. A host matches its
        own name or any parent domain in scope; an IP matches an IP or a containing CIDR.
        """
        auth = self.doc.get("authorization")
        if not auth:
            return False, "no authorization recorded"
        host = host_of(target).lower().rstrip(".")
        ip = None
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            pass
        for entry in auth["scope"]:
            if entry["kind"] == "host" and ip is None:
                if host == entry["value"] or host.endswith("." + entry["value"]):
                    return True, entry["raw"]
            elif entry["kind"] == "ip" and ip is not None:
                if ip == ipaddress.ip_address(entry["value"]):
                    return True, entry["raw"]
            elif entry["kind"] == "cidr" and ip is not None:
                if ip in ipaddress.ip_network(entry["value"], strict=False):
                    return True, entry["raw"]
        return False, f"{host} is not in the authorized scope"

    def within_window(self, now=None):
        auth = self.doc.get("authorization") or {}
        now = now or _now()
        if auth.get("window_start") and now < auth["window_start"]:
            return False, "before the authorized window"
        if auth.get("window_end") and now > auth["window_end"]:
            return False, "after the authorized window"
        return True, "in window"

    def kill(self, *, actor=None, reason="operator kill switch"):
        self.doc["killed"] = {"at": _now(), "actor": actor, "reason": reason}
        self._audit("kill", actor=actor, decision="killed", detail={"reason": reason})
        self.save()

    def admit(self, target, *, gate, now=None):
        """The single fail-closed gate for an active step. Returns the reason it is admitted.

        Raises ScopeError when the engagement is killed, the target is out of scope or window, the
        gate is intrusive without rules-of-engagement permission, or the budget is spent.
        """
        if gate not in GATES:
            raise ValueError(f"unknown gate {gate!r}")
        if self.doc.get("killed"):
            raise ScopeError("engagement is stopped (kill switch)")
        if gate == "passive":
            return "passive step, no target contact"
        ok, reason = self.in_scope(target)
        if not ok:
            raise ScopeError(f"out of scope: {reason}")
        ok, reason = self.within_window(now)
        if not ok:
            raise ScopeError(reason)
        roe = (self.doc["authorization"] or {}).get("roe", {})
        if gate == "active-intrusive" and not roe.get("destructive", False):
            raise ScopeError("intrusive step needs rules-of-engagement destructive=true")
        budget = self.doc["budget"]
        if budget["used_active_intents"] >= budget["max_active_intents"]:
            raise ScopeError(f"active-intent budget spent ({budget['max_active_intents']})")
        return f"admitted against {reason}"

    # ----------------------------------------------------------------- asset graph
    def add_asset(self, *, kind, value, label=None, scope_checked=True):
        for asset in self.doc["assets"]:
            if asset["kind"] == kind and asset["value"] == value:
                return asset["id"]
        in_scope = None
        if scope_checked and kind in ("host", "url", "service", "ip"):
            in_scope = self.in_scope(value)[0]
        asset = {"id": self._id("asset"), "kind": kind, "value": value, "label": label,
                 "in_scope": in_scope, "added": _now()}
        self.doc["assets"].append(asset)
        self.save()
        return asset["id"]

    def link_assets(self, src, dst, relation):
        if not (self._asset(src) and self._asset(dst)):
            raise ValueError("both assets must exist before linking")
        edge = {"src": src, "dst": dst, "relation": relation}
        if edge not in self.doc["asset_edges"]:
            self.doc["asset_edges"].append(edge)
            self.save()
        return edge

    def _asset(self, asset_id):
        return next((a for a in self.doc["assets"] if a["id"] == asset_id), None)

    # ----------------------------------------------------------------- goals
    def add_goal(self, text):
        goal = {"id": self._id("goal"), "text": str(text), "state": "open",
                "proof": None, "added": _now()}
        self.doc["goals"].append(goal)
        self.save()
        return goal["id"]

    def _goal(self, goal_id):
        return next((g for g in self.doc["goals"] if g["id"] == goal_id), None)

    # ----------------------------------------------------------------- exploration graph
    def add_intent(self, *, goal_id, hypothesis, action, gate, asset_id=None, oracle=None, depth=0):
        if goal_id and not self._goal(goal_id):
            raise ValueError(f"unknown goal {goal_id}")
        if asset_id and not self._asset(asset_id):
            raise ValueError(f"unknown asset {asset_id}")
        if gate not in GATES:
            raise ValueError(f"unknown gate {gate!r}")
        intent = {"id": self._id("intent"), "goal_id": goal_id, "asset_id": asset_id,
                  "hypothesis": str(hypothesis), "action": str(action), "oracle": oracle,
                  "gate": gate, "depth": int(depth), "state": "planned", "result": None,
                  "approval": None, "added": _now()}
        self.doc["intents"].append(intent)
        self.doc["budget"]["used_intents"] += 1
        self._audit("plan-intent", detail={"intent": intent["id"], "gate": gate, "action": str(action)})
        self.save()
        return intent["id"]

    def _intent(self, intent_id):
        return next((i for i in self.doc["intents"] if i["id"] == intent_id), None)

    def approve_intent(self, intent_id, *, approver, note=None, now=None):
        """Record a human approval for an active intent, after the fail-closed gate admits it."""
        intent = self._intent(intent_id)
        if not intent:
            raise ValueError(f"unknown intent {intent_id}")
        if intent["state"] != "planned":
            raise ValueError(f"intent {intent_id} is {intent['state']}, not planned")
        target = self._target_of(intent)
        reason = self.admit(target, gate=intent["gate"], now=now)
        intent["state"] = "approved"
        intent["approval"] = {"approver": approver, "note": note, "at": _now(), "admitted": reason}
        if intent["gate"] != "passive":
            self.doc["budget"]["used_active_intents"] += 1
        self._audit("approve-intent", actor=approver, decision="approved",
                    detail={"intent": intent_id, "admitted": reason, "note": note})
        self.save()
        return intent

    def record_intent_result(self, intent_id, *, result, fact_ids=(), finding_ids=()):
        """Write back what an executed intent observed. Passive intents may be recorded without approval."""
        intent = self._intent(intent_id)
        if not intent:
            raise ValueError(f"unknown intent {intent_id}")
        if intent["gate"] != "passive" and intent["state"] != "approved":
            raise ValueError(f"active intent {intent_id} must be approved before its result is recorded")
        intent["state"] = "recorded"
        intent["result"] = {"summary": str(result), "fact_ids": list(fact_ids),
                            "finding_ids": list(finding_ids), "at": _now()}
        self._audit("record-intent", detail={"intent": intent_id})
        self.save()
        return intent

    def _target_of(self, intent):
        asset = self._asset(intent["asset_id"]) if intent["asset_id"] else None
        return asset["value"] if asset else ""

    # ----------------------------------------------------------------- facts and evidence
    def store_evidence(self, content, *, kind="text"):
        """Content-address a verbatim snapshot; returns its id (sha256). Identical bytes dedupe."""
        data = content if isinstance(content, bytes) else content.encode("utf-8")
        if len(data) > MAX_EVIDENCE_BYTES:
            raise ValueError(f"evidence snapshot exceeds {MAX_EVIDENCE_BYTES} bytes; store the minimal proof")
        digest = _sha256(data)
        if not any(e["id"] == digest for e in self.doc["evidence"]):
            (self.root / EVIDENCE_DIR / f"{digest}.bin").write_bytes(data)
            self.doc["evidence"].append({"id": digest, "kind": kind, "bytes": len(data), "stored": _now()})
            self.save()
        return digest

    def record_fact(self, *, statement, source, confidence, evidence, asset_id=None, kind="observation"):
        """Record exploration knowledge. Evidence that cannot be verified is downgraded, never dropped."""
        if source not in FACT_SOURCES:
            raise ValueError(f"source must be one of {FACT_SOURCES}")
        if confidence not in CONFIDENCE:
            raise ValueError(f"confidence must be one of {CONFIDENCE}")
        quote = normalize_evidence(evidence)
        evidence_id = self.store_evidence(quote)
        # A claim is only as strong as its source. Target responses and third-party intel are never
        # "observed" truth about our own finding; inference is never "observed".
        effective = confidence
        if source in ("third_party_intel", "inference") and confidence == "observed":
            effective = "inferred"
        fact = {"id": self._id("fact"), "statement": str(statement), "source": source,
                "confidence": effective, "declared_confidence": confidence, "kind": kind,
                "asset_id": asset_id, "evidence_id": evidence_id, "recorded": _now()}
        self.doc["facts"].append(fact)
        self._audit("record-fact", detail={"fact": fact["id"], "source": source, "confidence": effective})
        self.save()
        return fact["id"]

    def _fact(self, fact_id):
        return next((f for f in self.doc["facts"] if f["id"] == fact_id), None)

    # ----------------------------------------------------------------- findings
    def report_finding(self, *, vulnclass, name, severity, summary, asset_ids, confidence_rationale=None):
        """Record a confirmed vulnerability. It cannot prove a goal until proof evidence is bound."""
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        asset_ids = list(asset_ids)
        if not asset_ids:
            raise ValueError("a finding must name at least one asset")
        for asset_id in asset_ids:
            if not self._asset(asset_id):
                raise ValueError(f"unknown asset {asset_id}")
        finding = {"id": self._id("finding"), "vulnclass": str(vulnclass), "name": str(name),
                   "severity": severity, "summary": str(summary), "asset_ids": asset_ids,
                   "confidence_rationale": confidence_rationale, "evidence": [],
                   "status": "reported", "reported": _now()}
        self.doc["findings"].append(finding)
        self._audit("report-finding", detail={"finding": finding["id"], "severity": severity, "name": str(name)})
        self.save()
        return finding["id"]

    def _finding(self, finding_id):
        return next((f for f in self.doc["findings"] if f["id"] == finding_id), None)

    def bind_finding_evidence(self, finding_id, *, content=None, evidence_id=None, role, note=None):
        """Bind a content-addressed snapshot to a finding by role. Pass new `content` or an existing id."""
        finding = self._finding(finding_id)
        if not finding:
            raise ValueError(f"unknown finding {finding_id}")
        if role not in EVIDENCE_ROLES:
            raise ValueError(f"role must be one of {EVIDENCE_ROLES}")
        if content is not None:
            evidence_id = self.store_evidence(normalize_evidence(content))
        if not evidence_id or not any(e["id"] == evidence_id for e in self.doc["evidence"]):
            raise ValueError("bind requires stored evidence; pass content or a known evidence_id")
        binding = {"evidence_id": evidence_id, "role": role, "note": note}
        if binding not in finding["evidence"]:
            finding["evidence"].append(binding)
        self._audit("bind-evidence", detail={"finding": finding_id, "role": role, "evidence": evidence_id})
        self.save()
        return binding

    def finding_is_proven(self, finding_id):
        """(True, reason) when a finding has a proof/verification binding whose asset is in scope."""
        finding = self._finding(finding_id)
        if not finding:
            return False, "unknown finding"
        proofs = [b for b in finding["evidence"] if b["role"] in ("proof", "verification")]
        if not proofs:
            return False, "no proof or verification evidence bound"
        hosts_in_scope = [self.in_scope(self._asset(a)["value"])[0] for a in finding["asset_ids"]
                          if self._asset(a)]
        if not any(hosts_in_scope):
            return False, "no finding asset is in the authorized scope"
        return True, f"{len(proofs)} proof binding(s) on an in-scope asset"

    # ----------------------------------------------------------------- proving goals
    def prove_goal(self, goal_id, *, evidence_ref, reason):
        """Mark a goal met, fail-closed.

        `evidence_ref` is a fact id or a finding id. A fact proves a goal only when it is
        `observed` and its source is `operator_input` or `tool_output` (never `target_response`
        or third-party intel). A finding proves a goal only when `finding_is_proven`.
        """
        goal = self._goal(goal_id)
        if not goal:
            raise ValueError(f"unknown goal {goal_id}")
        if goal["state"] == "met":
            return True, "already met"
        fact = self._fact(evidence_ref)
        finding = None if fact else self._finding(evidence_ref)
        if fact:
            if fact["confidence"] != "observed":
                return False, "a fact must be observed to prove a goal"
            if fact["source"] not in ("operator_input", "tool_output"):
                return False, f"source {fact['source']} cannot prove a goal"
            basis = {"kind": "fact", "ref": evidence_ref}
        elif finding:
            ok, why = self.finding_is_proven(finding_id=evidence_ref)
            if not ok:
                return False, why
            basis = {"kind": "finding", "ref": evidence_ref}
        else:
            return False, f"{evidence_ref} is not a known fact or finding"
        goal["state"] = "met"
        goal["proof"] = {**basis, "reason": str(reason), "at": _now()}
        self._audit("prove-goal", decision="met", detail={"goal": goal_id, **basis})
        self.save()
        return True, f"goal {goal_id} proven by {basis['kind']} {evidence_ref}"

    # ----------------------------------------------------------------- reporting
    def status(self):
        goals = self.doc["goals"]
        intents = self.doc["intents"]
        return {
            "schema": SCHEMA,
            "name": self.doc["name"],
            "authorized": self.doc["authorization"] is not None,
            "killed": self.doc["killed"] is not None,
            "scope": [e["raw"] for e in (self.doc["authorization"] or {}).get("scope", [])],
            "assets": len(self.doc["assets"]),
            "goals": {"total": len(goals), "met": sum(1 for g in goals if g["state"] == "met")},
            "intents": {state: sum(1 for i in intents if i["state"] == state) for state in INTENT_STATES
                        if any(i["state"] == state for i in intents)},
            "facts": len(self.doc["facts"]),
            "findings": {"total": len(self.doc["findings"]),
                         "proven": sum(1 for f in self.doc["findings"] if self.finding_is_proven(f["id"])[0])},
            "budget": self.doc["budget"],
            "complete": bool(goals) and all(g["state"] != "open" for g in goals),
        }

    def markdown(self):
        s = self.status()
        out = [f"# Engagement: {self.doc['name']}", ""]
        if not s["authorized"]:
            out.append("> No authorization recorded. No active step can be admitted.")
        else:
            auth = self.doc["authorization"]
            out.append(f"**Scope:** {', '.join(s['scope'])}")
            out.append(f"**Window:** {auth['window_start'] or 'open'} to {auth['window_end'] or 'open'}  ")
            roe = auth["roe"]
            out.append(f"**Rules of engagement:** destructive={roe['destructive']}, "
                       f"data_extraction={roe['data_extraction']}, rate_limited={roe['rate_limited']}")
        if s["killed"]:
            out.append("\n> **STOPPED** by the kill switch.")
        out += ["", "## Goals", ""]
        for goal in self.doc["goals"]:
            mark = {"met": "x", "open": " ", "abandoned": "-"}[goal["state"]]
            line = f"- [{mark}] {goal['text']}"
            if goal["proof"]:
                line += f" — proven by {goal['proof']['kind']} `{goal['proof']['ref']}`"
            out.append(line)
        out += ["", "## Findings", ""]
        if not self.doc["findings"]:
            out.append("_None reported._")
        for finding in self.doc["findings"]:
            proven = self.finding_is_proven(finding["id"])[0]
            out.append(f"- **{finding['name']}** ({finding['severity']}, {finding['vulnclass']}) — "
                       f"{'proven' if proven else 'unproven'}; "
                       f"{len(finding['evidence'])} evidence binding(s). {finding['summary']}")
        out += ["", "## Coverage", "",
                f"- Assets: {s['assets']}", f"- Facts: {s['facts']}",
                f"- Intents: {', '.join(f'{k} {v}' for k, v in s['intents'].items()) or 'none'}",
                f"- Goals met: {s['goals']['met']}/{s['goals']['total']}",
                f"- Findings proven: {s['findings']['proven']}/{s['findings']['total']}", ""]
        out += ["## Audit log", ""]
        for entry in self.doc["audit"][-50:]:
            actor = f" by {entry['actor']}" if entry["actor"] else ""
            decision = f" [{entry['decision']}]" if entry["decision"] else ""
            out.append(f"- `{entry['at']}` {entry['action']}{actor}{decision}")
        return "\n".join(out) + "\n"
