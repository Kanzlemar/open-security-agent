"""Tests for the engagement engine: the deterministic planner-executor loop.

These pin the safety shape ported from ARTEX's engine loop: passive steps run on their own, every
target-touching step stops for a recorded approval and passes the fail-closed gate, an out-of-scope
candidate never becomes an active target, an intrusive step is refused without the rules of engagement,
and a goal is proven only on an explicit confirmation. No network; scanner exports are local files.
"""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from open_security_agent.engagement import Engagement, host_of
from open_security_agent.orchestrator import Orchestrator, _oracle_for


def export(base, name, rows):
    (Path(base) / name).write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")


def nuclei(host, name="IDOR admin", severity="high", template="idor-detect", at=None):
    return {"template-id": template, "info": {"name": name, "severity": severity},
            "host": host, "matched-at": at or f"https://{host}/admin/1"}


class Harness(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.base = Path(self.dir)
        self.store = self.base / "eng"
        self.e = Engagement.create(self.store, name="Loop", operator="tester")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def approver(self, note="read-only control comparison within RoE"):
        def approve(_plan):
            return note
        approve.actor = "tester"
        return approve


class PlanningTest(Harness):
    def test_blocks_without_authorization_or_goal(self):
        o = Orchestrator(self.e)
        self.assertEqual(o.plan_next()["status"], "blocked")
        self.e.authorize(scope=["app.example.com"], approver="tester")
        self.assertEqual(o.plan_next()["status"], "blocked")  # no goal yet
        self.e.add_goal("confirm")
        # with a goal but nothing ingested and no candidates, nothing to do yet
        self.assertEqual(o.plan_next()["status"], "awaiting-input")

    def test_recon_ingests_local_exports_into_candidates(self):
        export(self.base, "n.jsonl", [nuclei("app.example.com"), nuclei("evil.example.net", template="ssrf")])
        self.e.authorize(scope=["app.example.com"], approver="tester")
        self.e.add_goal("confirm")
        o = Orchestrator(self.e)
        event = o.advance(pending_sources=["n.jsonl"], export_base=self.base)
        self.assertEqual(event["event"], "ran")
        self.assertEqual(event["phase"], "recon")
        candidates = [f for f in self.e.doc["facts"] if f["kind"] == "candidate"]
        self.assertEqual(len(candidates), 2)
        # re-planning does not re-ingest the same source
        self.assertNotEqual(o.plan_next(pending_sources=["n.jsonl"]).get("action"), "ingest-sources")


class LoopSafetyTest(Harness):
    def setUp(self):
        super().setUp()
        export(self.base, "n.jsonl", [nuclei("app.example.com"), nuclei("evil.example.net", template="ssrf",
                                                                         at="https://evil.example.net/fetch")])
        self.e.authorize(scope=["app.example.com"], approver="tester")
        self.g = self.e.add_goal("confirm a high-severity issue on app.example.com")
        self.o = Orchestrator(self.e)

    def test_active_step_stops_for_approval(self):
        events = self.o.run(sources=["n.jsonl"], export_base=self.base)
        self.assertEqual(events[0]["event"], "ran")
        self.assertEqual(events[-1]["event"], "awaiting-approval")
        intent = self.e._intent(events[-1]["intent"])
        self.assertEqual(intent["state"], "planned")
        self.assertEqual(intent["gate"], "active-safe")
        self.assertIn("app.example.com", events[-1]["target"])

    def test_out_of_scope_candidate_never_becomes_active(self):
        self.o.run(sources=["n.jsonl"], export_base=self.base, approver=self.approver())
        active_hosts = {host_of(self.e._asset(i["asset_id"])["value"]) for i in self.e.doc["intents"]
                        if i["asset_id"] and i["gate"] != "passive"}
        self.assertNotIn("evil.example.net", active_hosts)
        # the out-of-scope candidate is still recorded as a fact (on its asset), for the report
        out_of_scope = {a["id"] for a in self.e.doc["assets"] if host_of(a["value"]) == "evil.example.net"}
        self.assertTrue(out_of_scope and any(f["asset_id"] in out_of_scope for f in self.e.doc["facts"]))

    def test_full_loop_to_goal_proven_with_confirmation(self):
        self.o.run(sources=["n.jsonl"], export_base=self.base, approver=self.approver())
        approved = [i for i in self.e.doc["intents"] if i["state"] == "approved"]
        self.assertEqual(len(approved), 1)
        self.e.record_intent_result(approved[0]["id"], result="low-priv user got 200 with admin record")
        f = self.e.report_finding(vulnclass="idor", name="Admin IDOR", severity="high",
                                  summary="BOLA", asset_ids=[approved[0]["asset_id"]])
        self.e.bind_finding_evidence(f, content="GET /admin/1 role=user -> 200 OK with another user's data",
                                     role="proof")
        # without an approver the engine stops, ready to prove, and does not self-certify
        events = self.o.run(sources=["n.jsonl"], export_base=self.base)
        self.assertEqual(events[-1]["event"], "ready-to-prove")
        self.assertEqual(self.e._goal(self.g)["state"], "open")
        # the operator confirms the mapping
        ok, _ = self.e.prove_goal(self.g, evidence_ref=f, reason="IDOR confirms the bypass")
        self.assertTrue(ok)
        self.assertTrue(self.o.run(sources=["n.jsonl"], export_base=self.base)[-1]["event"] == "done")

    def test_intrusive_expansion_is_refused_without_rules_of_engagement(self):
        # confirm a finding so the engine proposes expansion
        self.o.run(sources=["n.jsonl"], export_base=self.base, approver=self.approver())
        approved = [i for i in self.e.doc["intents"] if i["state"] == "approved"][0]
        self.e.record_intent_result(approved["id"], result="200")
        f = self.e.report_finding(vulnclass="idor", name="n", severity="high", summary="s",
                                  asset_ids=[approved["asset_id"]])
        self.e.bind_finding_evidence(f, content="proof body long enough to be stored here", role="proof")
        self.e.prove_goal(self.g, evidence_ref=f, reason="confirmed")
        # add a second, still-open goal so expansion is pursued; RoE is non-destructive
        self.e.add_goal("reach a second objective")
        events = self.o.run(sources=["n.jsonl"], export_base=self.base, approver=self.approver())
        self.assertTrue(any(ev["event"] == "gate-refused" for ev in events))

    def test_kill_switch_stops_planning(self):
        self.e.kill(actor="tester")
        self.assertEqual(Orchestrator(self.e).plan_next()["status"], "blocked")


class OracleMapTest(unittest.TestCase):
    def test_oracle_is_chosen_by_vulnclass(self):
        self.assertIn("control-comparison", _oracle_for("idor"))
        self.assertIn("out-of-band", _oracle_for("ssrf-blind"))
        self.assertIn("control", _oracle_for("something-unknown"))


if __name__ == "__main__":
    unittest.main()
