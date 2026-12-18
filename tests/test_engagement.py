"""Tests for the engagement record: the dual graph, the evidence ledger and the fail-closed gate.

These pin the discipline ported from ARTEX: the authorization is the boundary, a target response never
proves a goal, a finding proves one only with bound proof on an in-scope asset, and every refusal is
fail-closed. Fixtures are synthetic; nothing here reaches a network.
"""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from open_security_agent import engagement
from open_security_agent.engagement import Engagement, ScopeError


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.store = Path(self.dir) / "eng"
        self.e = Engagement.create(self.store, name="Test", operator="tester")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class ScopeGateTest(Base):
    def test_no_authorization_means_nothing_is_in_scope(self):
        self.assertEqual(self.e.in_scope("app.example.com")[0], False)
        with self.assertRaises(ScopeError):
            self.e.admit("app.example.com", gate="active-safe")

    def test_host_ip_and_cidr_scope(self):
        self.e.authorize(scope=["example.com", "203.0.113.0/24", "2001:db8::/32", "198.51.100.7"],
                         approver="tester")
        for target, expected in [
            ("example.com", True), ("https://api.example.com/x", True), ("notexample.com", False),
            ("evilexample.com", False), ("203.0.113.55", True), ("203.0.114.1", False),
            ("198.51.100.7", True), ("198.51.100.8", False), ("http://[2001:db8::9]:443/", True),
            ("2001:dead::1", False),
        ]:
            self.assertEqual(self.e.in_scope(target)[0], expected, target)

    def test_window_and_kill_switch_fail_closed(self):
        self.e.authorize(scope=["example.com"], approver="tester",
                         window_start="2030-01-01T00:00:00+00:00", window_end="2030-01-02T00:00:00+00:00")
        with self.assertRaises(ScopeError):
            self.e.admit("example.com", gate="active-safe", now="2025-01-01T00:00:00+00:00")
        self.assertIn("admitted", self.e.admit("example.com", gate="active-safe", now="2030-01-01T12:00:00+00:00"))
        self.e.kill(actor="tester")
        with self.assertRaises(ScopeError):
            self.e.admit("example.com", gate="active-safe", now="2030-01-01T12:00:00+00:00")

    def test_intrusive_needs_rules_of_engagement(self):
        self.e.authorize(scope=["example.com"], approver="tester")  # destructive defaults False
        with self.assertRaises(ScopeError):
            self.e.admit("example.com", gate="active-intrusive")
        self.e.authorize(scope=["example.com"], approver="tester", roe={"destructive": True})
        self.assertIn("admitted", self.e.admit("example.com", gate="active-intrusive"))

    def test_passive_step_needs_no_scope(self):
        self.assertIn("passive", self.e.admit("anything", gate="passive"))

    def test_authorization_is_sealed(self):
        record = self.e.authorize(scope=["example.com"], approver="tester")
        reloaded = Engagement.load(self.store)
        self.assertEqual(reloaded.doc["authorization"]["seal"], record["seal"])
        self.assertTrue(record["seal"])


class IntentLifecycleTest(Base):
    def setUp(self):
        super().setUp()
        self.e.authorize(scope=["example.com"], approver="tester")
        self.g = self.e.add_goal("prove a bypass")
        self.a = self.e.add_asset(kind="url", value="https://example.com/admin")

    def test_active_intent_must_be_approved_before_result(self):
        i = self.e.add_intent(goal_id=self.g, asset_id=self.a, hypothesis="idor", action="GET /admin",
                              gate="active-safe")
        with self.assertRaises(ValueError):
            self.e.record_intent_result(i, result="200")
        self.e.approve_intent(i, approver="tester")
        self.e.record_intent_result(i, result="200")
        self.assertEqual(self.e._intent(i)["state"], "recorded")

    def test_approval_is_refused_for_out_of_scope_target(self):
        out = self.e.add_asset(kind="url", value="https://evil.com/")
        i = self.e.add_intent(goal_id=self.g, asset_id=out, hypothesis="x", action="GET", gate="active-safe")
        with self.assertRaises(ScopeError):
            self.e.approve_intent(i, approver="tester")

    def test_passive_intent_records_without_approval(self):
        i = self.e.add_intent(goal_id=self.g, hypothesis="parse export", action="ingest", gate="passive")
        self.e.record_intent_result(i, result="done")
        self.assertEqual(self.e._intent(i)["state"], "recorded")

    def test_active_budget_is_spent_on_approval_only(self):
        self.e.doc["budget"]["max_active_intents"] = 1
        i1 = self.e.add_intent(goal_id=self.g, asset_id=self.a, hypothesis="a", action="GET /1", gate="active-safe")
        self.e.approve_intent(i1, approver="tester")
        i2 = self.e.add_intent(goal_id=self.g, asset_id=self.a, hypothesis="b", action="GET /2", gate="active-safe")
        with self.assertRaises(ScopeError):
            self.e.approve_intent(i2, approver="tester")


class EvidenceAndProofTest(Base):
    def setUp(self):
        super().setUp()
        self.e.authorize(scope=["example.com"], approver="tester")
        self.a = self.e.add_asset(kind="url", value="https://example.com/admin")
        self.g = self.e.add_goal("read another user's record")

    def test_evidence_shape_is_enforced(self):
        with self.assertRaises(ValueError):
            self.e.record_fact(statement="x", source="tool_output", confidence="observed", evidence="short")
        with self.assertRaises(ValueError):
            self.e.record_fact(statement="x", source="tool_output", confidence="observed",
                               evidence="\n".join(str(n) for n in range(40)))

    def test_evidence_is_content_addressed_and_deduped(self):
        a = self.e.store_evidence("the exact same bytes of proof")
        b = self.e.store_evidence("the exact same bytes of proof")
        self.assertEqual(a, b)
        self.assertEqual(len(self.e.doc["evidence"]), 1)
        self.assertTrue((self.store / "evidence" / f"{a}.bin").is_file())

    def test_third_party_and_inference_cannot_be_observed(self):
        f = self.e.record_fact(statement="shodan says open", source="third_party_intel",
                               confidence="observed", evidence="shodan banner: port 22 open ssh-2.0")
        self.assertEqual(self.e._fact(f)["confidence"], "inferred")

    def test_target_response_fact_cannot_prove_a_goal(self):
        f = self.e.record_fact(statement="server said ok", source="target_response", confidence="observed",
                               evidence="HTTP/1.1 200 OK with another user's data in the body")
        ok, reason = self.e.prove_goal(self.g, evidence_ref=f, reason="it responded")
        self.assertFalse(ok)
        self.assertIn("target_response", reason)

    def test_operator_or_tool_fact_can_prove_a_goal(self):
        f = self.e.record_fact(statement="operator confirmed shell", source="operator_input",
                               confidence="observed", evidence="operator: interactive shell as uid=0 obtained")
        ok, _ = self.e.prove_goal(self.g, evidence_ref=f, reason="confirmed by operator")
        self.assertTrue(ok)
        self.assertEqual(self.e._goal(self.g)["state"], "met")

    def test_finding_proves_a_goal_only_with_bound_proof_on_in_scope_asset(self):
        f = self.e.report_finding(vulnclass="idor", name="IDOR", severity="high", summary="BOLA",
                                  asset_ids=[self.a])
        self.assertFalse(self.e.finding_is_proven(f)[0])
        self.assertFalse(self.e.prove_goal(self.g, evidence_ref=f, reason="x")[0])
        self.e.bind_finding_evidence(f, content="GET /admin/2 as user -> 200 OK with user 2 PII", role="proof")
        self.assertTrue(self.e.finding_is_proven(f)[0])
        ok, _ = self.e.prove_goal(self.g, evidence_ref=f, reason="confirmed IDOR")
        self.assertTrue(ok)

    def test_finding_on_out_of_scope_asset_is_not_proof(self):
        out = self.e.add_asset(kind="url", value="https://evil.com/")
        f = self.e.report_finding(vulnclass="idor", name="x", severity="high", summary="s", asset_ids=[out])
        self.e.bind_finding_evidence(f, content="some proof body that is long enough to store", role="proof")
        self.assertFalse(self.e.finding_is_proven(f)[0])

    def test_fact_and_finding_ids_do_not_collide(self):
        fact = self.e.record_fact(statement="s", source="tool_output", confidence="observed",
                                  evidence="a verbatim line of tool output here")
        finding = self.e.report_finding(vulnclass="x", name="n", severity="low", summary="s", asset_ids=[self.a])
        self.assertNotEqual(fact, finding)
        self.assertTrue(fact.startswith("ft") and finding.startswith("fn"))


class PersistenceAndReportTest(Base):
    def test_round_trip_and_markdown(self):
        self.e.authorize(scope=["example.com"], approver="tester")
        g = self.e.add_goal("prove X")
        a = self.e.add_asset(kind="host", value="example.com")
        f = self.e.report_finding(vulnclass="idor", name="IDOR", severity="high", summary="s", asset_ids=[a])
        self.e.bind_finding_evidence(f, content="verbatim proof line that is clearly long enough", role="proof")
        self.e.prove_goal(g, evidence_ref=f, reason="confirmed")
        reloaded = Engagement.load(self.store)
        self.assertEqual(reloaded.status()["goals"], {"total": 1, "met": 1})
        self.assertTrue(reloaded.status()["complete"])
        md = reloaded.markdown()
        self.assertIn("# Engagement: Test", md)
        self.assertIn("IDOR", md)
        self.assertIn("proven", md)
        # the store is valid JSON
        json.loads((self.store / "engagement.json").read_text())

    def test_create_refuses_a_nonempty_directory(self):
        (Path(self.dir) / "busy").mkdir()
        (Path(self.dir) / "busy" / "x").write_text("x")
        with self.assertRaises(ValueError):
            Engagement.create(Path(self.dir) / "busy", name="y")


if __name__ == "__main__":
    unittest.main()
