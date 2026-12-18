"""Describe assessment coverage and evaluate an explicitly declared evidence ledger."""
import re

from .finding import DIGEST, array_at, object_at
from .review import RULES

AREAS = {
    "application-authorization": ("Object, function, and tenant authorization", "Review policy and storage checks, and verify allowed and denied fixture cases."),
    "identity-and-sessions": ("Authentication, sessions, and identity federation", "Review token and session lifecycles across the application and identity provider."),
    "input-and-output": ("Input handling and output contexts", "Review parsing, contextual encoding, filesystem boundaries, and query parameter binding."),
    "business-logic": ("Business rules and cross-service state", "Identify business invariants and check concurrency, retry, ownership, and state transitions."),
    "dependencies": ("Dependencies and software supply chain", "Pair inventory and upstream advisory evidence with reachable application use and deployment context."),
    "secrets": ("Secrets and key lifecycle", "Review credential handling, access, rotation, and retention. Correlate scanner candidates with their owner."),
    "infrastructure": ("Infrastructure, container, and cloud configuration", "Compare declared configuration to deployed effective policy, network boundaries, and workload identity."),
    "runtime": ("Runtime and deployment evidence", "Correlate a named deployment with effective settings, trusted observations, and exercised functional paths."),
    "cryptography": ("Cryptography and post-quantum readiness", "Inventory algorithms, keys, and protocols. Replace classically weak primitives and require a hybrid or post-quantum plan, with an owner and a date, for every quantum-vulnerable use."),
    "data-and-privacy": ("Data protection and privacy", "Review classification, storage, encryption, export, deletion, and retention controls."),
    "ci-and-release": ("CI/CD, artifact integrity, and release controls", "Review job authority and build inputs, verify provenance, and inspect release permissions."),
    "agents-and-integrations": ("Agent tools and integration boundaries", "Review instruction provenance, tool authority, permissions, and separation of untrusted content."),
    "monitoring": ("Detection, response, and telemetry", "Review event coverage and response ownership. Keep synthetic replay distinct from deployed observations."),
    "resilience": ("Availability and recovery", "Verify resource limits, failure handling, rollback, and recovery evidence in an owned environment."),
}
METHODS = {"source-review", "configuration-review", "scanner-report", "functional-test",
           "runtime-observation", "design-review", "telemetry-review"}
# Reviewing a report alone is useful intake, but it cannot certify a surface.
CORROBORATING_METHODS = METHODS - {"scanner-report"}
STATES = {"reviewed", "pending", "out-of-scope"}
ID = re.compile(r"[A-Za-z0-9_.:/-]{1,120}\Z")
CUSTOM = re.compile(r"custom-[a-z0-9]+(?:-[a-z0-9]+)*\Z")
POINTER = re.compile(r"(?:/(?:[^~/\x00-\x1f]|~[01])*){0,128}\Z")


def capabilities():
    return {
        "schema": "open-security-agent/coverage-capabilities@1",
        "builtin_checks": {
            "kubernetes_json": [RULES[key][0] for key in ("K01", "K02", "K03", "K04", "K05")],
            "kubernetes_linux_policy": "Sixteen rule IDs (K01-K16) for scoped manifest review and before/after retest",
            "kubernetes_cluster_policy": "Seven rule IDs (C01-C07) for RBAC, Service, Secret, NetworkPolicy, and List JSON manifests and before/after retest",
            "local_gitleaks": "CLI scan of a single scoped text file with a trusted local binary",
            "public_response": "Review supplied HTTP header pairs or send one authorized HTTPS HEAD request to a public root",
            "phase_summary": "Merge same-revision control references across black-box, gray-box and white-box inventories",
            "local_html": "Password field and GET submission declaration",
            "telemetry_summary": "Local Wazuh and Suricata alert export summarization",
            "review_manifests": "Workload and cluster policy review of every JSON or YAML object in a scoped directory",
            "crypto_inventory": "Cryptographic algorithm inventory for one file or a scoped directory, CycloneDX 1.7 CBOM export, runtime PQC version floors, and before/after diff",
            "handshake_evidence": "TLS (openssl s_client, testssl.sh) and SSH (ssh -v) negotiated PQC key-exchange evidence normalizer",
            "x509_evidence": "X.509 PEM certificate OID, key-size, and NIST IR 8547 (2030/2035) validity horizon inspector",
            "discover": "Deterministic Phase 0 repository fingerprinter, entry-point/sink mapper, and hypothesis task tree",
            "assess": "One-command static assessment (routes, taint, crypto, Kubernetes, agent skills, Sigma, imported scanners) with line-independent finding IDs, plus self-contained HTML findings and fixes reports",
            "taint_slice": "Static source-to-sink slicing (Python ast and JS/TS across repository functions) from request, route and MCP-tool inputs to SQL, NoSQL, command, eval/vm, deserialization, HTTP, file and template sinks, with category-aware sanitizers and data sinks judged by the library the project uses",
            "route_audit": "Route-table extraction (Python ast; Express/NestJS/Next.js structural) with neighbour-difference broken-access-control detection",
            "authz_replay": "Opt-in loopback differential authorization replay and offline capture evaluation across owner, anonymous, and peer principals",
            "validate_findings": "Proof, authorization, source-to-sink, and adversarial disproof validator for review-findings@1",
            "skill_audit": "Pre-installation static security auditor for third-party AI skills, plugins, and MCP configs",
            "sigma_check": "Static Sigma rule validator (S01-S06) for metadata, logsource, condition integrity, and wildcard hazards",
            "soc_correlate": "15-minute Wazuh, Suricata, and OCSF alert fusion into bounded investigation cases + workflow hash-chain verifier",
            "pqc_plan": "5-wave NIST IR 8547 / UK NCSC / CNSA 2.0 post-quantum migration planner",
            "replay_demo": "Bundled synthetic authorization telemetry",
        },
        "report_imports": ["aws-iam-access-analyzer", "checkov", "cyclonedx-cbom", "gitleaks", "kubescape", "nuclei", "ocsf", "osv-scanner", "sarif", "testssl-json", "trivy"],
        "review_areas": [{"id": key, "title": title, "review_prompt": prompt}
                         for key, (title, prompt) in AREAS.items()],
        "scope": "Capabilities and review guidance. No project was assessed.",
    }


def check_text(value, field):
    if not isinstance(value, str) or not value.strip() or len(value) > 2000:
        raise ValueError(f"Expected bounded nonempty {field}")


def validate_evidence(items):
    evidence = array_at(items)
    if len(evidence) > 64:
        raise ValueError("At most 64 evidence references per area")
    for item in evidence:
        ref = object_at(item)
        if set(ref) != {"sha256", "pointer"}:
            raise ValueError("Evidence requires only sha256 and pointer")
        digest, pointer = ref["sha256"], ref["pointer"]
        if (not isinstance(digest, str) or not DIGEST.fullmatch(digest)
                or not isinstance(pointer, str) or len(pointer) > 512 or not POINTER.fullmatch(pointer)):
            raise ValueError("Invalid evidence digest or JSON pointer")
    return len(evidence)


def assess(ledger):
    ledger = object_at(ledger)
    if ledger.get("schema") != "open-security-agent/coverage-ledger@1":
        raise ValueError("Expected coverage-ledger@1")
    revision = ledger.get("revision")
    if not isinstance(revision, str) or not ID.fullmatch(revision):
        raise ValueError("Expected a bounded revision identifier")
    check_text(ledger.get("scope"), "scope")
    areas = array_at(ledger.get("areas"))
    if len(areas) > 200:
        raise ValueError("At most 200 coverage entries")
    supplied = {}
    for item in areas:
        row = object_at(item)
        key = row.get("id")
        if (not isinstance(key, str) or len(key) > 80 or key in supplied
                or (key not in AREAS and not CUSTOM.fullmatch(key))):
            raise ValueError("Unknown, invalid, or duplicate area identifier")
        state = row.get("state")
        if not isinstance(state, str) or state not in STATES:
            raise ValueError("Unsupported coverage state")
        check_text(row.get("reason"), "reason")
        methods = array_at(row.get("methods", []))
        if any(not isinstance(method, str) or method not in METHODS for method in methods):
            raise ValueError("Unsupported assessment method")
        count = validate_evidence(row.get("evidence", []))
        if state == "reviewed" and (count == 0 or not CORROBORATING_METHODS.intersection(methods)):
            raise ValueError("Reviewed areas require evidence and a review or verification method beyond scanner intake")
        supplied[key] = {"id": key, "state": state, "methods": sorted(set(methods)), "evidence_count": count}
    ids = [*AREAS, *sorted(supplied.keys() - AREAS.keys())]
    rows = [supplied.get(key, {"id": key, "state": "not-reviewed", "methods": [], "evidence_count": 0}) for key in ids]
    return {
        "schema": "open-security-agent/coverage-assessment@1",
        "revision": revision,
        "counts": {state: sum(row["state"] == state for row in rows)
                   for state in ("reviewed", "pending", "not-reviewed", "out-of-scope")},
        "areas": rows,
        "basis": "Reviewer-declared coverage. Evidence references were validated for structure, not inspected.",
    }
