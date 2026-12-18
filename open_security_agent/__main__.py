"""Open Security Agent — local evidence tools."""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from . import (
    agent_config, assess, assessment, blackbox, remediation, authz_replay, catalog, coverage, crypto_evidence, crypto_inventory, discover,
    engagement, final_report, finding, findings_ledger, host_evidence, html_reports, installer, libraries, limits, manifests, pqc_readiness,
    public_response, route_audit, compose, edge_config, manual_findings, pdf, pdf_reports, secret_scan, sigma_check, skill_audit, soc_fusion, taint_slice, telemetry,
)
from .inputs import read_bounded, read_scoped
from .aws import triage_aws
from .bandit import triage_bandit
from . import dockerfile
from .review import PROFILES, audit, audit_cluster, compare, retest_cluster_manifests, retest_manifests
from .replay import demo as replay_demo
from .sarif import triage


def database():
    # Open the published catalog read-only; query commands never modify the checkout.
    uri = (catalog.ROOT / "assets/catalog.sqlite").as_uri()
    db = sqlite3.connect(uri + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def rebuild():
    if catalog.ROOT == catalog.PACKAGE / "_data":
        raise ValueError("Rebuild the catalog from a source checkout")
    directory = catalog.ROOT / "assets"
    fd, tmp = tempfile.mkstemp(dir=directory)
    os.close(fd)
    try:
        db = sqlite3.connect(tmp)
        try:
            catalog.build(db)
        finally:
            db.close()
        os.chmod(tmp, 0o644)
        os.replace(tmp, directory / "catalog.sqlite")
    finally:
        Path(tmp).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("index", help="rebuild the local FTS5 index")
    ls = commands.add_parser("list", help="list available articles")
    ls.add_argument("--domain")
    find = commands.add_parser("search", help="match keywords in one section")
    find.add_argument("query")
    find.add_argument("--domain")
    find.add_argument("--limit", type=int, choices=range(1,11), default=3, metavar="1..10")
    context = commands.add_parser("retrieve", help="retrieve cited context for a security question")
    context.add_argument("query")
    context.add_argument("--domain")
    context.add_argument("--limit", type=int, choices=range(1, 11), default=3, metavar="1..10")
    check = commands.add_parser("review", help="review a Kubernetes JSON or YAML manifest")
    check.add_argument("manifest", type=Path)
    check.add_argument("--image-digests", action="store_true",
                       help="also flag container images pinned by tag instead of sha256 digest")
    check.add_argument("--readonly-root", action="store_true",
                       help="also flag containers whose root filesystem is not declared read-only")
    check.add_argument("--profile", choices=PROFILES, default="legacy")
    policy = commands.add_parser("retest-manifests", help="evaluate two Linux workload declarations")
    policy.add_argument("before")
    policy.add_argument("after")
    policy.add_argument("--scope", type=Path, required=True)
    bulk = commands.add_parser("review-manifests", help="review every Kubernetes JSON or YAML object in a scoped directory")
    bulk.add_argument("--image-digests", action="store_true",
                      help="also flag container images pinned by tag instead of sha256 digest")
    bulk.add_argument("--readonly-root", action="store_true",
                      help="also flag containers whose root filesystem is not declared read-only")
    bulk.add_argument("--scope", type=Path, required=True)
    bulk.add_argument("--profile", choices=PROFILES, default="linux-policy")
    cluster = commands.add_parser("review-cluster", help="review Kubernetes RBAC, Service, Secret, NetworkPolicy, or List JSON")
    cluster.add_argument("manifest", type=Path)
    cluster_retest = commands.add_parser("retest-cluster", help="evaluate two Kubernetes cluster object declarations")
    cluster_retest.add_argument("before")
    cluster_retest.add_argument("after")
    cluster_retest.add_argument("--scope", type=Path, required=True)
    sarif = commands.add_parser("sarif", help="triage an existing SARIF 2.1.0 report")
    sarif.add_argument("report", type=Path)
    aws = commands.add_parser("aws-findings", help="triage an existing IAM Access Analyzer JSON report")
    aws.add_argument("report", type=Path)
    bandit = commands.add_parser("bandit-findings", help="triage an existing `bandit -f json` report")
    bandit.add_argument("report", type=Path)
    diff = commands.add_parser("compare", help="compare checkpoints for the same resource")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    scan = commands.add_parser("scan", help="normalize a previously exported scanner report")
    scan.add_argument("tool", choices=sorted(finding.TOOLS))
    scan.add_argument("report")
    scan.add_argument("--scope", type=Path, required=True)
    scan.add_argument("--format", choices=("json", "sarif"), default="json")
    bb = commands.add_parser("blackbox", help="build a black-box surface ledger from scanner exports (nuclei JSONL, SARIF, ffuf JSON)")
    bb.add_argument("exports", nargs="+", help="relative paths to the scanner exports")
    bb.add_argument("--scope", type=Path, required=True)
    bb.add_argument("--out", type=Path, required=True)
    bb.add_argument("--md", type=Path, help="also write the Markdown summary")
    secrets = commands.add_parser("scan-secrets", help="run local Gitleaks on a scoped text file")
    secrets.add_argument("source")
    secrets.add_argument("--scope", type=Path, required=True)
    secrets.add_argument("--gitleaks", type=Path, required=True)
    secrets.add_argument("--format", choices=("json", "sarif"), default="json")
    verify = commands.add_parser("verify", help="verify normalized evidence against its source export")
    verify.add_argument("report")
    verify.add_argument("original")
    verify.add_argument("--scope", type=Path, required=True)
    evidence_diff = commands.add_parser("compare-findings", help="compare normalized scanner evidence")
    evidence_diff.add_argument("before")
    evidence_diff.add_argument("after")
    evidence_diff.add_argument("--scope", type=Path, required=True)
    retest = commands.add_parser("retest", help="record reviewer-supplied regression results")
    retest.add_argument("before")
    retest.add_argument("after")
    retest.add_argument("finding_id")
    retest.add_argument("--scope", type=Path, required=True)
    for stage in ("before", "after"):
        retest.add_argument(f"--{stage}-result", required=True, choices=("pass", "fail", "skipped"))
    ledger = commands.add_parser("coverage", help="describe capabilities or summarize a declared review ledger")
    ledger.add_argument("ledger", nargs="?")
    ledger.add_argument("--scope", type=Path)
    plan = commands.add_parser("assessment-plan", help="plan a security review from an owner-supplied inventory")
    plan.add_argument("inventory")
    plan.add_argument("--scope", type=Path, required=True)
    proof = commands.add_parser("verify-assessment", help="check assessment evidence document hashes and JSON pointers")
    proof.add_argument("inventory")
    proof.add_argument("--artifact", action="append", default=[], help="relative JSON file, repeat for up to eight")
    proof.add_argument("--scope", type=Path, required=True)
    handoff = commands.add_parser("final-report", help="verify ledger references and generate a final review handoff")
    handoff.add_argument("ledger")
    handoff.add_argument("--artifact", action="append", default=[], help="original JSON evidence, up to eight files")
    handoff.add_argument("--scope", type=Path, required=True)
    handoff.add_argument("--retest-manifests", nargs=2, metavar=("BEFORE", "AFTER"), help="run local Kubernetes policy on a pair")
    handoff.add_argument("--format", choices=("json", "markdown"), default="json")
    handoff.add_argument("--lang", choices=("en", "pt"), default="en")
    handoff.add_argument("--out", type=Path, help="write the markdown handoff here, plus a PDF next to it")
    handoff.add_argument("--no-pdf", action="store_true", help="with --out, skip the PDF")
    alerts = commands.add_parser("telemetry-summary", help="summarize a scoped Wazuh or Suricata alert export")
    alerts.add_argument("source", choices=telemetry.SOURCES)
    alerts.add_argument("report")
    alerts.add_argument("--scope", type=Path, required=True)
    dfile = commands.add_parser("dockerfile", help="review the final stage of a Dockerfile or a scoped directory of them")
    dfile.add_argument("source", nargs="?", help="relative Dockerfile path inside --scope; omit to scan the whole scoped directory")
    dfile.add_argument("--scope", type=Path, required=True)
    dfile.add_argument("--image-digests", action="store_true",
                       help="also flag a base image pinned by tag instead of @sha256: digest")
    dfile.add_argument("--max-files", type=int, default=dockerfile.MAX_FILES,
                       help="stop a directory scan after this many Dockerfiles")
    crypto = commands.add_parser("crypto-inventory", help="inventory cryptographic algorithms in a file or scoped directory")
    crypto.add_argument("source", nargs="?", help="relative file path inside --scope; omit to scan the whole scoped directory")
    crypto.add_argument("--scope", type=Path, required=True)
    crypto.add_argument("--format", choices=("json", "cbom"), default="json")
    crypto.add_argument("--max-files", type=int, help=f"source files to read (default {limits.SOURCE_FILES}, ceiling {limits.SOURCE_FILES_CEILING})")
    crypto.add_argument("--production-only", action="store_true",
                        help="skip test/fixture/doc paths and comment-only matches during directory scan")
    crypto.add_argument("--ignore-comments", action="store_true",
                        help="skip matches that appear only inside code/config comments")
    crypto_diff = commands.add_parser("compare-crypto-inventory", help="compare two crypto-inventory reports for PQC progress or regressions")
    crypto_diff.add_argument("before")
    crypto_diff.add_argument("after")
    crypto_diff.add_argument("--scope", type=Path, required=True)
    cbom = commands.add_parser("cbom-triage", help="normalize and classify an external CycloneDX CBOM JSON export")
    cbom.add_argument("report")
    cbom.add_argument("--scope", type=Path, required=True)
    hs = commands.add_parser("handshake-evidence", help="normalize a TLS or SSH handshake transcript for PQC verification")
    hs.add_argument("source", choices=crypto_evidence.HANDSHAKE_SOURCES)
    hs.add_argument("report")
    hs.add_argument("--scope", type=Path, required=True)
    x509 = commands.add_parser("x509-evidence", help="inspect X.509 PEM certificates for quantum vulnerability and 2030/2035 horizons")
    x509.add_argument("pem")
    x509.add_argument("--scope", type=Path, required=True)
    disc = commands.add_parser("discover", help="fingerprint stacks, entry points, sinks, and generate a hypothesis task tree")
    disc.add_argument("--scope", type=Path, required=True)
    disc.add_argument("--max-files", type=int, help=f"source files to read (default {limits.SOURCE_FILES}, ceiling {limits.SOURCE_FILES_CEILING})")
    disc.add_argument("--emit-inventory", action="store_true", help="output an assessment-input@1 JSON inventory")
    disc.add_argument("--revision", default="HEAD")
    disc.add_argument("--mode", choices=tuple(assessment.MODES), default="white-box")
    vfind = commands.add_parser("validate-findings", help="validate review-findings@1 ledger against proof, scope, and disproof gates")
    vfind.add_argument("findings")
    vfind.add_argument("--artifact", action="append", default=[], help="relative JSON evidence file, up to eight")
    vfind.add_argument("--as-of", default=None, help="optional ISO-8601 UTC timestamp for window check")
    vfind.add_argument("--scope", type=Path, required=True)
    sk = commands.add_parser("skill-audit", help="audit AI skills, plugins, and MCP configs in a scoped directory")
    sk.add_argument("--scope", type=Path, required=True)
    ac = commands.add_parser("agent-config", help="parse agent hooks, permissions and MCP servers and review them")
    ac.add_argument("--scope", type=Path, required=True)
    ac.add_argument("--baseline", type=Path, help="earlier agent-config report; lists hooks and servers changed since")
    ra = commands.add_parser("route-audit", help="extract a route table and report neighbour-difference auth gaps")
    ra.add_argument("--scope", type=Path, required=True)
    ra.add_argument("--max-files", type=int, help=f"source files to read (default {limits.SOURCE_FILES}, ceiling {limits.SOURCE_FILES_CEILING})")
    ra.add_argument("--guards", action="append", default=[], metavar="NAME,NAME", help="project authorization helpers to treat as guards, comma separated (also read from `.osa.toml` [route-audit] guards)")
    edg = commands.add_parser("edge-config", help="review nginx edge configuration (real IP trust, TLS, PQ groups, HSTS)")
    edg.add_argument("--scope", type=Path, required=True)
    cmp_ = commands.add_parser("compose", help="review Docker Compose service hardening")
    cmp_.add_argument("--scope", type=Path, required=True)
    cmp_.add_argument("--local-dev", action="append", default=[], metavar="GLOB,GLOB", help="Compose files that only run on developer machines, as repository-relative globs. Their secret and port findings stay listed at low. Also read from `.osa.toml` [context] local_development")
    libs = commands.add_parser("libraries", help="identify the data libraries a project uses (manifests, imports, declarations)")
    libs.add_argument("--scope", type=Path, required=True)
    libs.add_argument("--max-files", type=int, help=f"source files to read (default {limits.SOURCE_FILES}, ceiling {limits.SOURCE_FILES_CEILING})")
    libs.add_argument("--libraries", action="append", default=[], metavar="NAME,NAME", help="data libraries the project uses, comma separated; `name=family` for an in-house one (family: document-db, sql, other-datastore). Also read from `.osa.toml` [stack] libraries")
    ts = commands.add_parser("taint-slice", help="trace untrusted input to sensitive sinks across functions, statically")
    ts.add_argument("--scope", type=Path, required=True)
    ts.add_argument("--max-files", type=int, help=f"source files to read (default {limits.SOURCE_FILES}, ceiling {limits.SOURCE_FILES_CEILING})")
    ts.add_argument("--libraries", action="append", default=[], metavar="NAME,NAME", help="data libraries the project uses, comma separated; `name=family` for an in-house one (family: document-db, sql, other-datastore). Also read from `.osa.toml` [stack] libraries")
    asm = commands.add_parser("assess", help="run every static analyzer on a repository and write assessment.json plus an HTML findings report")
    asm.add_argument("--scope", type=Path, required=True, help="repository to analyse (read only)")
    asm.add_argument("--out", type=Path, required=True, help="output folder, outside --scope")
    asm.add_argument("--name", help="software name shown in the reports")
    asm.add_argument("--revision", help="commit or release being assessed")
    asm.add_argument("--scanner", action="append", default=[], metavar="TOOL=FILE",
                     help=f"also import a scanner export ({', '.join(assess.SCANNERS)}); repeatable")
    asm.add_argument("--lang", choices=("en", "pt"), default="en")
    asm.add_argument("--exceptions", type=Path, help="exceptions@1 file of accepted risks (owner, reason, expiry)")
    asm.add_argument("--as-of", help="date the exceptions are checked against (YYYY-MM-DD, default today)")
    asm.add_argument("--path-prefix", default="", help="path of --scope from the repository root, e.g. apps/api; "
                     "keeps finding IDs and exceptions equal to a whole-repository scan")
    asm.add_argument("--split", default="", metavar="DIR,DIR",
                     help="assess each part on its own and merge, e.g. 'apps/*,packages'; the root gets an agent-harness pass")
    asm.add_argument("--host-evidence", action="append", default=[], type=Path, metavar="FILE",
                     help="host-evidence@1 JSON from the host-evidence command; repeatable")
    asm.add_argument("--max-manifest-files", type=int, help=f"Kubernetes files to read (default {assess.LIMITS['max_manifest_files']})")
    asm.add_argument("--guards", action="append", default=[], metavar="NAME,NAME", help="project authorization helpers to treat as guards, comma separated (also read from `.osa.toml` [route-audit] guards)")
    asm.add_argument("--max-skill-files", type=int, help=f"unique agent skill files to read (default {assess.LIMITS['max_skill_files']})")
    asm.add_argument("--max-source-files", type=int, help=f"source files each code analyzer reads (default {limits.SOURCE_FILES}, ceiling {limits.SOURCE_FILES_CEILING})")
    asm.add_argument("--libraries", action="append", default=[], metavar="NAME,NAME", help="data libraries the project uses, comma separated; `name=family` for an in-house one (family: document-db, sql, other-datastore). Also read from `.osa.toml` [stack] libraries")
    asm.add_argument("--local-dev", action="append", default=[], metavar="GLOB,GLOB", help="Compose files that only run on developer machines, as repository-relative globs. Their secret and port findings stay listed at low. Also read from `.osa.toml` [context] local_development")
    asm.add_argument("--no-pdf", action="store_true", help="skip the PDF copies of the findings report and the plan")
    asm.add_argument("--include-ignored", action="store_true",
                     help="also analyze paths the repository's .gitignore excludes (default: list them as local-only)")
    asm.add_argument("--max-skill-file-kb", type=int, help=f"largest agent skill file to read, in KB (default {assess.LIMITS['max_skill_file_kb']})")
    hev = commands.add_parser("host-evidence", help="parse read-only host command output (sshd -T, ufw status verbose, ss -tlnH)")
    hev.add_argument("--sshd", type=Path, help="output of `sshd -T`")
    hev.add_argument("--ufw", type=Path, help="output of `ufw status verbose`")
    hev.add_argument("--listening", type=Path, help="output of `ss -tlnH`")
    hev.add_argument("--host", help="host label shown in the reports, e.g. prod-vps")
    rplan = commands.add_parser("remediation-plan", help="write the findings and correction plan to approve before fixing")
    rplan.add_argument("assessment", type=Path)
    rplan.add_argument("--out", type=Path, required=True)
    rplan.add_argument("--lang", choices=("en", "pt"), default="en")
    rplan.add_argument("--no-pdf", action="store_true")
    frep = commands.add_parser("findings-report", help="render the HTML findings report from an assessment.json")
    frep.add_argument("assessment", type=Path)
    frep.add_argument("--out", type=Path, required=True)
    frep.add_argument("--lang", choices=("en", "pt"), default="en")
    frep.add_argument("--no-pdf", action="store_true")
    xrep = commands.add_parser("fixes-report", help="compare two assessments and render the HTML fixes report")
    xrep.add_argument("--before", type=Path, required=True)
    xrep.add_argument("--after", type=Path, required=True)
    xrep.add_argument("--out", type=Path, required=True)
    xrep.add_argument("--json", type=Path, help="also write the comparison as JSON")
    xrep.add_argument("--lang", choices=("en", "pt"), default="en")
    xrep.add_argument("--no-pdf", action="store_true", help="skip the PDF copy written next to --out")
    xrep.add_argument("--manual", type=Path, help="findings confirmed and fixed by hand: a markdown checklist "
                      "(`- [x] ID | severity | path:line | title | evidence`) or manual-findings@1 JSON")
    limp = commands.add_parser("ledger-import", help="turn a markdown checklist or table of manual findings into manual-findings@1 JSON")
    limp.add_argument("ledger", type=Path)
    limp.add_argument("--out", type=Path, required=True)
    sig = commands.add_parser("sigma-check", help="validate one Sigma rule or a scoped directory of Sigma rules")
    sig.add_argument("rule", nargs="?")
    sig.add_argument("--scope", type=Path, required=True)
    soc = commands.add_parser("soc-correlate", help="fuse Wazuh, Suricata, or OCSF JSONL alerts into investigation cases")
    soc.add_argument("source", choices=soc_fusion.SOURCES)
    soc.add_argument("report")
    soc.add_argument("--scope", type=Path, required=True)
    wf = commands.add_parser("verify-workflow", help="verify hash-chain consistency, optional external head anchor, approval refs, and input freshness")
    wf.add_argument("ledger")
    wf.add_argument("--artifact", action="append", default=[], help="relative input artifact file to verify freshness")
    wf.add_argument("--expected-head", default=None, help="externally anchored 64-hex SHA-256 of the final step")
    wf.add_argument("--scope", type=Path, required=True)
    pqc = commands.add_parser("pqc-plan", help="build a 5-wave NIST IR 8547 / UK NCSC post-quantum migration plan")
    pqc.add_argument("--scope", type=Path, required=True)
    pqc.add_argument("--handshake", action="append", default=[], help="relative normalized handshake-evidence@1 JSON file")
    pqc.add_argument("--x509", action="append", default=[], help="relative normalized x509-evidence@1 JSON file")
    pqc.add_argument("--max-files", type=int, help=f"source files to read (default {limits.SOURCE_FILES}, ceiling {limits.SOURCE_FILES_CEILING})")
    inst = commands.add_parser("install", help="install Open Security Agent plugin files into a project")
    inst.add_argument("--client", choices=installer.SUPPORTED_CLIENTS, default="all")
    inst.add_argument("--project", type=Path, default=Path.cwd())
    inst.add_argument("--force", action="store_true", help="overwrite differing existing plugin files")
    commands.add_parser("replay-demo", help="replay bundled synthetic security telemetry")
    commands.add_parser("demo", help="run review and retest against two bundled manifests")
    summary = commands.add_parser("phase-summary", help="merge phased control evidence at one revision")
    summary.add_argument("--inventory", action="append", required=True)
    summary.add_argument("--artifact", action="append", default=[])
    summary.add_argument("--scope", required=True, type=Path)
    public = commands.add_parser("public-response", help="review supplied headers or observe one authorized HTTPS root")
    choice = public.add_mutually_exclusive_group(required=True)
    choice.add_argument("--artifact", help="relative JSON file with status and header pairs")
    choice.add_argument("--authorized-host", help="operator-authorized DNS name for one HEAD / request")
    public.add_argument("--scope", type=Path)
    arep = commands.add_parser("authz-replay", help="run loopback differential authorization checks or review an offline capture")
    achoice = arep.add_mutually_exclusive_group(required=True)
    achoice.add_argument("--spec", help="relative authz-spec@1 JSON file for loopback or authorized replay")
    achoice.add_argument("--capture", help="relative authz-capture@1 JSON file for offline evaluation")
    arep.add_argument("--scope", type=Path, required=True)
    arep.add_argument("--authorized-host", default=None, help="exact non-loopback host explicitly authorized for local container testing")

    eng = commands.add_parser("engagement", help="authorized offensive engagement: dual graph, evidence ledger and the planner-executor loop (ARTEX methodology)")
    eng_actions = eng.add_subparsers(dest="action", required=True)

    def _eng(name, help_text):
        sub = eng_actions.add_parser(name, help=help_text)
        sub.add_argument("--store", type=Path, required=True, help="engagement store directory (outside the target repo)")
        return sub

    e_init = _eng("init", "create an engagement store")
    e_init.add_argument("--name", required=True)
    e_init.add_argument("--operator", default=None)
    e_auth = _eng("authorize", "record the signed scope, window and rules of engagement")
    e_auth.add_argument("--scope", required=True, help="comma-separated hosts, IPs, CIDRs or URLs")
    e_auth.add_argument("--window-start", default=None)
    e_auth.add_argument("--window-end", default=None)
    e_auth.add_argument("--approver", required=True)
    e_auth.add_argument("--destructive", action="store_true", help="rules of engagement permit intrusive/destructive steps")
    e_auth.add_argument("--data-extraction", action="store_true")
    e_auth.add_argument("--no-rate-limit", action="store_true")
    e_goal = _eng("goal", "add a goal")
    e_goal.add_argument("--text", required=True)
    e_asset = _eng("asset", "add an asset")
    e_asset.add_argument("--kind", required=True)
    e_asset.add_argument("--value", required=True)
    e_asset.add_argument("--label", default=None)
    e_run = _eng("run", "advance the planner-executor loop until it needs approval, input, or is done")
    e_run.add_argument("--sources", default="", help="comma-separated scanner export files to ingest")
    e_run.add_argument("--export-base", type=Path, default=None, help="base directory the --sources are relative to")
    e_run.add_argument("--auto-approve", action="store_true", help="approve active steps the gate admits, recording the note; still fail-closed on scope, window, RoE and budget")
    e_run.add_argument("--note", default="auto-approved within recorded rules of engagement")
    e_appr = _eng("approve", "approve one planned active intent")
    e_appr.add_argument("--intent", required=True)
    e_appr.add_argument("--approver", required=True)
    e_appr.add_argument("--note", default=None)
    e_rec = _eng("record", "write back an executed intent's result")
    e_rec.add_argument("--intent", required=True)
    e_rec.add_argument("--result", required=True)
    e_fact = _eng("fact", "record a fact with verbatim evidence")
    e_fact.add_argument("--statement", required=True)
    e_fact.add_argument("--source", required=True, choices=engagement.FACT_SOURCES)
    e_fact.add_argument("--confidence", required=True, choices=engagement.CONFIDENCE)
    e_fact.add_argument("--evidence", required=True)
    e_fact.add_argument("--asset", default=None)
    e_fact.add_argument("--kind", default="observation")
    e_find = _eng("finding", "report a confirmed finding")
    e_find.add_argument("--vulnclass", required=True)
    e_find.add_argument("--name", required=True)
    e_find.add_argument("--severity", required=True, choices=engagement.SEVERITIES)
    e_find.add_argument("--summary", required=True)
    e_find.add_argument("--assets", required=True, help="comma-separated asset ids")
    e_bind = _eng("bind", "bind evidence to a finding by role")
    e_bind.add_argument("--finding", required=True)
    e_bind.add_argument("--role", required=True, choices=engagement.EVIDENCE_ROLES)
    e_bind.add_argument("--evidence-text", default=None)
    e_bind.add_argument("--evidence-id", default=None)
    e_bind.add_argument("--note", default=None)
    e_prove = _eng("prove", "prove a goal from a fact or finding (fail-closed)")
    e_prove.add_argument("--goal", required=True)
    e_prove.add_argument("--evidence", required=True, help="a fact id or finding id")
    e_prove.add_argument("--reason", required=True)
    e_status = _eng("status", "print the engagement status as JSON")
    e_report = _eng("report", "write the engagement report as Markdown")
    e_report.add_argument("--out", default=None, help="write to this file instead of stdout")
    e_kill = _eng("kill", "stop the engagement (kill switch)")
    e_kill.add_argument("--reason", default="operator kill switch")
    e_kill.add_argument("--actor", default=None)

    args = parser.parse_args()
    if args.command == "engagement":
        _engagement(args)
        return
    if args.command == "index":
        rebuild()
        return
    if args.command in ("list", "search"):
        db = database()
        try:
            data = catalog.catalog(db,args.domain) if args.command=="list" else catalog.search(db,args.query,args.limit,args.domain)
        finally:
            db.close()
    elif args.command == "phase-summary":
        if len(args.inventory) > 3 or len(args.artifact) > assessment.MAX_ARTIFACTS:
            parser.error("Supply at most three inventories and eight artifacts")
        data = assessment.phase_summary([read_scoped(args.scope, name, limit=256 * 1024) for name in args.inventory],
                                        [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES)
                                         for name in args.artifact])
    elif args.command == "public-response":
        if args.artifact and args.scope is None:
            parser.error("--artifact requires --scope")
        data = (public_response.offline(read_scoped(args.scope, args.artifact, limit=65536)) if args.artifact
                else public_response.observe(args.authorized_host))
    elif args.command == "authz-replay":
        if args.capture:
            data = authz_replay.evaluate_capture(read_scoped(args.scope, args.capture, limit=256 * 1024))
        else:
            data = authz_replay.run_spec(read_scoped(args.scope, args.spec, limit=256 * 1024),
                                         allow_host=args.authorized_host)
    elif args.command == "retrieve":
        with closing(database()) as db:
            data = catalog.retrieve(db, args.query, args.limit, args.domain)
    elif args.command == "scan":
        data = finding.scan(args.tool, read_scoped(args.scope, args.report))
        if args.format == "sarif":
            data = finding.sarif(data)
    elif args.command == "blackbox":
        ledger = blackbox.build(args.scope, args.exports)
        _write(args.out, json.dumps(ledger, indent=2, ensure_ascii=False) + "\n")
        if args.md:
            _write(args.md, blackbox.markdown(ledger))
        dropped = blackbox.dropped(ledger["sources"])
        if dropped:
            print("Some exports produced no rows and were recorded with a reason: "
                  + "; ".join(f"{item['path']} ({item['reason']})" for item in dropped), file=sys.stderr)
        data = {"ledger": str(args.out), "surfaces": len(ledger["surfaces"]),
                "sources": len(ledger["sources"]), "dropped": len(dropped)}
    elif args.command == "scan-secrets":
        data = secret_scan.scan(args.gitleaks, args.scope, args.source)
        if args.format == "sarif":
            data = finding.sarif(data["report"])
    elif args.command == "verify":
        data = finding.verify(finding.parse(read_scoped(args.scope, args.report)),
                              read_scoped(args.scope, args.original))
    elif args.command in ("compare-findings", "retest"):
        before = finding.parse(read_scoped(args.scope, args.before))
        after = finding.parse(read_scoped(args.scope, args.after))
        if args.command == "retest":
            data = finding.retest(before, after, args.finding_id, args.before_result, args.after_result)
        else:
            data = finding.compare_reports(before, after)
    elif args.command == "coverage":
        if args.ledger is None:
            data = coverage.capabilities()
        else:
            if args.scope is None:
                parser.error("coverage requires --scope when a ledger is supplied")
            data = coverage.assess(finding.parse(read_scoped(args.scope, args.ledger)))
    elif args.command == "assessment-plan":
        with closing(database()) as db:
            data = assessment.plan(db, read_scoped(args.scope, args.inventory))
    elif args.command in ("verify-assessment", "final-report"):
        if len(args.artifact) > assessment.MAX_ARTIFACTS:
            parser.error("Supply at most eight evidence documents")
        artifacts = [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES) for name in args.artifact]
        if args.command == "verify-assessment":
            data = assessment.verify_evidence(read_scoped(args.scope, args.inventory), artifacts)
        else:
            pair = [read_scoped(args.scope, name) for name in args.retest_manifests] if args.retest_manifests else None
            data = final_report.assemble(read_scoped(args.scope, args.ledger), artifacts, pair)
            if args.out:
                text = final_report.markdown(data, args.lang)
                _write(args.out, text)
                written = {"handoff": str(args.out)}
                if not args.no_pdf:
                    written["pdf"] = str(_write_pdf(args.out, pdf.from_markdown(text)))
                data = dict(written, counts=data["counts"])
            elif args.format == "markdown":
                print(final_report.markdown(data, args.lang))
                return
    elif args.command == "telemetry-summary":
        data = telemetry.summarize(args.source, read_scoped(args.scope, args.report, limit=telemetry.MAX_BYTES))
    elif args.command == "dockerfile":
        if args.source is None:
            data = dockerfile.audit_directory(args.scope, max_files=args.max_files, image_digests=args.image_digests)
            if not data["complete"]:
                print(f"Incomplete review: stopped after {data['files_scanned']} Dockerfiles, "
                      f"{data['files_skipped']['limit-reached']} not read. Narrow --scope or raise --max-files.",
                      file=sys.stderr)
        else:
            data = dockerfile.analyze(read_scoped(args.scope, args.source, limit=dockerfile.MAX_BYTES),
                                      args.source, image_digests=args.image_digests)
    elif args.command == "crypto-inventory":
        if args.source is None:
            data = crypto_inventory.inventory_directory(
                args.scope, max_files=args.max_files,
                production_only=args.production_only, ignore_comments=args.ignore_comments,
            )
            _warn_incomplete("inventory", data)
        else:
            data = crypto_inventory.inventory(
                read_scoped(args.scope, args.source, limit=crypto_inventory.MAX_BYTES),
                args.source, ignore_comments=args.ignore_comments or args.production_only,
            )
        if args.format == "cbom":
            data = crypto_inventory.to_cbom(data)
    elif args.command == "compare-crypto-inventory":
        before = finding.parse(read_scoped(args.scope, args.before))
        after = finding.parse(read_scoped(args.scope, args.after))
        data = crypto_inventory.compare_inventories(before, after)
    elif args.command == "cbom-triage":
        data = crypto_evidence.import_cbom(read_scoped(args.scope, args.report, limit=crypto_evidence.MAX_BYTES))
    elif args.command == "handshake-evidence":
        data = crypto_evidence.inspect_handshake(
            args.source, read_scoped(args.scope, args.report, limit=crypto_evidence.MAX_BYTES))
    elif args.command == "x509-evidence":
        data = crypto_evidence.inspect_x509_pem(
            read_scoped(args.scope, args.pem, limit=crypto_evidence.MAX_PEM_BYTES), args.pem)
    elif args.command == "discover":
        report = discover.discover_repository(args.scope, max_files=args.max_files)
        _warn_incomplete("discovery", report)
        data = (discover.to_assessment_inventory(report, revision=args.revision, mode=args.mode)
                if args.emit_inventory else report)
    elif args.command == "validate-findings":
        if len(args.artifact) > assessment.MAX_ARTIFACTS:
            parser.error("Supply at most eight evidence documents")
        artifacts = [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES) for name in args.artifact]
        data = findings_ledger.validate_findings(read_scoped(args.scope, args.findings), artifacts, as_of=args.as_of)
    elif args.command == "skill-audit":
        data = skill_audit.audit_skills_directory(args.scope)
    elif args.command == "agent-config":
        baseline = finding.parse(read_bounded(args.baseline)) if args.baseline else None
        data = agent_config.audit_agent_config(args.scope, baseline=baseline)
    elif args.command == "edge-config":
        data = edge_config.audit_directory(args.scope)
    elif args.command == "compose":
        data = compose.audit_directory(args.scope, local_development=args.local_dev)
    elif args.command == "libraries":
        data = libraries.detect(args.scope, libraries=args.libraries, max_files=args.max_files)
        _warn_incomplete("library inventory", data)
    elif args.command == "route-audit":
        data = route_audit.audit_routes(args.scope, max_files=args.max_files, guards=args.guards)
        _warn_incomplete("route audit", data)
    elif args.command == "assess":
        scope, out = args.scope.resolve(), args.out.resolve()
        if out == scope or scope in out.parents:
            parser.error("--out must be outside --scope, or later assessments would read their own reports")
        exports = []
        for spec in args.scanner:
            tool, sep, path = spec.partition("=")
            if not sep or not path:
                parser.error("--scanner expects TOOL=FILE")
            exports.append((tool, read_bounded(Path(path))))
        accepted = finding.parse(read_bounded(args.exceptions)) if args.exceptions else None
        caps = {"max_manifest_files": args.max_manifest_files, "max_skill_file_kb": args.max_skill_file_kb,
                "max_skill_files": args.max_skill_files, "max_source_files": args.max_source_files}
        hosts = [host_evidence.load(read_bounded(path)) for path in args.host_evidence]
        common = dict(name=args.name, revision=args.revision, scanner_exports=exports, exceptions=accepted,
                      as_of=args.as_of, limits=caps, host_reports=hosts, guards=args.guards,
                      include_ignored=args.include_ignored, libraries_declared=args.libraries,
                      local_development=args.local_dev)
        if args.split:
            if args.path_prefix:
                parser.error("--split already records each part's path; drop --path-prefix")
            report = assess.assess_split(args.scope, args.split.split(","), **common)
        else:
            report = assess.assess(args.scope, prefix=args.path_prefix, **common)
        out.mkdir(parents=True, exist_ok=True)
        _write(out / "assessment.json", json.dumps(report, indent=2, ensure_ascii=False))
        _write(out / "findings-report.html", html_reports.findings_report(report, args.lang))
        plan_text = remediation.plan_markdown(report, args.lang)
        _write(out / "remediation-plan.md", plan_text)
        if not args.no_pdf:
            _write_pdf(out / "findings-report.pdf", pdf_reports.findings_pdf(report, args.lang))
            _write_pdf(out / "remediation-plan.pdf", pdf.from_markdown(plan_text))
        if not report["complete"]:
            print("Incomplete assessment, limits reached: " + "; ".join(report["limits_reached"])
                  + ". Raise the limit that was reached (--max-source-files for `files>N`) or use --split; "
                  "fixes in the affected analyzers cannot be confirmed later.", file=sys.stderr)
        data = {"assessment": str(out / "assessment.json"), "report": str(out / "findings-report.html"),
                "plan": str(out / "remediation-plan.md"),
                **({} if args.no_pdf else {"pdf": [str(out / "findings-report.pdf"), str(out / "remediation-plan.pdf")]}),
                "target": report["target"],
                "complete": report["complete"], "limits_reached": report["limits_reached"],
                "data_libraries": (report.get("stack") or {}).get("families", {}),
                "not_applicable": {k: v["candidates"] for k, v in (report.get("not_applicable") or {}).items()},
                "summary": {k: v for k, v in report["summary"].items() if k != "top_files"}}
    elif args.command == "host-evidence":
        inputs = {name: read_bounded(path) for name, path in (("sshd", args.sshd), ("ufw", args.ufw),
                                                              ("listening", args.listening)) if path}
        data = host_evidence.collect(inputs, host=args.host)
    elif args.command == "remediation-plan":
        plan_text = remediation.plan_markdown(assess.load(args.assessment), args.lang)
        _write(args.out, plan_text)
        data = {"plan": str(args.out)}
        if not args.no_pdf:
            data["pdf"] = str(_write_pdf(args.out, pdf.from_markdown(plan_text)))
    elif args.command == "findings-report":
        loaded = assess.load(args.assessment)
        _write(args.out, html_reports.findings_report(loaded, args.lang))
        data = {"report": str(args.out)}
        if not args.no_pdf:
            data["pdf"] = str(_write_pdf(args.out, pdf_reports.findings_pdf(loaded, args.lang)))
    elif args.command == "fixes-report":
        manual = manual_findings.load(read_bounded(args.manual)) if args.manual else None
        comparison = assess.compare(assess.load(args.before), assess.load(args.after), manual=manual)
        _write(args.out, html_reports.fixes_report(comparison, args.lang))
        if not args.no_pdf:
            _write_pdf(args.out, pdf_reports.fixes_pdf(comparison, args.lang))
        if args.json:
            _write(args.json, json.dumps(comparison, indent=2, ensure_ascii=False))
        data = {"report": str(args.out), "fix_rate": comparison["fix_rate"], "verification": comparison["verification"],
                "counts": comparison["counts"], "warnings": comparison["warnings"]}
        if "combined" in comparison:
            data["combined"] = {k: v for k, v in comparison["combined"].items() if k != "basis"}
    elif args.command == "ledger-import":
        document = manual_findings.load(read_bounded(args.ledger))
        _write(args.out, json.dumps(document, indent=2, ensure_ascii=False))
        data = {"manual_findings": str(args.out), **manual_findings.summarize(document)}
    elif args.command == "taint-slice":
        data = taint_slice.slice_repository(args.scope, max_files=args.max_files, libraries_declared=args.libraries)
        _warn_incomplete("slice", data)
    elif args.command == "sigma-check":
        if args.rule is None:
            data = sigma_check.validate_sigma_directory(args.scope)
        else:
            data = sigma_check.validate_sigma(
                read_scoped(args.scope, args.rule, limit=sigma_check.MAX_BYTES), args.rule)
    elif args.command == "soc-correlate":
        data = soc_fusion.fuse_alerts(
            args.source, read_scoped(args.scope, args.report, limit=soc_fusion.MAX_BYTES))
    elif args.command == "verify-workflow":
        artifacts = [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES) for name in args.artifact]
        data = soc_fusion.verify_workflow_ledger(
            read_scoped(args.scope, args.ledger), artifacts, expected_head_sha256=args.expected_head)
    elif args.command == "pqc-plan":
        hs_reports = [finding.parse(read_scoped(args.scope, name)) for name in args.handshake]
        x509_reports = [finding.parse(read_scoped(args.scope, name)) for name in args.x509]
        data = pqc_readiness.build_pqc_plan(
            args.scope, handshake_reports=hs_reports, x509_reports=x509_reports, max_files=args.max_files)
    elif args.command == "install":
        data = installer.install_plugin(args.client, args.project, args.force)
    elif args.command == "replay-demo":
        data = replay_demo()
    elif args.command == "review":
        raw = read_bounded(args.manifest)
        manifest, digest = manifests.read_manifest(raw, Path(args.manifest).suffix)
        data = audit(manifest, args.profile, image_digests=args.image_digests,
                     source_sha256=digest, readonly_root=args.readonly_root)
    elif args.command == "review-manifests":
        data = manifests.review_directory(args.scope, profile=args.profile,
                                          image_digests=args.image_digests,
                                          readonly_root=args.readonly_root)
        if not data["complete"]:
            print("Incomplete review: " + ", ".join(f"{k}={v}" for k, v in data["files_skipped"].items())
                  + ". Install the yaml extra to read YAML: pip install \"open-security-agent[yaml]\".",
                  file=sys.stderr)
    elif args.command == "review-cluster":
        data = audit_cluster(read_bounded(args.manifest))
    elif args.command == "retest-manifests":
        before, before_digest = manifests.read_manifest(
            read_scoped(args.scope, args.before), Path(args.before).suffix)
        after, after_digest = manifests.read_manifest(
            read_scoped(args.scope, args.after), Path(args.after).suffix)
        data = retest_manifests(before, after, before_sha256=before_digest,
                                after_sha256=after_digest)
    elif args.command == "retest-cluster":
        data = retest_cluster_manifests(*(read_scoped(args.scope, name) for name in (args.before, args.after)))
    elif args.command == "sarif":
        data = triage(read_bounded(args.report))
    elif args.command == "aws-findings":
        data = triage_aws(read_bounded(args.report))
    elif args.command == "bandit-findings":
        data = triage_bandit(read_bounded(args.report))
    elif args.command == "compare":
        data = compare(*(finding.parse(read_bounded(p)) for p in (args.before, args.after)))
    else:
        old, new = [audit((catalog.ROOT/"examples"/stage/"pod.json").read_bytes()) for stage in ("before","after")]
        data = {"resource": old["resource"], "changes": [r for r in compare(old,new) if r["outcome"]!="unchanged"]}
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _engagement(args):
    """Run one engagement sub-action. Prints JSON for machine steps, Markdown for the report."""
    from .orchestrator import Orchestrator
    if args.action == "init":
        eng = engagement.Engagement.create(args.store, name=args.name, operator=args.operator)
        print(json.dumps(eng.status(), indent=2, ensure_ascii=False))
        return
    eng = engagement.Engagement.load(args.store)
    if args.action == "authorize":
        roe = {"destructive": args.destructive, "data_extraction": args.data_extraction,
               "rate_limited": not args.no_rate_limit}
        record = eng.authorize(scope=[s for s in args.scope.split(",") if s.strip()],
                               window_start=args.window_start, window_end=args.window_end,
                               roe=roe, approver=args.approver)
        print(json.dumps({"authorized": True, "scope": [e["raw"] for e in record["scope"]], "roe": roe},
                         indent=2, ensure_ascii=False))
    elif args.action == "goal":
        print(json.dumps({"goal": eng.add_goal(args.text)}, ensure_ascii=False))
    elif args.action == "asset":
        print(json.dumps({"asset": eng.add_asset(kind=args.kind, value=args.value, label=args.label)}, ensure_ascii=False))
    elif args.action == "run":
        sources = [s for s in args.sources.split(",") if s.strip()]
        approver = None
        if args.auto_approve:
            def approver(_plan, _note=args.note):
                return _note
            approver.actor = eng.doc.get("operator")
        events = Orchestrator(eng).run(sources=sources, export_base=args.export_base, approver=approver)
        print(json.dumps({"events": events, "status": eng.status()}, indent=2, ensure_ascii=False))
        pending = [e for e in events if e["event"] == "awaiting-approval"]
        if pending:
            print(f"Awaiting approval for intent {pending[-1]['intent']} "
                  f"({pending[-1].get('action')}). Approve it, record the result, then run again.",
                  file=sys.stderr)
    elif args.action == "approve":
        eng.approve_intent(args.intent, approver=args.approver, note=args.note)
        print(json.dumps({"approved": args.intent}, ensure_ascii=False))
    elif args.action == "record":
        eng.record_intent_result(args.intent, result=args.result)
        print(json.dumps({"recorded": args.intent}, ensure_ascii=False))
    elif args.action == "fact":
        fid = eng.record_fact(statement=args.statement, source=args.source, confidence=args.confidence,
                              evidence=args.evidence, asset_id=args.asset, kind=args.kind)
        print(json.dumps({"fact": fid}, ensure_ascii=False))
    elif args.action == "finding":
        fid = eng.report_finding(vulnclass=args.vulnclass, name=args.name, severity=args.severity,
                                 summary=args.summary, asset_ids=[a for a in args.assets.split(",") if a.strip()])
        print(json.dumps({"finding": fid, "proven": eng.finding_is_proven(fid)}, ensure_ascii=False))
    elif args.action == "bind":
        eng.bind_finding_evidence(args.finding, content=args.evidence_text, evidence_id=args.evidence_id,
                                  role=args.role, note=args.note)
        print(json.dumps({"bound": args.finding, "proven": eng.finding_is_proven(args.finding)}, ensure_ascii=False))
    elif args.action == "prove":
        ok, reason = eng.prove_goal(args.goal, evidence_ref=args.evidence, reason=args.reason)
        print(json.dumps({"proven": ok, "reason": reason}, ensure_ascii=False))
        if not ok:
            sys.exit(reason)
    elif args.action == "status":
        print(json.dumps(eng.status(), indent=2, ensure_ascii=False))
    elif args.action == "report":
        text = eng.markdown()
        if args.out:
            _write(args.out, text)
        else:
            print(text)
    elif args.action == "kill":
        eng.kill(actor=args.actor, reason=args.reason)
        print(json.dumps({"killed": True, "reason": args.reason}, ensure_ascii=False))


def _warn_incomplete(what, report):
    """Say on stderr which limit stopped an analyzer and how to read the rest."""
    if report.get("complete", True):
        return
    reached = ", ".join(report.get("limits_reached") or []) or "a limit"
    hint = limits.hint(report)
    print(f"Incomplete {what}: {reached} reached." + (f" {hint}" if hint else ""), file=sys.stderr)


def _write_pdf(path, payload):
    """Write PDF bytes next to `path` (same name, .pdf); returns the PDF path."""
    target = Path(path).with_suffix(".pdf")
    if target.is_symlink() or target.is_dir():
        raise ValueError(f"Refusing to write report to {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)
    return target


def _write(path, text):
    path = Path(path)
    if path.is_symlink() or path.is_dir():
        raise ValueError(f"Refusing to write report to {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def entrypoint():
    # Agents capture output through a pipe. On Windows that pipe defaults to a legacy
    # code page, which cannot encode some characters in the catalog.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        main()
    except (OSError, ValueError, RecursionError, sqlite3.Error) as e:
        sys.exit(str(e))


if __name__ == "__main__":
    entrypoint()
