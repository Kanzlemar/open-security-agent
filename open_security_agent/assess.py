"""Build a static assessment and compare it with a later revision.

Finding IDs survive line-number changes. File hashes let the comparison
distinguish a changed file from a finding that disappeared on a second scan.
"""
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path

from . import scope_walk
from . import (__version__, agent_config, compose, edge_config, manual_findings, crypto_inventory, discover, dockerfile, finding, host_evidence,
               libraries, limits as file_limits, manifests, route_audit, risk_exceptions, sigma_check, skill_audit, taint_slice)
from .inputs import is_link, read_bounded, read_scoped

SCHEMA = "open-security-agent/assessment@1"
COMPARE_SCHEMA = "open-security-agent/assessment-comparison@1"
SEVERITIES = ("critical", "high", "medium", "low", "unrated", "info")
MAX_MANIFEST_FILES = 200_000
SOURCE_SUFFIXES = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rb", ".php", ".cs", ".rs",
    ".c", ".cc", ".cpp", ".h", ".swift", ".scala", ".yml", ".yaml", ".json", ".toml", ".tf", ".hcl", ".xml",
    ".properties", ".conf", ".ini", ".env", ".pem", ".crt", ".key", ".pub", ".sh", ".ps1", ".sql", ".html",
    ".md", ".mdc", ".dockerfile", "",
})
MISUSE_SEVERITY = {
    "private-key-material": "high", "tls-verification-disabled": "high", "jwt-none-algorithm": "high",
    "jwt-mixed-algorithms": "high", "weak-key-size": "medium", "weak-public-key": "medium",
}
SCANNERS = ("checkov", "gitleaks", "kubescape", "nuclei", "osv", "semgrep", "trivy")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _file_manifest(root, prefix=""):
    """Relative path -> SHA-256 for the source and configuration files under the scope."""
    files = {}
    truncated = False
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d))
        for name in sorted(filenames):
            path = current_path / name
            if is_link(path) or path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            rel = finding.relative_location(path.relative_to(root).as_posix())
            if rel is None:
                continue
            if len(files) >= MAX_MANIFEST_FILES:
                truncated = True
                break
            try:
                content = read_scoped(root, path.relative_to(root).as_posix(), limit=8 * 1024 * 1024)
                files[f"{prefix}/{rel}" if prefix else rel] = hashlib.sha256(content).hexdigest()
            except (OSError, ValueError):
                continue
        if truncated:
            break
    return files, truncated


class _Collector:
    def __init__(self, prefix=""):
        self.findings = []
        self.seen = {}
        self.prefix = prefix

    def p(self, path):
        """Path as seen from the repository root, so IDs and exceptions survive scanning one part at a time."""
        return f"{self.prefix}/{path}" if self.prefix and path else path

    def add(self, analyzer, category, severity, key, *, cwe=None, path=None, line=None, title_detail=None, detail=None, extra=None):
        base = "|".join(str(part) for part in (analyzer, category, *key))
        ordinal = self.seen.get(base, 0)
        self.seen[base] = ordinal + 1
        item = {
            "id": hashlib.sha256(f"{base}|{ordinal}".encode("utf-8")).hexdigest()[:20],
            "analyzer": analyzer,
            "category": category,
            "severity": severity if severity in SEVERITIES else "unrated",
            "cwe": cwe,
            "path": path,
            "line": line,
            "subject": title_detail,
            "detail": detail,
        }
        if extra:
            item.update(extra)
        self.findings.append(item)


def _taint(collector, report):
    for f in report["findings"]:
        severity = {"high": "high", "medium": "medium"}.get(f["severity"], "low")
        chain = " → ".join(f["chain"]) if f["chain"] else None
        detail = {"source": f"{collector.p(f['source']['path'])}:{f['source']['line']}", "chain": chain,
                  "sanitizers": f["sanitizers"], "sanitized": f["sanitized"]}
        if f.get("data_layer"):
            detail["data_layer"] = f["data_layer"]
        if f.get("confidence"):
            detail["confidence"] = f["confidence"]
        collector.add(
            "taint-slice", f["category"], severity,
            (collector.p(f["sink"]["path"]), collector.p(f["source"]["path"]), f["source"]["kind"], tuple(f["chain"])),
            cwe=f["cwe"], path=collector.p(f["sink"]["path"]), line=f["sink"]["line"],
            title_detail=None, detail=detail)


def _routes(collector, report):
    for f in report["findings"]:
        category = "missing-auth-guard" if f["signal"] == "missing-neighbor-guard" else "guard-from-global-middleware"
        sibling = f.get("guarded_sibling") or {}
        collector.add(
            "route-audit", category, f["severity"], (f["method"], f["path"], collector.p(f["file"])),
            cwe=f["cwe"], path=collector.p(f["file"]), line=f["line"], title_detail=f"{f['method']} {f['path']}",
            detail={"guarded_sibling": f"{sibling.get('method', '')} {sibling.get('path', '')}".strip() or None,
                    "object_scoped": f["object_scoped"], "confidence": f.get("confidence"),
                    "identity_read": f.get("identity_read"), "guidance": f.get("guidance")})


def _crypto(collector, report):
    for entry in report["files"]:
        path = collector.p(entry["path"])
        for signal in entry.get("misuse_signals", []):
            if "signal" not in signal:
                continue
            collector.add(
                "crypto-inventory", signal["signal"], MISUSE_SEVERITY.get(signal["signal"], "medium"),
                (path, signal.get("key") or signal.get("bits") or ""), cwe=signal.get("cwe"), path=path,
                line=signal.get("line"), title_detail=signal["signal"],
                detail={"bits": signal.get("bits")} if signal.get("bits") else None)
        grouped = {}
        for cand in entry.get("candidates", []):
            if cand.get("in_comment") or cand["class"] not in ("classically-weak", "quantum-vulnerable", "pre-standard-post-quantum"):
                continue
            if cand["class"] == "classically-weak" and cand.get("protocol_required"):
                continue  # the remote protocol fixes the algorithm; nothing in this code can change it
            grouped.setdefault((cand["class"], cand["algorithm"]), []).append(cand["line"])
        for (klass, algorithm), lines in sorted(grouped.items()):
            category = {"classically-weak": "weak-algorithm", "quantum-vulnerable": "post-quantum-migration",
                        "pre-standard-post-quantum": "pre-standard-pqc"}[klass]
            severity = {"weak-algorithm": "low", "post-quantum-migration": "info", "pre-standard-pqc": "low"}[category]
            collector.add(
                "crypto-inventory", category, severity, (path, algorithm),
                cwe="CWE-327", path=path, line=lines[0], title_detail=algorithm,
                detail={"occurrences": len(lines)})


def _manifests(collector, report):
    for obj in report["objects"]:
        for row in obj["review"]:
            collector.add(
                "review-manifests", "kubernetes-misconfiguration", "medium",
                (collector.p(obj["path"]), obj["resource"], row["rule"], row["at"]),
                path=collector.p(obj["path"]), line=None, title_detail=f"{row['rule']} {obj['resource']}",
                detail={"rule": row["rule"], "field": row["at"], "observed": row.get("observed"),
                        "guidance": row.get("guidance")})


# In a configuration file agent-config has parsed, its structural rules replace these line patterns.
STRUCTURALLY_REVIEWED = frozenset({
    "curl-pipe-shell", "powershell-cradle-or-encoded", "process-substitution-exec", "encoded-payload-exec",
    "unpinned-remote-runner", "staged-download-and-exec", "secret-env-harvest",
})


def _dockerfiles(collector, report):
    for f in report["findings"]:
        collector.add(
            "dockerfile", f"dockerfile-{f['rule']}", f["severity"], (f["path"], f["line"], f["rule"]),
            cwe=f["cwe"], path=collector.p(f["path"]), line=f["line"], title_detail=f["observed"],
            detail={"rule": f["rule"], "guidance": f["guidance"]})


def _as_of_date(value):
    """The exceptions/EOL reference date as YYYY-MM-DD, or None for today."""
    if not value:
        return None
    return str(value)[:10]


def _rule_findings(collector, analyzer, report, key, subject):
    for f in report["findings"]:
        detail = {"rule": f["rule"], "guidance": f["guidance"]}
        for field in ("context", "context_basis", "severity_without_context", "confidence"):
            if f.get(field):
                detail[field] = f[field]
        collector.add(
            analyzer, f"{analyzer}-{f['rule']}", f["severity"], key(f), cwe=f["cwe"], path=collector.p(f["path"]),
            line=f["line"], title_detail=subject(f), detail=detail)


def _skills(collector, report, parsed=frozenset()):
    for f in report["findings"]:
        if f["path"] in parsed and f["signal"] in STRUCTURALLY_REVIEWED:
            continue
        collector.add(
            "skill-audit", "agent-skill-supply-chain", f["severity"], (collector.p(f["path"]), f["signal"]),
            cwe=f["cwe"], path=collector.p(f["path"]), line=f["line"], title_detail=None,
            detail={"signal": f["signal"], "guidance": f["guidance"],
                    **({"context": f["context"]} if f.get("context") else {}),
                    **({"mirrored_in": [collector.p(m) for m in f["mirrored_in"]]} if f.get("mirrored_in") else {})})


def _agent_config(collector, report):
    for f in report["findings"]:
        collector.add(
            "agent-config", f["category"], f["severity"], (collector.p(f["path"]), f["rule"], f["key"]),
            cwe=f["cwe"], path=collector.p(f["path"]), line=f["line"], title_detail=f["subject"],
            detail={"rule": f["rule"], "guidance": f["guidance"]})


def _sigma(collector, report):
    for rule in report.get("rules", []):
        for check in rule["checks"]:
            if check["state"] == "pass":
                continue
            collector.add(
                "sigma-check", "detection-rule-quality", "low", (collector.p(rule["path"]), rule.get("rule_id"), check["rule"]),
                path=collector.p(rule["path"]), line=None, title_detail=f"{check['rule']} {rule.get('rule_id') or ''}".strip(),
                detail={"check": check["rule"], "guidance": check["guidance"]})


def _host(collector, report, files):
    """Findings from host-evidence@1. Each source gets a pseudo-path and its hash in the file manifest,
    so a later run confirms a fix only when the collected command output changed."""
    host = report.get("host") or "host"
    for source, digest in report.get("sources", {}).items():
        files[f"host:{host}/{source}"] = digest
    for f in report["findings"]:
        path = f"host:{host}/{f['source']}"
        collector.add("host-evidence", "host-configuration", f["severity"], (path, f["rule"]),
                      cwe=f.get("cwe"), path=path, line=f.get("line"), title_detail=f["setting"],
                      detail={"rule": f["rule"], "guidance": f["guidance"]})


def _scanner(collector, tool, report):
    for f in report["findings"]:
        collector.add(
            f"scan:{tool}", f"scanner-{tool}", "unrated", (f.get("rule"), f.get("path"), f.get("component")),
            path=f.get("path"), line=f.get("line"), title_detail=f.get("rule"),
            detail={"rule": f.get("rule"), "component": f.get("component") or None})


def path_prefix(value):
    """Validate a repository-relative prefix such as `apps/api` (no absolute path, no `..`)."""
    if not value:
        return ""
    clean = value.strip().strip("/")
    if not clean or finding.relative_location(clean) != clean:
        raise ValueError("--path-prefix must be a relative path inside the repository, such as apps/api")
    return clean


LIMITS = {
    "max_source_files": file_limits.SOURCE_FILES,
    "max_skill_files": skill_audit.MAX_FILES,
    "max_manifest_files": manifests.MAX_FILES,
    "max_skill_file_kb": skill_audit.MAX_BYTES // 1024,
    "max_dockerfiles": dockerfile.MAX_FILES,
}


APP_ANALYZERS = frozenset({"route-audit", "taint-slice", "crypto-inventory", "review-manifests", "sigma-check",
                           "dockerfile", "compose", "edge-config"})


def assess(scope, *, name=None, revision=None, scanner_exports=(), exceptions=None, as_of=None, prefix="",
           limits=None, harness_only=False, host_reports=(), guards=(), include_ignored=False,
           libraries_declared=(), local_development=(), evidence=None):
    """Run the static analyzers on `scope` and return one normalized assessment.

    `exceptions` is an `exceptions@1` document of accepted risks; matching findings stay listed but leave
    the actionable count while their exception is active. `prefix` is the scope's path from the repository
    root: finding paths and IDs then match a whole-repository scan, so exceptions survive a per-part scan.
    `limits` overrides the caps in LIMITS; the assessment records each analyzer limit that was reached.
    `harness_only` runs only agent-config and skill-audit (used for the repository root in `assess_split`).
    `guards` names project authorization helpers for route-audit, on top of the ones it learns from the code.
    Paths the repository's `.gitignore` excludes are not analyzed; they are listed under `local_only`.
    `include_ignored` analyzes them as well.
    `libraries_declared` names data libraries the owner states the project uses; `local_development` lists
    globs of Compose files that never deploy. Both add to `.osa.toml`. `evidence` is the library evidence of
    a wider scope, when this scope is one part of it.
    """
    with scope_walk.respect_gitignore(not include_ignored):
        result = _assess(scope, name=name, revision=revision, scanner_exports=scanner_exports, exceptions=exceptions,
                         as_of=as_of, prefix=prefix, limits=limits, harness_only=harness_only,
                         host_reports=host_reports, guards=guards, libraries_declared=libraries_declared,
                         local_development=local_development, evidence=evidence)
    if not include_ignored and not harness_only:
        result["local_only"] = scope_walk.local_only(scope, skip_dirs=crypto_inventory.SKIP_DIRS)
    return result


def _assess(scope, *, name, revision, scanner_exports, exceptions, as_of, prefix, limits, harness_only,
            host_reports, guards, libraries_declared, local_development, evidence):
    entries = risk_exceptions.load(exceptions, as_of=as_of) if exceptions is not None else None
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    prefix = path_prefix(prefix)
    caps = dict(LIMITS)
    for key, value in (limits or {}).items():
        if key not in caps:
            raise ValueError(f"Unknown limit: {key}")
        if value is not None:
            caps[key] = int(value)
    collector = _Collector(prefix)
    analyzers = []

    def record(analyzer, report, files_key="files_scanned"):
        complete = bool(report.get("complete", True))
        limits = list(report.get("limits_reached") or [])
        if not complete and not limits and (report.get("files_skipped") or {}).get("limit-reached"):
            limits = ["files"]
        analyzers.append({"analyzer": analyzer, "files_scanned": report.get(files_key), "complete": complete,
                          "limits_reached": limits})

    source_cap = file_limits.source_files(caps["max_source_files"])
    stack = not_applicable = None
    profile = discover.discover_repository(root, max_files=source_cap)
    record("discover", profile)
    if not harness_only:
        routes = route_audit.audit_routes(root, guards=guards, max_files=source_cap)
        record("route-audit", routes)
        _routes(collector, routes)
        taint = taint_slice.slice_repository(root, max_files=source_cap, libraries_declared=libraries_declared,
                                             evidence=evidence, prefix=prefix)
        record("taint-slice", taint)
        _taint(collector, taint)
        stack, not_applicable = taint["libraries"], taint["not_applicable"]
        crypto = crypto_inventory.inventory_directory(root, production_only=True, max_files=source_cap)
        record("crypto-inventory", crypto)
        _crypto(collector, crypto)
        k8s = manifests.review_directory(root, max_files=caps["max_manifest_files"])
        record("review-manifests", k8s, "files_read")
        _manifests(collector, k8s)
        docker = dockerfile.audit_directory(root, max_files=caps["max_dockerfiles"], as_of=_as_of_date(as_of))
        record("dockerfile", docker)
        _dockerfiles(collector, docker)
        services = compose.audit_directory(root, local_development=local_development, prefix=prefix)
        if services["files_scanned"] or services["files_skipped"]:
            record("compose", services)
            _rule_findings(collector, "compose", services, lambda f: (f["path"], f["service"], f["rule"]),
                           subject=lambda f: f"{f['service']}: {f['observed']}")
        edge = edge_config.audit_directory(root)
        if edge["files_scanned"] or edge["files_skipped"]:
            record("edge-config", edge)
            _rule_findings(collector, "edge-config", edge, lambda f: (f["path"], f["rule"], f["observed"]),
                           subject=lambda f: f["observed"])
    harness = agent_config.audit_agent_config(root)
    if harness["files_scanned"] or harness["files_skipped"]:
        record("agent-config", harness)
        _agent_config(collector, harness)
    agent_paths = _agent_config_paths(root)
    skills = (skill_audit.audit_skills_directory(root, only=agent_paths, max_files=caps["max_skill_files"],
                                                 max_file_bytes=caps["max_skill_file_kb"] * 1024)
              if agent_paths else None)
    if skills is not None:
        record("skill-audit", skills)
        _skills(collector, skills, parsed={f["path"] for f in harness["files"]})
    sigma = sigma_check.validate_sigma_directory(root) if not harness_only else {"rules_checked": 0}
    if sigma["rules_checked"]:
        # Other YAML in an application (CI files, templates) is not a Sigma rule; only the file limit makes it incomplete.
        sigma = dict(sigma, complete="limit-reached" not in sigma.get("files_skipped", {}))
        record("sigma-check", sigma, "rules_checked")
        _sigma(collector, sigma)
    for tool, raw in scanner_exports:
        if tool not in SCANNERS:
            raise ValueError(f"Unsupported scanner export: {tool}")
        report = finding.scan(tool, raw)
        analyzers.append({"analyzer": f"scan:{tool}", "files_scanned": None, "complete": True,
                          "input_sha256": report["input_sha256"]})
        _scanner(collector, tool, report)

    files, manifest_truncated = _file_manifest(root, prefix)
    if host_reports:
        analyzers.append({"analyzer": "host-evidence", "files_scanned": None, "complete": True, "limits_reached": []})
        for report in host_reports:
            _host(collector, report, files)
    severity_order = {s: i for i, s in enumerate(SEVERITIES)}
    collector.findings.sort(key=lambda f: (severity_order[f["severity"]], f["category"], f["path"] or "", f["line"] or 0))
    exception_block = risk_exceptions.apply(collector.findings, entries, as_of=as_of) if entries is not None else None
    result = {
        "schema": SCHEMA,
        "tool_version": __version__,
        "target": {"name": name or root.resolve().name, "revision": revision, "stacks": profile["stacks"],
                   "path_prefix": prefix or None},
        "generated_at": _now(),
        "analyzers": analyzers,
        "complete": all(a["complete"] for a in analyzers) and not manifest_truncated,
        "limits_reached": [f'{a["analyzer"]}: {limit}' for a in analyzers for limit in a.get("limits_reached", [])]
        + ([f"file-manifest: files>{MAX_MANIFEST_FILES}"] if manifest_truncated else []),
        "files": files,
        "summary": summarize(collector.findings),
        "findings": collector.findings,
        "basis": "Static analysis of the declared directory. Findings are review candidates with a location; "
                 "they do not prove that an attack succeeds against a running system.",
    }
    if stack is not None:
        # The data libraries the project was seen to use, and the sinks they ruled out (see `libraries`).
        result["stack"] = stack
        result["not_applicable"] = not_applicable
    if exception_block is not None:
        result["exceptions"] = exception_block
    return result


ROOT_PART = "(root)"


def split_parts(root, specs):
    """Expand `apps/*,packages` style specs into existing, distinct directories relative to `root`."""
    root = Path(root)
    parts = []
    for spec in specs:
        spec = spec.strip().strip("/")
        if not spec or spec.startswith("..") or Path(spec).is_absolute():
            raise ValueError(f"--split entries must be relative directories inside --scope: {spec!r}")
        matches = sorted(p for p in root.glob(spec) if p.is_dir() and not is_link(p))
        if not matches:
            raise ValueError(f"--split entry matched no directory: {spec}")
        for match in matches:
            rel = path_prefix(match.relative_to(root).as_posix())
            if rel and rel not in parts:
                parts.append(rel)
    for a in parts:
        for b in parts:
            if a != b and b.startswith(a + "/"):
                raise ValueError(f"--split parts overlap: {a} contains {b}")
    return parts


def assess_split(scope, specs, *, name=None, revision=None, scanner_exports=(), exceptions=None, as_of=None,
                 limits=None, host_reports=(), guards=(), include_ignored=False, libraries_declared=(),
                 local_development=()):
    """Assess each part of a monorepo on its own and merge the results into one assessment.

    Each part keeps the analyzer limits to itself, so one large app cannot make the whole run incomplete.
    The repository root gets an agent-harness pass (agent-config, skill-audit) for root-level agent files.
    Finding IDs use paths from the repository root, so they match a whole-repository scan.
    """
    entries = risk_exceptions.load(exceptions, as_of=as_of) if exceptions is not None else None
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    parts = split_parts(root, specs)
    # Guard helpers often live in a shared package (packages/auth) while the routes live in an app, so learn
    # them across the whole repository once and give every part the full set.
    source_cap = (limits or {}).get("max_source_files")
    # The same holds for data libraries (a workspace root often declares them) and for the owner's declarations.
    evidence = libraries.Evidence(libraries.declared_libraries(root, libraries_declared))
    dev_globs = compose.declared_local_development(root, local_development)
    with scope_walk.respect_gitignore(not include_ignored):
        shared_guards = route_audit.learn_guard_names(root, guards=guards, max_files=source_cap)
        libraries.read_manifests(root, evidence)
    runs = [(part, assess(root / part, prefix=part, limits=limits, guards=shared_guards,
                          include_ignored=include_ignored, local_development=dev_globs, evidence=evidence))
            for part in parts]
    runs.append((ROOT_PART, assess(root, harness_only=True, limits=limits, include_ignored=include_ignored)))
    findings, seen, analyzers, stacks = [], set(), [], set()
    for part, report in runs:
        stacks.update(report["target"]["stacks"])
        for entry in report["analyzers"]:
            analyzers.append(dict(entry, part=part))
        for f in report["findings"]:
            if f["id"] not in seen:  # the root pass also sees agent files inside the parts
                seen.add(f["id"])
                findings.append(dict(f, part=part))
    collector = _Collector()
    for tool, raw in scanner_exports:
        if tool not in SCANNERS:
            raise ValueError(f"Unsupported scanner export: {tool}")
        report = finding.scan(tool, raw)
        analyzers.append({"analyzer": f"scan:{tool}", "files_scanned": None, "complete": True,
                          "input_sha256": report["input_sha256"], "part": ROOT_PART})
        _scanner(collector, tool, report)
    findings.extend(dict(f, part=ROOT_PART) for f in collector.findings)
    files, manifest_truncated = _file_manifest(root)
    if host_reports:
        analyzers.append({"analyzer": "host-evidence", "files_scanned": None, "complete": True, "limits_reached": [],
                          "part": ROOT_PART})
        host_collector = _Collector()
        for report in host_reports:
            _host(host_collector, report, files)
        findings.extend(dict(f, part=ROOT_PART) for f in host_collector.findings)
    severity_order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (severity_order[f["severity"]], f["category"], f["path"] or "", f["line"] or 0))
    exception_block = risk_exceptions.apply(findings, entries, as_of=as_of) if entries is not None else None
    result = {
        "schema": SCHEMA,
        "tool_version": __version__,
        "target": {"name": name or root.resolve().name, "revision": revision, "stacks": sorted(stacks),
                   "path_prefix": None, "parts": parts + [ROOT_PART]},
        "generated_at": _now(),
        "analyzers": analyzers,
        "complete": all(a["complete"] for a in analyzers) and not manifest_truncated,
        "limits_reached": [f'{a["part"]} {a["analyzer"]}: {limit}' for a in analyzers for limit in a.get("limits_reached", [])]
        + ([f"file-manifest: files>{MAX_MANIFEST_FILES}"] if manifest_truncated else []),
        "files": files,
        "summary": summarize(findings),
        "findings": findings,
        "basis": "Static analysis of each declared part of the repository, merged. Findings are review candidates "
                 "with a location; they do not prove that an attack succeeds against a running system.",
    }
    result["stack"] = evidence.report()
    not_applicable = {}
    for _, report in runs:
        for category, entry in (report.get("not_applicable") or {}).items():
            merged = not_applicable.setdefault(category, {"candidates": 0, "reasons": {}, "examples": []})
            merged["candidates"] += entry["candidates"]
            for reason, count in entry["reasons"].items():
                merged["reasons"][reason] = merged["reasons"].get(reason, 0) + count
            prefix = report["target"].get("path_prefix")
            merged["examples"] = (merged["examples"] + [f"{prefix}/{e}" if prefix else e for e in entry["examples"]])[:5]
    result["not_applicable"] = not_applicable
    if not include_ignored:
        result["local_only"] = scope_walk.local_only(root, skip_dirs=crypto_inventory.SKIP_DIRS)
    if exception_block is not None:
        result["exceptions"] = exception_block
    return result


AGENT_DIRS = (".agents", ".ai", ".claude", ".claude-plugin", ".codeium", ".codex", ".continue", ".cursor", ".cursor-plugin",
              ".gemini", ".junie", ".windsurf", ".github/instructions", ".github/prompts", "skills")
AGENT_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", "mcp.json", ".mcp.json",
               "plugin.json", "gemini-extension.json", ".github/copilot-instructions.md")


def _agent_config_paths(root):
    """Agent skills, rules and MCP configuration in the repository: the only places skill-audit reads."""
    return tuple(p for p in AGENT_DIRS if (root / p).is_dir()) + tuple(p for p in AGENT_FILES if (root / p).is_file())


def summarize(findings):
    by_severity = {s: 0 for s in SEVERITIES}
    by_category, by_analyzer, by_file = {}, {}, {}
    for f in findings:
        by_severity[f["severity"]] += 1
        by_category[f["category"]] = by_category.get(f["category"], 0) + 1
        by_analyzer[f["analyzer"]] = by_analyzer.get(f["analyzer"], 0) + 1
        if f["path"] and f["severity"] != "info" and not risk_exceptions.accepted(f):
            by_file[f["path"]] = by_file.get(f["path"], 0) + 1
    accepted = sum(1 for f in findings if f["severity"] != "info" and risk_exceptions.accepted(f))
    actionable = sum(v for k, v in by_severity.items() if k != "info") - accepted
    return {
        "total": len(findings),
        "actionable": actionable,
        "accepted_risk": accepted,
        "by_severity": by_severity,
        "by_category": dict(sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_analyzer": dict(sorted(by_analyzer.items())),
        "files_with_findings": len(by_file),
        "top_files": [{"path": p, "count": c} for p, c in sorted(by_file.items(), key=lambda kv: (-kv[1], kv[0]))[:10]],
    }


def load(path):
    data = finding.object_at(finding.parse(read_bounded(path, limit=64 * 1024 * 1024)))
    if data.get("schema") != SCHEMA:
        raise ValueError(f"Expected {SCHEMA}")
    return data


# These differences change what a finding ID means, so no closure between the two runs can be confirmed.
GLOBAL_LIMITS = ("target-name-differs", "analyzer-set-differs", "tool-version-differs")


def _incomplete_analyzers(before, after):
    """Analyzers that did not finish in either run, with the limit each one reached."""
    rows = {}
    for label, data in (("before", before), ("after", after)):
        for entry in data.get("analyzers", []):
            if entry.get("complete", True):
                continue
            key = (entry["analyzer"], entry.get("part"))
            row = rows.setdefault(key, {"analyzer": entry["analyzer"], "part": entry.get("part"), "before": False,
                                        "after": False, "limits_reached": []})
            row[label] = True
            for limit in entry.get("limits_reached") or []:
                if limit not in row["limits_reached"]:
                    row["limits_reached"].append(limit)
    return sorted(rows.values(), key=lambda r: (r["analyzer"], r["part"] or ""))


def compare(before, after, manual=None):
    """Match finding IDs across runs and check the file evidence for each closure.

    Completeness is judged per analyzer: an analyzer that stopped at a limit only limits the closures of its
    own findings. An incomplete `discover` or `review-manifests` run that produced no finding no longer hides
    the fixes the other analyzers can confirm.

    `manual` is a manual-findings@1 document: fixes a reviewer confirmed outside what the analyzers see.
    They are reported as reviewer-attested next to the analyzer-verified closures, and `combined` gives the
    rate over both, so a review whose real fixes were manual no longer reads as 0%.
    """
    for label, data in (("before", before), ("after", after)):
        if data.get("schema") != SCHEMA:
            raise ValueError(f"{label}: expected {SCHEMA}")
    after_ids = {f["id"] for f in after["findings"]}
    before_ids = {f["id"] for f in before["findings"]}
    before_files, after_files = before.get("files", {}), after.get("files", {})
    warnings = []
    if before["target"]["name"] != after["target"]["name"]:
        warnings.append("target-name-differs")
    if ({(a["analyzer"], a.get("part")) for a in before["analyzers"]}
            != {(a["analyzer"], a.get("part")) for a in after["analyzers"]}):
        warnings.append("analyzer-set-differs")
    incomplete = _incomplete_analyzers(before, after)
    if incomplete or not before.get("complete") or not after.get("complete"):
        warnings.append("incomplete-scan")
    if before.get("tool_version") != after.get("tool_version"):
        warnings.append("tool-version-differs")
    global_limit = [w for w in warnings if w in GLOBAL_LIMITS]
    if (not before.get("complete") or not after.get("complete")) and not incomplete:
        # Incomplete with no analyzer to blame (the file manifest, or an older report): nothing is comparable.
        global_limit.append("incomplete-scan")
    limited_analyzers = {(row["analyzer"], row["part"]) for row in incomplete}
    confirmed, unverified, still_open = [], [], []
    for f in before["findings"]:
        if f["id"] in after_ids:
            still_open.append(f)
            continue
        path = f.get("path")
        if global_limit:
            evidence = "comparison-limited"
        elif (f["analyzer"], f.get("part")) in limited_analyzers:
            evidence = "analyzer-incomplete"
        elif not path or not before_files.get(path) or not after_files.get(path):
            evidence = "missing-file-evidence"
        elif before_files[path] == after_files[path]:
            evidence = "file-unchanged"
        else:
            confirmed.append(dict(f, fix_evidence="code-changed"))
            continue
        unverified.append(dict(f, fix_evidence=evidence))
    new = [f for f in after["findings"] if f["id"] not in before_ids]

    def by_severity(items):
        counts = {s: 0 for s in SEVERITIES}
        for item in items:
            counts[item["severity"]] += 1
        return counts

    def by_category(*groups):
        table = {}
        for name, items in groups:
            for item in items:
                row = table.setdefault(item["category"], {"before": 0, "fixed": 0, "open": 0, "new": 0, "severity": item["severity"]})
                row[name] += 1
        return dict(sorted(table.items(), key=lambda kv: (-kv[1]["before"], kv[0])))

    def is_actionable(f):
        return f["severity"] != "info" and not risk_exceptions.accepted(f)

    def actionable(items):
        return sum(1 for f in items if is_actionable(f))

    actionable_before = actionable(before["findings"])
    # The rate only counts findings whose closure could be checked at all.
    comparable_before = 0 if global_limit else sum(
        1 for f in before["findings"] if is_actionable(f) and (f["analyzer"], f.get("part")) not in limited_analyzers)
    actionable_fixed = actionable(confirmed)
    changed_files = sorted(p for p in set(before_files) | set(after_files) if before_files.get(p) != after_files.get(p))
    if global_limit:
        verification = {"state": "not-verifiable", "reasons": global_limit}
    elif comparable_before < actionable_before:
        verification = {"state": "partial", "reasons": [
            f"{row['part'] + ' ' if row['part'] else ''}{row['analyzer']}: {', '.join(row['limits_reached']) or 'limit reached'}"
            for row in incomplete]}
    else:
        verification = {"state": "verified", "reasons": []}
    verification.update({"actionable_before": actionable_before, "comparable": comparable_before,
                         "not_verifiable": actionable_before - comparable_before})
    manual_block = combined = None
    if manual is not None:
        manual_block = dict(manual_findings.summarize(manual), findings=manual["findings"])
        counts_m = manual_block["counts"]
        considered = counts_m["fixed"] + counts_m["open"]
        denominator = (comparable_before or 0) + considered
        combined = {
            "fix_rate": round(100 * (actionable_fixed + counts_m["fixed"]) / denominator, 1) if denominator else None,
            "verified_by_analyzers": actionable_fixed,
            "attested_by_reviewer": counts_m["fixed"],
            "attested_without_evidence": manual_block["fixed_without_evidence"],
            "open": (comparable_before - actionable_fixed if comparable_before else 0) + counts_m["open"],
            "accepted_by_owner": counts_m["accepted"] + counts_m["wont-fix"],
            "basis": "Analyzer-verified closures require the finding to disappear and its file hash to change; "
                     "reviewer-attested fixes come from the manual ledger and are not re-checked by the tool. "
                     "Owner-accepted items are left out of the denominator.",
        }
    return {
        "schema": COMPARE_SCHEMA,
        "generated_at": _now(),
        "target": after["target"],
        "before": {"generated_at": before["generated_at"], "revision": before["target"].get("revision"),
                   "total": len(before["findings"]), "actionable": actionable_before},
        "after": {"generated_at": after["generated_at"], "revision": after["target"].get("revision"),
                  "total": len(after["findings"]), "actionable": actionable(after["findings"])},
        "counts": {"fixed": len(confirmed), "fixed_unverified": len(unverified),
                   "still_open": len(still_open), "still_open_actionable": actionable(still_open),
                   "new": len(new), "new_actionable": actionable(new)},
        "accepted_risk": sum(1 for f in after["findings"] if risk_exceptions.accepted(f)),
        "fix_rate": round(100 * actionable_fixed / comparable_before, 1) if comparable_before else None,
        "verification": verification,
        **({"manual": manual_block, "combined": combined} if manual_block is not None else {}),
        "incomplete_analyzers": incomplete,
        "by_severity": {"before": by_severity(before["findings"]), "fixed": by_severity(confirmed),
                        "open": by_severity(still_open), "new": by_severity(new)},
        "by_category": by_category(("before", before["findings"]), ("fixed", confirmed), ("open", still_open), ("new", new)),
        "files_changed": len(changed_files),
        "warnings": warnings,
        "fixed": confirmed,
        "fixed_unverified": unverified,
        "still_open": still_open,
        "new": new,
        "basis": "Static closure requires comparable assessments, disappearance of the finding and different "
                 "recorded hashes for its file. The rate uses the actionable baseline findings whose analyzer finished "
                 "in both runs as its denominator; `verification` lists what could not be checked and why. "
                 "Confirm behavior separately with a regression test.",
    }
