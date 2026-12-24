![Open Security Agent, with Claude, Codex, Antigravity, Grok, DeepSeek and more](assets/cover.jpg)

# Open Security Agent

[![PyPI](https://img.shields.io/pypi/v/open-security-agent?color=a3e635&labelColor=0b100d)](https://pypi.org/project/open-security-agent/)
[![Check](https://github.com/iannini25/open-security-agent/actions/workflows/check.yml/badge.svg)](https://github.com/iannini25/open-security-agent/actions/workflows/check.yml)
[![Python](https://img.shields.io/pypi/pyversions/open-security-agent?labelColor=0b100d)](https://pypi.org/project/open-security-agent/)
[![License](https://img.shields.io/badge/license-Apache--2.0-a3e635?labelColor=0b100d)](LICENSE)
[![Good First Issues](https://img.shields.io/github/issues/iannini25/open-security-agent/good%20first%20issue?color=a3e635&labelColor=0b100d&label=good%20first%20issues)](https://github.com/iannini25/open-security-agent/labels/good%20first%20issue)
[![Contributors](https://img.shields.io/github/contributors/iannini25/open-security-agent?color=a3e635&labelColor=0b100d)](https://github.com/iannini25/open-security-agent/graphs/contributors)

Open Security Agent helps developers and coding agents review security changes from design through deployment. Start with the rule your software must enforce. Use local reports to decide what needs attention, run your application's tests and leave the release owner a record of what changed and what remains open.

**[Review a production change](docs/production-review.md)** · [Results from three production systems](docs/case-studies/README.md) · [Benchmark methods](docs/validation.md)

**Try it in 10 seconds (zero install):**

```sh
uvx open-security-agent@0.19.0 demo
```

Or run a full assessment on the bundled sample project ([download the repository](https://github.com/iannini25/open-security-agent/archive/refs/heads/main.zip) with Python 3.11+):

```sh
python -m open_security_agent assess --scope examples/before --name demo --out ../osa-demo
```

Open `../osa-demo/remediation-plan.md` first. It lists the documents to read, review questions and the locations behind each finding. The [worked example](docs/production-review.md#compare-the-revisions) shows how to compare both versions.

### How to review a change

1. **Read the design.** Pick one documented promise, such as “only the invoice owner can download it.” Record the relevant revision and who makes that decision.
2. **Check the evidence.** Have Red question the assumption and look for an explanation that would clear the finding. Keep conflicting or missing evidence visible.
3. **Verify the fix.** Run the application's own regression tests after the approved change. Compare the two reports and record what still needs review.

[Architecture checklist and worked example](docs/security-roadmap.md) · [First run](docs/getting-started.md)

[Project site](https://opensec.bernardoiannini.com/) · [Reports guide](docs/reports.md) · [Install as a plugin](#use-it-inside-your-coding-agent) · [What was measured](#what-was-measured) · [Changelog](CHANGELOG.md)

## Two reports in three commands

```bash
pip install "open-security-agent[yaml]"

open-security-agent assess --scope ./my-app --out ./reports/before --name "My App"
# Read reports/before/remediation-plan.md, approve the plan, then apply the fixes in my-app.
# On a monorepo add --split 'apps/*,packages' so one large part cannot make the whole run incomplete.
open-security-agent assess --scope ./my-app --out ./reports/after --name "My App"
open-security-agent fixes-report --before reports/before/assessment.json --after reports/after/assessment.json --out reports/fixes-report.html
```

`--manual` is optional: a markdown checklist of what the reviewers confirmed and fixed by hand (`- [x] M1 | medium | path:line | title | commit`), so the fix rate counts manual work next to what the analyzers verified. When the project authorizes through its own helpers (`requireOwner`, `denyUnlessAdmin`), `route-audit` learns them from the code; add names it cannot see with `--guards name1,name2` or `.osa.toml`. The data libraries are read from manifests and imports, so a call is judged by the library it belongs to; declare one the scan cannot see with `--libraries` and a developer-only Compose file with `--local-dev` (both also in `.osa.toml`). The code analyzers read 50,000 source files by default; `--max-source-files` raises that.

| Findings report | Fixes report |
| --- | --- |
| [![Findings report for OWASP Juice Shop](site/reports/findings-report.jpg)](https://opensec.bernardoiannini.com/reports/juice-shop-findings.html) | [![Fixes report for dvpwa](site/reports/fixes-report.jpg)](https://opensec.bernardoiannini.com/reports/dvpwa-fixes.html) |
| Counts, severity, the types of problem in plain language, the files most affected, and each finding's location and fix. [Live example](https://opensec.bernardoiannini.com/reports/juice-shop-findings.html) · [PT](https://opensec.bernardoiannini.com/reports/juice-shop-findings-pt.html) | Fix rate, fixed, still open and new findings, progress by severity and type, and the evidence behind each closure. [Live example](https://opensec.bernardoiannini.com/reports/dvpwa-fixes.html) · [PT](https://opensec.bernardoiannini.com/reports/dvpwa-fixes-pt.html) |

Each report is one self-contained HTML file in the project's design, plus a PDF written next to it by default (`--no-pdf` skips it; the plan and the final handoff get one too). Both open offline, make no network request and are available in English or Portuguese (`--lang pt`). Paths the repository's `.gitignore` excludes, such as local backups and personal agent settings, are listed as local-only instead of being analyzed (`--include-ignored` analyzes them). Comparable assessments use file hashes to measure static closure. Confirm each fix with a regression test. A risk the owner accepts goes into an exceptions file with an owner, a reason and an expiry within a year (`assess --exceptions`): the finding stays in the report and leaves the count until the exception expires. [How the reports work](docs/reports.md)

`assess` runs these analyzers in one pass:

| Analyzer | Finds |
| --- | --- |
| `route-audit` | Routes that change data or reach a record by ID with no authorization check while their neighbours have one — the broken-access-control class (IDOR, BOLA) a flat scan misses. The project's own guards are learned from the code: a function that reads the caller's identity and answers 401/403, or calls one, guards every route that calls it, and a Next.js `middleware.ts` matcher counts as app-level protection. High is kept for a write that never reads identity. Python via `ast`; Express, NestJS, Next.js, Go (net/http, chi, gin, echo) and Spring structurally. |
| `taint-slice` | Request data, route parameters and AI-tool arguments that reach SQL, NoSQL (`$where` and raw request filters), shell commands, `eval`/`vm`, unsafe deserialization, outbound HTTP, file paths or templates — across functions in Python and JavaScript/TypeScript. A sanitizer only counts for the category it neutralises. Data sinks follow the project's library: a query-builder `.where('id', value)` is a bound parameter and only SQL text built from request data is reported; a document query is reported only where a document database is in use. What that rules out is counted under `not_applicable`. |
| `crypto-inventory` | Private keys in the repository, disabled TLS verification, unsafe JWT settings, weak keys and algorithms, and RSA/ECC/DH that needs a post-quantum migration (NIST IR 8547). |
| `review-manifests` | Kubernetes workloads and cluster objects in JSON or YAML: privileged containers, privilege escalation, root users, host mounts and ports, wildcard RBAC, Secrets and Service exposure. `--image-digests` also flags images pinned by tag instead of digest, and `--readonly-root` containers without `readOnlyRootFilesystem: true`. |
| `dockerfile` | The final stage of every Dockerfile: a build with no `USER`, `USER root`, `ADD` from a remote URL, a base image with no tag or `:latest`, `curl`/`wget` piped into a shell, and a Node, Python, Go, Ruby or PHP runtime past (or within 120 days of) its upstream end of life. `--image-digests` also flags a tag without a digest. |
| `compose` | Docker Compose services: privileged mode, a mounted Docker socket, host networking, no `no-new-privileges` or `cap_drop`, credentials written in `command` or `environment` (named, never echoed), database ports published on every interface, unpinned images and writable key mounts. A file named or declared as local development keeps its secret and port findings at low, with the reason. |
| `edge-config` | nginx: a real-IP header trusted from public ranges without an authenticated origin (any tenant of the same CDN chooses the client IP), IP allowlists that depend on it, TLS 1.0/1.1, no hybrid post-quantum group (`X25519MLKEM768`), session tickets without key rotation, missing HSTS and directory listing. Includes are reported at their own file and line. |
| `skill-audit` | AI-agent skills, rules and MCP configuration: download-and-run steps, hidden instructions and Unicode, unpinned launchers, credential harvesting. A skill mirrored in `.claude/` and `.agents/` is audited once; a pattern named in warning prose is kept at low; files identical to this package are skipped. |
| `agent-config` | Agent harness configuration parsed as data — Claude, Cursor, VS Code, Gemini, OpenCode and Codex: hooks that download, decode or inline code; permission bypass and unscoped allow rules; model API redirection; MCP servers from unpinned packages or over plain HTTP; credentials in configuration, named by key only. `--baseline` lists hooks and servers changed since review. |
| `sigma-check` | Sigma detection rules: metadata, log source, condition integrity, ATT&CK tags. |

Bring results from scanners you already use with `--scanner trivy=trivy.json` (Checkov, Gitleaks, Kubescape, Nuclei, OSV-Scanner, Semgrep, Trivy).

## Use it inside your coding agent

Open your project in Antigravity, Claude Code, Codex, Cursor, Windsurf, GitHub Copilot, Gemini CLI, OpenCode or DeepSeek and use the matching install command below. Then paste this request:

> Start with the project README, architecture decisions and API contract. Use `cybersec-discovery` to summarize the change and who can access the affected data. Show me the evidence, any conflicting information and the smallest proposed fix. Wait for approval before editing. Then run the relevant regression tests and show what remains open.

| Coding agent | Install |
| --- | --- |
| **All supported layouts** | `uvx open-security-agent@0.19.0 install --client all --project .` |
| **Claude Code** | `/plugin marketplace add iannini25/open-security-agent` then `/plugin install open-security-agent@open-security-agent` |
| **Antigravity** | `git clone --branch v0.19.0 --depth 1 https://github.com/iannini25/open-security-agent.git ~/.gemini/config/plugins/open-security-agent` (or `--client antigravity`) |
| **Gemini CLI** | `gemini extensions install https://github.com/iannini25/open-security-agent` |
| **Codex** | `uvx open-security-agent@0.19.0 install --client codex --project .` |
| **Cursor** | `uvx open-security-agent@0.19.0 install --client cursor --project .` |
| **Windsurf** | `uvx open-security-agent@0.19.0 install --client windsurf --project .` |
| **GitHub Copilot** | `uvx open-security-agent@0.19.0 install --client copilot --project .` |
| **OpenCode / DeepSeek** | `uvx open-security-agent@0.19.0 install --client opencode --project .` (or `--client deepseek`) |

These commands install version 0.19.0 from [PyPI](https://pypi.org/project/open-security-agent/). With pip: `pip install open-security-agent==0.19.0`. Every [release](https://github.com/iannini25/open-security-agent/releases) carries the wheel, the source archive, a CycloneDX SBOM and a build provenance attestation you can check with `gh attestation verify <file> --repo iannini25/open-security-agent`. The installer never overwrites files you changed unless you pass `--force`. [Agent setup guide](docs/clients.md)

The checkout contains 11 skills and 164 notes across 23 domains. The local MCP server exposes 33 tools. The [standards index](docs/standards-coverage.md) covers the knowledge directory. The search catalog also includes architecture notes. See [the client guide](docs/clients.md) for available layouts and [client validation](docs/validation.md) for tested capabilities.

## Meet the team

The mascots represent eight roles your coding agent can use during a review.

<table>
<tr>
<td width="25%" valign="top"><img src="assets/mascots/red.jpg" width="96" alt="Red mascot"><br><strong>Red</strong><br><a href="agents/red.md">Red Team</a><br>Challenges trust boundaries and follows evidence to the enforcement point.</td>
<td width="25%" valign="top"><img src="assets/mascots/blue.jpg" width="96" alt="Blue mascot"><br><strong>Blue</strong><br><a href="agents/blue.md">Blue Team</a><br>Defines detections, expected signals and response handoffs.</td>
<td width="25%" valign="top"><img src="assets/mascots/yellow.jpg" width="96" alt="Yellow mascot"><br><strong>Yellow</strong><br><a href="agents/yellow.md">Yellow Team</a><br>Designs security controls and records trade-offs.</td>
<td width="25%" valign="top"><img src="assets/mascots/purple.jpg" width="96" alt="Purple mascot"><br><strong>Purple</strong><br><a href="agents/purple.md">Purple Team</a><br>Retests fixes and checks that detections cover the finding.</td>
</tr>
</table>

<table>
<tr>
<td width="25%" valign="top"><img src="assets/mascots/orange.jpg" width="96" alt="Orange mascot"><br><strong>Orange</strong><br><a href="agents/orange.md">Orange Team</a><br>Turns a validated risk into developer guidance.</td>
<td width="25%" valign="top"><img src="assets/mascots/green.jpg" width="96" alt="Green mascot"><br><strong>Green</strong><br><a href="agents/green.md">Green Team</a><br>Plans deployment checks, monitoring and rollback.</td>
<td width="25%" valign="top"><img src="assets/mascots/review.jpg" width="96" alt="White mascot"><br><strong>White</strong><br><a href="agents/security-review.md">Security Review</a><br>Reopens the evidence and checks competing explanations.</td>
<td width="25%" valign="top"><img src="assets/mascots/builder.jpg" width="96" alt="Teal mascot"><br><strong>Teal</strong><br><a href="agents/security-builder.md">Security Builder</a><br>Implements approved fixes and covers them with regression tests.</td>
</tr>
</table>

```mermaid
flowchart TD
    D["Discover: stack, entry points, trust boundaries (Red)"] --> R["Trace and verify across layers (Red)"]
    R --> V["Security Review challenges the evidence"]
    V -->|"Evidence missing"| R
    V -->|"Supported"| Y["Yellow designs the systemic control"]
    V -->|"Supported"| B["Blue designs the detection"]
    Y --> F["Teal implements the fix with tests"]
    Y --> O["Orange writes developer guidance"]
    B --> G["Green prepares the rollout"]
    F --> P["Purple retests the same property"]
    B --> P
    P --> H["Fixes report: what closed, what is still open"]
```

Use only the roles a change needs; a one-file configuration fix may need just Red, Security Review and a retest. Each role has a [short operating brief](agents/).

## All commands

The analysis commands read local files inside a declared `--scope`, never run the code they review, and print JSON. `open-security-agent <command> --help` shows the options.

| Area | Commands |
| --- | --- |
| Assessment and reports | `assess` (`--split`, `--path-prefix`, `--host-evidence`, `--guards`, `--include-ignored`), `remediation-plan`, `findings-report`, `fixes-report` (`--manual`), `ledger-import`, `discover`, `assessment-plan`, `verify-assessment`, `phase-summary`, `validate-findings`, `final-report`, `coverage` |
| Application and runtime checks | `route-audit`, `taint-slice`, `edge-config`, `compose`, `authz-replay`, `public-response`, `skill-audit`, `agent-config`, `host-evidence` |
| Cryptography and post-quantum | `crypto-inventory` (with CycloneDX 1.7 CBOM export), `compare-crypto-inventory`, `pqc-plan`, `cbom-triage`, `handshake-evidence`, `x509-evidence` |
| Kubernetes | `review-manifests`, `review`, `review-cluster`, `retest-manifests`, `retest-cluster`, `compare` |
| Existing scanner output | `scan` (Checkov, Gitleaks, Kubescape, Nuclei, OSV-Scanner, Semgrep, Trivy), `sarif`, `aws-findings`, `bandit-findings`, `scan-secrets`, `verify`, `compare-findings`, `retest` |
| Detection and SOC | `sigma-check`, `soc-correlate`, `telemetry-summary`, `verify-workflow` |
| Knowledge base | `search`, `retrieve`, `list`, `index` |
| Setup and demos | `install`, `demo`, `replay-demo` |

Try it without installing anything else: `uvx open-security-agent@0.19.0 demo` reviews two versions of a Kubernetes worker and shows which risky declarations the fix removed.

![Manifest retest for invoice-worker. Both privileged mode and privilege escalation changed from true to false.](assets/retest.png)

## What was measured

### Production reviews

The project owners, and in the last row an outside engineer, reported these results from private deployments. The figures describe the stated versions and review criteria. The original customer data stays private.

| System | First pass | What changed in the review process |
| --- | --- | --- |
| [Five-application monorepo](docs/case-studies/first-production-pilot.md) · 0.13.0 | Reviewers confirmed 23 of 28 candidates. All 23 were in the agent configuration or tooling. | Track application and agent findings separately. Require direct evidence for deployed services. |
| [Multi-tenant SaaS](docs/case-studies/pilots-2-and-3.md) · 0.15.0 | Reviewers marked 65 of 77 candidates as non-actionable. | Check framework behavior and report incomplete analysis before interpreting totals. |
| [Payments platform](docs/case-studies/pilots-2-and-3.md) · 0.16.0 | 236 of 237 candidates were non-actionable as originally stated. Reviewers recorded about 30 fixes across the broader review. | Preserve manual decisions alongside automated results and record which checks were repeated. |
| [Large system, outside reviewer](docs/case-studies/outside-review-large-system.md) · 0.17.0 | 373 of 377 high candidates were one pattern, all non-actionable. The run stopped at 3,000 files and was repeated in blocks. | Identify the data library before judging a call. Read a large system in one run, and say which limit stopped a run. |

The follow-up regression tests use synthetic examples. Updated precision on those private deployments remains unmeasured.

### Published benchmarks

| Scope | Recorded result |
| --- | --- |
| [Kubernetes Restricted v1.35](docs/validation.md#kubernetes-policy-benchmark) | The Linux profile classified 76 rejected and 22 accepted fixtures correctly. One Windows fixture was outside that profile. |
| [OWASP BenchmarkJava](docs/validation.md#independent-java-cryptography-cases) | Across 482 cases, cipher recall was 100% with 27 false positives. Hash recall was 68.99% with zero false positives. |
| [Knowledge retrieval](evaluation/results.json) | The expected note ranked first on 100 of 100 labeled searches. All three unrelated queries returned no matches. This measures search relevance. |

[Public application studies](docs/case-studies/README.md) · [Test scope and reproduction](docs/validation.md) · [Latest CI runs](https://github.com/iannini25/open-security-agent/actions)

## Limits

**Coverage boundaries.** Mobile apps (Expo, React Native), Caddy and Traefik, and dependency advisories unless you import a scanner export (`--scanner osv=...`) are not analyzed yet. Business logic, object-level authorization beyond neighbouring-route differences, and data-protection duties (LGPD, GDPR) need a reviewer; the first production review found most of its confirmed issues through manual review. The running server is outside static analysis: collect `sshd -T`, `ufw status verbose` and `ss -tlnH` output for `host-evidence`. Treat a 100% fix rate as "every finding this scan can see is closed", not as "the software is secure".

The static analyzers read source code; they do not run it. `authz-replay` tests only loopback servers (or an exact `--authorized-host` for local container testing) using benign requests and environment-supplied credentials, and `public-response` sends at most one `HEAD /` request without following redirects. Dynamic dispatch, reflection and Helm templates are not rendered. Confirm each static candidate at its location, cover the fix with a regression test, and test runtime behaviour only within an authorized engagement.

### Authorized offensive engagements

For a black-box engagement, `python -m open_security_agent engagement` keeps the work as a local, auditable record: a dual graph (an asset graph of what exists and an exploration graph of what was tried and why), a content-addressed evidence ledger, and a planner-executor loop that ingests scanner exports, proposes the next step, and proves goals fail-closed. It is the Open Security Agent port of the [ARTEX](https://github.com/BaaRai/ARTEX) methodology (AGPL-3.0), with the autonomy removed: the authorization is a recorded gate (scope, window, rules of engagement), every target-touching step stops for a logged approval, and the tool never connects to a target or runs an exploit itself — a `target_response` never proves a goal, and only a finding with bound proof on an in-scope asset does. See the [engagement guide](docs/engagement.md) and the `cybersec-engagement` skill.

## Learn more

[Reports guide](docs/reports.md) · [Getting started](docs/getting-started.md) · [Engagements](docs/engagement.md) · [Assessment modes](docs/assessment-modes.md) · [Adaptive checklists](docs/adaptive-checklists.md) · [Evidence contract](docs/finding-schema.md) · [Standards coverage](docs/standards-coverage.md) · [Tool catalog](docs/tool-catalog.md) · [Security review of this project](docs/security-review-2026-12.md) · [Comparative review](docs/comparative-review.md)

For contributions, start with one control, one example with evidence and one example where the control should stay quiet. Browse open [`good first issue`](https://github.com/iannini25/open-security-agent/labels/good%20first%20issue) tasks to jump in quickly. [Contributing](CONTRIBUTING.md) · [Discussions](https://github.com/iannini25/open-security-agent/discussions) · [Security reports](SECURITY.md) · [Apache 2.0](LICENSE) · [Attribution](NOTICE)

## Contributors

Thanks to everyone helping build Open Security Agent!

<a href="https://github.com/iannini25/open-security-agent/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=iannini25/open-security-agent" alt="Open Security Agent contributors" />
</a>
