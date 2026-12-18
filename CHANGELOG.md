# Changelog

## 0.19.0 (2026-12-18)

Ports the methodology of [ARTEX](https://github.com/BaaRai/ARTEX) (an LLM-driven autonomous pentest
platform, AGPL-3.0) into Open Security Agent as a local, auditable record for authorized offensive
engagements, with the autonomy removed. The tool keeps the record and plans the next step; it never
connects to a target or runs an exploit, and every target-touching step is scope-gated and approved.
No ARTEX source is bundled; the methodology is credited in NOTICE, the notes and the skill.

### Added

- `engagement`: an authorized-engagement command built on two new modules. `engagement.py` holds the **dual graph** — an asset graph (what exists) and an exploration graph (what was tried, why, with what result) — plus a content-addressed **evidence ledger** and a fail-closed **gate** (scope allowlist of hosts/IPs/CIDRs, time window, rules of engagement, budget, kill switch). `orchestrator.py` is a deterministic **planner-executor loop**: recon ingests scanner exports on disk (passive, no network), verify proposes the cheapest oracle for each in-scope candidate and stops for a recorded approval, prove closes a goal from bound proof on the operator's confirmation, expand is refused unless the rules of engagement permit it.
- Facts versus findings with proof: a `target_response` fact never proves a goal; a goal is met only from an `observed` operator/tool fact or a finding with bound `proof`/`verification` evidence on an in-scope asset. Candidates on out-of-scope hosts are recorded but never made active targets.
- CLI sub-actions `init`, `authorize`, `goal`, `asset`, `run` (with `--auto-approve`), `approve`, `record`, `fact`, `finding`, `bind`, `prove`, `status`, `report` and `kill`.
- `cybersec-engagement` skill and `docs/engagement.md`; knowledge notes `offensive-dual-graph-evidence-engine` (the model) and `offensive-external-surface-field-lessons` (condensed field methodology), both crediting ARTEX. The checkout now has 11 skills and 164 notes across 23 domains.

### Notes

The engine realizes the toolkit's own `offensive-autonomous-pentest-agent-architecture` note: a thin, auditable orchestrator with deterministic planning, an untrusted planner behind the gate, human approval for active steps, and evidence-gated findings. 28 new tests (`tests/test_engagement.py`, `tests/test_orchestrator.py`) pin the gate, the proof rules and the loop's safety; 407 tests in all.

## 0.18.0 (2026-12-18)

Changes driven by an outside engineer's run of 0.17.0 on a large private system: 439 alerts, 377 high, 373 of
them one pattern and all false; a 3,000-file limit that forced the run into blocks; and a developer-only database
password rated like a deployed one. Each root cause is pinned by `tests/test_library_awareness.py`;
[the case study](docs/case-studies/outside-review-large-system.md) maps them.

### Added

- `libraries` identifies the data libraries a project uses, from manifests (`package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile`, `setup.py`/`setup.cfg`, `composer.json`, `go.mod`, `pom.xml`, `build.gradle`, `Gemfile`) and from JavaScript/TypeScript and Python imports, in three families: `document-db`, `sql` and `other-datastore`. A file belongs to the nearest folder above it with a manifest, so each service of a monorepo is judged by its own libraries. `--libraries name,name=family` and `[stack] libraries` in `.osa.toml` declare what the scan cannot see. `assess` records the inventory under `stack`.
- `taint-slice` reports SQL injection through a query builder: `.where()`, `.andWhere()`, `.orWhere()`, `.having()` with SQL text built from request data, and `.whereRaw()`, `.orderByRaw()`, `.havingRaw()` and the other raw methods with request data in the SQL argument. TypeORM `manager.query()`, `Sequelize.literal()` and `sql.raw()` join the SQL sinks.
- `taint-slice` and `assess` report `not_applicable`: calls that matched a data sink and were not reported because the project's data library rules them out, with the reason and up to five locations. The findings report, the PDF and the plan show the data libraries and that count, in English and Portuguese.
- `compose` gives its secret and port findings a context. A file named as local development (`docker-compose.dev.yml`, `compose.override.yml`, `.devcontainer/`) or listed under `[context] local_development` in `.osa.toml` (or `--local-dev`) keeps them at low with the reason and the severity outside that context. A file that only starts stock backing services is marked `possibly-local-development` at full severity for the owner to confirm. A production, staging or deploy name is never inferred local.
- `assess --max-source-files`, `--libraries` and `--local-dev`; `--libraries` on `taint-slice`; `--local-dev` on `compose`.

### Fixed

- `taint-slice` no longer reads every `.where()` call as a NoSQL query. A bound query-builder condition (`.where('id', id)`, `.where('id = :id', { id })`, `.where({ id })`) is not a finding. A document-database query is reported for MongoDB's `$where`, or for a raw request object as the filter where a document database is in use. On the reviewer's system this pattern produced 373 false high findings.
- Python `text.find(x)` is a string search, not a NoSQL query. A filter passed to `find_one` and similar is a document query only where a document database is in use.
- `discover`, `route-audit`, `taint-slice` and `crypto-inventory` read 50,000 source files by default and up to 1,000,000 with `--max-files`, instead of stopping at 3,000 (5,000 for `crypto-inventory`) and refusing a larger value. `assess` passes one limit to all four. A run that stops prints how many files it left unread and the value that reads them.
- Caps that dropped results without saying so now mark the run incomplete and name themselves: `taint-slice` kept the first 500 findings and `route-audit` the first 400 (`findings>2000` now). `route-audit` analyzes every route and shortens only the listing (`listing_truncated`), where it used to stop at 2,000 routes.
- `crypto-inventory` no longer aborts a directory inventory past 4,000 candidates. Counts stay exact, per-candidate rows stop at 50,000 and the run reports `candidate-rows>50000`.
- The `taint-slice` analysis budget grows with the number of Python files read, so a large repository is not cut short by a budget sized for 3,000 files.
- The file manifest behind `fixes-report` covers 200,000 files instead of 20,000, so a large repository stays verifiable.
- A finding with no identified data library is kept at medium with `confidence: needs-validation` and `data_layer.basis: unidentified`, instead of high.
- The Portuguese HTML report no longer shows English item guidance next to the translated advice.

### Notes

The changes were verified on synthetic reproductions of each root cause, on `evaluation/vuln_benchmark.py` (taint-slice 8 TP / 0 FP / 8 TN / 0 FN with four new library cases) and on public code: on Directus (Knex) 19 false high NoSQL findings became 0, listed under `not_applicable`; on n8n (30,733 JS/TS/Vue files) `taint-slice` read all 15,490 analyzable files where 0.17.0 stopped at 3,000, and `assess` finished complete in under five minutes on two cores; on Juice Shop the 11 findings, including both `$where` injections, are unchanged. They were not re-run on the reviewer's system. `.osa.toml` is now read by one module (`project_config`); `[route-audit] guards` is unchanged. 379 tests.

## 0.17.0 (2026-12-09)

Changes driven by the third production pilot, where 236 of 237 first-pass candidates were not actionable,
166 were rated high and none was, and `fixes-report` showed 0% for about 30 real fixes. Each root cause is
pinned by `tests/test_pilot3.py`; [pilots 2 and 3](docs/case-studies/pilots-2-and-3.md) maps them.

### Added

- `route-audit` learns the project's own guards. A function that reads the caller's identity (`auth()`, `getServerSession`, a JWT verify, the `Authorization` header, `request.user`) and denies with 401/403 or a login redirect is a guard, and so is any function that calls one; a route that calls a guard is guarded. A name counts only when every definition of it qualifies. `--guards name1,name2` and `[route-audit] guards` in `.osa.toml` add names; a Next.js `middleware.ts` whose matcher covers a route counts as app-level protection; `assess --split` learns guards across the whole repository. The JSON lists them under `project_guards`.
- `edge-config` reviews nginx: a real-IP header trusted from public ranges without an authenticated origin (another tenant of the same CDN chooses the client IP), `allow`/`deny` that depends on it, TLS 1.0/1.1, no hybrid post-quantum group, session tickets without key rotation, missing HSTS and `autoindex on`. Includes are resolved into their parent and reported at their own file and line.
- `compose` reviews Docker Compose services: privileged mode, the Docker socket, host networking, no `no-new-privileges`, no `cap_drop: [ALL]`, credentials in `command`/`entrypoint`/`healthcheck` or written in `environment` (named, never echoed), database ports published on every interface, unpinned images and writable key mounts.
- `dockerfile` flags a final-stage Node, Python, Go, Ruby or PHP runtime past its upstream end of life (medium) or within 120 days of it (low), from a dated table.
- `fixes-report --manual` counts fixes confirmed by hand. It reads a markdown checklist (`- [x] ID | severity | path:line | title | evidence`) or table, or `manual-findings@1` JSON from the new `ledger-import`. The report shows analyzer-verified closures and reviewer-attested fixes with a combined rate; owner-accepted items leave the denominator and fixes without evidence are flagged.
- Every report is also written as PDF by default (`--no-pdf` skips it): `findings-report.pdf` and `remediation-plan.pdf` from `assess`, and a PDF next to the `fixes-report`, `remediation-plan` and `final-report --out` outputs. The writer uses the standard PDF fonts and needs no extra package.
- `final-report --lang pt` writes the whole handoff in Portuguese; `--out` writes it to a file.
- `assess --max-skill-files` and `--include-ignored`.

### Fixed

- Every analyzer skips paths the repository's `.gitignore` files and `.git/info/exclude` exclude, using a matcher that agrees with `git check-ignore`. They are listed under `local_only` and in the plan. On the pilot a local backup folder and a personal settings file added 15 duplicate findings.
- `route-audit` severity follows what it could see: high only for a write next to guarded routes whose body never reads identity; medium and `needs-validation` when the handler reads identity without denying, or when its body is not read (Go, Spring). A sibling that reads identity sets the same expectation as a guard.
- `route-audit` no longer reads `headers.get('authorization')`, `cache.get('key')` or `prisma.x.delete({...})` as Express routes, and reads a Next.js handler's body past a destructured `{ params }` argument instead of taking the argument as the body.
- `skill-audit` audits each distinct file once: a copy in `.claude/` and `.agents/` is named on the original's findings and limits count distinct files. Files byte-identical to this package are skipped. A pattern named in warning or example prose is kept at low as `prose-mention` rather than dropped, so wording a malicious step as a warning cannot hide it.
- `crypto-inventory` skips this tool's own JSON artifacts (an exceptions file quoting "MD5") and sets aside `alg: none`, mixed JWT algorithms and disabled TLS verification inside code that asserts a rejection, as `negative_test_signals`.
- `discover` listing caps (`listed-sinks>500`) are reported as `listing_truncated` and no longer make an assessment partial.
- Portuguese reports and plans no longer mix in English severities or item guidance; Dockerfile, Compose and edge categories have names and advice in both languages.
- The README analyzer table carried merge-conflict markers (fixed in main before this release).

### Notes

The changes were verified on synthetic reproductions of each pilot root cause and on `evaluation/vuln_benchmark.py` (route-audit 4 TP / 0 FP / 4 TN / 0 FN with two new project-guard cases; taint-slice 6/0/6/0); they were not re-run on the private codebases. Mobile apps, Caddy, Traefik and dependency advisories without an imported scanner export are not covered yet. 349 tests.


## 0.16.0 (2026-12-08)

Changes driven by a second production pilot, where 84% of the findings on the first pass were false
and the dataflow analysis went silently incomplete.

### Fixed

- `taint-slice` no longer fabricates a chain into every like-named function when a method is called on a receiver it cannot resolve to a known class or an imported module. A generic verb such as `self.service.executar(x)` or `self.repo.encerrar(x)` is followed only to a definition in the same file, or to a single unambiguous definition elsewhere; when several modules define that name it is not followed at all. On the pilot this was the whole of the `sql-injection` false positives (50 of 77 findings): generic verbs resolved into unrelated modules that happened to reach a SQL or Redis call.
- `taint-slice` treats a SQLAlchemy Core/ORM statement object passed to `execute()` — `update(...).values(...)`, `insert(...).values(...).on_conflict_do_nothing()`, `select(...).where(...)` — as parameterized, because the driver binds its parameters. A raw string, f-string or `"..." + value` concatenation is still reported.
- `taint-slice` records its own incompleteness in `limits_reached` (`analysis-budget>N`) when the work budget is exhausted, instead of returning `complete: false` with nothing to explain it. The pilot's run declared the assessment incomplete only for a `discover` sink-listing cap while the dataflow had quietly stopped; now each analyzer that stops names why.
- `skill-audit` does not flag `npx` of a local build tool (`tsc`, `eslint`, `prettier`, `next`, `vite`, `jest`, `playwright`, `prisma` and other common devDependencies) as an unpinned remote runner: `npx` prefers the installed binary, so in a project these are build steps, not remote fetches. A scoped package (`npx @scope/pkg`), a versioned or `@latest` spec, or any other name still reports. This removed the 11 `npx` false positives the pilot saw.
- `crypto-inventory` classifies AI-agent instruction directories (`.codex/`, `.claude/`, `.cursor/`, `.gemini/`, `.opencode/` and peers) as a documentation surface, so the prose in an auditor agent's own instructions no longer raises crypto-misuse signals. The pilot flagged `tls-verification-disabled` from an agent file that merely describes the thing it is told to detect.

### Notes

These fixes target the two documented false-positive root causes (method name collision and SQLAlchemy bound parameters) and the silent incompleteness from the second pilot; they do not claim to remove every possible false positive. The benchmark gains two negative taint cases (SQLAlchemy Core bound parameters and an ambiguous-receiver name collision) as regression guards. 322 tests.


## 0.15.0 (2026-12-08)

### Fixed

- `taint-slice` no longer fabricates cross-module call chains when two functions share a name. Interprocedural resolution now follows the importing file's module aliases (absolute and relative imports), so `rc.assess(x)` resolves to the `coverage` module it was imported from and not to another module's `assess`. On a repository that imports one module under the name of another (as the MCP server does), this removes the false path-traversal, LDAP and NoSQL findings the orchestrator's file walk produced; the self-scan drops from 60 flows to 4.
- A bare `obj.search(a, b)` is treated as an LDAP filter sink only when the receiver names a directory connection (`ldap`, `conn`, `connection`, `directory`), so `re.search(pattern, text)` and ORM or index `search` calls are no longer reported as `ldap-injection` (`CWE-90`). python-ldap `search_s`/`search_ext_s` and an `ldap`/`conn` receiver's `search` still report.
- `finding.relative_location` (and `secure_relative_path`) are recognized as path-containment sanitizers, so a request value resolved through them before a file open is reported as `review` rather than a high `path-traversal`.

### Added

- `route-audit` extracts Go routes: `http.HandleFunc`/`Handle` including the Go 1.22 `"GET /items/{id}"` pattern, chi `Get`/`Route`/`Group`, and gin and echo `GET`/`Group`, with the group's middleware recorded as the route's guard (`r.Use(auth)`, `Group("/admin", auth)`) so the neighbour-difference check also covers Go services.
- `taint-slice` reports cross-site scripting (`CWE-79`) in JavaScript and TypeScript: `.innerHTML`/`.outerHTML` assignments, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML` in JSX, and `res.send`/`res.write` of an HTML template literal or concatenation. `DOMPurify.sanitize`, `escape` and `encodeURIComponent` mark the flow sanitized, and `res.send(JSON.stringify(...))` is not reported.
- `scan` and `assess --scanner` import a `semgrep --json` export: rule id, path and start line become finding candidates with stable IDs and JSON pointers back to each result, and the matched source (`extra.lines`) is never copied into the report.
- `dockerfile` reviews the final stage of a Dockerfile, or of every Dockerfile under `--scope`, and `assess` runs it with the other analyzers: no `USER` instruction or `USER root`/`0`, `ADD` from a remote URL, a base image with no tag or `:latest` (`--image-digests` adds a tag without a digest), and `curl`/`wget` piped into a shell. Line continuations, comments, JSON-form `ADD`, multi-stage builds and stage references are handled; only the final stage is checked, and quoted text is not followed.
- `review` and `review-manifests` accept `--readonly-root`, an opt-in rule `K18` that reviews every container whose `securityContext.readOnlyRootFilesystem` is not `true`, pointing at the field and recording `true`, `false` or `unset`. It stays out of `linux-policy`, so the upstream Pod Security benchmark is unchanged.
- `crypto-inventory` detects RSA PKCS#1 v1.5 *encryption* padding (`RSAES-PKCS1`, JWE `RSA1_5`), which is Bleichenbacher-prone (`CWE-327`). It deliberately does not match RSASSA / RS256 signatures or OAEP, so JWT signing is not flagged.

### Changed

- The post-quantum migration note now lists the application-library API surface a review should recognize: pycryptodome / `Cryptodome.*` (`Crypto.PublicKey.MLKEM`/`MLDSA`/`SLHDSA`, `Crypto.Signature.mldsa`/`slhdsa`, the `Hybrid` X-Wing KEMs, and the quantum-vulnerable `RSA`/`ECC`/`DSA`/`ElGamal`/`DH`) and Go 1.27 `crypto/mldsa`, with Authelia's ML-DSA OIDC signing as a real graceful-negotiation example. The password-hashing note adds a production Argon2id baseline (Authelia / go-crypt: 64 MiB, 3 iterations, 4 lanes) and the memory-must-exceed-parallelism and PBKDF2 iteration-floor review signals. `crypto-inventory` already classifies pycryptodome and its `Cryptodome` twin through token matching.

### Notes

The Go routes, JS/TS XSS sinks, semgrep import, Dockerfile review and `K18` landed as merged pull requests. The taint-slice name-collision fix was prompted by a review that scanned the toolkit against itself, and the post-quantum and password-hashing enrichments were adapted from a study of the pycryptodome and Authelia projects; no code was copied. 267 tests, 162 note hashes, 103 retrieval cases (100/100 top-1).

## 0.14.0 (2026-12-08)

Changes driven by the [first production pilot](docs/case-studies/first-production-pilot.md).

### Added

- `assess --split 'apps/*,packages'` assesses each part of a monorepo on its own and merges the parts into one assessment, with an agent-harness pass on the repository root. Findings and analyzers carry their `part`, and a limit in one part stays in that part.
- `assess --path-prefix apps/api` records paths and finding IDs from the repository root when one part is scanned by hand, so accepted-risk exceptions keep matching.
- `remediation-plan.md`, written by `assess` and by the new `remediation-plan` command (`--lang pt`): every actionable finding grouped by severity and type with location, ID and fix; planning items and accepted risks; what the scan does not cover; the delivery targets detected in the repository (GitHub Actions, GitLab CI, Docker, Compose, Kubernetes or Helm, Terraform, Ansible, Vercel, Netlify, Fly.io, nginx, deploy scripts); the steps that follow; and an approval request. The Red Team brief now presents the plan and waits for approval before changing code, and asks again before each production step.
- `host-evidence` parses read-only `sshd -T`, `ufw status verbose` and `ss -tlnH` output into findings (password or root SSH login, keyboard-interactive and empty-password login, high `MaxAuthTries`, X11 forwarding, an inactive or allow-by-default firewall, data stores listening on every interface). `assess --host-evidence host.json` adds them; a host finding closes only when the collected output changed.
- `--max-manifest-files` and `--max-skill-file-kb` on `assess`, and `limits_reached` on every analyzer and on the assessment.
- Field cases `js-regexp-exec-clean` and `js-child-process-alias-cmdi` in `evaluation/vuln_benchmark.py` (taint-slice: 6 TP, 0 FP, 4 TN, 0 FN).

### Changed

- `fixes-report` judges completeness per analyzer (and per part). An analyzer that stopped at a limit only makes its own findings *not verifiable* (`fix_evidence: analyzer-incomplete`); the others still count. The rate's denominator is the actionable findings whose analyzer finished in both runs, and a new `verification` block says `verified`, `partial` or `not-verifiable` with the reasons. The headline shows *Not verifiable: the scan was incomplete* with the analyzer and limit instead of 0 fixed. *Still open* and *New* count actionable findings only (`still_open_actionable`, `new_actionable`).
- `review-manifests` counts only files with a `kind` or `apiVersion` key toward its budget; other JSON and YAML is set aside by a byte check and no longer makes the run incomplete.
- `skill-audit` reports a file above the read limit as an `unaudited-large-file` finding instead of marking the scan incomplete, and `.DS_Store`, `Thumbs.db` and `desktop.ini` as a low `os-metadata-file` finding.
- `discover` is complete when every file was read; a full sample list of entry points or sinks is recorded in `limits_reached` but no longer makes it incomplete.
- `taint-slice` treats a member `exec`/`spawn` call as command injection only when the receiver is bound to `child_process` or `shelljs` in the file, so `RegExp.prototype.exec` and `db.exec` are no longer reported.
- `crypto-inventory` ignores algorithms excluded in cipher lists (`!MD5`, `-3des-cbc`), marks SHA-1 next to the Have I Been Pwned range API as protocol-required (no weak-algorithm finding in `assess`), and skips ignore files (`.gitignore`, `.dockerignore`, …).
- README and the reports guide state what the scan does not cover.

## 0.13.0 (2026-12-07)

### Added

- `agent-config` parses agent harness configuration as data and reviews it without running anything (`open-security-agent/agent-config@1`). It reads Claude Code `.claude/settings.json` and plugin `hooks/hooks.json`, Cursor `.cursor/hooks.json`, MCP definitions in the Claude, Cursor, VS Code (JSON with comments), Gemini and OpenCode formats, and Codex `config.toml`. It reports hooks that download and run code, decode an encoded payload or inline a long interpreter program (one finding per distinct program), hooks pointing at missing scripts or at events the harness does not load; permission bypass, unscoped allow rules, pre-approved credential paths and risky commands; model API endpoint overrides, credential helpers and auto-enabled project MCP servers in shared settings; MCP servers launched from a bare package, `latest`, a dist-tag, a version range or a mutable image tag, servers that run downloaded code, remote servers over plain HTTP and the same server defined differently across harnesses; and Codex profiles that never ask for approval while writes are allowed. Credentials in `env`, `headers`, `args` or URLs are named by key, never by value. Each hook and server carries a fingerprint, and `--baseline <earlier report>` lists hooks and servers added, removed or changed since review. Example files are reported at low severity. Available as the `agent_config_review` MCP tool and as part of `assess`, where its rules replace `skill-audit`'s line patterns in the files it parses so one hook is not counted twice.
- Accepted-risk exceptions (`open-security-agent/exceptions@1`) with `assess --exceptions <file> [--as-of YYYY-MM-DD]`. Each exception names one finding ID, or one category in one file, with an owner, a reason, an optional ticket and an expiry at most a year away; blanket category exceptions are refused. An excepted finding stays in the report, leaves the actionable count and the fix-rate denominator while active, and counts again once expired. Exceptions that match no finding are listed as stale. The findings report shows an *Accepted risk until* label and counter.
- Knowledge note `ai-agent-harness-configuration` on hooks, permissions and MCP server launches (151 notes), bundled with the `cybersec-ai-mcp` skill.
- `bandit-findings` imports a `bandit -f json` export as finding candidates without copying the matched source line (contributed by @dongheun89, #20).
- `review` and `review-manifests` accept `--image-digests`, an opt-in rule `K17` that flags container images pinned by tag instead of `@sha256:` digest (contributed by @dongheun89, #19).

### Changed

- Security Review and Red Team briefs carry a written severity rubric based on reachability, a pre-finding gate (exact locator, concrete trigger, guards read, defensible severity; high and critical also need a reachable path, the reason guards do not neutralise it and a recorded disproof attempt), independent review rounds with escalation to the owner after three, a fact list before sign-off, and a catalogue of common false positives. Purple and Yellow briefs cover accepted-risk exceptions and the agent-configuration deny baseline.

### Notes

The agent-configuration rules, the exception lifecycle and the review-gate wording were adapted from a study of the ECC agent-harness project and its AgentShield rule set; no code was copied. On ECC's own repository `agent-config` reports 14 findings across 44 hooks and 7 MCP servers.

## 0.12.0 (2026-12-07)

### Added

- Six cited knowledge notes drawn from the PayloadsAllTheThings, HackTricks, h4cker and the-book-of-secret-knowledge corpora, filling gaps in the review taxonomy (150 notes total): CRLF and HTTP header injection (`web-header-injection-crlf`), CSV and spreadsheet formula injection (`web-csv-formula-injection`), HTTP parameter pollution (`web-http-parameter-pollution`), regular-expression denial of service (`apis-regex-denial-of-service`), SAML single sign-on assertion validation (`identity-saml-sso-assertions`), and a reference note on using public offensive-security corpora responsibly (`offensive-reference-corpora`).
- `taint-slice` detects LDAP search-filter injection (`CWE-90`): request data concatenated into a python-ldap or ldap3 filter, or an ldapjs search filter. A value passed through an LDAP filter escaper is reported as review, not high.

### Notes

Each knowledge note synthesises the vulnerability class, its review signals, the defensive control and how to verify it, with primary sources (OWASP, MITRE CWE). No exploit payloads are reproduced; the corpora are cited as references.


## 0.11.0 (2026-12-07)

### Added

- `authz-replay` runs opt-in differential authorization checks (`open-security-agent/authz-spec@1`) against a loopback server — or an exact `--authorized-host` for local container testing — and compares HTTP status, content type and body digests across an owner principal, an unauthenticated request and peer principals without echoing tokens or response bodies. Credentials come from named environment variables, never inline JSON. `--capture` evaluates pre-recorded responses offline (`authz-capture@1`). HTML SPA fallbacks returned against JSON endpoints are separated from unauthenticated access.
- `public-response` reviews offline HTTP header captures or observes one `HEAD /` request against an operator-authorized public HTTPS hostname without following redirects (`open-security-agent/public-response@1`). `phase-summary` merges black-box, gray-box and white-box control inventories at a single revision (`phase-summary@1`); see [docs/pilots.md](docs/pilots.md).
- `taint-slice` follows JavaScript and TypeScript calls across functions in the repository up to depth three, adds `nosql-injection` (`CWE-943`, `$where` and raw request-object filters in Python and JS/TS), and inspects `vm.runInContext` / `vm.runInNewContext` sandbox arguments.
- `route-audit` resolves FastAPI `APIRouter(prefix=..., dependencies=[...])` and Flask `Blueprint(..., url_prefix=...)` definitions, and reads Next.js App Router handler bodies while grouping sibling `route.ts` endpoints under the same resource prefix.
- MCP stdio server parity: `route_audit`, `taint_slice`, `assess_files`, `public_response_review`, `phase_summary` and `authz_replay_review` are exposed over MCP using bounded file maps and JSON inputs.
- `evaluation/vuln_benchmark.py` and [evaluation/vuln-results.json](evaluation/vuln-results.json) check labeled `route-audit`, `taint-slice` and loopback `authz-replay` cases in CI.

### Changed

- `codefixes` directories are classified as non-production (`test-or-doc`) so teaching snippets do not count as served application code.


## 0.10.0 (2026-12-07)

### Added

- `assess` runs every static analyzer on a repository in one pass (`route-audit`, `taint-slice`, `crypto-inventory`, `review-manifests`, `skill-audit`, `sigma-check`, plus optional Checkov, Gitleaks, Kubescape, Nuclei, OSV-Scanner and Trivy exports) and writes `assessment.json` (`open-security-agent/assessment@1`) with one normalized finding list. Finding identifiers are built from what and where a finding is, not its line number, so moving code neither hides nor duplicates a finding. A hash of every source file is recorded for later comparison.
- Findings report (`assess`, `findings-report`): one self-contained HTML file in the project site design with findings to act on, severity mix, the three types to fix first, every type explained in plain language with how to fix it, the most affected files, analyzer coverage, and each finding's location and guidance.
- Fixes report (`fixes-report`): fix rate, fixed, still open and new findings, progress by severity and by type, and the evidence for every fix. A finding counts as fixed only when its file changed or was removed; one that disappears while its file is identical is listed separately and not counted.
- Both reports are available in English and Portuguese (`--lang pt`), open offline, make no network request (Content Security Policy `default-src 'none'`), print to PDF, escape every value, and contain no source code or secret values. `--out` must be outside `--scope`.
- Live examples on the project site, generated from OWASP Juice Shop and dvpwa; new [reports guide](docs/reports.md).

### Fixed

- `skill-audit` no longer reports a zero-width joiner inside an emoji sequence (👨‍🏫) as a hidden control character. Bare zero-width, bidirectional and tag characters are still reported.

### Changed

- README, getting started, tool catalog, validation, site, `llms.txt` and plugin descriptions rewritten to match the current toolkit.


## 0.9.0 (2026-12-07)

### Added

- `taint-slice` command: static source-to-sink slicing. Python is read with `ast`; untrusted values start at request accessors (Flask, Django, aiohttp, Starlette), route-handler parameters and MCP or agent-tool arguments, and are followed through assignments, string building and calls into repository functions up to depth four, with `Class.method` calls resolved to the named class. JavaScript and TypeScript are followed within one file, including TypeScript-annotated declarations. Sinks: SQL, shell and argument lists, `eval`/`exec`, unsafe deserialization, outbound HTTP, file paths, templates and redirects. Bound SQL parameters are not reported. A sanitizer marks a flow `review` only when it neutralises that sink category, so `secure_filename` no longer hides a `yaml.load` of the uploaded content. Measured on five public applications in [docs/case-studies/static-access-control-and-taint.md](docs/case-studies/static-access-control-and-taint.md). New knowledge note `offensive-source-to-sink-taint-slicing` (144 total).

### Fixed

- **SOC entity pseudonyms could be reversed**: `soc-correlate` hashed IPs and host names with a fixed prefix, so a published value could be matched by hashing every address in a /16 in a fraction of a second. Pseudonyms are now HMAC-SHA-256 under a random key generated per run and never written out; they compare within one report and cannot be reversed by guessing. Reports state `entity_pseudonyms: hmac-sha256-per-run-key`.


## 0.8.2 (2026-12-07)

### Added

- `route-audit` command: deterministic route-table extraction (Python with the standard-library `ast`; Express, NestJS and Next.js with a brace-balanced structural reader) and neighbour-difference broken-access-control detection. It reports a mutating (`POST`/`PUT`/`DELETE`/`PATCH`) or object-scoped (`/:id`, `/{id}`, `/<int:pk>`) route that carries no authorization guard while a sibling route in the same resource does — the IDOR/BOLA/BFLA class (`CWE-862`, `CWE-639`) that counting routes and guards separately cannot see. Conventionally public endpoints (login, registration, token, webhook, health) are excluded, blanket `app.use(auth)` downgrades a finding to low confidence, and each finding names the guarded sibling as evidence. New knowledge note `offensive-access-control-route-auditing` (143 total).

### Fixed

- **Denial of service via YAML aliases**: `review-manifests` and `sigma-check` called `yaml.safe_load_all` on untrusted input, so a small alias-expansion ("billion laughs") document could exhaust memory and CPU. Both now refuse any YAML alias before building the document.
- **Sigma validator recall and portability**: `sigma-check` accepted only underscore ATT&CK tactic tags, failing 45% of real SigmaHQ rules; it now accepts the official hyphenated tactics and the ATT&CK v19 Stealth/Defense-Impairment tactics, and software/group/datasource tags. Without PyYAML it now parses rules with a standard-library YAML reader whose output matches PyYAML on the full public SigmaHQ corpus, instead of rejecting one rule in three. Every report names the `parser` used and, for multi-document files, the state of every document.

### Changed

- `route_audit` capability advertised in `coverage`. README install examples corrected to the real `--scope` / `--emit-inventory` flags.


## 0.8.1 (2026-12-07)

### Fixed

- **Honest, non-overclaiming verdicts across new tools**:
  - `validate-findings` now rejects placeholder authorizers (`nobody`, `none`, `unknown`, etc.), requires valid ISO-8601 engagement windows (`<start>/<end>`), compares against UTC reference time (`--as-of` optional), and reports `declared-in-window` / `expired-window` / `future-window` instead of `verified`.
  - `verify-workflow` fixes `KeyError` when `input_sha256s` is omitted, rejects trivial approval refs (`"x"`, `"approved"`), adds optional `--expected-head <sha256>` external anchoring (catching rewritten+rehashed histories as `head-mismatch`), and reports `chain-consistent-unsigned` (never `verified`) when unanchored.
  - `skill-audit` renames `clean` to `no-heuristic-hits` (and `incomplete-scan` when files hit size/count limits) and removes the `references/` bypass to audit all text files (`references/`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, scripts) plus flag unexpected bundled binaries.
  - `pqc-plan` separates confirmed `crypto-misuse` / weak certs / weak handshakes (`classical-misuse-detected`) from unconfirmed lexical weak-hash candidates (so a single `MD5` cache hash no longer blocks PQC tier classification).
- **`skill-audit` evasion and false-positive fixes**: added real hidden Unicode/bidi/tag detection (`hidden-unicode-control`), PowerShell cradles (`iwr | iex`, `-EncodedCommand`), shell process substitution (`bash <(curl ...)`), two-step download-then-execute (`staged-download-and-exec`), and fixed false positives on pinned `npx -y pkg@1.2.3` and JS `regex.exec()`.
- **`sigma-check` SigmaHQ compatibility & resilience**: accepts hyphenated ATT&CK tactics (`attack.privilege-escalation`), software/group IDs (`attack.sXXXX`, `attack.gXXXX`), multi-document `action: global` YAML, correlation rules, parenthesized `(1 of them)`, pipe aggregations, and rule-level `S06` wildcard checks; catches `YAMLError` without crashing directory scans and skips non-Sigma files (`package.json`, `docker-compose.yml`) as `non-sigma`.
- **`discover` recall, generated-stub filtering, and truncation honesty**: recognizes Express `app.get(...)`, NestJS, Go, Django, and Next.js routes; skips `generated-or-data` and protobuf/gRPC stubs (`*.pb.go`, `*_pb2_grpc.py`, `genproto/`, `DO NOT EDIT` headers); adds Shannon-style white-box `guard_counts` and `source_sink_files`; tracks full counts and sets `complete: false` + `truncated` flags whenever entry points, sinks, or files exceed limits.
- **`soc-correlate` OCSF severity & entity spread**: fixes OCSF `severity_id: 99` ("Other") ranking below Low instead of above Critical, and implements real domain-separated SHA-256 target/source entity hashing with `distinct_targets`, `distinct_sources`, and `spread` (`single-target`, `multi-target`, `wide-spread`).
- **Fixed broken external references**: corrected four NIST CSRC URLs (`sp/800/208`, `sp/800/115`, `sp/800/61/r3`, `sp/800/218`) and `FunnyWolf/agentic-soc-platform` in `docs/comparative-review.md`, and corrected the 0.8.0 changelog below to remove features that shipped in 0.8.1 rather than 0.8.0.

### Changed

- Sharpened Red Team (`agents/red.md`) with Strix-style multi-principal differential validation and root-cause deduplication, and Security Review (`agents/security-review.md`) with Shannon-style white-box source-to-guard-to-sink slicing.
- Added comprehensive adversarial regression suite (`tests/test_v081_regressions.py`).

## 0.8.0 (2026-12-07)

### Added

- `discover` Phase 0 offline repository fingerprinter (`open-security-agent/discovery@1` -> `assessment-input@1`) mapping stacks, HTTP/RPC/CLI entry points, sensitive sinks, and a Hypothesis Task Tree without reflecting source code or secrets.
- `validate-findings` CLI and `validate_findings` MCP tool enforcing authorization fields, `entry_point`/`sink` locators, adversarial `disproof_attempt`, and zero confirmed severity on `needs-validation` findings.
- `trivy`, `nuclei` (JSON array and JSONL), and `kubescape` normalizers in `scan` and the MCP server.
- `skill-audit` static pre-install auditor for `SKILL.md`, `*.mdc`, plugin/MCP manifests, and bundled scripts detecting prompt overrides, download-and-execute chains, unpinned launchers, and credential exfiltration.
- `sigma-check` CLI and `sigma_check` MCP tool validating Sigma YAML/JSON rules against `S01`–`S06`.
- `soc-correlate` (`soc_correlate` MCP) 15-minute Wazuh/Suricata/OCSF alert fusion, plus `verify-workflow` (`verify_workflow` MCP) hash-chained ledger checks.
- `pqc-plan` five-wave NIST IR 8547 / UK NCSC / CNSA 2.0 post-quantum migration planner combining production CBOM, crypto misuse signals, handshake evidence, and X.509 horizons.
- Six new indexed knowledge notes (142 total): `cryptography-pqc-side-channels-implementation`, `cryptography-pqc-tokens-jose-cose-pki`, `offensive-white-box-reachability-hypothesis-trees`, `ai-skill-and-plugin-supply-chain-auditing`, `detection-agentic-soc-alert-fusion-and-auto-defense`, and `foundations-agentic-engineering-tdd-and-graphs`.

### Changed

- Synced role briefs across `agents/`, `.claude/agents/`, and `.codex/agents/` for Red, Security Review, Blue, and Purple teams to integrate the new deterministic tools.
- Expanded `docs/comparative-review.md` across 65+ reference projects and expanded retrieval benchmarks to 94 FTS queries (91/91 top-1, 3/3 abstentions) and 15 cited retrieval cases (11/11 top-1, 4/4 abstentions).

## 0.7.0 (2026-12-07)

### Added

- `review-manifests --scope <dir>` reviews every Kubernetes object in a directory in one run: workloads and cluster objects, JSON and, with the `yaml` extra, multi-document YAML. It reports counts per rule, the objects that need review, unsupported kinds and skipped templates.
- `crypto-inventory` reports misuse signals a name match cannot see: RSA and Diffie-Hellman keys below 2048 bits requested in code or configuration, TLS certificate verification switched off, the JWT `none` algorithm, verifiers that mix HMAC and public-key JWT algorithms, the real size of RSA public keys in PEM blocks, and the position of private key blocks. The source text is never echoed.
- Translations, lockfiles, vendored and built output are classed as `generated-or-data` and skipped by `--production-only`. On the Juice Shop case study this takes the production candidates from 161 to 22.
- `scan-secrets` runs a Gitleaks binary only when its SHA-256 matches an executable from the official 8.30.0 release.
- Each release carries a CycloneDX SBOM of the package.

### Fixed

- The 0.6.0 changelog and release notes lost their code formatting. They are restored.
- On Windows the scoped reader checks the final path of the opened handle, closing the check-then-open race.

### Changed

- Release build tools are pinned by hash.
- The browser review tool requests the Chromium sandbox.
- The retrieval benchmark covers every knowledge domain.

## 0.6.0 (2026-12-07)

### Added

- `crypto-inventory` classifies scanned files as `production` or `test-or-doc`, records `in_comment` per candidate, reports a separate `production_summary`, and adds `--production-only` and `--ignore-comments` to cut test, fixture, documentation and comment noise.
- `review-cluster` and `retest-cluster` commands (and `review_cluster` / `retest_cluster` MCP tools) with seven cluster-policy rules (C01 to C07) covering Kubernetes Role, ClusterRole, RoleBinding, ClusterRoleBinding, Service, Secret, NetworkPolicy and List manifests without echoing secret keys or values.
- WebRTC security note (`networking-webrtc-media-signaling`), completing 17 of 17 chapters of OWASP ASVS 5.0 in [docs/standards-coverage.md](docs/standards-coverage.md).

### Improved

- Kubernetes workload rules K07 to K16 populate sanitized non-null `observed` summaries, and K07 and K12 point directly to the offending `/volumes/<idx>` and `/ports/<idx>/hostPort` JSON locations.

## 0.5.1 (2026-12-07)

- First version whose documented install commands use PyPI: `uvx open-security-agent@0.5.1` and `pip install open-security-agent==0.5.1`.
- Package metadata names the author and links the project site, repository and changelog.
- Removed one documented command that still ran the default branch.

## 0.5.0 (2026-12-06)

### Fixed

- `retest` no longer reports a still-present finding as `review-ready` when the export uses absolute, Windows-style or non-ASCII paths. Finding IDs never depend on the position of an entry in the export.
- Scoped commands work on Windows and refuse symbolic links, junctions, device names and alternate data streams. Output is UTF-8 through a pipe. Text files check out with LF so catalog hashes match on every platform.
- SARIF tool, rule and level, and the AppArmor annotation suffix, are echoed only as short identifiers.
- Scanner exports reject repeated JSON keys. Every file read is bounded. The installer refuses to write through a junction.
- A directory `crypto-inventory` reads up to 5,000 files instead of stopping at 250, reports `complete`, and warns when truncated. YAML and binary inputs get a clear message.

### Added

- Post-quantum readiness as a baseline of every review: a review area in every coverage ledger and assessment plan, role briefs and rules that treat classical-only key exchange for long-lived data as a finding.
- `crypto-inventory` for files and directories, CycloneDX 1.7 CBOM export, inventory comparison, and TLS and SSH handshake evidence.
- Knowledge: 62 notes rewritten, 17 notes added, 122 notes indexed. Every note maps to OWASP Top 10:2025, ASVS 5.0 and MITRE ATT&CK, with a generated [coverage page](docs/standards-coverage.md).
- [Case studies](docs/case-studies/README.md) on Kubernetes Goat, OWASP Juice Shop and the Google microservices demo.
- CI on Linux and Windows, CodeQL, Dependabot with a cooldown, actions pinned by commit, and a release workflow that attests build provenance.

### Changed

- Documented install commands use the tagged release.
- Roles are named by colour: Red, Blue, Yellow, Purple, Orange, Green, White and Teal.
