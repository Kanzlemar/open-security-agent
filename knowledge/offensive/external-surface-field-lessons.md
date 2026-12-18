---
id: "offensive-external-surface-field-lessons"
domain: "offensive"
title: "Black-box external attack-surface: field lessons in scope, attribution and evidence honesty"
source_url: "https://github.com/BaaRai/ARTEX"
source_version: "ARTEX (AGPL-3.0) docs/external-surface-methodology.md; condensed and adapted 2026-12"
retrieved_at: "2026-12-18"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-200", "CWE-16", "CWE-284"]
owasp_ids: ["A01:2025", "A05:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1590"]
related_ids: ["offensive-reconnaissance-attack-surface", "offensive-active-enumeration-service-discovery", "offensive-blackbox-false-positive-elimination", "offensive-engagement-authorization-scope", "offensive-reporting-severity-retest"]
---
# Black-box external attack-surface: field lessons in scope, attribution and evidence honesty

## Control objective

These are deterministic, evidence-gated lessons from black-box external assessments, condensed from ARTEX's field methodology (`docs/external-surface-methodology.md`, AGPL-3.0). Each is written as **cue → action → why**: each was born from a false positive nearly reported, a negative nearly mislabelled, or a find no scanner produced. The theme is rigor and restraint, not more aggression — on an external estate the common failures are attacking a neighbour, trusting a scanner's silence, and over-claiming.

## Scope and boundaries

- **Cue: a target IP before any packet. Action:** resolve ownership from the whois `inetnum`/netname of that exact IP, not from notes or DNS. **Why:** notes carry wider CIDRs than reality, and stale DNS points into blocks the target no longer owns — the stale record is itself a takeover-class hygiene finding, and the ask is record retirement, never service testing.
- **Cue: an aggressive "full swing" authorization. Action:** treat it as the assessed organization's own externals only; customer and tenant networks are a separate principal needing separate written permission. **Why:** owner intelligence pointing at a client host sets priority, it never grants access.
- **Cue: a target on a shared mail/hosting farm, CDN or ISP. Action:** stop at the boundary and file a governance observation. **Why:** attacking a provider box to reach one tenant harms strangers.

## Enumeration beats scanning, and scanners fail silently

- **Cue: an ASN with few indexed hosts. Action:** enumerate from the RIPE/APNIC `inetnum` of a known asset IP; a whole owned /24 can hide in the tail of a misnoted /22. **Cue: CT-log work. Action:** query certificate history for the bare brand word across TLDs; cert-name sets are asset lists. Know CT is blind to wildcard-covered subdomains — "not in CT" is not "not there"; only a DNS wordlist sweep finds them.
- **An empty sweep is a scanner failure until its output proves otherwise.** Unprivileged SYN scans print "requires root" and quit; piped through grep that is indistinguishable from "nothing found". Verify the completion trailer before publishing any fleet negative, cross-check parse counts against the scanner's own stdout, and run the census once without `--open` so closed and filtered are distinguished. A passive index showing ports an active scan called closed re-opens "complete" censuses — re-verify actively.

## Layer attribution

- **Diff the 404s, not the 200s:** multiple 404 classes on one host expose the proxy stack; attribute every error page to the layer that produced it before believing anything about the service behind it. **Error pages echo what they should not** — a default page reflecting the rewritten request path discloses internal contexts from one unauthenticated GET. **A misconfigured handler is a file-existence oracle:** when a path serves raw source for existing files and a catch-all otherwise, the status/content-type matrix is a directory listing.

## Dashboards are credential vaults; protocols replace banners

- **Cue: any Grafana/Kibana-like host. Action:** `GET /login` and read the boot-config JSON unauthenticated — older Grafana serializes datasource config with plaintext passwords and connection strings into the login page. A datasource proxy route can forward an unauthenticated caller to the backing store. **PII restraint is the method:** cluster health and index *names only*, never read a document, and record the restraint in the report. A hardcoded pair in a shipped JS bundle is a finding whether or not it works — disclose, do not exercise.
- **Protocol fingerprints replace version banners:** a MySQL greeting starting `0xFF` is an ERR packet (host-gate 1130) — report the policy-wrong port and the free hostname oracle, not an auth path. Version-hidden SSH/FTP still date themselves through their algorithm suites. A port that accepts then speaks nothing is still an owner row — an anonymous months-old public listener is what goes unpatched.

## Determinism, verdicts and honesty

- **Self-prove the baseline first.** Fire the identical clean request three times; if it varies, the verdict is pool-config drift (its own finding), and smuggling or desync is inconclusive, never "negative". Any desync signal is provisional until a determinism retest (many probe repeats plus clean controls on the same connection); a canary anomaly whose clean control also flips is load-balancer drift, not request parsing.
- **Four verdicts only: PROVEN, PRESUMED, UNREACHABLE, NOT FOUND.** Never "not vulnerable" from absence of signal; a clean exploit test on an unguarded thing is "not vulnerable but open" and stays high because it is exploitable without an exploit. **Headlines get corrected down when determinism retests fail, and the correction must propagate to every artifact that carried the claim** — an in-place fix repairs only the local copy, so name the copies in circulation. Log restraint at write time, with its reason.
- **Credential discipline:** targeted users times owner-sanctioned patterns only; stop at the first auth with one read-only proof; log "authorized by owner" beside the evidence. Run a lockout probe before any login battery — a daemon that blackholes handshakes after N connections proves a defense, not a test failure; measure the ban window and correct the claim.

## Primary references

- ARTEX, `docs/external-surface-methodology.md`, https://github.com/BaaRai/ARTEX (AGPL-3.0).
- This knowledge base's reconnaissance, active-enumeration, false-positive-elimination and reporting/severity notes.
