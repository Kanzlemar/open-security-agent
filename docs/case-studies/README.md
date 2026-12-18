# Case studies

## Production reviews

The completed reviews covered a five-application monorepo, a multi-tenant SaaS product and a payments platform. The following records contain owner-reported aggregates from private deployments.

- [Monorepo and server](first-production-pilot.md) shows why the team separated agent permissions, application behavior and host configuration.
- [SaaS and payments](pilots-2-and-3.md) documents disagreements between the first report and the final review, plus the regression tests added in response.
- [Large system, outside reviewer](outside-review-large-system.md) records 373 false high findings from one pattern and a 3,000-file limit, with the library-aware sinks and limits that replaced them.

Use the [production checklist](../production-review.md) to record the same decisions on a new release.

## Public examples

The three studies below used deliberately vulnerable applications or official demos. All runs were made on 2026-12-06 on Windows 11 with Python 3.13.15, from toolkit revision `db45dbf`.

## Method and limits

Each target was cloned with `git clone --depth 1` and the commit recorded. Target files were read as data and nothing from a target was executed. Kubernetes YAML was split into one JSON document per resource with a small PyYAML script (below), because `review` and `retest-manifests` accept one JSON workload per file. Every count in these pages comes from tool output, and every example marked confirmed was checked by opening the file in the target at the pinned commit. The tools report declarations and identifier matches. They do not prove reachability or exploitability, they do not render Helm templates, and they see nothing outside the files they were given. A candidate from `crypto-inventory` is a name match until a reviewer opens the call site, so the crypto study reports how many candidates survived that check. The runs cover `review`, `retest-manifests`, `crypto-inventory` (JSON and CBOM) and `cbom-triage`. The `scan` importer for Checkov, Gitleaks and OSV exports was not exercised because no scanner was run against the targets.

## Studies

| Study | Target | Pinned commit | Commands | Headline numbers |
| --- | --- | --- | --- | --- |
| [Kubernetes policy review](kubernetes-goat.md) | [madhuakula/kubernetes-goat](https://github.com/madhuakula/kubernetes-goat) | `723a0db478f050d173d23b4ce5044b65bce0bdd0` | `review --profile linux-policy` | 14 workloads and 17 containers reviewed. 285 observations: 89 review, 196 pass. 28 non-workload documents rejected, 5 Helm templates not parseable. |
| [Cryptographic inventory](juice-shop-crypto-inventory.md) | [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) | `bbcf269708853b5b0456566e66f812e9104117cc` | `crypto-inventory`, `crypto-inventory --format cbom`, `cbom-triage` | 1,202 files scanned, 188 candidates in 63 files. After opening the lines: 13 confirmed uses, 168 test, fixture or documentation rows, 7 false positives. A single whole-repository run stops at 250 files. |
| [Review and manifest retest](microservices-demo-retest.md) | [GoogleCloudPlatform/microservices-demo](https://github.com/GoogleCloudPlatform/microservices-demo) | `c7cb6d5bfd6ea3aed768634ebbcb98cb7a523712` | `review --profile linux-policy`, `retest-manifests` | 38 Deployments and 42 containers reviewed. 728 observations: 42 review (all K08), 686 pass. Hardened copy of `frontend`: 1 of 18 checks moves from review to pass. |

## YAML to JSON conversion

Create a virtual environment outside the checkout, install [PyYAML](https://pyyaml.org/) and run this script with the target directory and an output directory. It uses `yaml.safe_load_all` and writes one JSON file per YAML document plus `_index.json`.

```python
import json, pathlib, sys, yaml

src_root, out_root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
out_root.mkdir(parents=True, exist_ok=True)
index = []
for path in sorted(src_root.rglob("*")):
    if path.suffix not in (".yaml", ".yml") or ".git" in path.parts or ".github" in path.parts:
        continue
    rel = path.relative_to(src_root).as_posix()
    try:
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    except Exception as exc:
        index.append({"source": rel, "error": type(exc).__name__})
        continue
    for n, doc in enumerate(docs):
        if not isinstance(doc, dict):
            continue
        out = f"{rel.replace('/', '__').rsplit('.', 1)[0]}__{n}.json"
        (out_root / out).write_text(json.dumps(doc, indent=2), encoding="utf-8", newline="\n")
        index.append({"source": rel, "doc": n, "kind": doc.get("kind"), "json": out})
(out_root / "_index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
```

The input hashes in the reports are hashes of these converted JSON files, so they depend on the exact serialization above (`indent=2`, LF line endings) and on the Git line-ending setting of the clone.

## Tool behavior recorded during the runs

| Command | Observed | Where |
| --- | --- | --- |
| `review <file>.yaml --profile linux-policy` | Exit 1 with `Expecting value: line 1 column 1 (char 0)`. The message does not say that YAML is unsupported. | [kubernetes-goat](kubernetes-goat.md) |
| `review` on Service, Secret, RBAC and other kinds | Exit 1 with `Unsupported Kubernetes kind or apiVersion`. Multi-document files and `kind: List` need splitting first. | [kubernetes-goat](kubernetes-goat.md) |
| `review` rows K07 to K16 | `observed` is always `null`, and K07 points at `/volumes` without the index of the offending volume. | [kubernetes-goat](kubernetes-goat.md) |
| `crypto-inventory --scope <repo>` | Exit 0 after 250 files with `limit-reached: 1124` in `files_skipped`. The CBOM export of the same run has no marker of the truncation. | [juice-shop](juice-shop-crypto-inventory.md) |
| `crypto-inventory <small binary file> --scope <repo>` | Exit 1 with `Cryptographic inventory accepts one text file of at most 512 KiB` for a 15 KiB `.ico` file. | [juice-shop](juice-shop-crypto-inventory.md) |
| `retest-manifests <absolute paths> --scope <dir>` | Exit 1 with `Use a relative path inside the declared input root`. Documented behavior, listed here because it is the first thing a new user hits. | [microservices-demo](microservices-demo-retest.md) |

No command crashed with a traceback.

## Changes made after this study

The study ran against toolkit commit `db45dbf`. Its findings led to these changes in the next release:

- A directory `crypto-inventory` now reads up to 5,000 text files by default, with `--max-files` to change it. On the pinned Juice Shop commit it reads all 1,202 text files in one run of about 8 seconds and reports 188 candidates in 63 files, the same totals this study had to assemble from 181 scoped runs.
- A scan stopped by the file limit reports `complete: false`, prints a warning on standard error, and the CBOM export carries an `open-security-agent:complete` property.
- `review` and `retest-manifests` say that YAML must be converted to JSON and list the supported kinds.
- A binary input is reported as binary instead of as an oversized text file.
- In 0.6.0, `crypto-inventory` classifies each file surface (`production` vs `test-or-doc`), records `in_comment`, summarizes `production_summary` separately, and supports `--production-only` and `--ignore-comments` to filter test/fixture/doc and comment noise.
- In 0.6.0, rules K07 to K16 populate sanitized non-null `observed` values, K07 and K12 point directly to the offending `/volumes/<idx>` and `/ports/<idx>/hostPort` entries, and `review-cluster` / `retest-cluster` cover `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, `Service`, `Secret`, `NetworkPolicy`, and `List` JSON manifests.

## Re-run with 0.7.0

The same pinned commits were scanned again with release 0.7.0.

| Target | Command | Result |
|---|---|---|
| Juice Shop | `crypto-inventory --scope . --production-only` | 22 candidates in 11 files, down from 161. Skipped: 285 binary, 180 test or documentation, 93 generated or data. Misuse signals: one RSA public key of 1024 bits (`encryptionkeys/jwt.pub`) and three private key blocks. |
| Kubernetes Goat | `review-manifests --scope .` | One run, 31 files read, 31 objects reviewed, 21 with rows to review. 209 checks pass, 97 need review. Skipped: 6 templates, 1 unparseable file, 14 files that are not Kubernetes. Kinds not covered: Cluster 1, Namespace 2, ServiceAccount 2. |
| microservices-demo | `review-manifests --scope .` | One run, 91 files read, 88 objects reviewed, 52 with rows to review. 695 checks pass, 55 need review (K08 40, C07 12, C05 3). One object rejected. Skipped: 19 templates, 19 files that are not Kubernetes. |

The earlier studies needed 42 and 168 separate `review` runs after converting YAML by hand. The insecure RBAC binding and the Secrets in Kubernetes Goat, which the first study could not see, are now reported.

Still open: Helm and Go templates are not rendered, so a chart must be rendered first. The misuse signals are line patterns. They do not follow a key size held in a variable or a verifier configured in another file.

## Static access-control and taint benchmark

`route-audit` and `taint-slice` measured on five public applications, with every finding classified by hand: [results](static-access-control-and-taint.md).
