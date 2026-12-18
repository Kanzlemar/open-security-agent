# Tool and evidence catalog

Use one tool per question, then capture the artifact alongside the source revision or collection time. The built-in commands process local inputs. If a team uses an external product, keep its permissions and collection workflow under that team's control.

| Layer | Local input | Built-in entry | Optional upstream reference |
| --- | --- | --- | --- |
| Whole repository | Source tree | `assess`, then `findings-report` and `fixes-report` ([guide](reports.md)) | [OWASP Top 10:2025](https://owasp.org/Top10/) |
| Access control | Python, Express, NestJS or Next.js routes; loopback differential spec or capture | `route-audit`, `authz-replay` | [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) |
| Public HTTP root | Offline header JSON or one operator-authorized HTTPS hostname | `public-response`, `phase-summary` | [MDN HTTP security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP) |
| Injection and data flow | Python and JavaScript/TypeScript source; manifests for the data libraries | `taint-slice`, `libraries` | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) · [CWE-918](https://cwe.mitre.org/data/definitions/918.html) |
| AI agents and MCP | Skills, rules, hooks, permissions, MCP and plugin configuration | `skill-audit`, `agent-config`, `validate-findings` | [OWASP GenAI Security](https://genai.owasp.org/) · [MCP security](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices) |
| Existing scanner output | Checkov, Gitleaks, Kubescape, Nuclei, OSV-Scanner, Semgrep, Trivy, Bandit or SARIF export | `scan`, `sarif`, `bandit-findings`, `verify`, `compare-findings` | [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) |
| Infrastructure | Kubernetes JSON or YAML, file or directory; Dockerfiles | `review-manifests`, `review`, `review-cluster`, `compare`, `dockerfile` | [Kubernetes PSS](https://kubernetes.io/docs/concepts/security/pod-security-standards/) |
| Cloud permissions | External-access findings JSON | `aws-findings` | [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) |
| Cloud posture | Export from the team's posture review | Manual review and evidence ledger | [Prowler](https://github.com/prowler-cloud/prowler) |
| Cloud inventory | Account, region, resource and ownership inventory | Manual scope reconciliation | [AWS Config](https://docs.aws.amazon.com/config/latest/developerguide/WhatIsConfig.html) |
| Form review | Local HTML snapshot | [Browser tool](browser.md) | [HTML form behavior](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/form) |
| Detection and SOC | Sigma rules; Wazuh, Suricata or OCSF alert exports | `sigma-check`, `soc-correlate`, `telemetry-summary`, `verify-workflow` | [Sigma](https://sigmahq.io/) · [OCSF](https://schema.ocsf.io/) |
| Detection and rollout | Approved sample events, baseline and rollback criteria | [Blue](../agents/blue.md) and [Green](../agents/green.md) briefs | [Detection contract](../knowledge/detection/detection-contract.md) |
| Cryptography & PQC | Scoped source file/directory, CycloneDX CBOM JSON, TLS/SSH transcript, or X.509 PEM bundle | `crypto-inventory`, `pqc-plan`, `compare-crypto-inventory`, `cbom-triage`, `handshake-evidence`, `x509-evidence` | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) · [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) |

See the [AWS evidence guide](../knowledge/cloud/aws-evidence.md) for the importer’s scope and output fields.
