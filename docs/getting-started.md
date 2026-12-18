# Getting started

Open Security Agent needs Python 3.11 or newer. It runs locally, needs no account or model key, and never executes the code it reviews.

For an existing service, start with the [production review checklist](production-review.md).

## 1. Install

```sh
pip install "open-security-agent[yaml]"
```

The `yaml` extra lets the Kubernetes checks read YAML through PyYAML; the Sigma check also has a built-in reader. To try the tool without installing it, prefix any command with `uvx open-security-agent@0.18.0`.

## 2. Read the contract and assess the checkout

Read the application README and the design or API contract for the change. Write down the expected behavior and the revision. Run the example below from the directory containing `my-app`.

```sh
open-security-agent assess --scope ./my-app --out ./reports/before --name "My App"
```

Start with the checklist in `reports/before/remediation-plan.md`. Open `reports/before/findings-report.html` in a browser. It shows how many findings need action, how serious they are, what each type means, which files are most affected, and where each finding is with how to fix it. Add `--lang pt` for Portuguese. `--out` must be outside `--scope`.

## 3. Fix, assess again, and read the fixes report

```sh
open-security-agent assess --scope ./my-app --out ./reports/after --name "My App"
open-security-agent fixes-report --before reports/before/assessment.json --after reports/after/assessment.json --out reports/fixes-report.html
```

The fixes report shows the fix rate, what was fixed (with the evidence that the code changed), what is still open, and anything new. The [reports guide](reports.md) explains every number.

## 4. Bring the security team into your coding agent

```sh
uvx open-security-agent@0.18.0 install --client all --project .
```

Then ask your agent to use the `cybersec-discovery` skill and lead a Red Team review. The installer writes skills, agent definitions and client rules without overwriting files you changed. See the [agent setup guide](clients.md) for each client.

## Try the bundled examples

From a clone of this repository:

```sh
python3 -m open_security_agent demo
python3 -m open_security_agent replay-demo
python3 -m open_security_agent scan checkov checkov.json --scope examples/scanner-exports
python3 -m open_security_agent retrieve "How should we store session tokens?"
```

Or open the checkout in Codex, Claude Code, Cursor, Grok Build, Antigravity or DeepSeek Harness and ask:

> Read AGENTS.md and agents/red.md. Review examples/before/pod.json. Explain the declaration that needs review and identify its evidence. Compare it with examples/after/pod.json and state which questions would still require runtime evidence.

The demos use synthetic data. For your own work, review only software you own or are authorized to assess, and keep the reports with the revision they describe. Next: [assessment modes](assessment-modes.md), [evidence contract](finding-schema.md), [tool catalog](tool-catalog.md), [local browser tool](browser.md).
