# Contributing

We welcome engineering reviews, unit tests, new analyzer rules, documentation, and translations!

## Quickstart for first-time contributors

1. Browse open [`good first issue`](https://github.com/iannini25/open-security-agent/labels/good%20first%20issue) or [`help wanted`](https://github.com/iannini25/open-security-agent/labels/help%20wanted) issues and leave a short comment if you'd like to claim one.
2. Clone your fork and create a topic branch:
   ```sh
   git clone https://github.com/<your-username>/open-security-agent.git
   cd open-security-agent
   git checkout -b my-change
   ```
3. Run a single test file quickly (Python 3.11+, zero external dependencies required for core tests):
   ```sh
   python3 -m unittest discover -s tests -p test_inputs.py -v
   ```
4. Before opening a PR, run the full test suite and benchmark:
   ```sh
   python3 -m unittest discover -s tests -v
   python3 evaluation/benchmark.py
   ```
   For MCP or browser changes, install optional dependencies (`pip install -e ".[mcp]"`). For browser tests, set `OPEN_SECURITY_AGENT_TEST_BROWSER=1` and install Chromium through Playwright.

## Guidelines

Choose an observable security property and say which component owns it. A good first contribution pairs a short source-backed note or analyzer rule with a synthetic fixture where the rule applies and one where it should stay quiet.

1. Use a topic branch. Keep role briefs and matching native agent definitions in sync. Run the adapter consistency test after edits.
2. For catalog changes, add an original Markdown note in `knowledge/` or `architecture/`, cite a primary source, then run `python3 -m open_security_agent index`. Commit the updated index. If an upstream text has separate reuse conditions, link it and write an original note.
3. AI-assisted PRs (Claude Code, Cursor, Codex, Antigravity, etc.) are welcome as long as you review the diff, run the tests locally, and report what was actually tested.
4. In the pull request, describe the input, expected result, actual result, false positives and limits. Use synthetic data only — never commit private reports or real credentials.

Use [SECURITY.md](SECURITY.md) for vulnerability reports.
