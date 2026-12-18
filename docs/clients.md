# Use your coding agent

Open Security Agent ships as a **universal plugin** for modern coding agents (`plugin.json` for Antigravity, `.claude-plugin/` for Claude Code, `.cursor-plugin/` for Cursor, `gemini-extension.json` for Gemini CLI, plus the universal `open-security-agent install` CLI for Codex, Windsurf, GitHub Copilot, OpenCode, and DeepSeek).

## Fastest setup — paste one prompt into your AI

Open your target project in your coding agent and paste:

> Install the Open Security Agent plugin from `https://github.com/iannini25/open-security-agent` into this project. Run `uvx open-security-agent@0.19.0 install --client all --project .` (or clone the repo and run `python3 -m open_security_agent install --client all --project <this-project>`). Then activate `cybersec-discovery`, map trust boundaries and STRIDE threats, and lead a scoped Red Team review of our highest-risk controls.

## Native & CLI plugin installation by client

| Client | Plugin manifest / installed layout | How to install |
| --- | --- | --- |
| **All supported layouts** | `.agents/skills/`, `.claude/`, `.codex/`, `.cursor/`, `.windsurf/`, `.github/instructions/`, `.dsh/` | `uvx open-security-agent@0.19.0 install --client all --project .` |
| **Claude Code** | `.claude-plugin/marketplace.json`, `.claude/skills/`, `.claude/agents/*.md` | `/plugin marketplace add iannini25/open-security-agent` then `/plugin install open-security-agent@open-security-agent` (or `--client claude`) |
| **Antigravity** | Root `plugin.json`, `skills/`, `agents/`, `rules/AGENTS.md` | `git clone --branch v0.19.0 --depth 1 https://github.com/iannini25/open-security-agent.git ~/.gemini/config/plugins/open-security-agent` (or `--client antigravity`) |
| **Codex** | `AGENTS.md`, `.agents/skills/`, `.codex/agents/*.toml` | `uvx open-security-agent@0.19.0 install --client codex --project .` |
| **Cursor** | `.cursor-plugin/plugin.json`, `.cursor/rules/open_security_agent.mdc`, `.agents/skills/` | `uvx open-security-agent@0.19.0 install --client cursor --project .` |
| **Windsurf** | `.windsurf/rules/open-security-agent.md`, `.agents/skills/` | `uvx open-security-agent@0.19.0 install --client windsurf --project .` |
| **GitHub Copilot** | `.github/instructions/open-security-agent.instructions.md`, `.agents/skills/` | `uvx open-security-agent@0.19.0 install --client copilot --project .` |
| **Gemini CLI** | `gemini-extension.json`, `GEMINI.md`, `.agents/skills/` | `gemini extensions install https://github.com/iannini25/open-security-agent` (or `--client gemini`) |
| **OpenCode / Grok Build** | `AGENTS.md`, `.agents/skills/` | `uvx open-security-agent@0.19.0 install --client opencode --project .` |
| **DeepSeek Harness** | `AGENTS.md`, `.dsh/skills/` and optional Cordis profile | `uvx open-security-agent@0.19.0 install --client deepseek --project .` |

The project includes eight native role declarations for each of Codex and Claude. The other entries use role briefs on demand. Host versions and permissions determine tool and model access. The profile for Harness emphasizes skills and the catalog. The terminal CLI can perform the manifest or browser check separately. [Validation by client](validation.md)

## MCP for the local catalog and evidence tools

The stdio server supports SDK 1.29 and 2.3. The installation extra permits both major versions. The protocol checks exercise resource listing, resource reads, and tool calls on both.

From the checkout, create a virtual environment using Python 3.11 or later:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-mcp.txt
```

In a client's MCP settings, add a **stdio** server named `open_security_agent`. Choose the absolute path to `.venv/bin/python` for the executable and the absolute path to `integrations/mcp_server.py` as its single argument. On Windows use `.venv\Scripts\python.exe`. The server locates the index relative to its own file. It publishes `open-security-agent://notes/<id>` resources, `find_notes` and `list_domains`. Some clients show tools but omit resource browsing in the UI. The same list is available through the CLI. Use `retrieve_context` for a cited answer context and `telemetry_summary` for Wazuh and Suricata exports. The server also supports `assessment_plan` for a declared inventory, `verify_assessment` for its evidence references, and `retest_manifests` for built-in static policy checks over two supplied JSON manifests.

## Harness web profile on Kali

With the venv prepared, run these commands from the checkout. The patch contains absolute paths. Regenerate it if you move the checkout. Use a compatible Node version (24.9+ for the tested release).

```bash
mkdir -p .open-security-agent-runs
.venv/bin/python integrations/deepseek_patch.py > .open-security-agent-runs/open_security_agent.cordis.yml
npx --yes --package @deepseek-ai/dsh@0.2.2-rc.5 -- dsh web --patch "$PWD/.open-security-agent-runs/open_security_agent.cordis.yml" --host 127.0.0.1
```

Open the local URL printed by Harness, select this checkout as the workspace, select the **open_security_agent** preset and configure your model in Harness. To check configuration without starting a model session, replace the profile-specific `--host 127.0.0.1` arguments with `--dump-config`. [Official Harness](https://github.com/deepseek-ai/deepseek-harness)

## Portable specialty installation

Run `python3 -m open_security_agent install --help` or `python3 integrations/install_skills.py --help`. The universal installer supports `all`, `claude`, `codex`, `antigravity`, `cursor`, `windsurf`, `copilot`, `gemini`, `opencode`, and `deepseek`, installing the bundled skills plus native agent briefs and rules cleanly without overwriting modified user files.

[Codex skills](https://developers.openai.com/codex/skills/) · [Codex agents](https://developers.openai.com/codex/subagents/) · [Claude Code skills](https://code.claude.com/docs/en/skills) · [Claude subagents](https://code.claude.com/docs/en/sub-agents) · [Cursor rules](https://cursor.com/docs/context/rules) · [Grok Build](https://x.ai/news/grok-build-cli) · [Antigravity workspace rules](https://antigravity.google/docs/commands/learn/)
