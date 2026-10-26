# Migration notes — Claude Code → OpenCode

This workspace was migrated from a Claude Code layout (packaged in `threat.zip`).
The investigation content is unchanged; only the agent-facing scaffolding moved.

## Mapping

| Claude Code                | OpenCode                                  | Notes                                                        |
| -------------------------- | ----------------------------------------- | ------------------------------------------------------------ |
| `CLAUDE.md`                | `AGENTS.md`                               | Renamed; all guidance preserved, paths updated.               |
| `tools/OpenTor/SKILL.md`   | `.opencode/skills/open-tor/SKILL.md`      | Whole vendored repo moved so `scripts/…` paths still resolve. |
| `.claude/skills/`          | `.opencode/skills/`                       | Native OpenCode skill location (ID: `open-tor`).              |
| `.claude/settings.json`    | `opencode.jsonc`                          | Only permissions were reproduced; no Claude settings existed. |
| `investigations/`          | `investigations/`                         | Unchanged; one doc reference now points at `AGENTS.md`.       |
| `tools/searxng/`           | `tools/searxng/`                          | Unchanged.                                                    |

## Changes made

- Renamed `CLAUDE.md` → `AGENTS.md` and updated the Claude-specific intro.
- Moved `tools/OpenTor/` → `.opencode/skills/open-tor/` and updated every path
  reference in `AGENTS.md` (skill discovery requires the `SKILL.md` directory).
- Added an "OpenCode setup" section to `AGENTS.md`.
- Added `opencode.jsonc`: allows the OpenTor entry points, forces approval for
  `sudo` and `docker`.
- Updated `investigations/backbase/backbase_investigation.md` to cite `AGENTS.md`
  instead of `CLAUDE.md`.

## Not changed

- All investigation reports, Telegram HTML captures, screenshots/artifacts.
- `tools/searxng/docker-compose.yml` and `core-config/settings.yml`.
- The vendored OpenTor `.git` directory and its own `README.md` (upstream docs,
  including Claude Code install instructions) — left untouched for provenance.
- `__pycache__/` files inside OpenTor.

## Missing pieces / caveats

- The archive had **no** Claude commands, subagents, `settings.json`, MCP config,
  or `.claude/` directory, so there was nothing else to convert.
- No conversation transcripts were included, so prior Claude sessions cannot be
  resumed in OpenCode.
- This environment does **not** have `docker` or `tor` installed. OpenTor and
  SearXNG will not run until those are available; no venv was created either.
- `tools/searxng/.env` is empty in the archive. Populate it before
  `docker compose up` if the compose file requires values.

## Run it

```bash
cd /home/ty/threat-intel
python3 -m venv .venv && source .venv/bin/activate
pip install -r .opencode/skills/open-tor/requirements.txt

# dark web (needs tor on :9050)
python3 .opencode/skills/open-tor/scripts/opentor.py check

# clearnet (needs docker)
cd tools/searxng && docker compose up -d
```

In OpenCode, the skill is available as `open-tor` and matches dark-web/OSINT
requests automatically, or load it explicitly with `@open-tor`.
