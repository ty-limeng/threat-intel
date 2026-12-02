# Threat Intelligence Pipeline

An OpenCode-based OSINT / threat-intelligence workspace: clearnet search through a self-hosted
SearXNG instance, dark-web access through a containerised Tor, and public-Telegram OSINT — with
every investigation written up under a fixed evidence-labelling standard.

Investigations live in [`investigations/`](investigations/); the tooling that produces them lives in
`.opencode/skills/` and `tools/`.

## Architecture

```
OpenCode agent
   │
   ├─ PHASE 1 · clearnet ────────────────────────────────────────────────
   │    SearXNG   web · site: dorks (sources.json)    ┐
   │    Lyzem     direct Telegram search              ├─▶ ranked hits
   │    CTIWatch  actor profile by handle             ┘
   │                                     │
   │                                     ▼
   │                         curl fetch (default 10) ──▶ title + page text
   │
   └─ PHASE 2 · Tor ─────────────────────────────────────────────────────
        OpenTor ──▶ 12 dark-web search engines ──▶ .onion results
                                                       (no curl on onions)
```

Backing services:

```
   SearXNG stack (docker)
   ┌────────────────┬──────────────────────────────────────┐
   │ searxng-core   │ searxng-tor                          │
   │ 127.0.0.1:8888 │ 127.0.0.1:9050  SOCKS5               │
   │                │ 127.0.0.1:9051  control              │
   ├────────────────┴──────────────────────────────────────┤
   │ searxng-valkey — result / rate-limit cache            │
   └───────────────────────────────────────────────────────┘

   searxng-tor is the single Tor instance for both tools:
   core reaches it internally as socks5h://searxng-tor:9050,
   the host (and OpenTor) as 127.0.0.1:9050 / 9051.
```

All published ports bind to localhost only — nothing is reachable from outside this machine.

## Components

| Path | Role |
|---|---|
| `.opencode/skills/open-tor/` | Vendored [OpenTor](https://github.com/vichhka-git/OpenTor) (MIT) — Tor transport, 12 dark-web search engines, crawl, IOC extraction |
| `.opencode/skills/osint-search/` | Public-source OSINT — SearXNG dorks (`sources.json`), Lyzem + CTIWatch direct adapters, channel preview monitor, `curl` page enrichment, keyed IOC reputation (AbuseIPDB / VirusTotal / OTX) |
| `tools/searxng/` | Self-hosted SearXNG (core + valkey + tor 0.4.9.15), JSON API on `127.0.0.1:8888`; Tor config in `tor-config/torrc` |
| `docs/darkweb-sources.md` | **Manual-visit appendix** — dark-web search engines, directories, leak tracking, archives, and address-verification rules (pipeline internals stay in this README) |
| `investigations/` | Case reports, evidence and inputs — **gitignored**, kept local only |
| `AGENTS.md` | Operating rules for the agent (workflow, reporting standard, tool notes) |
| `opencode.jsonc` | Permissions: skill/shell allow-list, `sudo`/`docker` require approval |

## Setup

```bash
# 1. Python deps for OpenTor (this image has no ensurepip, so user-site install)
python3 -m pip install --user --break-system-packages \
  -r .opencode/skills/open-tor/requirements.txt

# 2. Local secrets (never committed)
printf 'TOR_PASSWORD=%s\n' "$(python3 -c 'import secrets;print(secrets.token_hex(16))')" \
  > tools/searxng/.env
cat > .opencode/skills/open-tor/.env <<EOF
TOR_SOCKS_HOST=127.0.0.1
TOR_SOCKS_PORT=9050
TOR_CONTROL_HOST=127.0.0.1
TOR_CONTROL_PORT=9051
TOR_CONTROL_PASSWORD=$(grep -oP 'TOR_PASSWORD=\K.*' tools/searxng/.env)
TOR_TIMEOUT=45
EOF
chmod 600 tools/searxng/.env .opencode/skills/open-tor/.env

# 3. Start the stack (first Tor bootstrap can take 2-5 min)
cd tools/searxng && docker compose up -d
```

## Usage

```bash
# Clearnet search (JSON, through Tor)
curl "http://127.0.0.1:8888/search?q=QUERY&format=json"

# Tor / dark web
python3 .opencode/skills/open-tor/scripts/opentor.py check
python3 .opencode/skills/open-tor/scripts/opentor.py search "actor" --mode threat_intel --max 20
python3 .opencode/skills/open-tor/scripts/opentor.py fetch "http://example.onion" --json
python3 .opencode/skills/open-tor/scripts/opentor.py renew

# Public Telegram
python3 .opencode/skills/osint-search/scripts/osintsearch.py recon "actor or domain"   # clearnet -> curl -> Tor
python3 .opencode/skills/osint-search/scripts/osintsearch.py search "actor" --engines lyzem,telegago,x
python3 .opencode/skills/osint-search/scripts/osintsearch.py sources                # configured sources
python3 .opencode/skills/osint-search/scripts/osintsearch.py search "acme.com" --dork rentry
python3 .opencode/skills/osint-search/scripts/osintsearch.py actor DaOnlySpark
python3 .opencode/skills/osint-search/scripts/osintsearch.py monitor redpacketsecurity --limit 50

# IOC reputation (optional keys in .opencode/skills/osint-search/.env)
python3 .opencode/skills/osint-search/scripts/osintsearch.py enrich 8.8.8.8
```

## Reporting standard

Every assertion in a report is labelled:

- `✓ Observed` — seen directly (raw listing / page / file)
- `⚡ Inferred` — deduced from naming, context or domain knowledge
- `❓ Uncertain` — not verified (inaccessible, truncated, beyond crawl depth)
- `🤖 AI Analysis` — synthesis across multiple sources

Raw data is reported before interpretation. Leak-site and attacker claims stay `❓ Uncertain` until
independently fetched and checked. A finding is never silently revised — the original, the new
evidence, and what changed are all stated.

## Operational notes

- After restarting the `searxng-tor` container, allow ~10–15 s before querying: SearXNG's connection
  pool needs to re-establish, and immediate requests return 0 results.
- `duckduckgo: 403` and `google cse: suspended_time` in `docker logs searxng-core` are normal
  per-engine rate limits on Tor exit nodes — other engines still return results.
- Tor bootstrap on some networks is slow. The compose healthcheck allows 300 s before gating
  `searxng-core`.
- `docker compose up -d tor` recreates only Tor; the control password is injected from
  `tools/searxng/.env`.
- For sites you open by hand (search engines, directories, leak trackers, archives) see the appendix
  `docs/darkweb-sources.md`; it also carries the address-verification rules and the currently dead mirrors.

## Security and privacy

- **Never commit `.env`.** It holds the Tor control password. `.gitignore` covers it, but check
  `git status` before every push.
- `investigations/` is gitignored by default: breach artefacts, victim claims and saved forum pages
  stay local. To publish a specific report, force-add it deliberately:
  `git add -f investigations/<case>/report.md`.
- Everything here is for lawful research. The Tor tooling reaches public hidden services only; the
  OpenTor content blacklist is non-disableable.
- Published ports are localhost-bound. Do not expose `8888`, `9050` or `9051` publicly — SearXNG's
  limiter is disabled for single-user local use.

## Credits

- [OpenTor](https://github.com/vichhka-git/OpenTor) — MIT, vendored under `.opencode/skills/open-tor/`
- [SearXNG](https://github.com/searxng/searxng) — AGPL-3.0, run as a container image (not vendored)
- `dockurr/tor` (Tor 0.4.9.15), `valkey/valkey` — container images
