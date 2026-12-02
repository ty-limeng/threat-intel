# AGENTS.md

This file provides guidance to OpenCode when working with code in this repository.
It is the OpenCode replacement for the original `CLAUDE.md`.

## Purpose

This is a threat-intelligence / OSINT investigation workspace. Investigations combine:
1. **Clearnet research** — Python-based querying of Google, news articles, breach trackers, and other public sources.
2. **Dark web research** — Tor/.onion access via the vendored `OpenTor` tool for searching dark web leak sites, forums, and marketplaces.

No application code exists yet beyond the vendored OpenTor tool — this repo is currently an investigation environment, not a shipped product. Treat investigation requests (e.g. files describing a breach to look into) as the primary unit of work, not features to build.

## OpenCode setup

- This `AGENTS.md` is the project instruction file. OpenCode does **not** read `CLAUDE.md`.
- Two skills are registered at `.opencode/skills/`: OpenTor (ID: `open-tor`, Tor transport — load with `@open-tor`) and OSINT Search (ID: `osint-search`, public Telegram + X + actor profiles — load with `@osint-search`). OpenCode advertises both automatically.
- `opencode.jsonc` allows the OpenTor entry points but requires approval for `sudo` and `docker` commands. Do not broaden those rules without a reason.
- Skills are discovered from `.opencode/skills/`; do not move `open-tor` out of that directory or its `scripts/…` relative paths will break.

## Setup

```bash
python3 -m pip install --user --break-system-packages -r .opencode/skills/open-tor/requirements.txt
```

A venv is preferred in principle, but this image ships no `ensurepip`/`python3-venv`, so `python3 -m venv` fails — the deps go to the user site instead. Tor access settings live in `.opencode/skills/open-tor/.env` (SOCKS/control host+port and `TOR_CONTROL_PASSWORD`, which must match `TOR_PASSWORD` in `tools/searxng/.env`).

Tor for dark web access is the shared `searxng-tor` container from the SearXNG stack — one instance serves both tools (SOCKS5 on host `:9050`, ControlPort on `:9051`):

```bash
cd tools/searxng && docker compose up -d tor   # start/refresh the shared Tor
python3 .opencode/skills/open-tor/scripts/opentor.py check   # verify, shows exit IP
```

## Dark Web Tooling — OpenTor (`.opencode/skills/open-tor/`)

Vendored from https://github.com/vichhka-git/OpenTor. This is an **orchestrator-conductor** skill: the Python scripts are pure mechanical transport/search/extraction, and the LLM (orchestrator) drives all strategy, query refinement, and analysis — there is no fixed pipeline to call end-to-end.

Architecture (see `.opencode/skills/open-tor/SKILL.md` and `CORE_ENGINE.md` for full detail):
- `scripts/opentor.py` — CLI entry point, all subcommands below
- `scripts/osint.py` — high-level investigation helpers: search + score + dedupe, batch scrape, entity extraction, output formatting
- `scripts/engines.py` — manages the 12 parallel dark-web search engines (health checks, mode-based routing)
- `scripts/torcore.py` — pure Tor transport (SOCKS5 session, fetch, identity rotation) — no intelligence, just plumbing
- `scripts/crawl.py` — BFS spider for mapping .onion sites and following links
- `scripts/db.py` — SQLite persistence (search cache, crawl data, engine reliability scores)

Common commands:
```bash
python3 .opencode/skills/open-tor/scripts/opentor.py check                      # verify Tor + exit IP
python3 .opencode/skills/open-tor/scripts/opentor.py engines                    # ping all 12 engines
python3 .opencode/skills/open-tor/scripts/opentor.py search "query" --mode threat_intel --max 20
python3 .opencode/skills/open-tor/scripts/opentor.py fetch "http://x.onion/..." --json
python3 .opencode/skills/open-tor/scripts/opentor.py crawl "http://x.onion" --depth 3 --pages 100
python3 .opencode/skills/open-tor/scripts/opentor.py entities --text "..."       # extract IOCs (emails, crypto, onions, PGP)
python3 .opencode/skills/open-tor/scripts/opentor.py renew                       # rotate Tor circuit between sessions
```

`--mode` is one of `threat_intel | ransomware | personal_identity | corporate` and controls which engines are preferred and the report structure to produce. `--format` supports `json | csv | stix | misp | text` for exporting findings into other TI tooling.

### Dark web — manual-visit appendix

`docs/darkweb-sources.md` is the appendix for sites opened by hand: search engines, directories, link
verification, leak-site trackers, journalism/archives, and the exclusions. Use it when a case needs a manual
look rather than the pipeline.

Pipeline facts stay here: 12 onion engines are wired and typically 2–4 respond; Torch and Haystak are dead
(2026-11-09) — do not add them. `ransomware.live`, `ransomlook.io` and ransomwatch are **clearnet
aggregators**, not dark web; they provide leak-site onion addresses for manual visits. Always verify an onion
address against two sources (`dark.fail` is one) before opening it.

### Investigation workflow (always clearnet first)

OpenTor's own operating rule, and the one to follow for every investigation in this repo:
1. **Clearnet first** — search Google/DuckDuckGo/news for the target (company, group, breach) to establish who/what/when and surface any known .onion addresses or tracker entries. Dark web search engines have weak, noisy indexes and will not find specific victim names on their own.
2. **Refine** — turn clearnet findings into precise dark-web queries (group name, specific onion addresses, short keyword queries — dark web searches are slow, 30-60s per query).
3. **Dark web** — `check` Tor is up, then `search`/`fetch`/`crawl` with the refined queries.
4. **Synthesize** — the orchestrator (you) merges both sources into the report. Python here never does analysis, only retrieval.

### Reporting standard (non-negotiable, from `.opencode/skills/open-tor/SKILL.md`)

Every assertion in an investigation report must be labeled:
- `✓ Observed` — seen directly (raw listing/page/file data)
- `⚡ Inferred` — deduced from naming/context/domain knowledge
- `❓ Uncertain` — not verified (inaccessible, truncated, beyond crawl depth)
- `🤖 AI Analysis` — synthesis across multiple sources

Raw data is reported before interpretation (raw value → formatted value → labeled interpretation), directories must be crawled at least 2 levels before their contents are called `✓ Observed`, and attacker/leak-site claims are `❓ Uncertain` until independently fetched and checked. Never silently revise a finding — state the original, the new evidence, and what changed.

### Safety

OpenTor has a non-disableable content blacklist (CSAM/illegal content). It is keyword/token heuristic,
not a guarantee: live index results advertise with euphemisms and venue names, so listings can slip
through. Treat filtered output as best-effort, never open a result that looks like it advertises
abuse, and report the gap rather than working around it. Local additions on 2026-11-13 block the
euphemisms observed in a live `search` run. Tor itself now runs as the `searxng-tor` container, so no
sudo is needed to start it; sudo is only needed for host-level installs. Always ask the user for a
password rather than assuming access; never retry a permission-denied command without asking first.

## Public-source OSINT — OSINT Search (`.opencode/skills/osint-search/`)

Lean, stdlib-only. Two files (`SKILL.md` + `scripts/osintsearch.py`), no third-party bundle. Search is keyless; indicator enrichment (AbuseIPDB, VirusTotal, OTX) uses optional API keys from `.env`. For actor/leak channels, ransomware victim feeds, IOC reputation, and corroborating leak-site claims.

The two-phase runner enforces the clearnet-then-Tor rule in one command:

```bash
python3 .opencode/skills/osint-search/scripts/osintsearch.py recon "actor or domain"
python3 .opencode/skills/osint-search/scripts/osintsearch.py recon "target" --no-tor   # clearnet only
```

Phase 1 results are then enriched with `curl` (top hits only, round-robin across sources) so the
agent reads page content instead of index snippets; `--fetch N` sets the cap (default 10, max 3 per source), `--fetch 0` disables it for fast iteration.

Or query sources individually:

```bash
python3 .opencode/skills/osint-search/scripts/osintsearch.py search "actor or domain" --engines lyzem,telegago,x --fetch 4
python3 .opencode/skills/osint-search/scripts/osintsearch.py actor DaOnlySpark
python3 .opencode/skills/osint-search/scripts/osintsearch.py monitor redpacketsecurity --limit 50
python3 .opencode/skills/osint-search/scripts/osintsearch.py enrich 8.8.8.8       # AbuseIPDB + VT + OTX
python3 .opencode/skills/osint-search/scripts/osintsearch.py engines
```

Backend reality (do not overstate it in reports):
- **Lyzem** — keyless, server-rendered; returns channels, groups, bots **and post permalinks** with snippets.
- **Telegago** — a Google CSE that renders client-side only; implemented as a SearXNG `site:t.me` dork, not the CSE itself. `--time-range` narrows it by date.
- **X** — `x.com/search` is login-walled; searched via a SearXNG `site:x.com` dork. Returns permalinks + index snippets, not tweet bodies.
- **CTIWatch** — actor profiles at `/threats/<handle>`; keyword search does not work headlessly, so `actor` is an exact lookup.
- **Sources** — SearXNG is the general index; `sources.json` holds the `site:` dorks (telegram, x on by default; pastebin, rentry, github, telegra.ph, controlc, doxbin off). Add a site there or pass `--dork site:example.com`; direct adapters exist only for Lyzem and CTIWatch, which need custom HTML parsing.
- **Address lookup** — `osintsearch.py darkfail <service>` reads dark.fail's curated directory (30 services) for onion addresses; `--verify` fetches them via Tor. Its own online/offline flag is stale — DuckDuckGo was marked offline while returning 200.
- **Leak sites** — `osintsearch.py ransom <group>` resolves current DLS onions from `ransomware.live` (1 request/minute); `--verify` fetches each through OpenTor and reports status + title so the address can be checked against the expected brand. `osintsearch.py verify <onion>` does the same for a single address. Never hardcode a leak-site onion.
- **Breach exposure** — `osintsearch.py breach <domain>` queries Hudson Rock (free, keyless) for infostealer-log exposure: credential counts, employee/user/third-party split, compromise dates, stealer families, captured endpoints, third-party domains. Aggregate only — never usernames or passwords. Report provenance: entries with dates/families are stealer logs; entries without are likely combolist data.
- **Indicator enrichment** — `osintsearch.py enrich <ioc>` takes an IP, domain, URL or md5/sha1/sha256 (auto-detected, `--type` overrides) and queries three keyed providers: **AbuseIPDB** v2 (IPs only: abuse confidence, report counts, ISP, Tor flag), **VirusTotal** v3 (engine verdicts, identity, votes; free tier 4 req/min, 500/day) and **AlienVault OTX** (pulses, validation sources, passive DNS). Keys go in `.opencode/skills/osint-search/.env` (copy `.env.example`; repo-root `.env` is also read, real env vars win). A provider without a key reports `skipped`, and a keyed failure (`401`/`429`) only affects that block; `engines` shows which keys are loaded. Clearnet only — no `--tor`. Treat verdicts as evidence, not conclusions: VT hash lookups are exact but domain/URL lookups are not; AbuseIPDB scores are crowd-sourced and recency-weighted; an OTX pulse is a community submission to verify, not confirmation.
- **curl** — fetches the top result pages (title + ~700-char excerpt). Skips `.onion`, login-walled hosts and CSAM-denylisted hits; 15 s per URL, 3 MB cap. A 200 does not imply the content is complete — paywalls and JS-only pages return shells.
- **monitor** — `t.me/s/<channel>` public previews, keyless, with timestamps.

Rules: public surface only (no joining, no private groups, no member lists); a post is `✓ Observed` only after `monitor` returns the post itself — an index snippet alone is `❓ Uncertain`; Telegram names collide constantly, so require a second independent signal (victim, wallet, onion, domain) before linking an actor. Use `--tor` to route through the shared Tor container.

## Clearnet Tooling — SearXNG (`tools/searxng/`)

Self-hosted metasearch instance (Docker Compose, 3 containers), used because directly scraping Google/Bing/DuckDuckGo/Yandex gets blocked by anti-bot/CAPTCHA. SearXNG queries Google CSE, Brave, and other engines server-side and returns clean JSON — no scraping walls on this end. **All outgoing engine traffic is routed through the local Tor proxy container**, which is the same Tor instance OpenTor uses on the host (`127.0.0.1:9050`), so queries don't originate from this machine's real IP either.

```bash
cd tools/searxng && docker compose up -d        # starts: core (searxng), valkey (cache), tor (SOCKS5 proxy)
curl "http://127.0.0.1:8888/search?q=QUERY&format=json"
```

Containers: `searxng-core` (the search instance, port 8888→8080 on localhost only), `searxng-valkey` (result/rate-limit cache), `searxng-tor` (`dockurr/tor:0.4.9.15`, SOCKS5 published on `127.0.0.1:9050` and ControlPort on `127.0.0.1:9051` so the same container doubles as OpenTor's Tor; `core` reaches it internally as `socks5h://searxng-tor:9050`). Its ControlPort is forced to `0.0.0.0` inside the container by `tor-config/torrc`, because the image default binds loopback and Docker port mapping cannot reach that. `core` depends on both others being healthy before it starts. Nothing but localhost can reach these ports.

Config in `tools/searxng/core-config/settings.yml`:
- `outgoing.proxies` / `using_tor_proxy: true` — routes all engine requests through `socks5h://searxng-tor:9050`
- `valkey.url` — points at `redis://searxng-valkey:6379/0`
- `search.formats` includes `json`; `server.limiter: false` (fine for local single-user use — do not expose this port beyond localhost, since the bot-protection that matters for a public instance is off)
- `outgoing.request_timeout: 15.0` (raised from the 3s default — Tor adds latency)

Operational notes:
- After restarting the `tor` container, give it ~10-15s for `core`'s connection pool to re-establish before querying — immediate requests after a Tor restart return 0 results even once the healthcheck passes.
- Per-engine CAPTCHA/rate-limit errors (`duckduckgo: 403`, `google cse: suspended_time`) are normal and engine-specific — SearXNG still returns results from whichever engines succeeded; check `docker logs searxng-core` if result counts look unexpectedly low.
- Useful for pulling cached search-snippet text that indirectly surfaces content from pages that block direct fetching (e.g. X/Twitter posts, paywalled pages) — snippets are partial, so treat them as leads to verify, not primary sources themselves.
