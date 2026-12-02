---
name: OSINT Search
description: Search public Telegram and X/Twitter, look up threat-actor profiles, and enrich IPs, domains, URLs and file hashes with AbuseIPDB, VirusTotal and AlienVault OTX. Use for OSINT when a case involves t.me or x.com links, actor handles, leak-channel chatter, ransomware victim announcements posted to social media, IOC reputation checks, or claims that need corroboration outside the original leak site.
---

# OSINT Search

Lean public-source OSINT. Core search is keyless. The three reputation providers
(AbuseIPDB, VirusTotal, AlienVault OTX) need API keys in `.env` and are skipped when unset.
Stdlib only — no third-party bundle, no account required for the keyless paths.

```
scripts/osintsearch.py recon   <target>   # phase 1 clearnet, then phase 2 Tor
scripts/osintsearch.py search  <query>    # Lyzem + Telegago + X, then curl the top pages
scripts/osintsearch.py actor   <handle>   # CTIWatch actor profile
scripts/osintsearch.py monitor <channel>  # public Telegram preview (t.me/s/...)
scripts/osintsearch.py darkfail [service]  # address lookup via dark.fail
scripts/osintsearch.py ransom  <group>    # current leak-site onions (ransomware.live)
scripts/osintsearch.py verify  <onion>    # is it reachable, and does the title match?
scripts/osintsearch.py breach  <domain>   # infostealer credential exposure (free)
scripts/osintsearch.py enrich  <ioc>      # AbuseIPDB + VirusTotal + OTX (needs keys)
scripts/osintsearch.py sources            # list configured search sources
scripts/osintsearch.py engines            # which backends are live right now
```

## SearXNG is the general index; direct adapters are the exception

SearXNG covers arbitrary sites through `site:` dorks, so most sources need no code. A **direct
adapter** exists only where that fails: Lyzem has no usable index via SearXNG, and CTIWatch's search
is client-side. Everything else — Pastebin, rentry, GitHub, telegra.ph, any domain — is a dork.

## Backends (verified 2026-10-27)

| Backend | Access | What it actually returns |
|---|---|---|
| **Lyzem** | keyless, server-rendered HTML | Telegram channels, groups, bots **and post permalinks** with snippets; no dates |
| **Telegago** | ⚠️ Google CSE is JS-only | implemented as a SearXNG `site:t.me` dork — same crawl family, returns URLs + `publishedDate` |
| **X** | ⚠️ `x.com/search` redirects to login | implemented as a SearXNG `site:x.com` dork — returns tweet permalinks and **index snippets**, not full bodies |
| **CTIWatch** | keyless profile pages | `ctiwatch.com/threats/<handle>` — severity, motivation, last-seen, profile prose |
| **monitor** | keyless, `t.me/s/<channel>` | last ~20 posts with timestamps and permalinks |
| **curl** | local `curl` binary | pulls the actual page behind a search hit — title + ~700-char excerpt |

Never claim a direct query when a SearXNG fallback ran — say which path produced the result.

**CTIWatch keyword search does not work headlessly**: `/search?q=` answers "No results found" for every term tested (including actors it certainly knows). Only the `/threats/<handle>` pages are usable, so `actor` is an exact-name lookup, not a search.

**X bodies are login-walled.** `x.com/search` returns 307; the syndication and oEmbed endpoints return empty for public tweets. What you get is the search-engine snippet — often enough to identify the claim, never enough to quote a full post. Treat an X snippet as `❓ Uncertain` until the post is opened in a browser.

## Adding sources — no code change

`sources.json` (next to this file) lists the dorks. Add an entry, flip `"enabled": true`, and it runs
in every `recon`:

```json
{ "name": "pastebin", "dork": "site:pastebin.com", "enabled": true }
```

For a one-off, pass `--dork` (repeatable). It accepts a config name, a raw `site:` filter, or a bare
domain:

```bash
python3 scripts/osintsearch.py search "acme.com" --dork rentry --dork site:telegra.ph
python3 scripts/osintsearch.py recon  "acme.com" --dork pastebin --no-tor
python3 scripts/osintsearch.py sources
```

Runtime `--dork` entries apply to that command only; they are not written back to `sources.json`.
Direct adapters (`lyzem`, `ctiwatch`) are the only parts that need Python, because they parse HTML.

## Directory lookup — dark.fail

dark.fail's clearnet page carries a curated service directory (name → onion addresses → their own
online/offline flag). This is the **second source** to check an address against.

```bash
python3 scripts/osintsearch.py darkfail                    # list all services + addresses
python3 scripts/osintsearch.py darkfail duckduckgo         # one service
python3 scripts/osintsearch.py darkfail propublica --verify  # + fetch via Tor
```

⚠️ dark.fail's own status flag is unreliable — during testing it marked DuckDuckGo **offline** while the
address answered **200** with the correct title. Always pair it with `--verify`.

## Leak-site lookup and onion verification

Never hardcode a leak-site address. Resolve it, then verify it.

```bash
python3 scripts/osintsearch.py ransom krybit                 # group + current DLS onions
python3 scripts/osintsearch.py ransom krybit --verify        # also fetch each onion via Tor
python3 scripts/osintsearch.py ransom krybit --victims       # + recent victims (2nd API call)
python3 scripts/osintsearch.py verify http://<addr>.onion    # status + title only
```

| Flag | Effect |
|---|---|
| `--verify` | fetches each listed onion through the OpenTor transport and reports status + page title |
| `--verify-max N` | cap how many onions are verified (default 3; runs 3 in parallel) |
| `--victims` | also lists recent victims — a **second** API call, so it may hit the rate limit |
| `--wait` | sleeps 60 s and retries once if ransomware.live returns 429 |

⚠️ `api.ransomware.live` allows **1 request per minute**. The default path makes a single call
(group + DLS addresses) so it normally succeeds; `--victims` adds a second call and will often return
`rate limited`, which is reported rather than silently dropped.

⚠️ A 200 does not prove identity. `verify` reports the **title** so you can compare it with the expected
brand; cross-check the address against a second source (dark.fail, press reporting, the group's own page)
before entering anything.

## Breach exposure — Hudson Rock (free, keyless)

For defensive posture and supply-chain review:

```bash
python3 scripts/osintsearch.py breach stlukes.com.ph
python3 scripts/osintsearch.py breach example.com --json
```

Returns, per domain: total credentials in stealer logs, employee/user/third-party split, last
compromise dates, stealer families, the endpoints the credentials were captured against, and the
top third-party email domains seen.

Two things to keep straight when reporting:

- **Provenance matters.** Entries carrying stealer families and dates are genuine infostealer logs;
  entries with none of those fields are usually combolist/credential-stuffing data of a different
  origin. Do not treat the two as equivalent.
- **Correlation is not causation.** Recent stealer logs on a company's login pages show an account
  takeover path exists — not that they caused any particular breach.

Output is aggregate only: counts, endpoint URLs, families, dates, password-strength buckets. No
usernames, passwords or personal identifiers are ever returned by this API.

## Indicator enrichment — AbuseIPDB · VirusTotal · OTX (optional keys)

One command, one indicator: IP, domain, URL, or md5/sha1/sha256 hash. The type is auto-detected and
each provider is queried in turn; providers without a key report `skipped` instead of failing.

```bash
python3 scripts/osintsearch.py enrich 8.8.8.8
python3 scripts/osintsearch.py enrich malicious.example --providers virustotal,otx
python3 scripts/osintsearch.py enrich d41d8cd98f00b204e9800998ecf8427e --json
python3 scripts/osintsearch.py enrich http://host/path --type url      # override detection
python3 scripts/osintsearch.py engines                                 # shows which keys are set
```

Keys live in `.env` next to this skill (`.opencode/skills/osint-search/.env`), the repo root, or the
cwd — real environment variables always win. Copy `.env.example` and fill in what you have:

| Var | Service | Free tier | Covers |
|---|---|---|---|
| `ABUSEIPDB_API_KEY` | AbuseIPDB v2 | 1,000 checks/day | IPs only: abuse confidence, reports, ISP, Tor flag |
| `VIRUSTOTAL_API_KEY` (alias `VT_API_KEY`) | VirusTotal v3 | 4 req/min, 500/day | IPs, domains, URLs, hashes: engine verdicts, identity, votes |
| `OTX_API_KEY` (alias `ALIENVAULT_OTX_API_KEY`) | AlienVault OTX | generous | IPs, domains, URLs, hashes: pulses, validation, passive DNS |

`--providers` narrows the set. `--max-pulses N` caps OTX pulse rows (default 5). `--timeout` sets the
per-request timeout (default 30 s). These are clearnet services that treat Tor traffic as suspicious,
so there is deliberately **no `--tor`** on `enrich`.

Reading the output, per the repo reporting standard:

- **Engine verdicts are `✓ Observed` data, but not a conclusion.** `0 malicious` does not clear an
  indicator (fresh malware, private submissions) and `7 malicious` does not prove the sample you hold
  is the same file — VT hash lookups are exact, URL/domain lookups are not.
- **AbuseIPDB confidence is crowd-sourced and recency-weighted** (`maxAgeInDays=90`). A high score on
  a shared CDN or NAT address is weak evidence; check `usageType` and `isWhitelisted` before reporting.
- **OTX pulses are community submissions.** A pulse is a lead that someone grouped the indicator with
  a campaign, not independent confirmation — verify the pulse's adversary/family claim elsewhere.
- **Passive DNS and whois are historical**, not current ownership. A record can predate a domain sale.
- Every provider is contacted directly and separately; one key being invalid (`401`) does not stop the
  others, and the block status names the failure.

## Page fetch — SearXNG finds it, curl reads it

Search snippets are truncated and sometimes stale. After the search phase, the top hits are fetched
with the local `curl` binary so the agent works from page content rather than an index blurb:

```bash
python3 scripts/osintsearch.py search "CADT Cambodia" --fetch 10
python3 scripts/osintsearch.py recon "DaOnlySpark"               # fetch 10 by default
python3 scripts/osintsearch.py recon "target" --fetch 0      # snippets only
```

How the budget works: `--fetch N` is a **total** cap (default **10** for both `search` and
`recon`), filled **round-robin** across blocks so every source contributes — the first hit from
`web`, then `x`, then `telegago`, then `lyzem`, up to 3 per block. Skipped URLs (`.onion`,
login-walled, non-http) do not consume budget, so a skipped `x.com` hit costs nothing.

Ten fetches at up to 15 s each can add a couple of minutes to a run. Use `--fetch 0` for fast query
iteration, or `--fetch 3` when you only need the first few pages.

Each fetched result gains a `page` object in JSON (`status`, `content_type`, `final_url`, `size`,
`title`, `excerpt`) and prints as:

```
    ↳ curl 200 https://cadt.edu.kh/ (124 KB)
      Cambodia Academy of Digital Technology ...
```

Deliberately **not** fetched: `.onion` (phase 2 owns Tor), `x.com`/`twitter.com`/`facebook.com`/
`instagram.com`/`linkedin.com` (login-walled), and anything matching the CSAM denylist. Non-text
content types are reported but not parsed. `--fetch-timeout` defaults to 15 s per URL, and responses
are capped at 3 MB.

Caveats to carry into a report: a 200 does not mean the content is relevant or complete — paywalls
and JS-only pages return shells, and `403`/`429` usually mean bot protection, not a dead link.
Fetched text is `✓ Observed` page content, but any claim *inside* it is still `❓ Uncertain` until
independently corroborated.

## Two-phase recon — the default workflow

`recon` encodes the repo's operating rule (clearnet first, dark web second) as one command:

```bash
python3 scripts/osintsearch.py recon "DaOnlySpark"
python3 scripts/osintsearch.py recon "cadt.edu.kh" --limit 10 --time-range month
python3 scripts/osintsearch.py recon "Some Actor" --no-tor        # phase 1 only
```

**Phase 1 — clearnet**, all in parallel-by-source:
| Block | Source |
|---|---|
| `web` | SearXNG general web search |
| `x` | SearXNG `site:x.com` |
| `telegago` | SearXNG `site:t.me` |
| `lyzem` | Lyzem direct |
| `ctiwatch` | profile lookup — **only if the target has no spaces** (treated as a handle) |

**Phase 2 — Tor**: shells out to the vendored OpenTor skill (`opentor.py search <target> --mode … --json`), parses its results, prefixed `tor:<engine>`.

Then dedupes per block and prints both phases with headers. `--json` returns `{"target":…, "phases":[{"phase":"1-clearnet","blocks":[…]},{"phase":"2-tor","blocks":[…]}]}`.

Escapes: `--no-tor` (skip phase 2), `--no-lyzem`, `--tor-timeout N` (default 300 s — dark-web searches take 75–120 s), `--tor` (route phase-1 direct fetches through the shared Tor proxy).

⚠️ Both phases can return CSAM advertising among their low-score noise. Results matching a narrow, advertising-specific denylist are **dropped and counted** (`status=… (filtered N unsafe result(s))`) rather than printed, in both text and JSON output. This is a title/snippet filter only — it is not a substitute for not opening what you find.

## Workflow

1. **Recall first.** Check `investigations/` for the actor/victim before searching again.
2. **Discover** — actor name, victim domain, distinctive phrase:
   ```bash
   python3 scripts/osintsearch.py search "<actor>"          # lyzem + telegago + x
   python3 scripts/osintsearch.py search "<case term>" --engines x --time-range month
   python3 scripts/osintsearch.py actor <handle>
   ```
3. **Refine.** Search is noisy and prefix-matches (`Krybit` returns `krypital`, `CADT` returns casting channels). Re-query with exact phrases; never accept a hit on name similarity alone.
4. **Read the channel** — confirm a post exists rather than trusting a snippet:
   ```bash
   python3 scripts/osintsearch.py monitor <channel> --limit 50
   ```
5. **Synthesize** — a Telegram post is `✓ Observed` only once `monitor` returns it; an X post only once opened in a browser. Index snippets alone are `❓ Uncertain`.

`--time-range day|week|month|year` filters the SearXNG path (telegago/x) and exposes `publishedDate`. Verified caveat: engine-level date filtering can *reduce* relevance, so use it to narrow a precise phrase, not as a relevance booster.

## Why this matters for breach work

Ransomware victim feeds (`@RedPacketSecurity`) and CTI accounts (`@DarkWebInformer`, `@VECERTRadar`) repost leak-site claims within minutes. A second, independent post naming the same victim is exactly the corroboration the reporting standard requires before an attacker claim moves from `❓ Uncertain` to `✓ Observed`.

## Output

- Default: human-readable blocks per engine with `status`, `total`, `type`, `date`, and actor `severity`/`motivation`.
- `--json`: `{"query": ..., "engines": [{engine, status, total, results[]}]}`.
- `--tor`: routes lyzem/ctiwatch/monitor through `socks5h://127.0.0.1:9050`. Off by default for speed.

## Limits — state these in any report

- **Public surface only.** Preview windows and search indexes. No private groups, no member lists, no direct messages, no joining or interaction.
- **Index lag and partial coverage.** Absence of a hit is not absence of the channel or post.
- **Name collisions.** Handles and brand names are recycled; require a second independent signal (victim, wallet, onion, domain) before linking an actor.
- **monitor paging is manual.** The preview shows the latest window; older posts need `?before=<message-id>`, not automated.
- Content blacklist applies: if results surface CSAM or similar, stop, do not fetch, report the encounter without reproducing the material.

## Environment

| Var | Default | Purpose |
|---|---|---|
| `SEARXNG_URL` | `http://127.0.0.1:8888` | telegago + x fallback index |
| `TG_TOR_PROXY` | `socks5h://127.0.0.1:9050` | proxy used by `--tor` |
| `ABUSEIPDB_API_KEY` | unset | `enrich`: AbuseIPDB v2 |
| `VIRUSTOTAL_API_KEY` | unset | `enrich`: VirusTotal v3 (alias `VT_API_KEY`) |
| `OTX_API_KEY` | unset | `enrich`: AlienVault OTX (alias `ALIENVAULT_OTX_API_KEY`) |
| `OSINT_ENV` | unset | explicit path to the `.env` file to read |

Keys are read from `.env` next to this skill, the repo root, or the cwd (in that order, first value
wins); existing environment variables are never overridden. `.env` is gitignored at the repo root.
