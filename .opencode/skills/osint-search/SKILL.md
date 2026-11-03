---
name: OSINT Search
description: Search public Telegram and X/Twitter and look up threat-actor profiles. Use for OSINT when a case involves t.me or x.com links, actor handles, leak-channel chatter, ransomware victim announcements posted to social media, or claims that need corroboration outside the original leak site.
---

# OSINT Search

Lean, keyless public-source OSINT. No account, no API key, stdlib only.

```
scripts/osintsearch.py recon   <target>   # phase 1 clearnet, then phase 2 Tor
scripts/osintsearch.py search  <query>    # Lyzem + Telegago + X, then curl the top pages
scripts/osintsearch.py actor   <handle>   # CTIWatch actor profile
scripts/osintsearch.py monitor <channel>  # public Telegram preview (t.me/s/...)
scripts/osintsearch.py breach  <domain>   # breach exposure (counts only, no PII)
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

## Breach exposure — counts, never PII

For defensive posture and supply-chain review:

```bash
python3 scripts/osintsearch.py breach stlukes.com.ph
python3 scripts/osintsearch.py breach example.com --json
```

| Backend | Key | Cost / access (checked 2026-11) | Returns |
|---|---|---|---|
| **Hudson Rock** | none | **free**, no account | infostealer-log credential counts (employees/users/third parties) + endpoints captured |
| **HIBP** | `HIBP_API_KEY` | free tier incl. limited API + domain monitoring to 10 breached addresses; paid from **$4.39/mo**. ⚠️ domain search **requires proving control of the domain**; third-party domains need a Pro plan (**from $379/mo**) | named breaches affecting the domain, with account counts |
| **LeakCheck** | `LEAKCHECK_KEY` | free public API (breach names/field types, no data); **$2.99/day**, **$9.99/mo**, **$69.99 lifetime**; ⚠️ **domain search and stealer-by-website are Enterprise** (from $179/quarter ≈ $716/yr) | field types present in combolist/stealer hits |
| **IntelX** | `INTELX_KEY` | free account = **50 lookups/day in the web UI only**; API requires a paid license (Researcher 200/day and up) | paste / darknet / leak records |

⚠️ Practical consequence: for a **third-party** target (supply-chain review of a company you do not
control), HIBP domain search is unusable without that company's cooperation — it returns 403 on an
unverified domain. Hudson Rock is the only backend here that gives third-party exposure for free.
LeakCheck and IntelX are viable but paid for API/domain use.

Keys go in `.opencode/skills/osint-search/.env` (gitignored; see `.env.example`). A missing key reports
`skipped: <KEY> not set` — it never silently degrades to a false negative.

Output is deliberately aggregate: counts, breach names, field types and endpoints. **No usernames,
passwords, emails or machine names are emitted**, which keeps the report shareable and consistent with
the handling rule in `AGENTS.md`. Querying these indexes is standard defensive research; redistributing
the PII inside them is not.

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
