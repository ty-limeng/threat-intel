---
name: Telegram Search
description: Search public Telegram for actor channels, leak channels, breach posts and ransomware victim announcements, and read public channel previews. Use for Telegram OSINT (leak-site mirrors, ransomware victim feeds, actor chatter) when a case involves Telegram channels, t.me links, or claims that need corroboration outside the leak site.
---

# Telegram Search

Lean, keyless Telegram OSINT. No account, no API key, stdlib only.

```
scripts/tgsearch.py search  <query>     # discovery: Lyzem + Telegago (dates via --time-range)
scripts/tgsearch.py monitor <channel>   # read a public channel preview (t.me/s/...)
scripts/tgsearch.py engines             # which backends are live right now
```

## Backends (verified 2026-10-26)

| Backend | Access | What it actually returns |
|---|---|---|
| **Lyzem** | keyless, server-rendered HTML | channels, groups, bots **and post permalinks** (`t.me/channel/123`) with snippets; no dates |
| **Telegago** | ⚠️ Google CSE is JS-only | implemented as a SearXNG `site:t.me` dork — same crawl family, returns channel/post URLs with `publishedDate` |
| **monitor** | keyless, `t.me/s/<channel>` | last ~20 posts with timestamps and permalinks |

Telegago is never fetched directly: its result page is a 2 KB JavaScript shell. The SearXNG dork is the working substitute — say so when reporting which path was used.

## Workflow

1. **Recall first.** Check `investigations/` for the actor/victim before searching again.
2. **Discover** — search the actor name, the victim domain, and a distinctive phrase:
   ```bash
   python3 scripts/tgsearch.py search "<actor>" --engines lyzem,telegago
   python3 scripts/tgsearch.py search "<victim-domain>" --engines lyzem --pages 2
   python3 scripts/tgsearch.py search "<exact phrase>" --time-range month
   ```
3. **Refine.** Telegram search is noisy and prefix-matches (`Krybit` returns `krypital`, unrelated). Re-query with exact phrases; never accept a hit on name similarity alone.
4. **Read the channel** — confirm the post exists rather than trusting the index snippet:
   ```bash
   python3 scripts/tgsearch.py monitor <channel> --limit 50
   ```
5. **Synthesize** — a Telegram post is `✓ Observed` only once `monitor` returns the post itself. An index snippet alone is `❓ Uncertain`.

`--time-range day|week|month|year` filters the SearXNG path and exposes per-result `publishedDate`. Verified caveat: on `krybit`, `--time-range month` returned fewer relevant hits than no filter (engine-level date filtering changes ranking), so treat it as a narrowing tool, not a relevance booster.

## Why this is useful for leak-site work

Ransomware victim feeds (e.g. `@RedPacketSecurity`) repost leak-site claims within minutes. A Telegram post naming the same victim is an **independent corroboration channel** — exactly what the reporting standard requires before an attacker claim moves from `❓ Uncertain` to `✓ Observed`.

## Output

- Default: human-readable blocks, one per engine, with `status`, `total`, and per-result `type`/`date`.
- `--json`: `{"query": ..., "engines": [{engine, status, total, results[]}]}` for piping into a report.
- `--tor`: routes lyzem/monitor through `socks5h://127.0.0.1:9050` (shared Tor container). Off by default for speed.

## Limits — state these in any report

- **Public surface only.** `t.me/s/` previews plus search indexes. No private groups, no member lists, no history beyond the preview window, no joining or interaction.
- **Index lag.** Lyzem/Google coverage is partial and stale; absence of a hit is not absence of the channel.
- **Name collisions.** Actor names are recycled across unrelated groups; require a second independent signal (victim name, wallet, onion, domain) before linking.
- **monitor paging is manual.** The preview shows the latest window; older posts need `?before=<message-id>`, which the script does not automate.
- Content blacklist applies: if results surface CSAM or similar, stop, do not fetch, report the encounter without reproducing the material.

## Environment

| Var | Default | Purpose |
|---|---|---|
| `SEARXNG_URL` | `http://127.0.0.1:8888` | Telegago fallback index |
| `TG_TOR_PROXY` | `socks5h://127.0.0.1:9050` | proxy used by `--tor` |
