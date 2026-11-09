# Dark web sources — what each is for, and what this pipeline uses

**Status as of 2026-11-09.** Companion to `AGENTS.md` and `README.md`. This file exists so nobody re-adds a
dead engine or treats a search-index hit as evidence.

## 1. What the pipeline actually queries (onion, via OpenTor)

`opentor.py search` fans out to these 12 engines in parallel. Typical result: **2–4 respond, the rest time
out.** All hits arrive with a confidence score; anything at **0.05 is floor-score noise** (marketplace
banners, directory pages, link ads) and must not be reported as a finding.

| Engine | What it is / used for | Notes |
|---|---|---|
| **Ahmia** | curated onion index with a content blacklist; the most reliable general onion search | best first query |
| **Ahmia-clearnet** | Ahmia's clearnet mirror endpoint | same index, reachable without onion routing to Ahmia |
| **OnionLand** | broad onion search index | noisy, occasional relevant hits |
| **Tor66** | onion search + category browsing | noisy; useful for "directory" style results |
| **Excavator** | onion search with heavy advertising | historically the most responsive; results are mostly ads at floor score |
| **DuckDuckGo-Tor** | DuckDuckGo's onion endpoint | general web + onion, no JS |
| **Amnesia** | onion directory with categories (markets, forums, hosting) | not a search engine; category pages only |
| **Torland** | onion link index | low reliability |
| **Onionway** | onion search / directory | low reliability |
| **OSS** | onion search | low reliability |
| **Torgol** | onion search | low reliability |
| **TheDeepSearches** | onion meta-search | low reliability; **not** "DeepSearch" from consumer lists |

**Coverage reality:** these engines do not index victim names. For a company or actor, they surface
marketplace/forum home pages at best — the name match is what you must verify by fetching the page, not the
score.

## 2. Configured but not working

| Source | Where configured | Status 2026-11-09 |
|---|---|---|
| **Torch** | `tools/searxng/core-config/settings.yml` (`name: torch`, category `onions`) | ❌ `proxy error` — the configured onion does not respond |
| **Haystak** | not integrated | ❌ offline on both tests (03 Nov and 09 Nov) |

Do not add these to OpenTor until they respond. A permanently failing engine wastes a query slot and
distorts the "engines responding" count.

## 3. Clearnet sources used around the dark-web leg

These are **not** dark web, but they are what makes dark-web work useful.

| Source | Access | What it is used for | In pipeline? |
|---|---|---|---|
| **ransomware.live** | free JSON API | leak-site claims, group pages, victim lists, DLS onion addresses | ❌ coded — used manually via `curl` |
| **ransomlook.io** | free JSON API (`/api/groups`) | independent leak-site/group tracker — good cross-check against ransomware.live | ❌ not used |
| **ransomwatch** (`posts.json`) | raw JSON on GitHub | ~16k leak-site posts, greppable offline; good for "has this group ever posted X" | ❌ coded — used manually |
| **dark.fail** | clearnet HTML | **address verification** for onion links; cited in OpenTor's own comments as the source of verified addresses | ❌ referenced only |
| **Hudson Rock Cavalier** | free API, keyless | infostealer credential exposure by domain — the only free third-party breach source | ✅ `osintsearch.py breach` |
| **DarkOwl Vision** | commercial | darknet content search at scale | ❌ licence required, not integrable |

## 4. Deliberately excluded

| Category | Examples | Why |
|---|---|---|
| Marketplaces | Awazon, Vortex, SimplAct | trading stolen goods; not an intelligence source, and adds legal exposure |
| Anonymous forums | Tenebris and similar | no reliable search; membership is the barrier, not the index |
| Directories | The Hidden Wiki, OnionWiki, onion.live | large but stale; high rate of dead or squatted links |
| Email/paste/wallet services | ProtonMail, ZeroBin, Wasabi | infrastructure, not intelligence |
| "Best dark web sites" listicles | PrivacySavvy etc. | consumer browsing guides, not CTI catalogues; most entries are markets or mirrors |

## 5. Rules for using this layer

1. **Verify before trusting an onion address.** Onion-squatting is the standard phishing tactic. Prefer
   `dark.fail`, the group's own leak-site page from ransomware.live, or a second independent source.
2. **A 0.05 score means nothing.** Treat every floor-score result as an advertisement until the page itself
   is fetched and read.
3. **Absence is not evidence.** Dead engines and partial indexes mean "not found here", never "does not exist".
4. **Fetch, don't scrape broadly.** `opentor.py fetch <onion>` for a specific page; `crawl` only when mapping
   a known site.
5. **Never download victim data.** Record claim, group, date, onion URL, screenshot hash.
6. **Content blacklist applies.** If results surface CSAM or similar, stop and report the encounter without
   reproducing it.

## 6. Commands

```bash
# search all 12 onion engines
python3 .opencode/skills/open-tor/scripts/opentor.py search "actor or victim" --mode threat_intel --max 20

# fetch one onion page
python3 .opencode/skills/open-tor/scripts/opentor.py fetch "http://<address>.onion/" --json

# rotate circuit before a new session
python3 .opencode/skills/open-tor/scripts/opentor.py renew

# clearnet leak-site checks (manual today)
curl -s "https://api.ransomware.live/v2/searchvictims/<term>"
curl -s "https://www.ransomlook.io/api/groups"
curl -sL "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"
```
