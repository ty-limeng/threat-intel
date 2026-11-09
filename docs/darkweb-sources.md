# Dark web appendix — sites for manual visits

**Purpose:** a visibility list of dark-web and adjacent sites you sometimes need to open by hand, outside
the automated pipeline. Pipeline internals (engines, dorks, status codes) live in `README.md` and
`AGENTS.md`; this file is the "where do I go when I need to look myself" appendix.

**Addresses:** deliberately **not** listed except where verified in this workspace (see §8). Onion addresses
rotate and are squatted constantly — take them from `dark.fail` (or the group's own leak-site page) and
verify before entering anything.

---

## 1. Search and discovery — finding onion sites

| Site | Network | Use it for | Notes |
|---|---|---|---|
| **Ahmia** | onion + clearnet | general onion search, has a content blacklist | most reliable; also used by the pipeline |
| **OnionLand** | onion | broad onion search | noisy; good for breadth |
| **Tor66** | onion | search + category browsing | directory-style results |
| **Excavator** | onion | onion search | heavy advertising; results often ads |
| **DuckDuckGo** | onion | clearnet search over Tor, no JS | `/html/` endpoint works without JS |
| **BlankSearch** | onion | clearnet search via Tor | alternative to DDG |
| **OnionFind** | onion | finding live onion sites | user-friendly; unverified here |
| **Torch** | onion | historically maximum coverage | **dead** — tested offline repeatedly |
| **Haystak** | onion | verified-site index | **dead** — offline on 2026-11-03 and 2026-11-09 |
| **TorDex** | onion | large uncensored index | unverified; high dead-link rate |
| **Not Evil** | onion | uncensored search | unverified; intermittent |
| **DarkSearch** | clearnet API | automation/integration | API-first; unverified |
| **Just Onion** | onion | directory browsing | unverified |
| **DeepSearch** | onion | deep indexing | unverified; **not** the pipeline's `TheDeepSearches` |

## 2. Directories and link verification — the step that prevents phishing

| Site | Network | Use it for | Notes |
|---|---|---|---|
| **dark.fail** | clearnet (directory) + onion (full site) | curated name → onion directory, 30 services | ✅ `osintsearch.py darkfail` |
| **onion.live** | clearnet | onion mirror listings with status | useful second opinion; some stale entries |
| **The Hidden Wiki** | onion | broad link directory | heavily stale and cloned — never use as an address source |
| **OnionWiki** | onion | large directory of onion links | stale; many unsafe or dead |

> Rule: two independent sources must agree on an address before you open it. A single directory listing is
> not verification.

## 3. Ransomware and leak-site tracking (clearnet, verified reachable)

| Site | Network | Use it for |
|---|---|---|
| **ransomware.live** | clearnet + JSON API | group profiles, victim lists, current DLS onion per group | ✅ `osintsearch.py ransom` |
| **ransomlook.io** | clearnet + JSON API | independent tracker — cross-check against ransomware.live |
| **ransomwatch** (`posts.json`) | clearnet raw JSON | ~16k historical leak-site posts, greppable offline |

These give you the leak site's **address**; the DLS itself is onion and is visited manually.

## 4. News, journalism and whistleblowing

| Site | Network | Use it for | Notes |
|---|---|---|---|
| **BBC** mirror | onion | news access where the clearnet site is blocked | read-only |
| **ProPublica** | onion | investigative reporting | read-only |
| **SecureDrop** | onion | submitting documents to newsrooms | only if you are a source — never for research |
| **CIA** tip line | onion | official anonymous reporting channel | read-only |

## 5. Research and archives

| Site | Network | Use it for | Notes |
|---|---|---|---|
| **Sci-Hub** | onion/clearnet | academic papers | copyright-sensitive; cite the paper, not the mirror |
| **Imperial Library** | onion | large book/research collection | unverified provenance |
| **archive.today** | clearnet/onion | permanent page snapshots — invaluable when a leak page is taken down | use for evidence capture |
| **Tor Metrics** | clearnet | official Tor network statistics | for context in reports (users, relays) |

## 6. Communication and privacy tooling — *not* investigation sources

Listed for completeness because they appear in every "dark web sites" article. They are personal
infrastructure, not intelligence targets, and this pipeline does not use them.

`ProtonMail` · `Riseup` · `Keybase` · `Tunnels` · `Elude` · `Mailpile` · `ZeroBin` ·
`Wasabi Wallet` · `Blockchain.info` · `Facebook onion`

## 7. Deliberately excluded

| Category | Examples | Why |
|---|---|---|
| Marketplaces | Awazon, Vortex, SimplAct | trading stolen goods; not an intelligence source, and adds legal exposure |
| Anonymous forums | Tenebris and similar | membership is the barrier; no reliable public search |
| Paste sites | ZeroBin and similar | covered by clearnet paste dorks already |
| "Best dark web sites" listicles | PrivacySavvy etc. | consumer browsing guides; most entries are markets or dead mirrors |

## 8. Addresses verified in this workspace

Only these have been fetched successfully here (2026-11-03 / 2026-11-09):

| Service | Address | Last status |
|---|---|---|
| Ahmia | `juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion` | ✅ 200 |
| DuckDuckGo | `duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion` | ✅ 200 |
| PwnForums | `pwnfrm7rbf6kyerigxi677lcz5ifmoagdbqqknwdu2by27wfdst5qmqd.onion` | ✅ 200 (members-only; 56-char — the 55-char address in VECERT's April post is invalid) |
| Torch | `xmh57jrzrnw6insl…` | ❌ offline |
| Haystak | `haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid…` | ❌ offline |

Everything else on this page: obtain the address from `dark.fail`, verify, then open.

## 9. Manual-visit checklist

1. **Tor Browser**, current version — not a proxied normal browser, if you intend to interact.
2. **Verify the address** against two sources before loading it.
3. **Assume every mirror is a clone.** Never type real credentials; never reuse a handle, email or password.
4. **Capture before acting:** URL, timestamp, screenshot, page source, and the onion address you actually used.
5. **Do not download victim datasets.** Record the claim, the group, the date and whether the listing was
   reachable.
6. **Stop on illegal content.** If a result or page surfaces CSAM or similar, close it, do not fetch further,
   and report the encounter without reproducing the material.
7. **Label findings:** a page you opened is `✓ Observed`; anything you only saw in an index snippet is
   `❓ Uncertain`.
