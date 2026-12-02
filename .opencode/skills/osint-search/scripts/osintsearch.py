#!/usr/bin/env python3
"""osintsearch.py — lean public-source OSINT: Telegram, X/Twitter, actor profiles.

Backends
  lyzem     Telegram search, server-rendered HTML, keyless (channels + post permalinks)
  telegago  Google CSE for Telegram is JS-only -> SearXNG `site:t.me` fallback
  x         X/Twitter search via SearXNG `site:x.com` (bodies are login-walled;
            the search index snippet is what you get)
  ctiwatch  CTIWatch actor profile by handle (`/threats/<handle>`); their keyword
            search does not work headlessly, so this is an exact lookup
  monitor   t.me/s/<channel> public preview -> posts, timestamps, permalinks
  enrich    AbuseIPDB + VirusTotal + AlienVault OTX reputation (optional API keys)

Stdlib only. Keys are optional: providers without a key report `skipped`.

Usage
  python3 osintsearch.py recon "DaOnlySpark"          # clearnet -> then Tor
  python3 osintsearch.py recon "cadt.edu.kh" --no-tor
  python3 osintsearch.py search "CADT" --engines lyzem,telegago,x
  python3 osintsearch.py search "CADT breach" --engines x --time-range month
  python3 osintsearch.py actor DaOnlySpark
  python3 osintsearch.py ransom lockbit --verify  # current DLS onions + reachability
  python3 osintsearch.py darkfail duckduckgo    # address lookup via dark.fail
  python3 osintsearch.py verify http://<addr>.onion
  python3 osintsearch.py breach stlukes.com.ph   # infostealer exposure (free)
  python3 osintsearch.py enrich 8.8.8.8          # IP/domain/URL/hash reputation
  python3 osintsearch.py monitor cadt_official --limit 20
  python3 osintsearch.py engines

Environment
  SEARXNG_URL          default http://127.0.0.1:8888
  TG_TOR_PROXY         default socks5h://127.0.0.1:9050 (used only with --tor)
  ABUSEIPDB_API_KEY    AbuseIPDB v2 (IP reputation)
  VIRUSTOTAL_API_KEY   VirusTotal v3 (alias: VT_API_KEY)
  OTX_API_KEY          AlienVault OTX (alias: ALIENVAULT_OTX_API_KEY)
  OSINT_ENV            optional explicit path to the .env file to read

Keys are read from .env in this skill's directory, the repo root, or the cwd;
real environment variables always take precedence.
"""

from __future__ import annotations

import argparse
import base64
import html
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
import socket

SEARXNG_URL = os.getenv("SEARXNG_URL", "http://127.0.0.1:8888").rstrip("/")
TOR_PROXY = os.getenv("TG_TOR_PROXY", "socks5h://127.0.0.1:9050")
UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


# ── transport ────────────────────────────────────────────────────────────────

@contextmanager
def _socks_tunnel(use_tor: bool):
    """Route socket connections through the SOCKS5 proxy (urllib has no SOCKS support)."""
    if not use_tor:
        yield
        return
    try:
        import socks  # PySocks, pulled in by requests[socks]
    except ImportError:  # pragma: no cover
        sys.exit("--tor needs PySocks: python3 -m pip install --user --break-system-packages pysocks")
    parsed = urllib.parse.urlparse(TOR_PROXY)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 9050

    def create_connection(address, timeout=None, source_address=None, *a, **kw):
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, host, port, rdns=True)  # rdns = socks5h
        if timeout is not None:
            s.settimeout(timeout)
        s.connect(address)
        return s

    original = socket.create_connection
    socket.create_connection = create_connection
    try:
        yield
    finally:
        socket.create_connection = original


def fetch(url: str, *, use_tor: bool = False, timeout: int = 30,
          accept: str = "text/html") -> str:
    req = urllib.request.Request(
        url, headers={"User-Agent": UA, "Accept": accept, "Accept-Language": "en"}
    )
    with _socks_tunnel(use_tor):
        with urllib.request.urlopen(req, timeout=timeout) as r:
            charset = r.headers.get_content_charset() or "utf-8"
            return r.read().decode(charset, errors="ignore")


def text_of(body: str) -> str:
    """Visible text only — drops <script>/<style> so React payloads don't leak in."""
    body = re.sub(r"<script.*?</script>|<style.*?</style>", " ", body, flags=re.S | re.I)
    return clean(body)


def clean(s: str) -> str:
    s = re.sub(r"<br\s*/?>", " ", s)
    s = re.sub(r"<[^>]+>", " ", s)
    return " ".join(html.unescape(s).split())


# ── lyzem (Telegram, keyless, server-rendered) ───────────────────────────────

def lyzem(query: str, *, pages: int = 1, per_page: int = 10, filt: str = "all",
          use_tor: bool = False) -> dict:
    out, total = [], None
    for page in range(1, pages + 1):
        qs = urllib.parse.urlencode(
            {"q": query, "f": filt, "l": "", "p": page, "per-page": per_page}
        )
        body = fetch(f"https://lyzem.com/search?{qs}", use_tor=use_tor)
        if total is None:
            m = re.search(r"([\d,]+)\s*results", body)
            total = int(m.group(1).replace(",", "")) if m else None
        for block in re.split(r'<li class="search-result">', body)[1:]:
            kind = re.search(r'search-result-type-wrapper[^>]*title="([^"]+)"', block)
            title = re.search(
                r'search-result-title[^>]*>\s*<a href="([^"]+)"[^>]*>(.*?)</a>', block, re.S
            )
            descr = re.search(r'search-result-descr[^>]*>(.*?)</p>', block, re.S)
            if not title:
                continue
            out.append(
                {
                    "engine": "lyzem",
                    "type": (kind.group(1).strip() if kind else ""),
                    "name": clean(title.group(2)),
                    "url": title.group(1),
                    "snippet": clean(descr.group(1))[:300] if descr else "",
                }
            )
        time.sleep(1.0 if page < pages else 0)
    return {"engine": "lyzem", "status": "ok", "total": total, "results": out}


# ── searxng dork (used by telegago and x) ────────────────────────────────────

def searxng_dork(query: str, *, site: str | None = "t.me", limit: int = 20,
                 time_range: str | None = None, engine: str | None = None) -> dict:
    q = f"site:{site} {query}" if site else query
    url = f"{SEARXNG_URL}/search?format=json&q={urllib.parse.quote(q)}"
    if time_range:
        url += f"&time_range={time_range}"
    if engine is None:
        engine = {None: "web", "t.me": "telegago", "x.com": "x"}.get(site, site)
    try:
        d = json.loads(fetch(url, accept="application/json", timeout=90))
    except Exception as e:  # noqa: BLE001
        return {"engine": engine, "status": f"unavailable ({e})", "results": []}
    res = []
    for r in d.get("results", [])[:limit]:
        res.append(
            {
                "engine": engine,
                "type": {None: "web", "t.me": "post/channel", "x.com": "tweet"}.get(site, "web"),
                "name": (r.get("title") or "").strip()[:160],
                "url": r.get("url", ""),
                "snippet": (r.get("content") or "").strip()[:300],
                "date": (r.get("publishedDate") or r.get("pubdate") or ""),
                "via": r.get("engine", ""),
            }
        )
    return {"engine": engine, "status": "ok (via searxng)", "results": res}


# ── ctiwatch actor profile (exact handle lookup) ─────────────────────────────

def ctiwatch(handle: str, *, use_tor: bool = False) -> dict:
    slug = handle.strip().lstrip("@").replace(" ", "-")
    url = f"https://ctiwatch.com/threats/{urllib.parse.quote(slug)}"
    try:
        body = fetch(url, use_tor=use_tor, timeout=40)
    except Exception as e:  # noqa: BLE001
        return {"engine": "ctiwatch", "status": f"error ({e})", "results": []}
    text = text_of(body)
    if "threat actor" not in text.lower() and "not found" in text.lower():
        return {"engine": "ctiwatch", "status": "not found", "results": []}

    def grab(pattern: str) -> str:
        m = re.search(pattern, text, re.I)
        return m.group(1).strip() if m else ""

    # The heading appears twice (nav + body); the body copy follows the last one.
    profile = ""
    idx = text.lower().rfind("intelligence profile")
    if idx != -1:
        seg = text[idx + len("Intelligence Profile"):]
        m = re.search(r"(.*?)(?:Threat Analysis|Reports|External References)",
                      seg, re.I | re.S)
        if m:
            profile = m.group(1).strip()
    severity = grab(r"THREAT ACTOR.{0,40}?(CRITICAL|HIGH|MEDIUM|LOW)")
    last_seen = grab(r"Last seen\s*:?\s*([A-Z][a-z]{2} \d{1,2}, \d{4})")
    motivation = grab(r"(FINANCIAL|ESPIONAGE|HACKTIVISM|UNKNOWN)")

    return {
        "engine": "ctiwatch",
        "status": "ok" if profile or severity else "page fetched, no profile parsed",
        "results": [
            {
                "engine": "ctiwatch",
                "type": "actor",
                "name": slug,
                "url": url,
                "snippet": profile[:400],
                "severity": severity,
                "motivation": motivation,
                "date": last_seen,
            }
        ] if (profile or severity) else [],
    }


# ── channel monitor (keyless public preview) ─────────────────────────────────

def monitor(channel: str, *, limit: int = 20, use_tor: bool = False) -> dict:
    channel = channel.strip().lstrip("@").rstrip("/").split("/")[-1]
    body = fetch(f"https://t.me/s/{channel}", use_tor=use_tor, timeout=40)
    if "tgme_channel_info" not in body and "tgme_widget_message" not in body:
        return {"engine": "monitor", "status": f"not previewable: @{channel}", "results": []}
    posts = []
    for blk in re.split(r'class="tgme_widget_message\b', body)[1:]:
        pid = re.search(r'data-post="([^"]+)"', blk)
        txt = re.search(r'js-message_text[^>]*>(.*?)</div>', blk, re.S)
        tm = re.search(r'<time[^>]*datetime="([^"]+)"', blk)
        if not pid:
            continue
        posts.append(
            {
                "engine": "monitor",
                "type": "post",
                "name": f"@{channel}",
                "url": f"https://t.me/{pid.group(1)}",
                "snippet": clean(txt.group(1))[:400] if txt else "",
                "date": tm.group(1) if tm else "",
            }
        )
    return {"engine": "monitor", "status": "ok", "results": posts[-limit:]}


# ── source registry ──────────────────────────────────────────────────────────

SOURCES_FILE = Path(__file__).resolve().parents[1] / "sources.json"

# Direct adapters need custom HTML parsing; everything else is a SearXNG site: dork.
DIRECT_SOURCES = {"lyzem", "ctiwatch"}
DEFAULT_DORKS = [
    {"name": "telegram", "dork": "site:t.me", "label": "telegago", "enabled": True},
    {"name": "x", "dork": "site:x.com", "label": "x", "enabled": True},
]


def load_dorks() -> list[dict]:
    """Dorks from sources.json, falling back to the built-in pair."""
    try:
        data = json.loads(SOURCES_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return DEFAULT_DORKS
    out = []
    for d in data.get("dorks", []):
        if not isinstance(d, dict) or "dork" not in d:
            continue
        out.append({
            "name": d.get("name") or d["dork"],
            "dork": d["dork"],
            "label": d.get("label") or d.get("name") or d["dork"],
            "enabled": bool(d.get("enabled", True)),
        })
    return out or DEFAULT_DORKS


def extra_dorks(items: list[str] | None) -> list[dict]:
    """Only the dorks explicitly requested (config name, site: filter, or bare domain)."""
    by_name = {d["name"]: d for d in load_dorks()}
    out = []
    for item in items or []:
        item = item.strip()
        if not item:
            continue
        if item in by_name:
            out.append(by_name[item])
        elif item.startswith("site:"):
            out.append({"name": item, "dork": item, "label": item, "enabled": True})
        else:
            out.append({"name": item, "dork": f"site:{item}", "label": item, "enabled": True})
    return out


def resolve_dorks(extra: list[str] | None, *, include_disabled: bool = False) -> list[dict]:
    """Merge configured dorks with --dork arguments (a config name or a raw site: filter)."""
    configured = load_dorks()
    by_name = {d["name"]: d for d in configured}
    if include_disabled:
        chosen = list(configured)
    else:
        chosen = [d for d in configured if d["enabled"]]
    for item in extra or []:
        item = item.strip()
        if not item:
            continue
        if item in by_name:
            if by_name[item] not in chosen:
                chosen.append(by_name[item])
            continue
        if item.startswith("site:"):
            chosen.append({"name": item, "dork": item, "label": item,
                           "enabled": True})
        else:  # bare domain -> site: filter
            chosen.append({"name": item, "dork": f"site:{item}", "label": item,
                           "enabled": True})
    return chosen


# ── curl enrichment: pull the pages SearXNG pointed at ──────────────────────

LOGIN_WALLED = ("x.com", "twitter.com", "facebook.com", "instagram.com", "linkedin.com")
TEXT_TYPES = ("text/html", "text/plain", "application/json", "text/xml", "application/xml")
MAX_PAGE_BYTES = 3_000_000


def _title_of(body: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return clean(m.group(1))[:160] if m else ""


def _excerpt(body: str, content_type: str, limit: int = 700) -> str:
    if "html" in content_type or "xml" in content_type:
        return text_of(body)[:limit]
    return " ".join(body.split())[:limit]


def curl_fetch(url: str, *, timeout: int = 20, use_tor: bool = False) -> dict:
    """Fetch one result URL with the curl CLI. Returns status + extracted text."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return {"status": 0, "error": f"skipped scheme '{parsed.scheme}'"}
    if parsed.hostname and parsed.hostname.endswith(".onion"):
        return {"status": 0, "error": "skipped .onion (phase 2 handles Tor)"}
    if parsed.hostname and any(parsed.hostname.endswith(h) for h in LOGIN_WALLED):
        return {"status": 0, "error": "skipped login-walled host"}

    with tempfile.NamedTemporaryFile(delete=False, suffix=".page") as tmp:
        path = tmp.name
    cmd = [
        "curl", "-sSL", "--compressed", "--max-time", str(timeout),
        "--max-filesize", str(MAX_PAGE_BYTES), "-A", UA,
        "-o", path, "-w", "%{http_code}\t%{content_type}\t%{url_effective}\t%{size_download}",
    ]
    if use_tor:
        cmd += ["-x", TOR_PROXY]
    cmd.append(url)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10)
        meta = (proc.stdout or "").strip().split("\t")
        status = int(meta[0]) if meta and meta[0].isdigit() else 0
        ctype = meta[1] if len(meta) > 1 else ""
        final = meta[2] if len(meta) > 2 else url
        size = int(meta[3]) if len(meta) > 3 and meta[3].isdigit() else 0
        if status == 0:
            return {"status": 0, "error": (proc.stderr or "curl failed").strip()[:200]}
        if not any(t in ctype for t in TEXT_TYPES):
            return {"status": status, "content_type": ctype, "final_url": final,
                    "size": size, "error": f"non-text content ({ctype or 'unknown'})"}
        with open(path, "rb") as fh:
            body = fh.read().decode("utf-8", errors="ignore")
        return {"status": status, "content_type": ctype, "final_url": final,
                "size": size, "title": _title_of(body),
                "excerpt": _excerpt(body, ctype)}
    except subprocess.TimeoutExpired:
        return {"status": 0, "error": f"curl timeout after {timeout}s"}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def enrich(blocks: list[dict], *, count: int = 10, per_block: int = 3,
           timeout: int = 15, use_tor: bool = False) -> int:
    """Curl-fetch result pages round-robin across blocks, so every source contributes.

    `count` is a total cap; `per_block` caps how many one block may supply.
    URLs that are skipped (onion, login-walled, bad scheme) do not consume budget.
    """
    if count <= 0:
        return 0
    seen: set[str] = set()
    fetched = 0
    targets = [b for b in blocks if b.get("engine") != "tor"]
    taken = {id(b): 0 for b in targets}
    pos = {id(b): 0 for b in targets}

    for _ in range(per_block):
        for b in targets:
            if fetched >= count:
                return fetched
            if taken[id(b)] >= per_block:
                continue
            results = b.get("results", [])
            while pos[id(b)] < len(results):
                r = results[pos[id(b)]]; pos[id(b)] += 1
                url = r.get("url", "")
                if not url or url in seen or is_blocked(r):
                    continue
                seen.add(url)
                page = curl_fetch(url, timeout=timeout, use_tor=use_tor)
                if str(page.get("error", "")).startswith("skipped"):
                    continue
                r["page"] = page
                taken[id(b)] += 1
                fetched += 1
                break
    return fetched


# ── breach exposure via Hudson Rock (free, keyless, aggregate only) ──────────

def breach_hudsonrock(domain: str) -> dict:
    """Infostealer-log exposure for a domain. Counts, endpoints, families, dates.

    Hudson Rock returns aggregates only — no usernames, passwords or personal identifiers.
    """
    url = ("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
           f"search-by-domain?domain={urllib.parse.quote(domain)}")
    try:
        d = _get_json(url)
    except Exception as e:  # noqa: BLE001
        return {"engine": "hudsonrock", "status": f"error ({e})", "results": []}

    total = d.get("total") or 0
    rows: list[dict] = [
        {"engine": "hudsonrock", "type": "summary",
         "name": f"{total} credentials in stealer logs",
         "url": "",
         "snippet": (f"employees={d.get('employees', 0)}, users={d.get('users', 0)}, "
                     f"third_parties={d.get('third_parties', 0)}")},
    ]
    for label, key in (("last employee compromise", "last_employee_compromised"),
                       ("last user compromise", "last_user_compromised")):
        if d.get(key):
            rows.append({"engine": "hudsonrock", "type": "date", "name": label,
                         "url": "", "date": str(d[key])[:10]})

    fams = d.get("stealerFamilies") or {}
    for name, count in sorted(((k, v) for k, v in fams.items() if k != "total"),
                              key=lambda kv: -kv[1])[:6]:
        rows.append({"engine": "hudsonrock", "type": "stealer", "name": name,
                     "url": "", "snippet": f"{count} records"})

    endpoints = []
    for bucket in ("employees_urls", "clients_urls", "all_urls"):
        endpoints.extend((d.get("data") or {}).get(bucket) or [])
    seen: set[str] = set()
    for e in sorted(endpoints, key=lambda x: -(x.get("occurrence") or 0)):
        u = e.get("url") or ""
        if not u or u in seen:
            continue
        seen.add(u)
        rows.append({"engine": "hudsonrock", "type": "endpoint", "name": u,
                     "url": u, "snippet": f"{e.get('occurrence', 0)} log occurrences"})
        if len([r for r in rows if r["type"] == "endpoint"]) >= 6:
            break

    for t in (d.get("thirdPartyDomains") or [])[:4]:
        rows.append({"engine": "hudsonrock", "type": "third-party domain",
                     "name": t.get("domain", ""), "url": "",
                     "snippet": f"{t.get('occurrence', 0)} occurrences"})

    return {"engine": "hudsonrock", "status": "ok", "total": total, "results": rows}


def _get_json(url: str, *, timeout: int = 45):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="ignore"))


def breach(domain: str) -> list[dict]:
    return [breach_hudsonrock(domain)]


# ── indicator enrichment: AbuseIPDB · VirusTotal · AlienVault OTX ────────────
# Keyed APIs. A provider without a key is reported as `skipped`, never an error.
# Clearnet only: all three treat Tor exit traffic as suspicious, so no --tor here.

SKILL_ENV = Path(__file__).resolve().parents[1] / ".env"
PLACEHOLDER_VALUES = ("", "your_key_here", "change-me", "changeme", "none", "null")


def _load_dotenv() -> None:
    """Read KEY=VALUE lines from .env files. Real environment variables win."""
    candidates: list[Path] = []
    if os.getenv("OSINT_ENV"):
        candidates.append(Path(os.environ["OSINT_ENV"]))
    candidates += [SKILL_ENV, _repo_root() / ".env", Path.cwd() / ".env"]
    for path in candidates:
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip().removeprefix("export ").strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


def _api_key(*names: str) -> str | None:
    """First non-empty, non-placeholder value among the given env var names."""
    for n in names:
        v = (os.environ.get(n) or "").strip()
        if v.lower() not in PLACEHOLDER_VALUES and not v.startswith("<"):
            return v
    return None


def _api_call(url: str, *, headers: dict | None = None, timeout: int = 30):
    """GET JSON with auth headers -> (data, None) or (None, short error)."""
    req = urllib.request.Request(
        url, headers={"User-Agent": UA, "Accept": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="ignore")), None
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            body = json.loads(e.read().decode("utf-8", errors="ignore"))
            err = body.get("error") or body.get("message") or ""
            detail = err.get("message", "") if isinstance(err, dict) else str(err)
        except Exception:  # noqa: BLE001
            pass
        if e.code == 401:
            return None, "401 unauthorized — check the API key"
        if e.code == 403:
            return None, "403 forbidden — key has no access to this endpoint"
        if e.code == 404:
            return None, "404 not found — indicator unknown to this provider"
        if e.code == 429:
            return None, "429 rate limited — retry later"
        return None, f"{e.code} {e.reason}" + (f": {detail[:120]}" if detail else "")
    except Exception as e:  # noqa: BLE001
        return None, f"request failed ({e})"


def indicator_kind(v: str) -> str:
    """Classify an indicator as ipv4|ipv6|domain|url|md5|sha1|sha256|unknown."""
    v = v.strip().strip("<>")
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "sha256"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "sha1"
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "md5"
    try:
        return "ipv6" if ipaddress.ip_address(v).version == 6 else "ipv4"
    except ValueError:
        pass
    if re.match(r"^https?://", v, re.I):
        return "url"
    if re.fullmatch(r"(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
                    v, re.I):
        return "domain"
    return "unknown"


def _iso(ts) -> str:
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(int(ts)))
    except (TypeError, ValueError, OSError):
        return ""


def _row(engine: str, kind: str, name: str, snippet: str = "", url: str = "",
         date: str = "") -> dict:
    r = {"engine": engine, "type": kind, "name": name, "url": url, "snippet": snippet}
    if date:
        r["date"] = date
    return r


def ti_abuseipdb(ind: str, kind: str, *, timeout: int = 30) -> dict:
    """AbuseIPDB v2 — crowd-sourced abuse reports. IP addresses only."""
    engine = "abuseipdb"
    key = _api_key("ABUSEIPDB_API_KEY")
    if not key:
        return {"engine": engine, "status": "skipped (ABUSEIPDB_API_KEY not set)", "results": []}
    if kind not in ("ipv4", "ipv6"):
        return {"engine": engine, "status": f"n/a (IP-only service; got {kind})", "results": []}
    qs = urllib.parse.urlencode({"ipAddress": ind, "maxAgeInDays": 90})
    data, err = _api_call(f"https://api.abuseipdb.com/api/v2/check?{qs}",
                          headers={"Key": key}, timeout=timeout)
    if err:
        return {"engine": engine, "status": f"error ({err})", "results": []}
    d = (data or {}).get("data") or {}
    score = d.get("abuseConfidenceScore", "?")
    rows = [_row(engine, "verdict", f"abuse confidence {score}%",
                 f"{d.get('totalReports', 0)} reports from "
                 f"{d.get('numDistinctUsers', 0)} distinct users (last 90 days)",
                 url=f"https://www.abuseipdb.com/check/{ind}")]
    for label, key2 in (("ISP", "isp"), ("usage type", "usageType"), ("domain", "domain"),
                        ("country", "countryName")):
        if d.get(key2):
            rows.append(_row(engine, "identity", label, str(d[key2])))
    if d.get("countryCode") and not d.get("countryName"):
        rows.append(_row(engine, "identity", "country", str(d["countryCode"])))
    flags = [f for f, on in (("Tor exit node", d.get("isTor")),
                             ("whitelisted", d.get("isWhitelisted")),
                             ("non-public address", d.get("isPublic") is False)) if on]
    if flags:
        rows.append(_row(engine, "flag", "flags", ", ".join(flags)))
    if d.get("lastReportedAt"):
        rows.append(_row(engine, "date", "last reported",
                         date=str(d["lastReportedAt"])[:10]))
    hostnames = [h for h in (d.get("hostnames") or []) if h][:5]
    if hostnames:
        rows.append(_row(engine, "hostname", "reverse DNS", ", ".join(hostnames)))
    return {"engine": engine, "status": "ok", "results": rows}


VT_ENDPOINTS = {"ipv4": "ip_addresses", "ipv6": "ip_addresses", "domain": "domains",
                "url": "urls", "md5": "files", "sha1": "files", "sha256": "files"}


def ti_virustotal(ind: str, kind: str, *, timeout: int = 30) -> dict:
    """VirusTotal v3 — multi-engine verdicts, identity, community votes."""
    engine = "virustotal"
    key = _api_key("VIRUSTOTAL_API_KEY", "VT_API_KEY")
    if not key:
        return {"engine": engine, "status": "skipped (VIRUSTOTAL_API_KEY not set)", "results": []}
    endpoint = VT_ENDPOINTS.get(kind)
    if not endpoint:
        return {"engine": engine, "status": f"n/a (unsupported indicator type: {kind})",
                "results": []}
    ident = ind
    if kind == "url":  # VT URL ids are unpadded base64url of the URL
        ident = base64.urlsafe_b64encode(ind.encode()).decode().rstrip("=")
    data, err = _api_call(
        f"https://www.virustotal.com/api/v3/{endpoint}/{urllib.parse.quote(ident, safe='')}",
        headers={"x-apikey": key}, timeout=timeout)
    if err:
        return {"engine": engine, "status": f"error ({err})", "results": []}
    attrs = ((data or {}).get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    total = sum(int(v or 0) for v in stats.values())
    ui = f"https://www.virustotal.com/gui/{endpoint}/{ident}"
    rows = [_row(engine, "verdict",
                 f"{malicious} malicious · {suspicious} suspicious",
                 f"{total} engines reported"
                 + (f" · reputation {attrs['reputation']}" if attrs.get("reputation") is not None else ""),
                 url=ui)]
    votes = attrs.get("total_votes") or {}
    if votes:
        rows.append(_row(engine, "votes", "community votes",
                         f"harmless={votes.get('harmless', 0)} "
                         f"malicious={votes.get('malicious', 0)}"))
    if kind in ("ipv4", "ipv6"):
        for label, key2 in (("AS owner", "as_owner"), ("ASN", "asn"),
                            ("country", "country"), ("network", "network")):
            if attrs.get(key2):
                rows.append(_row(engine, "identity", label, str(attrs[key2])))
    elif kind == "domain":
        if attrs.get("registrar"):
            rows.append(_row(engine, "identity", "registrar", str(attrs["registrar"])))
        cats = sorted({str(v) for v in (attrs.get("categories") or {}).values()})
        if cats:
            rows.append(_row(engine, "category", "categories", ", ".join(cats[:6])))
        if attrs.get("creation_date"):
            rows.append(_row(engine, "date", "created", date=_iso(attrs["creation_date"])))
    elif kind == "url":
        if attrs.get("last_final_url"):
            rows.append(_row(engine, "identity", "final URL", str(attrs["last_final_url"])[:180]))
        if attrs.get("title"):
            rows.append(_row(engine, "identity", "page title", str(attrs["title"])[:160]))
        cats = sorted({str(v) for v in (attrs.get("categories") or {}).values()})
        if cats:
            rows.append(_row(engine, "category", "categories", ", ".join(cats[:6])))
    else:  # file hashes
        for label, key2 in (("name", "meaningful_name"), ("file type", "type_description")):
            if attrs.get(key2):
                rows.append(_row(engine, "identity", label, str(attrs[key2])[:120]))
        threat = ((attrs.get("popular_threat_classification") or {})
                  .get("suggested_threat_label"))
        if threat:
            rows.append(_row(engine, "threat", "suggested threat label", str(threat)))
        names = [n for n in (attrs.get("names") or []) if n][:5]
        if names:
            rows.append(_row(engine, "name", "known names", ", ".join(names)))
        if attrs.get("size"):
            rows.append(_row(engine, "identity", "size", f"{int(attrs['size']) // 1024} KB"))
        if attrs.get("first_submission_date"):
            rows.append(_row(engine, "date", "first submitted",
                             date=_iso(attrs["first_submission_date"])))
    if attrs.get("last_analysis_date"):
        rows.append(_row(engine, "date", "last analysed", date=_iso(attrs["last_analysis_date"])))
    return {"engine": engine, "status": "ok", "results": rows}


OTX_TYPES = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "url": "URL",
             "md5": "FileHash-MD5", "sha1": "FileHash-SHA1", "sha256": "FileHash-SHA256"}


def _join_names(items, limit: int) -> str:
    """OTX lists mix plain strings and dicts (malware_families carry display_name)."""
    out = []
    for it in (items or [])[:limit]:
        if isinstance(it, dict):
            it = it.get("display_name") or it.get("name") or it.get("id") or ""
        it = str(it).strip()
        if it:
            out.append(it)
    return ", ".join(out)


def ti_otx(ind: str, kind: str, *, timeout: int = 30, max_pulses: int = 5) -> dict:
    """AlienVault OTX — pulses (campaigns), validation sources, passive DNS."""
    engine = "otx"
    key = _api_key("OTX_API_KEY", "ALIENVAULT_OTX_API_KEY")
    if not key:
        return {"engine": engine, "status": "skipped (OTX_API_KEY not set)", "results": []}
    otx_type = OTX_TYPES.get(kind)
    if not otx_type:
        return {"engine": engine, "status": f"n/a (unsupported indicator type: {kind})",
                "results": []}
    headers = {"X-OTX-API-KEY": key}
    safe = ":" if kind == "ipv6" else ""  # OTX routes IPv6 literals with their colons
    base = (f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/"
            f"{urllib.parse.quote(ind, safe=safe)}")
    data, err = _api_call(base + "/general", headers=headers, timeout=timeout)
    if err:
        return {"engine": engine, "status": f"error ({err})", "results": []}
    d = data or {}
    pi = d.get("pulse_info") or {}
    count = pi.get("count") or 0
    rows = [_row(engine, "verdict", f"{count} OTX pulses reference this indicator",
                 f"reputation {d['reputation']}" if d.get("reputation") is not None else "",
                 url=f"https://otx.alienvault.com/indicator/{otx_type}/{ind}")]
    for v in (d.get("validation") or [])[:4]:
        if v.get("result") is not None:
            rows.append(_row(engine, "validation", str(v.get("source") or "?"),
                             f"{v.get('name') or ''} → {v.get('result')}"))
    if d.get("whois"):
        whois = str(d["whois"]).strip()
        if whois.startswith("http"):  # OTX sometimes returns only a lookup link
            rows.append(_row(engine, "whois", "whois lookup", url=whois))
        else:
            rows.append(_row(engine, "whois", "whois", " ".join(whois.split())[:220]))
    if d.get("asn"):
        rows.append(_row(engine, "identity", "ASN", str(d["asn"])))
    pulses = sorted(pi.get("pulses") or [],
                    key=lambda p: p.get("modified") or p.get("created") or "", reverse=True)
    for p in pulses[:max_pulses]:
        bits = []
        if p.get("author_name"):
            bits.append(f"by {p['author_name']}")
        if p.get("created"):
            bits.append(str(p["created"])[:10])
        if p.get("adversary"):
            bits.append(f"adversary: {p['adversary']}")
        if p.get("malware_families"):
            bits.append("families: " + _join_names(p["malware_families"], 3))
        if p.get("tags"):
            bits.append("tags: " + _join_names(p["tags"], 5))
        if p.get("targeted_countries"):
            bits.append("targets: " + _join_names(p["targeted_countries"], 4))
        rows.append(_row(engine, "pulse", str(p.get("name") or "(unnamed pulse)")[:90],
                         " · ".join(bits),
                         url=f"https://otx.alienvault.com/pulse/{p.get('id')}"
                         if p.get("id") else ""))
    if kind in ("ipv4", "ipv6", "domain"):  # second call: passive DNS history
        pd, perr = _api_call(base + "/passive_dns", headers=headers, timeout=timeout)
        if not perr:
            recs = sorted((pd or {}).get("passive_dns") or [],
                          key=lambda r: r.get("last") or "", reverse=True)[:5]
            for r in recs:
                label = r.get("hostname") or r.get("address") or ""
                if not label:
                    continue
                rows.append(_row(engine, "passive dns", str(label)[:120],
                                 f"{r.get('record_type') or '?'} {r.get('address') or ''}"
                                 f" first={str(r.get('first') or '')[:10]}"
                                 f" last={str(r.get('last') or '')[:10]}"))
    return {"engine": engine, "status": "ok", "results": rows}


TI_PROVIDERS = (("abuseipdb", ti_abuseipdb), ("virustotal", ti_virustotal), ("otx", ti_otx))


def ti_lookup(indicator: str, *, providers: str | None = None, ind_type: str | None = None,
              timeout: int = 30, max_pulses: int = 5) -> tuple[str, list[dict]]:
    """Query each configured provider for one indicator. Returns (kind, blocks)."""
    _load_dotenv()
    ind = indicator.strip()
    kind = (ind_type or indicator_kind(ind)).lower()
    if kind == "ip":
        kind = "ipv6" if ":" in ind else "ipv4"
    if kind == "unknown":
        return kind, [{"engine": "enrich", "status": "unrecognised indicator "
                       "(expected IP, domain, URL or md5/sha1/sha256)", "results": []}]
    wanted = [p.strip().lower() for p in
              (providers or "abuseipdb,virustotal,otx").split(",") if p.strip()]
    blocks = []
    for name, fn in TI_PROVIDERS:
        if name not in wanted:
            continue
        if name == "otx":
            blocks.append(fn(ind, kind, timeout=timeout, max_pulses=max_pulses))
        else:
            blocks.append(fn(ind, kind, timeout=timeout))
    if not blocks:
        blocks = [{"engine": "enrich", "status": f"no providers selected (got: {providers})",
                   "results": []}]
    return kind, blocks


# ── leak-site lookup (ransomware.live) + onion verification (OpenTor) ─────────

def _open_tor_scripts() -> Path:
    return _repo_root() / ".opencode/skills/open-tor/scripts"


def verify_onion(url: str) -> dict:
    """Fetch an onion through the vendored OpenTor transport and report identity."""
    import sys as _sys
    scripts = str(_open_tor_scripts())
    if scripts not in _sys.path:
        _sys.path.insert(0, scripts)
    try:
        import torcore  # noqa: PLC0415
    except Exception as e:  # noqa: BLE001
        return {"status": 0, "error": f"torcore unavailable: {e}"}
    try:
        r = torcore.fetch(url if url.startswith("http") else f"http://{url}")
        text = " ".join((r.get("text") or "").split())
        return {
            "status": r.get("status") or 0,
            "title": (r.get("title") or "").strip(),
            "snippet": text[:120],
            "error": (r.get("error") or "").strip(),
        }
    except Exception as e:  # noqa: BLE001
        return {"status": 0, "error": str(e)}


def _rl_get(path: str, *, wait: bool = False) -> tuple[dict | list | None, str | None]:
    """GET ransomware.live; returns (data, error). Handles its 1-request/minute limit."""
    url = "https://api.ransomware.live" + path
    for attempt in (1, 2):
        try:
            return _get_json(url), None
        except urllib.error.HTTPError as e:
            if e.code == 429:
                if wait and attempt == 1:
                    print("  ransomware.live rate limit — waiting 60s…", file=sys.stderr)
                    time.sleep(61)
                    continue
                return None, "rate limited (ransomware.live allows 1 request/minute)"
            return None, f"HTTP {e.code}"
        except Exception as e:  # noqa: BLE001
            return None, str(e)
    return None, "rate limited"


def _rl_group(name: str, *, wait: bool = False) -> dict | None:
    for cand in dict.fromkeys((name.strip().lower(), name.strip().lower().replace(" ", "-"),
                               name.strip().lower().replace(" ", ""))):
        d, err = _rl_get("/v2/group/" + urllib.parse.quote(cand), wait=wait)
        if err:
            return {"_error": err}
        if isinstance(d, dict) and d.get("name"):
            return d
    return None


def _rl_victims(name: str) -> tuple[list, str | None]:
    d, err = _rl_get("/v2/groupvictims/" + urllib.parse.quote(name))
    if err:
        return [], err
    return (d if isinstance(d, list) else []), None


def _ransomlook_locations(name: str) -> tuple[list[str] | None, str | None]:
    """Second opinion on a group's DLS addresses, via ransomlook.io."""
    slug = name.strip().lower().replace(" ", "-")
    try:
        d = _get_json(f"https://www.ransomlook.io/api/group/{urllib.parse.quote(slug)}", timeout=60)
    except Exception as e:  # noqa: BLE001
        return None, str(e)[:80]
    if isinstance(d, list) and d:
        d = d[0]
    if not isinstance(d, dict):
        return None, "unexpected response"
    out = []
    for loc in d.get("locations") or []:
        fq = (loc.get("fqdn") or loc.get("slug") or "").replace("http://", "").strip("/")
        if fq:
            out.append(fq)
    return out, None


def _parse_darkfail(page: str) -> list[dict]:
    """dark.fail's clearnet page lists <h4>service</h4> + status div + <code>onion</code>."""
    entries = []
    for block in re.split(r"<h4>", page)[1:]:
        nm = re.search(r"<a[^>]*>(.*?)</a>", block, re.S)
        name = clean(nm.group(1)) if nm else ""
        if not name:
            continue
        status = ("online" if 'class="online"' in block
                  else "offline" if 'class="offline"' in block else "unknown")
        addrs = re.findall(r"<code>\s*(https?://[a-z2-7]{56}\.onion[^<]*?)\s*</code>", block)
        if addrs:
            entries.append({"name": name, "status": status, "addresses": addrs})
    return entries


def darkfail(service: str | None = None, *, do_verify: bool = False) -> list[dict]:
    """dark.fail directory lookup — the second source for onion addresses."""
    try:
        page = fetch("https://dark.fail/", timeout=30)
    except Exception as e:  # noqa: BLE001
        return [{"engine": "dark.fail", "status": f"error ({e})", "results": []}]
    entries = _parse_darkfail(page)
    if service:
        q = service.strip().lower()
        entries = [e for e in entries if q in e["name"].lower()]
    if not entries:
        return [{"engine": "dark.fail", "status": "no matching service", "results": []}]

    rows = []
    for e in entries:
        for addr in e["addresses"][:3]:
            note = f"dark.fail: {e['status']}"
            if do_verify:
                v = verify_onion(addr)
                note += (f" | verify: {v['status']} {(v.get('title') or v.get('snippet') or '')[:60]}"
                         if v.get("status") else f" | verify: offline ({v.get('error', '')[:40]})")
            rows.append({"engine": "dark.fail", "type": "service", "name": e["name"],
                         "url": addr, "snippet": note})
    return [{"engine": "dark.fail", "status": "ok", "total": len(entries), "results": rows}]


def ransom(name: str, *, do_verify: bool = False, limit: int = 10,
           wait: bool = False, include_victims: bool = False,
           verify_max: int = 3, crosscheck: bool = False) -> list[dict]:
    """Group profile + current leak-site addresses from ransomware.live, optionally verified."""
    g = _rl_group(name, wait=wait)
    if g and g.get("_error"):
        return [{"engine": "ransomware.live", "status": g["_error"], "results": []}]
    if not g:
        return [{"engine": "ransomware.live", "status": "group not found", "results": []}]

    rows: list[dict] = [{
        "engine": "ransomware.live", "type": "group", "name": g.get("name", name),
        "url": "", "snippet": f"added={g.get('added_date') or '?'} altname={g.get('altname') or '-'}",
    }]

    locs = g.get("locations") or []
    checks: dict[str, dict] = {}
    if do_verify and locs:
        from concurrent.futures import ThreadPoolExecutor
        targets = [(l.get("slug") or f"http://{l.get('fqdn', '')}") for l in locs[:verify_max]]
        with ThreadPoolExecutor(max_workers=3) as ex:
            for url, res in zip(targets, ex.map(verify_onion, targets)):
                checks[url] = res
    for loc in locs:
        url = loc.get("slug") or f"http://{loc.get('fqdn', '')}"
        note = f"available={loc.get('available')} type={loc.get('type') or 'DLS'}"
        v = checks.get(url)
        if v is not None:
            if v.get("status"):
                label = v.get("title") or v.get("snippet") or "(no title/content)"
                note += f" | verify: {v['status']} {label[:70]}"
            else:
                note += f" | verify: offline ({v.get('error', '')[:50]})"
        elif do_verify:
            note += " | verify: skipped (cap)"
        rows.append({"engine": "ransomware.live", "type": loc.get("type") or "DLS",
                     "name": loc.get("fqdn", ""), "url": url, "snippet": note})

    if crosscheck:
        rl, err = _ransomlook_locations(g.get("name", name))
        primary = {(loc.get("fqdn") or "").strip() for loc in locs if loc.get("fqdn")}
        if err:
            rows.append({"engine": "ransomware.live", "type": "crosscheck",
                         "name": "ransomlook", "url": "", "snippet": f"error: {err}"})
        else:
            other = set(rl or [])
            both = primary & other
            rows.append({"engine": "ransomware.live", "type": "crosscheck",
                         "name": "ransomlook", "url": "https://www.ransomlook.io/",
                         "snippet": (f"agree={len(both)} | only ransomware.live={len(primary - other)}"
                                     f" | only ransomlook={len(other - primary)}")})
            for extra in sorted(other - primary)[:2]:
                rows.append({"engine": "ransomware.live", "type": "crosscheck-only",
                             "name": extra, "url": f"http://{extra}",
                             "snippet": "listed by ransomlook only"})
    if not include_victims:
        return [{"engine": "ransomware.live", "status": "ok", "results": rows}]
    victims, verr = _rl_victims(g.get("name", name))
    if verr:
        rows.append({"engine": "ransomware.live", "type": "note", "name": "victims skipped",
                     "url": "", "snippet": verr})
    for v in victims[:limit]:
        rows.append({
            "engine": "ransomware.live", "type": "victim",
            "name": (v.get("victim") or "")[:80], "url": "",
            "snippet": f"{v.get('country') or '?'} | {v.get('activity') or '?'} | "
                       f"{str(v.get('attackdate') or '')[:10]}",
        })
    return [{"engine": "ransomware.live", "status": "ok", "total": len(victims), "results": rows}]


# ── two-phase recon: clearnet first, then Tor ───────────────────────────────

def _repo_root() -> Path:
    # .../threat-intel/.opencode/skills/osint-search/scripts/osintsearch.py
    return Path(__file__).resolve().parents[4]


def phase_tor(query: str, *, mode: str = "threat_intel", limit: int = 10,
              timeout: int = 300) -> dict:
    """Phase 2 — dark web via the vendored OpenTor skill (Tor SOCKS)."""
    script = _repo_root() / ".opencode/skills/open-tor/scripts/opentor.py"
    if not script.exists():
        return {"engine": "tor", "status": "open-tor not installed", "results": []}
    cmd = [sys.executable, str(script), "search", query,
           "--mode", mode, "--max", str(limit), "--json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"engine": "tor", "status": f"timeout after {timeout}s", "results": []}
    if proc.returncode != 0:
        return {"engine": "tor", "status": f"error rc={proc.returncode}", "results": []}
    # opentor prints a progress line ("Searching 12 dark web engines ...") before the JSON,
    # so parse from the first line beginning with '{'.
    raw = proc.stdout
    start = raw.find("\n{")
    if start != -1:
        raw = raw[start + 1:]
    try:
        d = json.loads(raw[raw.find("{"):])
    except Exception:  # noqa: BLE001
        return {"engine": "tor", "status": "unparseable output", "results": []}
    res = [
        {
            "engine": "tor:" + (r.get("engine") or "?"),
            "type": "onion",
            "name": (r.get("title") or "").strip()[:160],
            "url": r.get("url", ""),
            "snippet": (r.get("snippet") or r.get("content") or "").strip()[:300],
            "date": "",
            "confidence": r.get("confidence"),
        }
        for r in d.get("results", [])
    ]
    used = d.get("engines_used") or []
    return {
        "engine": "tor",
        "status": f"ok ({d.get('search_time_s', '?')}s, {len(used)} engines)",
        "results": res,
    }


def recon(target: str, *, mode: str = "threat_intel", limit: int = 10,
          time_range: str | None = None, use_tor: bool = False,
          run_tor: bool = True, use_lyzem: bool = True,
          tor_timeout: int = 300, fetch_pages: int = 10,
          fetch_timeout: int = 15, dorks: list[str] | None = None) -> list[dict]:
    """Phase 1 clearnet (SearXNG web + X + Telegram, Lyzem, CTIWatch), then phase 2 Tor."""
    clearnet: list[dict] = []
    clearnet.append(searxng_dork(target, site=None, limit=limit,
                                 time_range=time_range, engine="web"))
    for d in resolve_dorks(dorks):
        site = d["dork"].removeprefix("site:").strip() or None
        clearnet.append(searxng_dork(target, site=site, limit=limit,
                                     time_range=time_range, engine=d["label"]))
    if use_lyzem:
        clearnet.append(lyzem(target, per_page=10, use_tor=use_tor))
    if " " not in target.strip():  # a handle, not a phrase
        clearnet.append(ctiwatch(target, use_tor=use_tor))
    for b in clearnet:
        b["results"] = dedupe(b.get("results", []))
    enrich(clearnet, count=fetch_pages, timeout=fetch_timeout, use_tor=use_tor)

    blocks = [{"phase": "1-clearnet", "blocks": clearnet}]
    if run_tor:
        blocks.append({"phase": "2-tor",
                       "blocks": [phase_tor(target, mode=mode, limit=limit,
                                            timeout=tor_timeout)]})
    return blocks


def emit_recon(phases: list[dict], *, as_json: bool, target: str) -> None:
    if as_json:
        print(json.dumps({"target": target, "phases": phases}, indent=2, ensure_ascii=False))
        return
    for ph in phases:
        print(f"\n{'=' * 62}\nPHASE {ph['phase']}\n{'=' * 62}")
        emit(ph["blocks"], as_json=False, title=target)


# ── safety filter ────────────────────────────────────────────────────────────
# Narrow, advertising-specific patterns. The dark-web search engines return CSAM
# ad listings among their floor-score noise; neither the search nor the fetch layer
# removes them, so they are dropped here and counted instead of printed.
CSAM_DENY = (
    "only kids", "babytube", "cp platform", "child porn", "childporn",
    "pedophil", "preteen", "lolicon",
)


def is_blocked(r: dict) -> bool:
    blob = f"{r.get('name', '')} {r.get('snippet', '')}".lower()
    return any(p in blob for p in CSAM_DENY)


# ── output ───────────────────────────────────────────────────────────────────

def dedupe(results: list[dict]) -> list[dict]:
    seen, out = set(), []
    for r in results:
        key = r.get("url", "")
        if key and key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def emit(blocks: list[dict], *, as_json: bool, title: str) -> None:
    for b in blocks:
        kept, dropped = [], 0
        for r in b.get("results", []):
            if is_blocked(r):
                dropped += 1
                continue
            kept.append(r)
        b["results"] = kept
        if dropped:
            b["status"] = f"{b['status']} (filtered {dropped} unsafe result(s))"

    if as_json:
        print(json.dumps({"query": title, "engines": blocks}, indent=2, ensure_ascii=False))
        return
    for b in blocks:
        n = len(b.get("results", []))
        print(f"\n[{b['engine']}] status={b['status']}"
              + (f" total={b['total']}" if b.get("total") is not None else "")
              + f" shown={n}")
        for r in b.get("results", []):
            extra = f" · {r['date']}" if r.get("date") else ""
            kind = f"({r['type']}) " if r.get("type") else ""
            tags = "".join(
                f" [{v}]" for k, v in (("severity", r.get("severity")),
                                       ("motivation", r.get("motivation"))) if v
            )
            print(f"  - {kind}{r['name'][:70]}{tags}{extra}")
            print(f"    {r['url']}")
            if r.get("snippet"):
                print(f"    {r['snippet'][:150]}")
            page = r.get("page")
            if page:
                if page.get("error") and not page.get("excerpt"):
                    print(f"    ↳ curl: {page['error']}")
                else:
                    kb = (page.get("size") or 0) / 1024
                    print(f"    ↳ curl {page['status']} {page.get('final_url', '')[:80]} ({kb:.0f} KB)")
                    if page.get("excerpt"):
                        print(f"      {page['excerpt'][:220]}")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Lean public-source OSINT (Telegram, X, CTIWatch actor profiles)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("search", help="search Telegram (lyzem/telegago) or X (x)")
    s.add_argument("query")
    s.add_argument("--engines", default="lyzem,telegago,x",
                   help="comma-separated: lyzem,telegago,x (all three by default)")
    s.add_argument("--pages", type=int, default=1)
    s.add_argument("--per-page", type=int, default=10)
    s.add_argument("--filter", default="all", help="lyzem filter: all|channels|groups|bots")
    s.add_argument("--limit", type=int, default=20)
    s.add_argument("--time-range", choices=["day", "week", "month", "year"],
                   help="date filter, applied to the searxng path (telegago/x)")
    s.add_argument("--dork", action="append", metavar="SITE",
                   help="extra site: dork or sources.json name (repeatable)")
    s.add_argument("--fetch", type=int, default=10, metavar="N",
                   help="curl-fetch up to N result pages for content (0 = off)")
    s.add_argument("--fetch-timeout", type=int, default=15)
    s.add_argument("--json", action="store_true")
    s.add_argument("--tor", action="store_true", help="route through TG_TOR_PROXY")

    a = sub.add_parser("actor", help="CTIWatch actor profile by handle")
    a.add_argument("handle")
    a.add_argument("--json", action="store_true")
    a.add_argument("--tor", action="store_true")

    m = sub.add_parser("monitor", help="read a public channel preview (t.me/s/...)")
    m.add_argument("channel")
    m.add_argument("--limit", type=int, default=20)
    m.add_argument("--json", action="store_true")
    m.add_argument("--tor", action="store_true")

    r = sub.add_parser("recon", help="two-phase workflow: clearnet (SearXNG) then Tor")
    r.add_argument("target", help="actor handle, domain, or phrase")
    r.add_argument("--mode", default="threat_intel",
                   choices=["threat_intel", "ransomware", "personal_identity", "corporate"])
    r.add_argument("--limit", type=int, default=10)
    r.add_argument("--time-range", choices=["day", "week", "month", "year"])
    r.add_argument("--no-tor", action="store_true", help="skip phase 2 (dark web)")
    r.add_argument("--no-lyzem", action="store_true", help="skip Lyzem in phase 1")
    r.add_argument("--tor-timeout", type=int, default=300)
    r.add_argument("--dork", action="append", metavar="SITE",
                   help="extra site: dork or sources.json name (repeatable)")
    r.add_argument("--fetch", type=int, default=10, metavar="N",
                   help="curl-fetch up to N phase-1 result pages (0 = off)")
    r.add_argument("--fetch-timeout", type=int, default=15)
    r.add_argument("--json", action="store_true")
    r.add_argument("--tor", action="store_true", help="route phase-1 direct fetches via Tor")

    b = sub.add_parser("breach", help="infostealer credential exposure for a domain (Hudson Rock)")
    b.add_argument("domain")
    b.add_argument("--json", action="store_true")

    en = sub.add_parser("enrich", help="indicator reputation: AbuseIPDB + VirusTotal + OTX (keys in .env)")
    en.add_argument("indicator", help="IP address, domain, URL, or md5/sha1/sha256 hash")
    en.add_argument("--providers", default="abuseipdb,virustotal,otx",
                    help="comma-separated subset of: abuseipdb,virustotal,otx")
    en.add_argument("--type", dest="ind_type",
                    choices=["ip", "ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"],
                    help="override indicator auto-detection")
    en.add_argument("--max-pulses", type=int, default=5, help="OTX pulses to list (default 5)")
    en.add_argument("--timeout", type=int, default=30)
    en.add_argument("--json", action="store_true")

    rn = sub.add_parser("ransom", help="leak-site profile + current DLS onions (ransomware.live)")
    rn.add_argument("name", help="group name, e.g. lockbit / qilin / krybit")
    rn.add_argument("--verify", action="store_true", help="fetch each .onion via Tor and report status/title")
    rn.add_argument("--limit", type=int, default=10, help="victims to list")
    rn.add_argument("--wait", action="store_true", help="wait 60s and retry if rate limited")
    rn.add_argument("--verify-max", type=int, default=3, help="max onions to verify (default 3)")
    rn.add_argument("--crosscheck", action="store_true",
                    help="compare DLS addresses with ransomlook.io")
    rn.add_argument("--victims", action="store_true",
                    help="also list recent victims (a second API call; 1 request/minute limit)")
    rn.add_argument("--json", action="store_true")

    df = sub.add_parser("darkfail", help="dark.fail directory: verified onion addresses by service")
    df.add_argument("service", nargs="?", help="service name, e.g. duckduckgo / propublica (omit to list all)")
    df.add_argument("--verify", action="store_true", help="fetch each address via Tor and report status/title")
    df.add_argument("--json", action="store_true")

    vf = sub.add_parser("verify", help="check that an .onion resolves and report its title")
    vf.add_argument("url")
    vf.add_argument("--json", action="store_true")

    sub.add_parser("sources", help="list configured search sources")
    sub.add_parser("engines", help="show backend status")

    a_args = ap.parse_args()

    if a_args.cmd == "engines":
        _load_dotenv()
        print(f"searxng    {SEARXNG_URL}  (telegago + x fallback)")
        print(f"lyzem      keyless, server-rendered  -> ok")
        print(f"x          via searxng site:x.com    -> ok (snippets only, bodies login-walled)")
        print(f"ctiwatch   exact /threats/<handle>   -> ok (keyword search not usable)")
        print(f"monitor    keyless public previews   -> ok")
        for label, names in (("abuseipdb", ("ABUSEIPDB_API_KEY",)),
                             ("virustotal", ("VIRUSTOTAL_API_KEY", "VT_API_KEY")),
                             ("otx", ("OTX_API_KEY", "ALIENVAULT_OTX_API_KEY"))):
            state = "key set" if _api_key(*names) else "no key (skipped)"
            print(f"{label:<10} enrich: {state}")
        print(f"tor        on for --tor")
        return 0

    if a_args.cmd == "enrich":
        kind, blocks = ti_lookup(a_args.indicator, providers=a_args.providers,
                                 ind_type=a_args.ind_type, timeout=a_args.timeout,
                                 max_pulses=a_args.max_pulses)
        if not a_args.json:
            print(f"indicator {a_args.indicator.strip()} ({kind})")
        emit(blocks, as_json=a_args.json, title=a_args.indicator)
        return 0

    if a_args.cmd == "breach":
        emit(breach(a_args.domain), as_json=a_args.json, title=a_args.domain)
        return 0

    if a_args.cmd == "ransom":
        emit(ransom(a_args.name, do_verify=a_args.verify, limit=a_args.limit,
                    wait=a_args.wait, include_victims=a_args.victims,
                    verify_max=a_args.verify_max, crosscheck=a_args.crosscheck),
             as_json=a_args.json, title=a_args.name)
        return 0

    if a_args.cmd == "darkfail":
        emit(darkfail(a_args.service, do_verify=a_args.verify),
             as_json=a_args.json, title=a_args.service or "dark.fail directory")
        return 0

    if a_args.cmd == "verify":
        v = verify_onion(a_args.url)
        block = {"engine": "verify", "status": "ok" if v.get("status") else "offline",
                 "results": [{"engine": "verify", "type": "onion", "name": a_args.url,
                              "url": a_args.url,
                              "snippet": (f"{v['status']} {v.get('title') or v.get('snippet') or ''}"
                                          if v.get("status") else (v.get("error") or "unreachable"))}]}
        emit([block], as_json=a_args.json, title=a_args.url)
        return 0

    if a_args.cmd == "sources":
        print("built-in direct adapters (custom parsers):")
        for n in ("lyzem", "ctiwatch"):
            print(f"  {n:<10} direct")
        print(f"\nsearxng dorks ({SOURCES_FILE.name}):")
        for d in load_dorks():
            state = "on " if d["enabled"] else "off"
            print(f"  {d['name']:<10} {state}  {d['dork']:<22} label={d['label']}")
        print("\nadd one without editing code:  --dork site:example.com")
        return 0

    if a_args.cmd == "recon":
        phases = recon(
            a_args.target, mode=a_args.mode, limit=a_args.limit,
            time_range=a_args.time_range, use_tor=a_args.tor,
            run_tor=not a_args.no_tor, use_lyzem=not a_args.no_lyzem,
            tor_timeout=a_args.tor_timeout, fetch_pages=a_args.fetch,
            fetch_timeout=a_args.fetch_timeout, dorks=a_args.dork,
        )
        emit_recon(phases, as_json=a_args.json, target=a_args.target)
        return 0

    if a_args.cmd == "actor":
        emit([ctiwatch(a_args.handle, use_tor=a_args.tor)],
             as_json=a_args.json, title=a_args.handle)
        return 0

    if a_args.cmd == "monitor":
        emit([monitor(a_args.channel, limit=a_args.limit, use_tor=a_args.tor)],
             as_json=a_args.json, title=f"@{a_args.channel}")
        return 0

    wanted = [e.strip() for e in a_args.engines.split(",") if e.strip()]
    unknown = [e for e in wanted if e not in ("lyzem", "telegago", "x")]
    if unknown:
        print(f"unknown engine(s) ignored: {', '.join(unknown)}", file=sys.stderr)
    blocks = []
    if "lyzem" in wanted:
        blocks.append(lyzem(a_args.query, pages=a_args.pages, per_page=a_args.per_page,
                            filt=a_args.filter, use_tor=a_args.tor))
    if "telegago" in wanted:
        blocks.append(searxng_dork(a_args.query, site="t.me",
                                   limit=a_args.limit, time_range=a_args.time_range))
    if "x" in wanted:
        blocks.append(searxng_dork(a_args.query, site="x.com",
                                   limit=a_args.limit, time_range=a_args.time_range))
    for d in extra_dorks(a_args.dork):
        site = d["dork"].removeprefix("site:").strip() or None
        blocks.append(searxng_dork(a_args.query, site=site, limit=a_args.limit,
                                   time_range=a_args.time_range, engine=d["label"]))

    for b in blocks:
        b["results"] = dedupe(b.get("results", []))
    enrich(blocks, count=a_args.fetch, timeout=a_args.fetch_timeout, use_tor=a_args.tor)
    emit(blocks, as_json=a_args.json, title=a_args.query)
    if "telegago" in wanted or "x" in wanted:
        print("\nnote: telegago/x results come from the SearXNG index, not the native search.",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
