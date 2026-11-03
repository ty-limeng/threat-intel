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

Stdlib only. No API keys.

Usage
  python3 osintsearch.py recon "DaOnlySpark"          # clearnet -> then Tor
  python3 osintsearch.py recon "cadt.edu.kh" --no-tor
  python3 osintsearch.py search "CADT" --engines lyzem,telegago,x
  python3 osintsearch.py search "CADT breach" --engines x --time-range month
  python3 osintsearch.py actor DaOnlySpark
  python3 osintsearch.py monitor cadt_official --limit 20
  python3 osintsearch.py engines

Environment
  SEARXNG_URL     default http://127.0.0.1:8888
  TG_TOR_PROXY    default socks5h://127.0.0.1:9050 (used only with --tor)
"""

from __future__ import annotations

import argparse
import html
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
            name = clean(title.group(2))
            snippet = clean(descr.group(1))[:300] if descr else ""
            if not name and snippet:  # message results carry the text in the description
                name = snippet[:90]
            out.append(
                {
                    "engine": "lyzem",
                    "type": (kind.group(1).strip() if kind else ""),
                    "name": name,
                    "url": title.group(1),
                    "snippet": snippet,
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


# ── breach exposure (defensive: counts and categories only, never PII) ──────

SKILL_ENV = Path(__file__).resolve().parents[1] / ".env"


def load_skill_env() -> None:
    """Keys from .opencode/skills/osint-search/.env (gitignored), env vars win."""
    try:
        lines = SKILL_ENV.read_text().splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _get_json(url: str, *, headers: dict | None = None, timeout: int = 40):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="ignore"))


def breach_hudsonrock(domain: str) -> dict:
    """Infostealer-log exposure: counts + captured endpoints. Free, no key."""
    try:
        d = _get_json("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
                      f"search-by-domain?domain={urllib.parse.quote(domain)}")
    except Exception as e:  # noqa: BLE001
        return {"engine": "hudsonrock", "status": f"error ({e})", "results": []}
    rows = []
    total = d.get("total") or 0
    rows.append({
        "engine": "hudsonrock", "type": "summary", "name": f"{total} credentials in stealer logs",
        "url": "", "snippet": (f"employees={d.get('employees', 0)}, users={d.get('users', 0)}, "
                               f"third_parties={d.get('third_parties', 0)}"),
    })
    buckets = d.get("data") or {}
    endpoints = []
    for key in ("employees_urls", "clients_urls", "all_urls"):
        endpoints.extend(buckets.get(key) or [])
    seen = set()
    for r in sorted(endpoints, key=lambda x: -(x.get("occurrence") or 0)):
        url = r.get("url") or ""
        if not url or url in seen:
            continue
        seen.add(url)
        rows.append({
            "engine": "hudsonrock", "type": "endpoint", "name": url,
            "url": url, "snippet": f"{r.get('occurrence', 0)} log occurrences",
        })
        if len(rows) >= 8:
            break
    return {"engine": "hudsonrock", "status": "ok", "total": total, "results": rows}


def breach_hibp(domain: str, key: str | None) -> dict:
    if not key:
        return {"engine": "hibp", "status": "skipped: HIBP_API_KEY not set", "results": []}
    try:
        d = _get_json(f"https://haveibeenpwned.com/api/v3/breacheddomain/{urllib.parse.quote(domain)}",
                      headers={"hibp-api-key": key})
    except Exception as e:  # noqa: BLE001
        return {"engine": "hibp", "status": f"error ({e})", "results": []}
    if not isinstance(d, dict):
        return {"engine": "hibp", "status": "no accounts found", "results": []}
    counts: dict[str, int] = {}
    for breaches in d.values():
        for b in breaches or []:
            counts[b] = counts.get(b, 0) + 1
    rows = [{"engine": "hibp", "type": "breach", "name": name, "url": "",
             "snippet": f"{n} accounts affected"} for name, n in
            sorted(counts.items(), key=lambda kv: -kv[1])[:20]]
    return {"engine": "hibp", "status": "ok", "total": len(d), "results": rows}


def breach_leakcheck(domain: str, key: str | None) -> dict:
    if not key:
        return {"engine": "leakcheck", "status": "skipped: LEAKCHECK_KEY not set", "results": []}
    try:
        d = _get_json("https://leakcheck.io/api/v2/query/"
                      f"{urllib.parse.quote(domain)}?key={urllib.parse.quote(key)}&type=domain")
    except Exception as e:  # noqa: BLE001
        return {"engine": "leakcheck", "status": f"error ({e})", "results": []}
    if not d.get("success"):
        return {"engine": "leakcheck", "status": f"api: {d.get('error', 'unknown')}", "results": []}
    fields: dict[str, int] = {}
    for rec in d.get("result") or []:
        for f in (rec.get("fields") or []):
            fields[f] = fields.get(f, 0) + 1
    rows = [{"engine": "leakcheck", "type": "field", "name": k, "url": "",
             "snippet": f"present in {v} records"} for k, v in
            sorted(fields.items(), key=lambda kv: -kv[1])[:15]]
    return {"engine": "leakcheck", "status": "ok", "total": d.get("found"), "results": rows}


def breach_intelx(domain: str, key: str | None) -> dict:
    if not key:
        return {"engine": "intelx", "status": "skipped: INTELX_KEY not set", "results": []}
    try:
        req = urllib.request.Request(
            "https://2.intelx.io/intelligent/search",
            data=json.dumps({"term": domain, "maxresults": 20, "media": 0,
                             "sort": 4, "terminate": []}).encode(),
            headers={"User-Agent": UA, "x-key": key, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=40) as r:
            d = json.loads(r.read().decode("utf-8", errors="ignore"))
    except Exception as e:  # noqa: BLE001
        return {"engine": "intelx", "status": f"error ({e})", "results": []}
    sid = d.get("id")
    if not sid:
        return {"engine": "intelx", "status": "no search id returned", "results": []}
    try:
        res = _get_json(f"https://2.intelx.io/intelligent/search/result?id={sid}&limit=20",
                        headers={"x-key": key})
    except Exception as e:  # noqa: BLE001
        return {"engine": "intelx", "status": f"error fetching results ({e})", "results": []}
    rows = []
    for r in (res.get("records") or [])[:20]:
        rows.append({"engine": "intelx", "type": r.get("bucket", "record"),
                     "name": (r.get("name") or "")[:100],
                     "url": "", "snippet": str(r.get("date", ""))[:10]})
    return {"engine": "intelx", "status": "ok", "total": res.get("totalhits"), "results": rows}


def breach(domain: str) -> list[dict]:
    load_skill_env()
    return [
        breach_hudsonrock(domain),
        breach_hibp(domain, os.getenv("HIBP_API_KEY")),
        breach_leakcheck(domain, os.getenv("LEAKCHECK_KEY")),
        breach_intelx(domain, os.getenv("INTELX_KEY")),
    ]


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

    b = sub.add_parser("breach", help="breach exposure for a domain (counts only, no PII)")
    b.add_argument("domain")
    b.add_argument("--json", action="store_true")

    sub.add_parser("sources", help="list configured search sources")
    sub.add_parser("engines", help="show backend status")

    a_args = ap.parse_args()

    if a_args.cmd == "engines":
        print(f"searxng    {SEARXNG_URL}  (telegago + x fallback)")
        print(f"lyzem      keyless, server-rendered  -> ok")
        print(f"x          via searxng site:x.com    -> ok (snippets only, bodies login-walled)")
        print(f"ctiwatch   exact /threats/<handle>   -> ok (keyword search not usable)")
        print(f"monitor    keyless public previews   -> ok")
        print(f"tor        on for --tor")
        return 0

    if a_args.cmd == "breach":
        emit(breach(a_args.domain), as_json=a_args.json, title=a_args.domain)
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
