#!/usr/bin/env python3
"""tgsearch.py — lean public-Telegram search and channel monitoring.

Backends
  lyzem     server-rendered HTML, keyless, searches channels/groups/bots
  telegago  Google CSE is JS-only headless -> uses SearXNG `site:t.me` as the
            index-equivalent fallback (Brave/Google crawl of Telegram pages)
  monitor   t.me/s/<channel> public preview -> posts, timestamps, permalinks

Stdlib only. No API keys required for lyzem / telegago-fallback / monitor.

Usage
  python3 tgsearch.py search "shinyhunters"
  python3 tgsearch.py search "krybit" --engines lyzem,telegago --pages 2 --json
  python3 tgsearch.py monitor redpacketsecurity --limit 20
  python3 tgsearch.py engines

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
import urllib.error
import urllib.parse
import urllib.request

SEARXNG_URL = os.getenv("SEARXNG_URL", "http://127.0.0.1:8888").rstrip("/")
TOR_PROXY = os.getenv("TG_TOR_PROXY", "socks5h://127.0.0.1:9050")
UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

TELEGAGO_NOTE = (
    "Telegago is a Google CSE that only renders client-side; queried through the "
    "SearXNG index instead (site:t.me). Results are post/channel URLs, same crawl family."
)


# ── transport ────────────────────────────────────────────────────────────────

from contextlib import contextmanager
import socket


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


def clean(s: str) -> str:
    s = re.sub(r"<br\s*/?>", " ", s)
    s = re.sub(r"<[^>]+>", " ", s)
    return " ".join(html.unescape(s).split())


# ── lyzem (keyless, server-rendered) ─────────────────────────────────────────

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
            url, name = title.group(1), clean(title.group(2))
            out.append(
                {
                    "engine": "lyzem",
                    "type": (kind.group(1).strip() if kind else ""),
                    "name": name,
                    "url": url,
                    "snippet": clean(descr.group(1))[:300] if descr else "",
                }
            )
        time.sleep(1.0 if page < pages else 0)
    return {"engine": "lyzem", "status": "ok", "total": total, "results": out}


# ── searxng dork (telegago-equivalent fallback) ──────────────────────────────

def searxng_dork(query: str, *, site: str = "t.me", limit: int = 20,
                 time_range: str | None = None) -> dict:
    q = f"site:{site} {query}"
    url = f"{SEARXNG_URL}/search?format=json&q={urllib.parse.quote(q)}"
    if time_range:
        url += f"&time_range={time_range}"
    try:
        d = json.loads(fetch(url, accept="application/json", timeout=90))
    except Exception as e:  # noqa: BLE001
        return {"engine": "telegago", "status": f"unavailable ({e})", "results": []}
    res = []
    for r in d.get("results", [])[:limit]:
        res.append(
            {
                "engine": "telegago",
                "type": "post/channel",
                "name": (r.get("title") or "").strip()[:160],
                "url": r.get("url", ""),
                "snippet": (r.get("content") or "").strip()[:300],
                "date": (r.get("publishedDate") or r.get("pubdate") or ""),
                "via": r.get("engine", ""),
            }
        )
    return {"engine": "telegago", "status": "ok (via searxng)", "results": res}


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
    posts = posts[-limit:]
    return {"engine": "monitor", "status": "ok", "results": posts}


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
            print(f"  - {kind}{r['name'][:70]}{extra}")
            print(f"    {r['url']}")
            if r.get("snippet"):
                print(f"    {r['snippet'][:150]}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Lean public-Telegram search (Lyzem / Telegago fallback / channel monitor)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("search", help="search channels/groups/posts")
    s.add_argument("query")
    s.add_argument("--engines", default="lyzem,telegago",
                   help="comma-separated backend list")
    s.add_argument("--pages", type=int, default=1)
    s.add_argument("--per-page", type=int, default=10)
    s.add_argument("--filter", default="all", help="lyzem filter: all|channels|bots|...")
    s.add_argument("--limit", type=int, default=20)
    s.add_argument("--time-range", choices=["day", "week", "month", "year"],
                   help="date filter, applied to the telegago/searxng path")
    s.add_argument("--json", action="store_true")
    s.add_argument("--tor", action="store_true", help="route through TG_TOR_PROXY")

    m = sub.add_parser("monitor", help="read a public channel preview (t.me/s/...)")
    m.add_argument("channel")
    m.add_argument("--limit", type=int, default=20)
    m.add_argument("--json", action="store_true")
    m.add_argument("--tor", action="store_true")

    sub.add_parser("engines", help="show backend status")

    a = ap.parse_args()

    if a.cmd == "engines":
        print(f"searxng    {SEARXNG_URL}  (telegago fallback)")
        print(f"lyzem      keyless, server-rendered  -> ok")
        print(f"monitor    keyless public previews  -> ok")
        print(f"tor        {'on for --tor' if TOR_PROXY else 'unset'}")
        return 0

    if a.cmd == "monitor":
        emit([monitor(a.channel, limit=a.limit, use_tor=a.tor)],
             as_json=a.json, title=f"@{a.channel}")
        return 0

    wanted = [e.strip() for e in a.engines.split(",") if e.strip()]
    unknown = [e for e in wanted if e not in ("lyzem", "telegago")]
    if unknown:
        print(f"unknown engine(s) ignored: {', '.join(unknown)}", file=sys.stderr)
    blocks = []
    if "lyzem" in wanted:
        blocks.append(lyzem(a.query, pages=a.pages, per_page=a.per_page,
                            filt=a.filter, use_tor=a.tor))
    if "telegago" in wanted:
        blocks.append(searxng_dork(a.query, limit=a.limit, time_range=a.time_range))

    for b in blocks:
        b["results"] = dedupe(b.get("results", []))
    emit(blocks, as_json=a.json, title=a.query)
    print(f"\n{TELEGAGO_NOTE}", file=sys.stderr) if "telegago" in wanted else None
    return 0


if __name__ == "__main__":
    sys.exit(main())
