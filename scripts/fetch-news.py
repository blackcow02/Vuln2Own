#!/usr/bin/env python3
"""Fetch vulnerability news feeds into data/feeds/news/ for the Watch page.

Sources (all public, no auth required):
  - NVD CVE JSON 2.0: recent CVEs per technology keyword
  - OSV.dev: package advisories per ecosystem
  - CISA alerts RSS and MSRC Update Guide RSS

The app reads the bundled JSON files at startup (NEWS_DIR, default
data/feeds/news), so the demo never depends on network access or rate limits.
CISA KEV itself comes from data/feeds/kev.json (enrich.Feeds), not this script.

Usage:
  python3 scripts/fetch-news.py [--out data/feeds/news] [--days 30]
                                [--keywords php,mysql,postgres,iis,.net,openssl]
"""

import argparse
import datetime as dt
import email.utils
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

UA = "vuln2own-news-fetch/0.1 (+https://github.com/blackcow02/vuln2own)"

# Keyword -> technology tag used by the app's tag cloud (core.TagFor).
TAG_RULES = [
    ("windows", ["windows", "microsoft", "win32", "win64"]),
    ("iis", ["internet information services", "iis", "exchange"]),
    (".net", [".net", "dotnet", "asp.net"]),
    ("php", ["php"]),
    ("mysql", ["mysql", "mariadb"]),
    ("postgres", ["postgres"]),
    ("openssl", ["openssl", "libssl"]),
    ("linux", ["linux", "kernel", "ubuntu", "debian", "alpine"]),
    ("curl", ["curl"]),
    ("nginx", ["nginx"]),
    ("apache", ["apache", "httpd"]),
    ("java", ["java", "jdk", "jre", "openjdk"]),
    ("python", ["python"]),
    ("node", ["node.js", "nodejs"]),
    ("chrome", ["chrome", "chromium"]),
    ("zlib", ["zlib"]),
]


def tags_for(*texts):
    text = " ".join(t for t in texts if t).lower()
    tags = []
    for tag, words in TAG_RULES:
        if any(w in text for w in words) and tag not in tags:
            tags.append(tag)
    return tags


def fetch(url, data=None, headers=None, timeout=25):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


MAX_ITEMS = 80


def write_source(out_dir, name, label, items):
    items.sort(key=lambda i: i.get("date", ""), reverse=True)
    items = items[:MAX_ITEMS]
    payload = {
        "source": name,
        "label": label,
        "updated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "items": items,
    }
    path = os.path.join(out_dir, name + ".json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)
    print(f"{name}: {len(items)} item(s) -> {path}")


def fetch_nvd(keywords, days, api_key=None):
    end = dt.datetime.now(dt.timezone.utc)
    start = end - dt.timedelta(days=days)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    headers = {"apiKey": api_key} if api_key else {}
    delay = 0.7 if api_key else 6.5  # NVD: 50 req/30s with key, 5 req/30s without
    items, seen = [], set()
    for i, kw in enumerate(keywords):
        if i:
            time.sleep(delay)
        q = urllib.parse.urlencode({
            "keywordSearch": kw,
            "pubStartDate": fmt(start),
            "pubEndDate": fmt(end),
            "resultsPerPage": "40",
        })
        try:
            data = json.loads(fetch("https://services.nvd.nist.gov/rest/json/cves/2.0?" + q, headers=headers))
        except Exception as e:  # noqa: BLE001
            print(f"nvd: keyword {kw!r} failed: {e}", file=sys.stderr)
            continue
        for v in data.get("vulnerabilities", []):
            cve = v.get("cve", {})
            cid = cve.get("id", "")
            if not cid or cid in seen:
                continue
            seen.add(cid)
            descs = [d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"]
            metrics = cve.get("metrics", {})
            score, sev = "", ""
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    m = metrics[key][0]
                    score = str(m.get("cvssData", {}).get("baseScore", ""))
                    sev = (m.get("cvssData", {}).get("baseSeverity") or m.get("baseSeverity") or "").lower()
                    break
            summary = descs[0] if descs else ""
            items.append({
                "id": cid,
                "cve": cid,
                "title": summary[:160] if summary else cid,
                "summary": summary,
                "date": (cve.get("published") or "")[:10],
                "severity": sev,
                "cvss": score,
                "tags": tags_for(summary, kw),
                "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            })
    return items


def fetch_osv(packages, ecosystems, days):
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    items, seen = [], set()
    for eco in ecosystems:
        for pkg in packages:
            body = json.dumps({"package": {"name": pkg, "ecosystem": eco}}).encode()
            try:
                data = json.loads(fetch("https://api.osv.dev/v1/query", data=body,
                                        headers={"Content-Type": "application/json"}))
            except Exception as e:  # noqa: BLE001
                print(f"osv: {eco}/{pkg} failed: {e}", file=sys.stderr)
                continue
            for v in data.get("vulns", [])[:10]:
                vid = v.get("id", "")
                if not vid or vid in seen:
                    continue
                seen.add(vid)
                aliases = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
                cve = aliases[0] if aliases else ""
                summary = v.get("summary") or v.get("details", "")[:200]
                published = (v.get("published") or "")[:10]
                modified = (v.get("modified") or "")[:10]
                recent = published if published >= cutoff else (modified if modified >= cutoff else "")
                if not recent:
                    continue
                items.append({
                    "id": vid,
                    "cve": cve,
                    "title": f"{pkg}: {summary}" if summary else f"{pkg} advisory",
                    "summary": summary,
                    "date": recent,
                    "severity": "",
                    "cvss": "",
                    "tags": tags_for(pkg, summary),
                    "url": f"https://osv.dev/vulnerability/{vid}",
                })
    return items


def parse_rss(data):
    root = ET.fromstring(data)
    out = []
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        desc = (item.findtext("description") or "").strip()
        pub = (item.findtext("pubDate") or "").strip()
        date = ""
        if pub:
            try:
                date = email.utils.parsedate_to_datetime(pub).strftime("%Y-%m-%d")
            except (TypeError, ValueError):
                date = ""
        if not date:
            m = re.search(r"(\d{1,2} \w+ \d{4}|\d{4}-\d{2}-\d{2})", pub)
            if m:
                for fmt in ("%d %B %Y", "%Y-%m-%d"):
                    try:
                        date = dt.datetime.strptime(m.group(1), fmt).strftime("%Y-%m-%d")
                        break
                    except ValueError:
                        continue
        out.append({"title": title, "url": link, "summary": desc, "date": date})
    return out


def strip_html(s, limit=260):
    s = re.sub(r"<[^>]+>", " ", s or "")
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit]


def fetch_cisa_alerts(days):
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    urls = [
        "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml",
        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    ]
    raw = None
    for u in urls:
        try:
            raw = fetch(u)
            break
        except Exception as e:  # noqa: BLE001
            print(f"cisa: {u} failed: {e}", file=sys.stderr)
    if raw is None:
        return []
    items = []
    for r in parse_rss(raw):
        if not r["date"] or r["date"] < cutoff:
            continue
        summary = strip_html(r["summary"])
        items.append({
            "id": r["title"][:80],
            "title": r["title"],
            "summary": summary,
            "date": r["date"],
            "tags": tags_for(r["title"], summary),
            "url": r["url"],
        })
    return items


def fetch_msrc(days):
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    try:
        raw = fetch("https://api.msrc.microsoft.com/update-guide/rss")
    except Exception as e:  # noqa: BLE001
        print(f"msrc: failed: {e}", file=sys.stderr)
        return []
    items = []
    for r in parse_rss(raw):
        if not r["date"] or r["date"] < cutoff:
            continue
        summary = strip_html(r["summary"])
        items.append({
            "id": r["title"][:80],
            "title": r["title"],
            "summary": summary,
            "date": r["date"],
            "tags": tags_for(r["title"], summary),
            "url": r["url"],
        })
    return items


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data/feeds/news")
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--keywords", default="php,mysql,postgres,iis,.net,openssl,apache,nginx,curl")
    ap.add_argument("--osv-packages", default="openssl,curl,busybox,zlib,php,nginx,mysql")
    ap.add_argument("--osv-ecosystems", default="Alpine:v3.22,Debian:13")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()]
    api_key = os.environ.get("NVD_API_KEY")

    write_source(args.out, "nvd", "NVD", fetch_nvd(keywords, args.days, api_key))
    write_source(args.out, "osv", "OSV", fetch_osv(
        [p.strip() for p in args.osv_packages.split(",") if p.strip()],
        [e.strip() for e in args.osv_ecosystems.split(",") if e.strip()],
        args.days,
    ))
    write_source(args.out, "cisa-alerts", "CISA alerts", fetch_cisa_alerts(args.days))
    write_source(args.out, "msrc", "MSRC", fetch_msrc(args.days))


if __name__ == "__main__":
    main()
