import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import requests

from board import DAY, db

SCHOOL = ZoneInfo("America/New_York")
CISA = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FIRST = "https://api.first.org/data/v1/epss"


def read(key, default=None):
    with db() as con:
        row = con.execute("SELECT body FROM cache WHERE key=?", (key,)).fetchone()
    return json.loads(row[0]) if row else default


def save(key, data):
    with db() as con, con:
        con.execute(
            "INSERT OR REPLACE INTO cache VALUES(?,?,?)",
            (key, int(time.time()), json.dumps(data)),
        )


def valid(value):
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", value):
        raise ValueError("Invalid CVE ID")
    return value


def link(value):
    try:
        url = urlsplit(value)
        if (
            url.scheme in ("http", "https")
            and url.hostname
            and not url.username
            and "\\" not in value
        ):
            return value
    except ValueError:
        pass


def parse_kev(payload):
    rows = []
    for item in payload["vulnerabilities"]:
        urls = re.findall(r'https?://[^\s;<>"\']+', item.get("notes", ""))
        advisory = next(
            (
                link(u)
                for u in urls
                if link(u)
                and urlsplit(u).hostname
                not in ("nvd.nist.gov", "www.cve.org", "cve.org", "www.cisa.gov")
            ),
            None,
        )
        rows.append(
            {
                "id": valid(item["cveID"]),
                "vendor": item["vendorProject"],
                "product": item["product"],
                "name": item["vulnerabilityName"],
                "description": item["shortDescription"],
                "added": item["dateAdded"],
                "action": item["requiredAction"],
                "due": item["dueDate"],
                "ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
                "reference": advisory,
            }
        )
    return sorted(rows, key=lambda r: (r["added"], r["id"]), reverse=True)[:30]


def parse_nvd(payload):
    rows = []
    for entry in payload["vulnerabilities"]:
        c = entry["cve"]
        metrics = c.get("metrics", {})
        versions = [
            metrics.get(k, [])
            for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")
        ]
        candidates = next((v for v in versions if v), [])
        metric = next(
            (m for m in candidates if m.get("type") == "Primary"),
            candidates[0] if candidates else {},
        ).get("cvssData", {})
        advisory = next(
            (
                link(r["url"])
                for r in c.get("references", [])
                if "Vendor Advisory" in r.get("tags", []) and link(r["url"])
            ),
            None,
        )
        rows.append(
            {
                "id": valid(c["id"]),
                "published": c["published"],
                "description": next(
                    (
                        d["value"]
                        for d in c.get("descriptions", [])
                        if d["lang"] == "en"
                    ),
                    "",
                ),
                "score": metric.get("baseScore"),
                "vector": metric.get("vectorString"),
                "advisory": advisory,
            }
        )
    return rows


def parse_epss(payload):
    return {
        valid(r["cve"]): float(r["epss"])
        for r in payload["data"]
        if 0 <= float(r["epss"]) <= 1
    }


def fetch(url, **params):
    headers = {}
    if url == NVD:
        key = os.getenv("NVD_API_KEY")
        if key:
            headers["apiKey"] = key
        # Persist spacing across restarts as well as pages and severity filters.
        delay = read("last_request", 0) + (0.7 if key else 6.2) - time.time()
        if delay > 0:
            time.sleep(delay)
        save("last_request", time.time())
    response = requests.get(url, params=params, headers=headers, timeout=30)
    response.raise_for_status()
    return response.json()


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds")


def weekly(severity, now):
    rows = []
    while True:
        page = fetch(
            NVD,
            cvssV3Severity=severity,
            pubStartDate=iso(now - 7 * DAY),
            pubEndDate=iso(now),
            startIndex=len(rows),
        )
        batch = parse_nvd(page)
        rows.extend(batch)
        if len(rows) >= page["totalResults"]:
            return rows
        if not batch:
            raise ValueError("Incomplete NVD page")


def pick(rows, day):
    return rows[day.toordinal() % len(rows)]


def today(now):
    day = datetime.fromtimestamp(now, SCHOOL).date()
    rows = read("kev", [])
    if not rows:
        return []
    with db() as con, con:
        key = "day-" + day.isoformat()
        con.execute(
            "INSERT OR IGNORE INTO cache VALUES(?,?,?)",
            (key, int(now), json.dumps(pick(rows, day))),
        )
        chosen = json.loads(
            con.execute("SELECT body FROM cache WHERE key=?", (key,)).fetchone()[0]
        )
        con.execute(
            "DELETE FROM cache WHERE key LIKE 'day-%' AND ts<?", (now - 7 * DAY,)
        )
    return [chosen]


def week(now):
    rows = {
        r["id"]: r
        for level in ("HIGH", "CRITICAL")
        for r in read(level, [])
        if r["published"].rstrip("Z") >= iso(now - 7 * DAY)[:23]
    }
    return sorted(rows.values(), key=lambda r: r["published"], reverse=True)


def view(kind, now):
    rows = (
        week(now)
        if kind == "week"
        else today(now)
        if kind == "today"
        else read("kev", [])
    )
    details, scores = read("details", {}), read("epss", {})
    for r in rows:
        if kind != "week":
            d = details.get(r["id"], {})
            r.update(
                score=d.get("score"), vector=d.get("vector"), advisory=d.get("advisory")
            )
        r["epss"] = scores.get(r["id"])
    return rows


def update(key, loader):
    try:
        data = loader()
        if data or key in ("HIGH", "CRITICAL"):
            save(key, data)
    except Exception:
        logging.getLogger(__name__).exception("Could not refresh %s", key)


def refresh():
    now = time.time()
    update("kev", lambda: parse_kev(fetch(CISA)))
    ids = list(dict.fromkeys(r["id"] for r in today(now) + read("kev", [])))
    if ids:

        def details():
            rows = parse_nvd(fetch(NVD, cveIds=",".join(ids)))
            result = {k: v for k, v in read("details", {}).items() if k in ids}
            result.update({r["id"]: r for r in rows})
            return result

        update("details", details)
    for level in ("CRITICAL", "HIGH"):
        update(level, lambda level=level: weekly(level, now))
    ids = list(dict.fromkeys(ids + [r["id"] for r in week(now)]))
    scores = {k: v for k, v in read("epss", {}).items() if k in ids}
    for i in range(0, len(ids), 50):
        try:
            scores.update(
                parse_epss(fetch(FIRST, cve=",".join(ids[i : i + 50]), limit=50))
            )
            save("epss", scores)
        except Exception:
            logging.getLogger(__name__).exception("Could not refresh EPSS batch")
        time.sleep(1.1)
