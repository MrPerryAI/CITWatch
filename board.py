import json
import logging
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import requests

DAY = 86400


def db():
    con = sqlite3.connect(os.getenv("DATABASE", "watch.sqlite"), timeout=10)
    con.row_factory = sqlite3.Row
    return closing(con)


def init():
    with db() as con:
        con.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS checks(
          name TEXT, ts INTEGER, state TEXT, ms INTEGER, code INTEGER,
          changed INTEGER, PRIMARY KEY(name, ts));
        CREATE INDEX IF NOT EXISTS expiry ON checks(ts);
        CREATE TABLE IF NOT EXISTS cache(key TEXT PRIMARY KEY, ts INTEGER, body TEXT);
        """)


def services():
    rows = json.loads(Path(os.getenv("SERVICES_FILE", "services.json")).read_text())
    for row in rows:
        if "host" in row:
            row["host"] = row["host"].replace(
                "${BASE_DOMAIN}", os.getenv("BASE_DOMAIN") or "localhost"
            )
    if len({r["name"] for r in rows}) != len(rows):
        raise ValueError("Service names must be unique")
    return rows


def probe(service):
    headers = {"Host": service["host"]} if service.get("host") else {}
    start = time.monotonic()
    try:
        with requests.get(
            service["url"],
            headers=headers,
            stream=True,
            timeout=5,
            allow_redirects=False,
        ) as response:
            code = response.status_code
    except requests.RequestException:
        code = None
    elapsed = time.monotonic() - start
    ok = code == service.get("expected", 200) and elapsed <= 5
    state = ("Slow" if elapsed > 2 else "Up") if ok else "Down"
    return state, round(elapsed * 1000), code


def record(results, now):
    with db() as con, con:
        for name, (state, ms, code) in results.items():
            last = con.execute(
                "SELECT state,changed FROM checks WHERE name=? ORDER BY ts DESC LIMIT 1",
                (name,),
            ).fetchone()
            changed = last["changed"] if last and last["state"] == state else now
            con.execute(
                "INSERT OR REPLACE INTO checks VALUES(?,?,?,?,?,?)",
                (name, now, state, ms, code, changed),
            )
        con.execute("DELETE FROM checks WHERE ts<=?", (now - 7 * DAY,))


def check_all():
    with ThreadPoolExecutor(max_workers=32) as pool:
        record(
            dict(zip((s["name"] for s in SERVICES), pool.map(probe, SERVICES))),
            int(time.time()),
        )


def status(now):
    rows = []
    with db() as con:
        for service in SERVICES:
            name = service["name"]
            latest = con.execute(
                """SELECT ts,state,ms,code,changed FROM checks
                WHERE name=? AND ts>? ORDER BY ts DESC LIMIT 1""",
                (name, now - 7 * DAY),
            ).fetchone()
            stats = con.execute(
                """SELECT
                round(100*avg(CASE WHEN ts>? THEN state!='Down' END),2) uptime_24h,
                round(100*avg(state!='Down'),2) uptime_7d
                FROM checks WHERE name=? AND ts>?""",
                (now - DAY, name, now - 7 * DAY),
            ).fetchone()
            rows.append(
                dict(
                    name=name,
                    url=service["url"],
                    icon=service.get("icon", "network"),
                    **dict(latest or {"state": "Pending"}),
                    **dict(stats),
                )
            )
    return sorted(
        rows, key=lambda r: ["Down", "Slow", "Pending", "Up"].index(r["state"])
    )


def repeat(job, interval):
    while True:
        start = time.monotonic()
        try:
            job()
        except Exception:
            logging.getLogger(__name__).exception("Failed %s", job.__name__)
        time.sleep(max(0, interval - (time.monotonic() - start)))


SERVICES = []
