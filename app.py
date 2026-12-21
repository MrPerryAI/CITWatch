import os
import re
import time
from datetime import datetime
from html import escape
from threading import Thread
from xml.etree import ElementTree as ET

from flask import Flask, Response, abort, jsonify, render_template, request
from waitress import serve

import board
import news

app = Flask(__name__)
TABS = {
    "today": "Today's CVE",
    "kev": "Recently exploited",
    "week": "New this week",
    "status": "Service status",
}


@app.after_request
def secure(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; "
        "img-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.path in ("/api/status", "/api/cves"):
        response.headers["Access-Control-Allow-Origin"] = "*"
    return response


@app.template_filter()
def local(ts):
    return datetime.fromtimestamp(ts, news.SCHOOL).strftime("%b %d, %I:%M %p %Z")


@app.get("/api/status")
def api_status():
    return jsonify(board.status(int(time.time())))


@app.get("/api/cves")
def api_cves():
    kind = request.args.get("view", "today")
    if kind not in ("today", "kev", "week"):
        abort(400)
    return jsonify(news.view(kind, time.time()))


@app.get("/")
def index():
    kind = request.args.get("view", "today")
    if kind not in TABS:
        abort(404)
    now = int(time.time())
    rows = board.status(now) if kind == "status" else news.view(kind, now)
    vendors = sorted({r["vendor"] for r in rows}) if kind == "kev" else []
    args = request.args
    if kind == "kev":
        rows = [
            r
            for r in rows
            if (not args.get("vendor") or args["vendor"] == r["vendor"])
            and (not args.get("ransomware") or args["ransomware"] == r["ransomware"])
        ]
    if kind == "week":
        q = args.get("q", "").strip().casefold()
        rows = [r for r in rows if q in (r["id"] + " " + r["description"]).casefold()]
        order = args.get("sort", "")
        if order.lstrip("-") in ("score", "epss"):
            key = order.lstrip("-")
            desc = order.startswith("-")
            rows.sort(
                key=lambda r: (r[key] is None, (-1 if desc else 1) * (r[key] or 0))
            )
    keys = ("HIGH", "CRITICAL") if kind == "week" else ("kev",)
    with board.db() as con:
        times = [
            con.execute("SELECT ts FROM cache WHERE key=?", (k,)).fetchone()
            for k in keys
        ]
    updated = min(t[0] for t in times) if all(times) else None
    return render_template(
        "index.html",
        kind=kind,
        tabs=TABS,
        rows=rows,
        vendors=vendors,
        args=args,
        updated=updated,
        now=now,
    )


@app.get("/feed/<kind>.xml")
def feed(kind):
    if kind not in ("kev", "today"):
        abort(404)
    root = ET.Element("rss", version="2.0")
    channel = ET.SubElement(root, "channel")
    ET.SubElement(channel, "title").text = "CIT Watch - " + TABS[kind]
    domain = os.getenv("BASE_DOMAIN")
    base = f"https://watch.{domain}" if domain else "http://localhost:8000"
    ET.SubElement(channel, "link").text = f"{base}/?view={kind}"
    ET.SubElement(
        channel, "description"
    ).text = "Known exploited vulnerabilities from CISA"
    now = time.time()
    for r in news.view(kind, now):
        item = ET.SubElement(channel, "item")
        ET.SubElement(item, "title").text = r["id"] + " - " + r["name"]
        ET.SubElement(item, "link").text = "https://nvd.nist.gov/vuln/detail/" + r["id"]
        day = (
            str(datetime.fromtimestamp(now, news.SCHOOL).date())
            if kind == "today"
            else r["added"]
        )
        ET.SubElement(item, "guid", isPermaLink="false").text = day + "/" + r["id"]
        # RSS readers may interpret description as HTML after XML decoding.
        ET.SubElement(item, "description").text = escape(
            r["description"] + " " + r["action"]
        )
    xml = re.sub(
        r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]",
        "",
        ET.tostring(root, encoding="unicode"),
    )
    return Response(xml, content_type="application/rss+xml; charset=utf-8")


if __name__ == "__main__":
    board.SERVICES = board.services()
    board.init()
    for job, interval in [(board.check_all, 60), (news.refresh, 3600)]:
        Thread(target=board.repeat, args=(job, interval), daemon=True).start()
    serve(app, host="0.0.0.0", port=8000)
