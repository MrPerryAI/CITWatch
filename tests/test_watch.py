import json
import os
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

import app
import board
import news


def fixture(name):
    return json.loads(
        (Path(__file__).parent / "fixtures" / (name + ".json")).read_text()
    )


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            time.sleep(2.05)
        self.send_response(204 if self.headers["Host"] == "cities.example.org" else 503)
        self.end_headers()

    def log_message(self, *args):
        pass


class Watch(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        env = patch.dict(
            os.environ, DATABASE=folder.name + "/test.sqlite", BASE_DOMAIN="example.org"
        )
        env.start()
        self.addCleanup(env.stop)
        board.init()
        config = Path(folder.name) / "services.json"
        config.write_text(
            json.dumps(
                [
                    {
                        "name": "Jukebox",
                        "url": "http://localhost/",
                        "host": "cities.${BASE_DOMAIN}",
                    }
                ]
            )
        )
        os.environ["SERVICES_FILE"] = str(config)
        board.SERVICES = board.services()
        self.client = app.app.test_client()
        self.kev = news.parse_kev(fixture("kev"))
        news.save("kev", self.kev)

    def test_local_defaults(self):
        del os.environ["BASE_DOMAIN"]
        del os.environ["SERVICES_FILE"]
        self.assertEqual(board.services()[0]["url"], "http://127.0.0.1:8000/api/status")
        feed = ET.fromstring(self.client.get("/feed/today.xml").data)
        self.assertEqual(
            feed.findtext("channel/link"), "http://localhost:8000/?view=today"
        )

    def test_service_example(self):
        rows = json.loads(Path("services.json").read_text())
        self.assertEqual(len(rows), 1)
        self.assertIn("services.local.json", rows[0]["_comment"])

    def test_status_privacy(self):
        row, = self.client.get("/api/status").get_json()
        self.assertEqual(row["name"], "Jukebox")
        self.assertEqual(row["state"], "Pending")
        self.assertNotIn("url", row)
        self.assertNotIn("host", row)

    def test_probe(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        service = dict(
            board.SERVICES[0],
            url=f"http://127.0.0.1:{server.server_port}/",
            expected=204,
        )
        self.assertEqual(board.probe(service)[0], "Up")
        self.assertEqual(board.probe(dict(service, host="other"))[0], "Down")
        self.assertEqual(
            board.probe(dict(service, url=service["url"] + "slow"))[0], "Slow"
        )

    def test_history(self):
        now = 10 * board.DAY
        for offset, state in [
            (8 * board.DAY, "Down"),
            (2 * board.DAY, "Up"),
            (200, "Slow"),
            (100, "Down"),
            (0, "Down"),
        ]:
            board.record({"Jukebox": (state, 99, 200)}, now - offset)
        row = board.status(now)[0]
        self.assertEqual((row["state"], row["changed"]), ("Down", now - 100))
        self.assertEqual((row["uptime_24h"], row["uptime_7d"]), (33.33, 50))
        with board.db() as con:
            self.assertEqual(
                con.execute("SELECT count(*) FROM checks").fetchone()[0], 4
            )
        board.record({"Jukebox": ("Up", 42, 200)}, now + 60)
        self.assertEqual(board.status(now + 60)[-1]["changed"], now + 60)

    def test_daily(self):
        rows = [dict(self.kev[0], id=f"CVE-2026-{1000 + i}") for i in range(30)]
        day = date(2026, 1, 12)
        self.assertEqual(news.pick(rows, day), news.pick(list(rows), day))
        now = datetime(2026, 1, 12, 23, 30, tzinfo=news.SCHOOL).timestamp()
        first = news.today(now)
        news.save("kev", rows)
        self.assertEqual(news.today(now + 600), first)
        self.assertNotEqual(news.today(now + 3600), first)

    def test_sources(self):
        nvd = news.parse_nvd(fixture("nvd"))[0]
        self.assertEqual(nvd["advisory"], "https://example.org/fix")
        self.assertEqual(nvd["score"], 9.8)
        self.assertEqual(self.kev[0]["reference"], "https://example.org/advisory")
        self.assertEqual(news.parse_epss(fixture("epss"))[nvd["id"]], 0.21)
        with (
            patch(
                "news.fetch",
                side_effect=[fixture(k) for k in ["kev", "nvd", "nvd", "nvd", "epss"]],
            ),
            patch("news.time.sleep"),
        ):
            news.refresh()
        self.assertEqual(news.view("today", time.time())[0]["score"], 9.8)
        with self.assertLogs(level="ERROR"):
            news.update("kev", lambda: 1 / 0)
        self.assertEqual(news.read("kev"), self.kev)

    def test_html_and_rss(self):
        for kind in ("today", "kev"):
            page = self.client.get("/?view=" + kind)
            self.assertIn(b"&lt;img src=x", page.data)
            self.assertNotIn(b"<script>", page.data)
            self.assertIn("default-src 'none'", page.headers["Content-Security-Policy"])
            feed = ET.fromstring(self.client.get("/feed/" + kind + ".xml").data)
            self.assertEqual(feed.tag, "rss")
            self.assertIn("CVE-2026-12345", feed.findtext("channel/item/title"))
            self.assertIn("&lt;img", feed.findtext("channel/item/description"))
        self.assertNotIn(
            b"CVE-2026-12345", self.client.get("/?view=kev&ransomware=Unknown").data
        )

    def test_cors(self):
        for path in (
            "/api/status",
            "/api/cves?view=kev",
            "/api/cves?view=today",
            "/api/cves?view=week",
        ):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["Access-Control-Allow-Origin"], "*")

    def test_week(self):
        row = news.parse_nvd(fixture("nvd"))[0]
        row["published"] = news.iso(time.time() - 60)
        news.save(
            "HIGH",
            [
                row,
                dict(row, id="CVE-2026-9999", score=7.5),
                dict(
                    row,
                    id="CVE-2026-0001",
                    published=news.iso(time.time() - 8 * board.DAY),
                ),
            ],
        )
        page = self.client.get("/?view=week&q=editor&sort=score").data
        self.assertLess(page.index(b"9999"), page.index(b"12345"))
        self.assertNotIn(b"0001", page)
