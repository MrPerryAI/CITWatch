// Run with node tests/footer.cjs and Playwright installed.
const { chromium } = require('playwright');
const { execFileSync } = require('node:child_process');
const assert = require('node:assert/strict');

const pages = JSON.parse(execFileSync('python3', ['-c', `
import json, os, tempfile
from unittest.mock import patch
import app, board, news

with tempfile.TemporaryDirectory() as folder:
    os.environ["DATABASE"] = folder + "/test.sqlite"
    board.init()
    for key in ("kev", "HIGH", "CRITICAL"):
        news.save(key, [])
    row = news.parse_kev(json.load(open("tests/fixtures/kev.json")))[0]
    row.update(description="Example description. " * 80, published="2026-01-12",
               epss=None, score=None)
    client = app.app.test_client()
    pages = {}
    for kind in ("today", "kev", "week"):
        with patch("news.view", return_value=[row] * (1 if kind == "today" else 5)):
            pages[kind] = client.get("/?view=" + kind).get_data(as_text=True)
    print(json.dumps(pages))
`]));

(async () => {
    const browser = await chromium.launch({ channel: 'chrome' });
    try {
        const page = await browser.newPage({ viewport: { width: 1366, height: 650 } });
        for (const [kind, html] of Object.entries(pages)) {
            await page.setContent(html);
            await page.addStyleTag({ path: 'static/watch.css' });
            assert.match(await page.locator("footer").innerText(), /Updated/);
            const footer = await page.locator('footer').boundingBox();
            assert.ok(footer.y + footer.height <= 650, kind);
            const last = page.locator('article').last();
            await last.evaluate(el => el.scrollIntoView({ block: 'end' }));
            const box = await last.boundingBox();
            assert.ok(box.y + box.height <= footer.y, kind);
        }
    } finally {
        await browser.close();
    }
})();
