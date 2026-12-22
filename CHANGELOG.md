# Changelog

## Unreleased

- Keep probe URLs out of the status API.
- Keep the CVE footer visible at 1366×650 by scrolling long entries and lists.
- Explain how to add a service in `services.json`.

## 1.0.0

First public release of CIT Watch.

- Check classroom web services every minute and show response times, state changes and uptime over 24 hours and seven days.
- Choose one known exploited vulnerability each day for class discussion, with a guide to CVE records and scores.
- Filter recent CISA entries and search the past week’s high and critical NVD entries. Sort by CVSS severity or EPSS probability.
- Cache feed data in SQLite and share results through RSS and read-only JSON endpoints.
