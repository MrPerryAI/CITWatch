# CIT Watch

CIT Watch is a classroom status board and a daily cybersecurity exercise for high school computer and information technology classes. Teachers can project the same vulnerability record for everyone. IT staff can check which classroom web services are responding.

## What is in it

| View | What it shows |
|---|---|
| Today's CVE | One entry from CISA's Known Exploited Vulnerabilities (KEV) catalog, four discussion questions and a guide to reading scores and vectors. The first selection stays fixed until midnight in New York. |
| Recently exploited | The 30 newest KEV additions, with filters for vendor and known ransomware use. |
| New this week | High and critical vulnerabilities published in the last seven days from the National Vulnerability Database (NVD). Search by ID or description and sort by CVSS severity or FIRST's EPSS exploitation probability. |
| Service status | Response time, last state change and uptime over 24 hours and seven days. Down services appear first. |

News updates hourly. The first update can take a minute. If a source is unavailable, the last successful results remain available. The weekly list still excludes entries older than seven days.

## Quick start

Use Python 3.12 on a computer with time zone data and internet access. From the project directory on macOS or Linux, run

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open [localhost:8000](http://localhost:8000). The sample service checks CIT Watch itself. The server listens on all network interfaces.

## Configuration

Docker Compose reads `.env` beside `compose.yaml`. Copy `.env.example` to `.env` to change the defaults. For a direct Python run, export the variables in your shell before starting the app.

| Variable | Default | Use |
|---|---|---|
| `BASE_DOMAIN` | Blank | Set to `example.org` for RSS links to `https://watch.example.org` and for substitution in service Host headers. When blank, links use `http://localhost:8000` and the host substitution uses `localhost`. |
| `SERVICES_FILE` | `./services.json` | Path to the service list. Compose mounts this file read-only inside the container. |
| `NVD_API_KEY` | Blank | Optional NVD key for shorter waits between requests. |
| `DATABASE` | `watch.sqlite` | SQLite path for direct Python runs. Docker uses `/data/watch.sqlite` in the named volume. |

### Monitor classroom services

Copy `services.json` to `services.local.json` and set `SERVICES_FILE=./services.local.json`. Replace the sample with a list of services reachable from the server or container.

```json
[
  {"name": "Library", "url": "http://192.0.2.10/"},
  {"name": "Lab", "url": "http://192.0.2.10:8080/", "host": "lab.${BASE_DOMAIN}", "expected": 302}
]
```

Each service needs a unique name and a URL. Keep names stable to preserve uptime history. Use `host` for a virtual host and `expected` for a response other than 200. Restart Python or run `docker compose up -d --force-recreate watch` after edits.

Checks run every minute using HTTP GET and stop at the first response. A matching response over two seconds is Slow. A connection failure, unexpected code or response taking over five seconds is Down. Uptime counts Up and Slow checks divided by all recorded checks. Missing checks do not count.

## Running with Docker

Compose uses an external network named `cit`. If it does not exist, run `docker network create cit` once. For local testing, uncomment the `ports` line in `compose.yaml` before starting.

```sh
docker compose up -d --build
docker compose logs -f watch
```

For classroom use, leave the port unpublished. Attach your HTTPS reverse proxy to the same network and forward `watch.example.org` to `http://cit-watch:8000`. Set `BASE_DOMAIN=example.org` using your own domain. If a home page uses `/watch/api/*`, strip `/watch` before forwarding.

## Data and backups

SQLite stores seven days of service checks, cached news and daily selections. Compose keeps the database in the `watch-data` volume. Rebuilding preserves it. Running `docker compose down -v` deletes it.

To back up a running container, use SQLite's backup operation and save the copy outside the project.

```sh
docker compose exec -T watch python -c 'import sqlite3 as s; s.connect("/data/watch.sqlite").backup(s.connect("/tmp/watch-backup.sqlite"))'
docker compose cp watch:/tmp/watch-backup.sqlite ../watch-backup.sqlite
```

For a direct run, use `sqlite3 watch.sqlite ".backup ../watch-backup.sqlite"`. Keep a separate private copy of the service list and configuration. To restore, stop the app, move the old database and any matching `-wal` and `-shm` files aside together, then put the backup at the database path. Ensure the app can write to it (UID 10001 in Docker) before restarting.

## Feeds and JSON

- Subscribe to `/feed/today.xml` or `/feed/kev.xml` in an RSS reader.
- `/api/status` returns service names, URLs, states, HTTP codes, response times in milliseconds, Unix timestamps and uptime percentages.
- `/api/cves?view=today`, `?view=kev` and `?view=week` return arrays of CVE records. EPSS is a probability from 0 to 1 or null if unavailable.

## Security notes

There is no sign-in. Both JSON endpoints allow cross-origin reads from any origin. Anyone who can reach the status API can read internal service URLs. Restrict access at the firewall or reverse proxy and keep credentials out of URLs. Only trusted staff should edit the service list.

Keep `.env`, `services.local.json` and backups private. Allow outbound HTTPS to `www.cisa.gov`, `services.nvd.nist.gov` and `api.first.org` for news updates.

## Tests

Run `python -m unittest discover -s tests -v` in the activated environment. Tests use saved feed examples, a temporary database and a local HTTP server.

## License

[MIT](LICENSE)
