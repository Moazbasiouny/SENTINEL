# SENTINEL — Security Event Analysis & Threat Intelligence Platform

SENTINEL is a university project: a small Security Operations Centre (SOC) platform that ingests security
log files, detects suspicious activity with explainable rules, and lets an analyst investigate alerts,
manage incidents and produce reports. It runs locally on one machine and works only with **synthetic data**.

## Main features

| Area | What it does |
|---|---|
| **Data ingestion** | Upload a CSV of security events. Every row is validated; bad rows are rejected individually and listed with a reason. Importing the same file twice is refused (SHA-256). Each import is one database transaction. |
| **Events** | Browse, search and filter all events (outcome, log source, event type, import, date range, alert status, sort). Event detail page. **Export CSV** of everything matching the current filters. |
| **Detection engine** | Four rules turn events into alerts, each with a risk score and the list of factors behind it. Running detection again updates existing alerts instead of duplicating them. |
| **Alerts** | Alert queue with severity, risk score, evidence and a one-click "Create incident". |
| **Incidents** | Create an incident from an alert, assign it, add notes, link more alerts, move it through its status workflow (Open, In progress, Resolved) and record a resolution. |
| **Detection rules** | View every rule with its parameters and performance, and enable or disable a rule. |
| **Threat intelligence** | Manage a synthetic watchlist of IP addresses, domains and user agents. Active, unexpired indicators feed rule SNT-1004. |
| **Reports** | Six reports (Alert Summary, Incident Report, Detection Rule Performance, Threat Intelligence, Ingestion & Data Quality, Executive / Shift Summary) for a chosen UTC period, each printable (browser *Save as PDF*) and exportable as CSV. |
| **Overview** | Live KPIs, alert volume chart and queues computed from the database, with a "Last refreshed" time and the time range of the event data. |

## System architecture

```
Browser  ──HTTP──►  Flask routes (app/routes)      thin: parse request, call a service, render a template
                         │
                         ▼
                    Services (app/services)         all business logic and SQL (parameterised queries)
                         │
                         ▼
                    SQLite (instance/sentinel.sqlite)   schema in app/database/schema.sql
```

* Flask application factory (`create_app`) with one blueprint per area.
* Services receive a plain `sqlite3.Connection`; there is **no ORM**.
* Pages are server-rendered with Jinja2 (auto-escaped); JavaScript is small and only enhances the pages.
* The detection engine (`app/services/detection.py`) never reads the dataset's `ground_truth_label` column.

## Technologies

Python · Flask · SQLite (standard-library `sqlite3`) · Jinja2 · HTML / CSS / vanilla JavaScript · pytest.

## Project structure

```
SENTINEL/
├── app/
│   ├── __init__.py              application factory, blueprint registration, /health
│   ├── config.py                configuration (environment variables, limits)
│   ├── database/
│   │   ├── db.py                connection helper, init-db command, uninitialised-database guard
│   │   ├── schema.sql           tables, constraints, indexes, triggers
│   │   ├── seed.py              seed-db command: detection rules and synthetic indicators
│   │   └── sample_security_events.csv    10-row sample log file
│   ├── routes/                  main (overview, alerts, run detection), events, ingestion,
│   │                            incidents, rules, intel, reports
│   ├── services/                dashboard, detection, ingestion, uploads, events,
│   │                            incidents, rules, intel, reports
│   ├── templates/               Jinja2 pages
│   └── static/                  css/style.css, js/app.js
├── tests/                       pytest suite
├── run.py                       development entry point
├── requirements.txt             pinned dependencies
└── README.md
```

## Supported Python

* **Python 3.12** is the recommended version (the project is developed on 3.12).
* The full test suite also passes on Python 3.11 and 3.13.
* Other versions have not been tested.
* Dependency versions are pinned in `requirements.txt`.

## Windows installation

Open **PowerShell** in the project folder (the folder that contains `app`, `tests` and `requirements.txt`).

**1. Create the virtual environment**

```powershell
py -3.12 -m venv .venv
```

(If the `py` launcher is not available, use `python -m venv .venv`.)

**2. Activate it**

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell refuses to run the script, allow it for this window only and try again:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`.
In Command Prompt use `.venv\Scripts\activate.bat` instead.

**3. Install the dependencies**

```powershell
python -m pip install -r requirements.txt
```

**4. Create the database** (once)

```powershell
python -m flask --app app init-db
```

This creates `instance\sentinel.sqlite` with all tables. It is safe to run again: it never drops
or overwrites anything, and existing data is kept.

**5. Load the reference data** (optional but recommended)

```powershell
python -m flask --app app seed-db
```

This adds the four detection rules and two synthetic threat indicators. It does **not** add any events.
It can be repeated safely.

**6. Start the application**

```powershell
python -m flask --app app run
```

Open <http://127.0.0.1:5000>. Stop the server with `Ctrl+C`.

If you open the application before step 4, every page shows a *Database not initialized* message with
these commands. The application never creates, resets or fills a database by itself.

### Using a different database file or port

```powershell
$env:SENTINEL_DATABASE = "C:\path\to\my.sqlite"    # default: instance\sentinel.sqlite
python -m flask --app app run --port 5001
```

`python run.py` also starts the app, with **debug mode off** (right for demonstrations). For development, set
`$env:SENTINEL_DEBUG = "1"` first (auto-reload and debugger; only on your own machine), or use
`python -m flask --app app run --debug`. `SENTINEL_HOST` and `SENTINEL_PORT` change the address (default `127.0.0.1:5000`).
Errors are written to the console; set `SENTINEL_LOG_FILE` to also keep a log file, `SENTINEL_LOG_LEVEL` to change the level.

## Demonstration

A ready-made synthetic dataset, `app/database/demo_security_events.csv` (408 events over 24 hours), triggers all four
detection rules (11 alerts). The step-by-step 5–7 minute script, expected results and recovery steps are in
[`DEMO_GUIDE.md`](DEMO_GUIDE.md).

## Quick tour (about two minutes)

1. Run steps 4 to 6 above.
2. **Data ingestion** → choose `app/database/sample_security_events.csv` → upload. 10 events are imported.
3. **Overview** (or **Alerts**) → **Run detection analysis**. The sample produces 4 alerts.
4. **Alerts** → **Create incident** on an alert, then add a note and change its status.
5. **Reports** → open any report, try the From / To dates, **Download CSV** or **Print / Save as PDF**.

## Running the tests

With the virtual environment active, from the project folder:

```powershell
python -m pytest
```

`python -m pytest` and plain `pytest` both work from the project folder.
Every test builds its own temporary database; your real database is never touched.

## CSV import

Use **Data ingestion** in the sidebar (or `app/database/sample_security_events.csv` as a template).

* UTF-8 text file with a header row; the file name must end in `.csv`; the web upload limit is 10 MB.
* **Required columns:** `event_time`, `log_source`, `event_type`, `outcome`, `username`, `host`, `src_ip`, `dst_ip`.
* **Optional columns:** `src_port`, `dst_port`, `protocol`, `geo_country`, `domain`, `user_agent`,
  `bytes_out`, `bytes_in`, `ground_truth_label`. Any other column is kept as extra detail on the event.
* `event_time` is an ISO 8601 timestamp with a time zone, for example `2026-11-30T08:00:00Z`; it is stored in UTC.
* `outcome` is `failed`, `allowed`, `success` or `blocked` (any capitalisation).
* A row with a problem is rejected and listed with its line number and reason; the other rows are still imported.
* A file that was already imported is refused, so nothing is imported twice.
* `ground_truth_label` is stored as supplied but is never used for detection, shown in the pages or exported.

## CSV export

| Where | What you get |
|---|---|
| **Events → Export CSV** | Every event that matches the filters currently applied (all pages, not only the visible one), in the current sort order. File `sentinel-events.csv`. Limit 50,000 rows; above that you are asked to narrow the filters. |
| **Reports → Download CSV** | The detailed data behind a report for the chosen period, for example `sentinel-alert-summary-2026-11-30_to_2026-12-11.csv`. |

All exports are UTF-8 with a byte-order mark (they open correctly in Excel), use standard CSV quoting, and
neutralise values that begin with `=`, `+`, `-`, `@`, tab or line breaks so spreadsheets cannot run them as
formulas. The raw log line and the ground-truth label are never exported.

## Detection engine

`Run detection analysis` reads the stored events and the **enabled** rules, and writes alerts.
An alert's risk score is the rule's base score plus adjustments, limited to 0–100, and every contribution is
stored and shown as a "risk factor". Severity follows the score: 80+ critical, 60–79 high, 40–59 medium, below 40 low.

| Rule | Looks for | Default parameters | Score |
|---|---|---|---|
| **SNT-1001** Repeated Failed Logins | Failed logins for the same username | 5 failures within 10 minutes | base 65, +10 when the threshold is met |
| **SNT-1002** Suspicious Network Scanning | One source IP reaching many destination ports | 20 distinct ports within 5 minutes | base 45, +15 |
| **SNT-1003** Unusual Outbound Data Transfer | A single event with very large `bytes_out` | 1,000,000,000 bytes | base 80, +10 |
| **SNT-1004** Threat Intelligence Match | An event whose IP, domain or user agent equals an **active, unexpired** indicator | none | base 70, + 0 / 5 / 10 for low / medium / high confidence |

Each finding has a stable key, so running detection again updates the same alert instead of creating a copy.
Disabled rules are skipped. The sample file triggers SNT-1001, SNT-1003 and SNT-1004; SNT-1002 needs 20
distinct destination ports from one source and is not triggered by it.

## Current limitations

* **Synthetic data only.** Not intended for real security data or production use.
* **No login and no CSRF protection.** Anyone who can reach the server can use it; run it only on your own
  machine (`127.0.0.1`). Analyst names are typed in by hand and are not authenticated.
* **Single user, SQLite.** No concurrent multi-user use, no database migrations, no automatic backups.
* **Detection runs on demand** (button), not continuously; ingestion is by CSV upload only, with no live feed.
* **Alert statuses:** an alert becomes *triaged* when it is linked to an incident. There is no separate
  acknowledge, suppress or "false positive" action for alerts (that would need an audit trail in the database
  schema), so the Alerts page offers only the *New* and *Triaged* filters. False-positive figures in the reports
  come from incident resolutions.
* **Top search box:** on Overview and Alerts it filters the alerts already on the page; on Events, Incidents,
  Detection rules and Threat intel it searches that page's list (same as the page's own Search field); Data
  ingestion and Reports have no search box.
* The shipped detection rules can only produce *high* and *critical* alerts, so the Medium and Low counts are 0.
* The sample file is small (10 events). Rule parameters are stored in the database and shown on the rule page;
  they are not editable in the interface.
* Reports use UTC. Printing uses the browser's *Print / Save as PDF*; there is no server-side PDF.
* Tested on Python 3.11 to 3.13 only; the Windows steps above use PowerShell syntax.
