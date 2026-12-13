# SENTINEL — Demonstration Guide

A 5–7 minute walkthrough of the whole platform: **import → detect → triage → investigate → enrich → report**,
using a ready-made synthetic dataset. Every number below was produced by running these exact steps on a fresh
database.

> All data is synthetic (documentation IP ranges only). SENTINEL has no login; run it only on your own machine.

## 1. Prepare (do this before the audience arrives)

Open **PowerShell** in the project folder, with the virtual environment active (see `README.md`).
Using a **separate demo database** keeps your normal one untouched:

```powershell
$env:SENTINEL_DATABASE = "$PWD\instance\demo.sqlite"
python -m flask --app app init-db
python -m flask --app app seed-db
python run.py
```

* `run.py` starts the app **without debug mode** at <http://127.0.0.1:5000>. Stop it with `Ctrl+C`.
* Keep this window open: it is the server log (errors are written here, never shown on the pages).
* For development only: `$env:SENTINEL_DEBUG = "1"` before `python run.py` turns on auto-reload and the debugger.
* Command Prompt instead of PowerShell: `set SENTINEL_DATABASE=%CD%\instance\demo.sqlite`.

The file to import is **`app/database/demo_security_events.csv`** (408 events, 10 Dec 2026 08:00 → 11 Dec 2026 07:58 UTC,
17 hosts, 11 users, 73 source IPs). Check before you start: **Overview** shows no alerts and no data window yet.

## 2. The 6-minute scenario

| # | Time | Page | What you do | What you should see |
|---|------|------|-------------|---------------------|
| 1 | 0:00 | **Data ingestion** | Choose `demo_security_events.csv` → **Upload and import** | **408 accepted, 0 rejected**, a batch ID and a file checksum. Say: *"Nothing is analysed yet; ingestion only validates and stores."* |
| 2 | 0:45 | **Data ingestion** | Click **Run detection analysis** | You land on **Alerts** with **11 alerts**: **7 high, 4 critical**. All are *New*. |
| 3 | 1:15 | **Overview** | Look at the cards and the 24-hour chart | Alerts 11, 17 observed hosts, *Event data window 2026-12-10 08:00 → 2026-12-11 07:58 UTC*, a chart with activity in all 24 hourly buckets. *Last refreshed* is the real current time. |
| 4 | 2:00 | **Alerts** | Click **Critical**, then **All**. Open a row with the arrow to show the risk breakdown. Use the topbar search: type `svc-backup` | Chips are **All / New / Triaged** only (only statuses the app can set). Search narrows the table to the SNT-1001 alert for `svc-backup`. |
| 5 | 2:45 | **Alerts** | On *"9 failed login attempts detected for admin."* (SNT-1001, high, risk 75, source 203.0.113.10) click **Create incident** | Form is pre-filled: *Repeated Failed Logins — 203.0.113.10*. Enter an owner and your name → create. You get **INC-2026-0001**. |
| 6 | 3:30 | **Incidents** | Open the incident: add a note, change status to *Investigating* | Note and status change appear in the timeline. Back on **Alerts**: **New 10 / Triaged 1** (before step 8). |
| 7 | 4:15 | **Events** | Topbar search `203.0.113.45`; then use **Export CSV** | Only events involving that IP; it is the source of the SNT-1002 port-scan alert (28 ports). The CSV has the same filters, no hidden columns. |
| 8 | 4:45 | **Threat intel** | **Add indicator** → type *User agent*, confidence *High*, value `sqlmap/1.7.2#stable (https://sqlmap.org)`, category `scanner` → save. Then **Overview → Run Detection Analysis** | New indicator **TI-0003**. After detection there are **15 alerts** (**8 critical, 7 high**): 4 new critical SNT-1004 alerts from **203.0.113.99** on `web-01`. Existing alerts are updated, not duplicated. |
| 9 | 5:30 | **Detection rules** | Open the rules list; search `SNT-1002` | 4 of 4 rules enabled, with the alerts each one produced. |
| 10 | 6:00 | **Reports** | Open **Executive / Shift Summary**, then **Download CSV** | Six reports are available (Alert Summary, Incident Report, Detection Rule Performance, Threat Intelligence, Ingestion & Data Quality, Executive Summary). Use **Print / Save as PDF** to show the print view. |

### What the 11 alerts are

| Rule | Alerts | Story |
|------|--------|-------|
| SNT-1001 Brute force | 2 | `admin` 9 failures from 203.0.113.10 (VPN gateway); `svc-backup` 6 failures from 203.0.113.77 (bastion) |
| SNT-1002 Port scan | 2 | 10.20.5.107 → 24 ports (internal); 203.0.113.45 → 28 ports (edge firewall) |
| SNT-1003 Data exfiltration | 2 | `youssef.adel` on ws-104 sends 1.24 GB; `svc-app` on db-01 sends 1.85 GB |
| SNT-1004 Threat-intel match | 5 | 198.51.100.25 (scanner) ×2 from ws-103; `suspicious-example.test` (c2) ×3 from ws-106 |

Deliberately **not** alerted (good talking point on false positives): 3 failed logins by `sara.nabil`, a 12-port scan from 198.51.100.77, and 820 MB / 640 MB transfers.

### Talking points

* Detection is rule-based and explainable: every alert shows the rule, its evidence and a risk breakdown.
* Re-running detection is safe (findings are de-duplicated by a stable key).
* The detection rules only produce **high** and **critical** alerts, so the severity chips Medium and Low stay at 0.
* Nothing is hard-coded in the pages; all figures come from the database.

## 3. If something goes wrong

| Symptom | Fix |
|---------|-----|
| Every page says **Database not initialized** | Run `python -m flask --app app init-db` and `seed-db` with the same `SENTINEL_DATABASE`, then refresh. |
| **"This file was already imported (batch N)"** | Expected if you import the same file twice. Nothing was changed. Continue with *Run detection analysis*. |
| Alerts page is empty | Import the file first, then run detection (Overview or Data ingestion). |
| A banner says **"Detection could not be completed"** | No data was changed. The cause is in the server window; fix it and press the button again. |
| **"Something went wrong"** page | The details are in the server window. Go back to Overview and retry. |
| Port 5000 is in use | `$env:SENTINEL_PORT = "5001"` then `python run.py`. |
| You want to start the demo over | Stop the server, delete **only** `instance\demo.sqlite` (the demo file you chose), then repeat section 1. Never delete your normal `instance\sentinel.sqlite` unless you mean to lose its data. |
| You forgot the 15-alert step and want to repeat it | Start over as above; the indicator in step 8 is a normal database record. |
| Need a backup plan | Screenshots of the pages in the table above, taken once on a good run. |

## 4. Quick checklist

- [ ] `instance\demo.sqlite` is new; `init-db` and `seed-db` ran
- [ ] Server window visible; `python run.py` printed *Debug mode: off*
- [ ] Browser at <http://127.0.0.1:5000>, window at least 1280 px wide
- [ ] Rehearsed once end to end (about 6 minutes)
