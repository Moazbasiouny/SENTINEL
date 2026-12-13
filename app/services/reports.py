"""SOC reports: read-only statistics and CSV exports built from the database.

Six reports, each a plain dictionary that the template renders and the CSV
exporter reuses (``build_report`` / ``export_csv``). Nothing is stored, nothing
is estimated, and nothing here writes to the database. The module does not use
Flask: every function takes a ``sqlite3.Connection``.

Reporting period (always UTC, inclusive of both end dates)
    The default period is the real date range found in the database: the
    earliest and latest day over alerts (``first_event_time``), incidents
    (``created_at``), import batches (``started_at``) and events
    (``event_time``). It is not "the last 30 days", because synthetic files are
    usually older than that. ``From`` / ``To`` narrow it.

Which timestamp controls the filter
    Alert Summary ............ alerts.first_event_time
    Incident Report .......... incidents.created_at (a cohort: figures describe
                               incidents created in the period, wherever they
                               stand now)
    Rule Performance ......... rules are a current snapshot (all rules are
                               listed); the alert counts per rule use the
                               Alert Summary definition
    Threat Intelligence ...... indicators are a current snapshot (all are
                               listed); hits per indicator use the Alert
                               Summary definition
    Ingestion & Data Quality . ingestion_batches.started_at
    Executive Summary ........ built from the five reports above, so its
                               figures are the same figures, not re-derived

Honesty rules
    * ``None`` means "unavailable" and renders as ``—``; ``0`` is a real zero.
    * A ratio with a zero denominator is unavailable, never 0 %.
    * The false-positive ratio counts only analyst verdicts: alerts whose
      incident was closed with the resolution true_positive, false_positive or
      benign_activity. ``duplicate`` is not a verdict about the alert. (The
      application never sets ``alerts.status = 'false_positive'``, so that
      value is not used.) It is shown as "n of d" and flagged when d is small.
    * ``ground_truth_label`` and ``raw_line`` are never selected.
    * Event records are never given a severity of their own.
"""

from __future__ import annotations

import csv
import io
import re
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from app.services import intel as intel_service
from app.services.dashboard import format_age, incident_display_id
from app.services.incidents import RESOLUTIONS, alert_display_id, status_label

__all__ = [
    "CATALOG", "EXPORT_ROW_LIMIT", "ExportTooLarge", "MIN_SAMPLE", "Period",
    "build_report", "csv_safe", "data_bounds", "export_csv", "get_spec",
    "parse_period", "render_csv",
]

_ISO = "%Y-%m-%dT%H:%M:%SZ"
EXPORT_ROW_LIMIT = 50_000
MIN_SAMPLE = 5            # a verdict ratio over fewer confirmed verdicts is flagged "small sample"
TOP_N = 10
OPEN_LIST_LIMIT = 25
INDICATOR_LIST_LIMIT = 100
BATCH_LIST_LIMIT = 50
_SEVERITIES = ("critical", "high", "medium", "low")
_ALERT_STATUSES = (("new", "New"), ("triaged", "Triaged"), ("suppressed", "Suppressed"),
                   ("false_positive", "False positive"))
_VERDICTS = ("true_positive", "false_positive", "benign_activity")     # analyst verdicts about an alert
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
DASH = "—"


class ExportTooLarge(Exception):
    """The export would exceed the row limit (the message is safe to show)."""

    def __init__(self, limit: int):
        super().__init__(f"This export has more than {limit:,} rows. Narrow the reporting period and try again.")
        self.limit = limit


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.strftime(_ISO)


def _parse(value: str) -> datetime:
    return datetime.strptime(value, _ISO).replace(tzinfo=timezone.utc)


def _scalar(db, sql: str, params: Any = ()) -> Any:
    row = db.execute(sql, params).fetchone()
    return None if row is None else row[0]


def _stamp(value: Optional[str]) -> Optional[str]:
    """``2026-11-30 08:00`` (the column header says UTC)."""
    return f"{value[:10]} {value[11:16]}" if value else None


def _label(value: Optional[str]) -> str:
    return value.replace("_", " ").capitalize() if value else ""


def _fmt_int(value: int) -> str:
    return f"{value:,}"


def _median_minutes(pairs: Sequence[Tuple[str, str]]) -> Optional[int]:
    """Median of (end - start) in whole minutes, the same rounding the Overview uses."""
    seconds = [max(0.0, (_parse(end) - _parse(start)).total_seconds()) for end, start in pairs]
    return round(statistics.median(seconds) / 60) if seconds else None


def _fig(key: str, label: str, raw: Any, value: Optional[str] = None, note: str = "") -> Dict[str, Any]:
    """A headline figure. ``raw is None`` means unavailable and shows as ``—``."""
    if raw is None:
        shown = DASH
    elif value is not None:
        shown = value
    elif isinstance(raw, int):
        shown = _fmt_int(raw)
    else:
        shown = str(raw)
    return {"key": key, "label": label, "raw": raw, "value": shown, "note": note}


def _ratio_fig(key: str, label: str, numerator: int, denominator: int, unit: str,
               small_sample_check: bool = False) -> Dict[str, Any]:
    """``1 of 3``. A zero denominator is unavailable, and the note says what was counted."""
    if denominator == 0:
        return _fig(key, label, None, note=f"No {unit} in this period.")
    note = unit
    if small_sample_check and denominator < MIN_SAMPLE:
        note += f" · small sample (fewer than {MIN_SAMPLE})"
    return _fig(key, label, (numerator, denominator), f"{numerator:,} of {denominator:,}", note)


def _cols(*specs: str) -> List[Dict[str, str]]:
    """``"Alerts|num"`` -> a column with a label and a display kind (text, num, mono)."""
    out = []
    for spec in specs:
        label, _, kind = spec.partition("|")
        out.append({"label": label, "kind": kind or "text"})
    return out


def _section(key: str, title: str, columns: List[Dict[str, str]], rows: List[List[Any]],
             note: str = "", empty: str = "No records.") -> Dict[str, Any]:
    return {"key": key, "title": title, "columns": columns, "rows": rows, "note": note, "empty": empty}


def _link(kind: str, ident: Any, text: str) -> Dict[str, Any]:
    return {"text": text, "link": kind, "id": ident}


def _per(column: str) -> str:
    """SQL condition for the reporting period; ``:ps`` / ``:pe`` may be NULL (no bound)."""
    return f"(:ps IS NULL OR {column} >= :ps) AND (:pe IS NULL OR {column} < :pe)"


# --------------------------------------------------------------------------- #
# Reporting period
# --------------------------------------------------------------------------- #

@dataclass
class Period:
    date_from: Optional[str] = None          # effective, inclusive, YYYY-MM-DD (UTC)
    date_to: Optional[str] = None
    default_from: Optional[str] = None       # the range of data in the database
    default_to: Optional[str] = None
    arg_from: str = ""                       # only what the user supplied (for links)
    arg_to: str = ""
    notices: List[str] = field(default_factory=list)

    @property
    def start(self) -> Optional[str]:
        return f"{self.date_from}T00:00:00Z" if self.date_from else None

    @property
    def end(self) -> Optional[str]:
        """Exclusive upper bound: midnight after ``date_to``."""
        if not self.date_to:
            return None
        return _iso(datetime.strptime(self.date_to, "%Y-%m-%d") + timedelta(days=1))

    @property
    def params(self) -> Dict[str, Optional[str]]:
        return {"ps": self.start, "pe": self.end}

    @property
    def custom(self) -> bool:
        return bool(self.arg_from or self.arg_to)

    @property
    def has_data_range(self) -> bool:
        return self.default_from is not None

    @property
    def label(self) -> str:
        if self.date_from and self.date_to:
            return f"{self.date_from} to {self.date_to} (UTC, both days included)"
        return "No dated records in the database"

    @property
    def file_tag(self) -> str:
        return f"{self.date_from}_to_{self.date_to}" if self.date_from and self.date_to else "all"

    def as_args(self) -> Dict[str, str]:
        out = {}
        if self.arg_from:
            out["from"] = self.arg_from
        if self.arg_to:
            out["to"] = self.arg_to
        return out


def _valid_date(value: str) -> bool:
    if not _DATE.match(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return False
    return True


def data_bounds(db) -> Optional[Tuple[str, str]]:
    """First and last day (UTC) of any dated record the reports use, or ``None``."""
    firsts, lasts = [], []
    for table, column in (("alerts", "first_event_time"), ("incidents", "created_at"),
                          ("ingestion_batches", "started_at"), ("security_events", "event_time")):
        low, high = db.execute(f"SELECT MIN({column}), MAX({column}) FROM {table}").fetchone()
        if low:
            firsts.append(low[:10])
            lasts.append(high[:10])
    return (min(firsts), max(lasts)) if firsts else None


def parse_period(args, db) -> Period:
    """Validate ``from`` / ``to``. Bad input is ignored with a notice; the default is the data range."""
    bounds = data_bounds(db)
    p = Period(default_from=bounds[0] if bounds else None, default_to=bounds[1] if bounds else None)

    def get(name: str) -> str:
        return (args.get(name) or "").strip()

    given = {}
    for name in ("from", "to"):
        value = get(name)
        if not value:
            continue
        if _valid_date(value):
            given[name] = value
        else:
            p.notices.append(f"Ignored an invalid '{name}' date (use YYYY-MM-DD).")

    date_from = given.get("from") or p.default_from
    date_to = given.get("to") or p.default_to
    if date_from and date_to and date_from > date_to:
        p.notices.append("Ignored the date range because 'from' is after 'to'.")
        given = {}
        date_from, date_to = p.default_from, p.default_to

    p.date_from, p.date_to = date_from, date_to
    p.arg_from, p.arg_to = given.get("from", ""), given.get("to", "")
    return p


# --------------------------------------------------------------------------- #
# 1. Alert Summary
# --------------------------------------------------------------------------- #

def _alert_summary(db, period: Period, now: datetime) -> Dict[str, Any]:
    p = period.params
    where = _per("a.first_event_time")

    total = _scalar(db, f"SELECT COUNT(*) FROM alerts a WHERE {where}", p)
    acked = _scalar(db, f"SELECT COUNT(*) FROM alerts a WHERE {where} AND a.acknowledged_at IS NOT NULL", p)
    waiting, oldest = db.execute(
        f"SELECT COUNT(*), MIN(a.created_at) FROM alerts a WHERE {where} AND a.status = 'new'", p).fetchone()
    max_risk = _scalar(db, f"SELECT MAX(a.risk_score) FROM alerts a WHERE {where}", p)
    linked = _scalar(db, f"""SELECT COUNT(*) FROM alerts a WHERE {where}
                              AND EXISTS (SELECT 1 FROM incident_alerts ia WHERE ia.alert_id = a.id)""", p)
    pairs = [(r[0], r[1]) for r in db.execute(
        f"SELECT a.acknowledged_at, a.created_at FROM alerts a WHERE {where} AND a.acknowledged_at IS NOT NULL", p)]
    mtta = _median_minutes(pairs)

    figures = [
        _fig("total", "Alerts", total),
        _ratio_fig("acknowledged", "Acknowledged", acked, total, "alerts raised"),
        _fig("awaiting", "Awaiting triage", waiting,
             note=f"Oldest created {_stamp(oldest)} UTC" if oldest else "No alert is waiting."),
        _fig("mtta", "Median time to acknowledge", mtta, f"{mtta} min" if mtta is not None else None,
             note=f"Median over {len(pairs):,} acknowledged alert{'' if len(pairs) == 1 else 's'}"
                  if pairs else "No alert has been acknowledged in this period."),
        _fig("max_risk", "Highest risk score", max_risk, note="Out of 100" if max_risk is not None else
             "No alerts in this period."),
        _ratio_fig("in_incident", "Alerts in an incident", linked, total, "alerts raised"),
    ]

    by_sev = {s: (0, None) for s in _SEVERITIES}
    for severity, count, risk in db.execute(
            f"SELECT a.severity, COUNT(*), MAX(a.risk_score) FROM alerts a WHERE {where} GROUP BY a.severity", p):
        by_sev[severity] = (count, risk)
    by_status = dict(db.execute(
        f"SELECT a.status, COUNT(*) FROM alerts a WHERE {where} GROUP BY a.status", p).fetchall())

    def top(column: str, title: str, key: str, header: str, noun: str) -> Dict[str, Any]:
        rows = [[value, count, risk] for value, count, risk in db.execute(
            f"""SELECT a.{column}, COUNT(*) AS n, MAX(a.risk_score) FROM alerts a
                 WHERE {where} AND a.{column} IS NOT NULL
                 GROUP BY a.{column} ORDER BY n DESC, MAX(a.risk_score) DESC, a.{column} LIMIT {TOP_N}""", p)]
        return _section(key, title, _cols(f"{header}|mono", "Alerts|num", "Highest risk|num"), rows,
                        note=f"Top {TOP_N}. Alerts with no {noun} are not listed.",
                        empty="No alerts with this field in the period.")

    rule_rows = [[_link("rule", rid, rid), name, _label(sev), count, new] for rid, name, sev, count, new in db.execute(
        f"""SELECT r.rule_id, r.name, r.severity, COUNT(*) AS n, SUM(a.status = 'new')
              FROM alerts a JOIN detection_rules r ON r.rule_id = a.rule_id
             WHERE {where} GROUP BY r.rule_id ORDER BY n DESC, r.rule_id""", p)]

    sections = [
        _section("severity", "Alerts by severity", _cols("Severity", "Alerts|num", "Highest risk|num"),
                 [[_label(s), by_sev[s][0], by_sev[s][1]] for s in _SEVERITIES] if total else [],
                 empty="No alerts in this period."),
        _section("status", "Alerts by status", _cols("Status", "Alerts|num"),
                 [[label, by_status.get(key, 0)] for key, label in _ALERT_STATUSES] if total else [],
                 empty="No alerts in this period."),
        _section("rules", "Alerts by detection rule", _cols("Rule|mono", "Name", "Rule severity", "Alerts|num", "New|num"),
                 rule_rows, empty="No alerts in this period."),
        top("src_ip", "Top source IPs", "src_ip", "Source IP", "source IP"),
        top("username", "Top users", "username", "User", "user"),
        top("host", "Top hosts", "host", "Host", "host"),
    ]
    return {
        "figures": figures, "sections": sections,
        "empty_message": None if total else "No alerts were raised in this period.",
        "basis": "Alerts are selected by the time of their first event (alerts.first_event_time).",
    }


def _alert_export(db, period: Period, now: datetime, limit: int):
    columns = ["Alert ID", "Rule ID", "Rule name", "Severity", "Risk score", "Status",
               "First event (UTC)", "Last event (UTC)", "Created (UTC)", "Acknowledged (UTC)",
               "Source IP", "User", "Host", "Threat indicator", "Events", "Incident", "Summary"]
    rows = []
    for r in db.execute(
            f"""SELECT a.id, a.rule_id, r.name, a.severity, a.risk_score, a.status, a.first_event_time,
                       a.last_event_time, a.created_at, a.acknowledged_at, a.src_ip, a.username, a.host,
                       t.value, a.event_count, i.id, i.created_at, a.summary
                  FROM alerts a
                  JOIN detection_rules r ON r.rule_id = a.rule_id
                  LEFT JOIN threat_indicators t ON t.id = a.indicator_id
                  LEFT JOIN incident_alerts ia ON ia.alert_id = a.id
                  LEFT JOIN incidents i ON i.id = ia.incident_id
                 WHERE {_per('a.first_event_time')}
                 ORDER BY a.first_event_time, a.id LIMIT :lim""", {**period.params, "lim": limit + 1}):
        rows.append([alert_display_id(r[0]), r[1], r[2], r[3], r[4], _label(r[5]), r[6], r[7], r[8], r[9],
                     r[10], r[11], r[12], r[13], r[14],
                     incident_display_id(r[15], r[16]) if r[15] is not None else None, r[17]])
    return columns, rows


# --------------------------------------------------------------------------- #
# 2. Incident Report
# --------------------------------------------------------------------------- #

def _incident_report(db, period: Period, now: datetime) -> Dict[str, Any]:
    p = period.params
    where = _per("i.created_at")

    created = _scalar(db, f"SELECT COUNT(*) FROM incidents i WHERE {where}", p)
    closed = _scalar(db, f"SELECT COUNT(*) FROM incidents i WHERE {where} AND i.status = 'closed'", p)
    open_n = created - closed
    unassigned_open = _scalar(
        db, f"SELECT COUNT(*) FROM incidents i WHERE {where} AND i.status <> 'closed' AND i.assigned_to IS NULL", p)
    linked_alerts = _scalar(db, f"""SELECT COUNT(*) FROM incident_alerts ia JOIN incidents i ON i.id = ia.incident_id
                                     WHERE {where}""", p)
    pairs = [(r[0], r[1]) for r in db.execute(
        f"SELECT i.closed_at, i.created_at FROM incidents i WHERE {where} AND i.status = 'closed'", p)]
    mttr = _median_minutes(pairs)
    verdicts = dict(db.execute(
        f"""SELECT i.resolution, COUNT(*) FROM incidents i
             WHERE {where} AND i.status = 'closed' AND i.resolution IS NOT NULL GROUP BY i.resolution""", p).fetchall())
    confirmed = sum(verdicts.get(v, 0) for v in _VERDICTS)

    figures = [
        _fig("created", "Incidents created", created),
        _ratio_fig("open", "Still open", open_n, created, "incidents created"),
        _ratio_fig("closed", "Resolved", closed, created, "incidents created"),
        _fig("mttr", "Median time to resolve", mttr, format_age(timedelta(minutes=mttr)) if mttr is not None else None,
             note=f"Median over {len(pairs):,} resolved incident{'' if len(pairs) == 1 else 's'}"
                  if pairs else "No incident created in this period has been resolved."),
        _fig("unassigned_open", "Open and unassigned", unassigned_open if created else None,
             note="Incidents with no assignee that are not resolved." if created else "No incidents in this period."),
        _fig("linked_alerts", "Alerts linked", linked_alerts if created else None,
             note="Alerts attached to these incidents." if created else "No incidents in this period."),
        _ratio_fig("false_positives", "False-positive verdicts", verdicts.get("false_positive", 0), confirmed,
                   "analyst verdicts (true positive, false positive, benign)", small_sample_check=True),
    ]

    status_counts = dict(db.execute(
        f"SELECT i.status, COUNT(*) FROM incidents i WHERE {where} GROUP BY i.status", p).fetchall())
    sev_counts = dict(db.execute(
        f"SELECT i.severity, COUNT(*) FROM incidents i WHERE {where} GROUP BY i.severity", p).fetchall())
    order = ("new", "investigating", "contained", "closed")

    open_rows = []
    open_total = open_n
    for r in db.execute(
            f"""SELECT i.id, i.title, i.severity, i.status, i.assigned_to, i.created_at FROM incidents i
                 WHERE {where} AND i.status <> 'closed' ORDER BY i.created_at, i.id LIMIT {OPEN_LIST_LIMIT}""", p):
        open_rows.append([_link("incident", r[0], incident_display_id(r[0], r[5])), r[1], _label(r[2]),
                          status_label(r[3]), r[4] or "Unassigned", _stamp(r[5]),
                          format_age(now - _parse(r[5]))])

    workload = [[who or "Unassigned", total, opened, total - opened] for who, total, opened in db.execute(
        f"""SELECT i.assigned_to, COUNT(*), SUM(i.status <> 'closed') FROM incidents i WHERE {where}
             GROUP BY i.assigned_to ORDER BY i.assigned_to IS NULL, COUNT(*) DESC, i.assigned_to""", p)]

    sections = [
        _section("status", "Incidents by status", _cols("Status", "Incidents|num"),
                 [[status_label(s), status_counts.get(s, 0)] for s in order] if created else [],
                 empty="No incidents were created in this period."),
        _section("severity", "Incidents by severity", _cols("Severity", "Incidents|num"),
                 [[_label(s), sev_counts.get(s, 0)] for s in _SEVERITIES] if created else [],
                 empty="No incidents were created in this period."),
        _section("resolution", "Resolved incidents by resolution", _cols("Resolution", "Incidents|num"),
                 [[label, verdicts.get(key, 0)] for key, label in RESOLUTIONS.items()] if closed else [],
                 note="Only resolved incidents carry a resolution. Duplicate is not a verdict about the alert.",
                 empty="No incident created in this period has been resolved."),
        _section("open", "Open incidents by age", _cols("Incident|mono", "Title", "Severity", "Status", "Assigned to",
                                                        "Created (UTC)|mono", "Age|mono"), open_rows,
                 note=(f"Oldest first. Showing {len(open_rows)} of {open_total}. " if open_total > len(open_rows) else
                       "Oldest first. ") + f"Age is measured to the time this report was generated ({_stamp(_iso(now))} UTC).",
                 empty="No open incidents among those created in this period."),
        _section("workload", "Workload by assignee", _cols("Assignee", "Incidents|num", "Open|num", "Resolved|num"),
                 workload, empty="No incidents were created in this period."),
    ]
    return {
        "figures": figures, "sections": sections,
        "empty_message": None if created else "No incidents were created in this period.",
        "basis": "Incidents are selected by their creation time (incidents.created_at). Every figure "
                 "describes the incidents created in the period, whatever their status is now.",
    }


def _incident_export(db, period: Period, now: datetime, limit: int):
    columns = ["Incident", "Title", "Severity", "Status", "Assigned to", "Resolution", "Created (UTC)",
               "Updated (UTC)", "Resolved (UTC)", "Alerts", "Summary"]
    rows = []
    for r in db.execute(
            f"""SELECT i.id, i.title, i.severity, i.status, i.assigned_to, i.resolution, i.created_at, i.updated_at,
                       i.closed_at, (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.id), i.summary
                  FROM incidents i WHERE {_per('i.created_at')}
                 ORDER BY i.created_at, i.id LIMIT :lim""", {**period.params, "lim": limit + 1}):
        rows.append([incident_display_id(r[0], r[6]), r[1], _label(r[2]), status_label(r[3]), r[4],
                     RESOLUTIONS.get(r[5]) if r[5] else None, r[6], r[7], r[8], r[9], r[10]])
    return columns, rows


# --------------------------------------------------------------------------- #
# 3. Detection Rule Performance
# --------------------------------------------------------------------------- #

def _rule_rows(db, period: Period, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    sql = f"""
        SELECT r.rule_id, r.name, r.enabled, r.severity, r.base_score, r.tactic, r.technique_id,
               COUNT(a.id) AS alerts, COALESCE(SUM(a.status = 'new'), 0) AS new_alerts,
               MAX(a.last_event_time) AS last_alert,
               COALESCE(SUM(i.status = 'closed' AND i.resolution = 'true_positive'), 0) AS tp,
               COALESCE(SUM(i.status = 'closed' AND i.resolution = 'false_positive'), 0) AS fp,
               COALESCE(SUM(i.status = 'closed' AND i.resolution = 'benign_activity'), 0) AS benign
          FROM detection_rules r
          LEFT JOIN alerts a ON a.rule_id = r.rule_id AND {_per('a.first_event_time')}
          LEFT JOIN incident_alerts ia ON ia.alert_id = a.id
          LEFT JOIN incidents i ON i.id = ia.incident_id
         GROUP BY r.rule_id ORDER BY r.rule_id"""
    return [dict(r) for r in db.execute(sql, period.params)]


def _verdict_text(fp: int, confirmed: int) -> Optional[str]:
    if confirmed == 0:
        return None
    text = f"{fp} of {confirmed}"
    return text + " · small sample" if confirmed < MIN_SAMPLE else text


def _rule_performance(db, period: Period, now: datetime) -> Dict[str, Any]:
    rules = _rule_rows(db, period)
    enabled = sum(1 for r in rules if r["enabled"])
    with_alerts = sum(1 for r in rules if r["alerts"])
    silent = sum(1 for r in rules if r["enabled"] and not r["alerts"])
    fp = sum(r["fp"] for r in rules)
    confirmed = sum(r["tp"] + r["fp"] + r["benign"] for r in rules)
    total_alerts = sum(r["alerts"] for r in rules)

    figures = [
        _fig("rules", "Detection rules", len(rules)),
        _ratio_fig("enabled", "Enabled", enabled, len(rules), "rules defined"),
        _fig("disabled", "Disabled", len(rules) - enabled if rules else None,
             note="Skipped by the detection engine." if rules else "No rules are defined."),
        _ratio_fig("with_alerts", "Rules that raised alerts", with_alerts, len(rules), "rules defined"),
        _fig("silent", "Enabled rules with no alerts", silent if rules else None,
             note="Enabled, but raised nothing in this period." if rules else "No rules are defined."),
        _ratio_fig("false_positives", "False-positive verdicts", fp, confirmed,
                   "analyst verdicts (true positive, false positive, benign)", small_sample_check=True),
    ]

    rows = []
    for r in rules:
        n = r["tp"] + r["fp"] + r["benign"]
        rows.append([
            _link("rule", r["rule_id"], r["rule_id"]), r["name"], "Enabled" if r["enabled"] else "Disabled",
            _label(r["severity"]), r["base_score"], r["alerts"], r["new_alerts"],
            _stamp(r["last_alert"]), n, _verdict_text(r["fp"], n),
        ])
    sections = [
        _section("rules", "Rule performance",
                 _cols("Rule|mono", "Name", "State now", "Severity", "Base score|num", "Alerts|num", "New|num",
                       "Last alert (UTC)|mono", "Verdicts|num", "False positives"),
                 rows, note="State, severity and base score are the current values. Alert counts are for the "
                            "reporting period. A verdict is an incident resolution (true positive, false positive "
                            "or benign) on an alert's incident; — means no verdict yet.",
                 empty="No detection rules are defined."),
    ]
    return {
        "figures": figures, "sections": sections,
        "empty_message": None if rules else "No detection rules are defined.",
        "basis": "Rules are a current snapshot: every rule is listed. Alert counts use the Alert Summary "
                 "definition (alerts.first_event_time inside the period).",
        "_total_alerts": total_alerts,
    }


def _rule_export(db, period: Period, now: datetime, limit: int):
    columns = ["Rule ID", "Name", "Enabled now", "Severity", "Base score", "Tactic", "Technique", "Alerts in period",
               "New alerts", "Last alert (UTC)", "True positives", "False positives", "Benign", "Confirmed verdicts"]
    rows = []
    for r in _rule_rows(db, period):
        rows.append([r["rule_id"], r["name"], "yes" if r["enabled"] else "no", _label(r["severity"]),
                     r["base_score"], _label(r["tactic"]), r["technique_id"], r["alerts"], r["new_alerts"],
                     r["last_alert"], r["tp"], r["fp"], r["benign"], r["tp"] + r["fp"] + r["benign"]])
    return columns, rows[:limit + 1]


# --------------------------------------------------------------------------- #
# 4. Threat Intelligence
# --------------------------------------------------------------------------- #

def _indicator_rows(db, period: Period, now: datetime, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    now_s = _iso(now)
    sql = f"""
        SELECT t.id, t.indicator_type, t.value, t.threat_category, t.confidence, t.source, t.is_active,
               t.expires_at, COUNT(a.id) AS hits, MAX(a.last_event_time) AS last_hit
          FROM threat_indicators t
          LEFT JOIN alerts a ON a.indicator_id = t.id AND {_per('a.first_event_time')}
         GROUP BY t.id ORDER BY hits DESC, t.id DESC""" + (f" LIMIT {int(limit)}" if limit else "")
    out = []
    for r in db.execute(sql, period.params):
        row = dict(r)
        if not row["is_active"]:
            row["status"] = "disabled"
        elif row["expires_at"] and row["expires_at"] < now_s:       # same comparison as the engine
            row["status"] = "expired"
        else:
            row["status"] = "active"
        out.append(row)
    return out


def _threat_intel(db, period: Period, now: datetime) -> Dict[str, Any]:
    p = period.params
    stats = intel_service.summary(db, _iso(now))
    everything = _indicator_rows(db, period, now)
    hit_alerts = _scalar(db, f"""SELECT COUNT(*) FROM alerts a
                                  WHERE a.indicator_id IS NOT NULL AND {_per('a.first_event_time')}""", p)
    active = [r for r in everything if r["status"] == "active"]
    active_with_hits = sum(1 for r in active if r["hits"])
    rule = db.execute("SELECT enabled FROM detection_rules WHERE rule_id = ?", (intel_service.INTEL_RULE_ID,)).fetchone()

    figures = [
        _fig("indicators", "Indicators on the watchlist", stats["total"]),
        _fig("active", "Active", stats["active"] if stats["total"] else None,
             note="Matched by the detection engine." if stats["total"] else "The watchlist is empty."),
        _fig("expired", "Expired", stats["expired"] if stats["total"] else None,
             note="Past their expiry; the engine skips them." if stats["total"] else "The watchlist is empty."),
        _fig("disabled", "Disabled", stats["disabled"] if stats["total"] else None,
             note="Switched off; the engine ignores them." if stats["total"] else "The watchlist is empty."),
        _fig("hit_alerts", "Alerts raised from indicators", hit_alerts),
        _ratio_fig("active_with_hits", "Active indicators with a hit", active_with_hits, len(active),
                   "active indicators"),
        _fig("intel_rule", f"Rule {intel_service.INTEL_RULE_ID}", None if rule is None else int(rule["enabled"]),
             None if rule is None else ("Enabled" if rule["enabled"] else "Disabled"),
             note="The only rule that reads the watchlist." if rule is not None else
                  "The rule is not in the rule table."),
    ]

    def group(key_name: str, order: Sequence[str], title: str, header: str, label_map=None) -> Dict[str, Any]:
        rows = []
        for value in order:
            members = [r for r in everything if r[key_name] == value]
            rows.append([label_map[value] if label_map else _label(value), len(members),
                         sum(1 for r in members if r["status"] == "active"), sum(r["hits"] for r in members)])
        return _section(key_name, title, _cols(header, "Indicators|num", "Active|num", "Alerts|num"),
                        rows if everything else [], empty="The watchlist is empty.")

    listed = everything[:INDICATOR_LIST_LIMIT]
    table = [[_link("indicator", r["id"], intel_service.display_id(r["id"])), r["value"],
              intel_service.TYPE_LABELS.get(r["indicator_type"], r["indicator_type"]), _label(r["threat_category"]),
              _label(r["confidence"]), r["source"], r["status"].capitalize(), _stamp(r["expires_at"]), r["hits"]]
             for r in listed]
    sections = [
        group("indicator_type", intel_service.INDICATOR_TYPES, "Indicators by type", "Type", intel_service.TYPE_LABELS),
        group("confidence", intel_service.CONFIDENCES, "Indicators by confidence", "Confidence"),
        _section("indicators", "Indicators and hits",
                 _cols("ID|mono", "Value|mono", "Type", "Category", "Confidence", "Source", "Status",
                       "Expires (UTC)|mono", "Alerts|num"), table,
                 note=("Most hits first. " + (f"Showing {len(listed)} of {len(everything)}; the CSV has all of them. "
                                               if len(everything) > len(listed) else "") +
                       "Status is as of the time this report was generated. Alerts are those in the period."),
                 empty="The watchlist is empty."),
    ]
    return {
        "figures": figures, "sections": sections,
        "empty_message": None if everything else "The threat indicator watchlist is empty.",
        "basis": "Indicators are a current snapshot: every indicator is listed, with its status as of now. "
                 "Hits count alerts raised from the indicator whose first event is inside the period.",
    }


def _intel_export(db, period: Period, now: datetime, limit: int):
    columns = ["Indicator", "Type", "Value", "Category", "Confidence", "Source", "Status (at export)", "Expires (UTC)",
               "Alerts in period", "Last alert (UTC)"]
    rows = [[intel_service.display_id(r["id"]), r["indicator_type"], r["value"], r["threat_category"],
             r["confidence"], r["source"], r["status"], r["expires_at"], r["hits"], r["last_hit"]]
            for r in _indicator_rows(db, period, now, limit + 1)]
    return columns, rows


# --------------------------------------------------------------------------- #
# 5. Ingestion & Data Quality
# --------------------------------------------------------------------------- #

_BATCH_STATUS = {"completed": "Completed", "completed_with_errors": "Completed with errors",
                 "failed": "Failed", "processing": "Processing"}


def _ingestion_quality(db, period: Period, now: datetime) -> Dict[str, Any]:
    p = period.params
    where = _per("b.started_at")

    batches, rows_total, accepted, rejected = db.execute(
        f"""SELECT COUNT(*), COALESCE(SUM(b.rows_total), 0), COALESCE(SUM(b.rows_accepted), 0),
                   COALESCE(SUM(b.rows_rejected), 0) FROM ingestion_batches b WHERE {where}""", p).fetchone()
    failed = _scalar(db, f"SELECT COUNT(*) FROM ingestion_batches b WHERE {where} AND b.status = 'failed'", p)
    events, sources, first_event, last_event = db.execute(
        f"""SELECT COUNT(*), COUNT(DISTINCT e.log_source), MIN(e.event_time), MAX(e.event_time)
              FROM security_events e JOIN ingestion_batches b ON b.id = e.batch_id WHERE {where}""", p).fetchone()
    status_counts = dict(db.execute(
        f"SELECT b.status, COUNT(*) FROM ingestion_batches b WHERE {where} GROUP BY b.status", p).fetchall())

    figures = [
        _fig("imports", "Imports", batches),
        _fig("rows_read", "Rows read", rows_total if batches else None,
             note="Data rows in the files." if batches else "No imports in this period."),
        _fig("rows_accepted", "Rows accepted", accepted if batches else None,
             note="Stored as events." if batches else "No imports in this period."),
        _ratio_fig("rows_rejected", "Rows rejected", rejected, rows_total, "rows read"),
        _fig("failed", "Failed imports", failed if batches else None,
             note="Files that could not be imported." if batches else "No imports in this period."),
        _fig("events", "Events stored", events if batches else None,
             note="By the imports in this period." if batches else "No imports in this period."),
        _fig("coverage", "Event time covered", None if not events else f"{_stamp(first_event)} to {_stamp(last_event)}",
             None if not events else f"{_stamp(first_event)} to {_stamp(last_event)}",
             note="UTC, first to last event stored." if events else "No events stored by these imports."),
    ]

    batch_rows = []
    for r in db.execute(
            f"""SELECT b.id, b.source_name, b.status, b.rows_total, b.rows_accepted, b.rows_rejected, b.started_at,
                       b.completed_at, (SELECT COUNT(*) FROM security_events e WHERE e.batch_id = b.id)
                  FROM ingestion_batches b WHERE {where} ORDER BY b.started_at DESC, b.id DESC
                 LIMIT {BATCH_LIST_LIMIT}""", p):
        batch_rows.append([r[0], r[1], _BATCH_STATUS.get(r[2], r[2]), r[3], r[4], r[5], _stamp(r[6]), _stamp(r[7]), r[8]])

    reason_rows = [[reason, field_name or DASH, count] for reason, field_name, count in db.execute(
        f"""SELECT er.reason, er.field_name, COUNT(*) AS n FROM ingestion_errors er
              JOIN ingestion_batches b ON b.id = er.batch_id WHERE {where}
             GROUP BY er.reason, er.field_name ORDER BY n DESC, er.reason LIMIT {TOP_N}""", p)]

    source_rows = [[name, count, _stamp(first), _stamp(last), failures] for name, count, first, last, failures in db.execute(
        f"""SELECT e.log_source, COUNT(*), MIN(e.event_time), MAX(e.event_time), SUM(e.outcome = 'failure')
              FROM security_events e JOIN ingestion_batches b ON b.id = e.batch_id WHERE {where}
             GROUP BY e.log_source ORDER BY COUNT(*) DESC, e.log_source""", p)]

    sections = [
        _section("status", "Imports by status", _cols("Status", "Imports|num"),
                 [[_BATCH_STATUS[s], status_counts.get(s, 0)] for s in _BATCH_STATUS] if batches else [],
                 empty="No imports started in this period."),
        _section("batches", "Imports", _cols("Batch|num", "File", "Status", "Rows read|num", "Accepted|num",
                                             "Rejected|num", "Started (UTC)|mono", "Finished (UTC)|mono", "Events|num"),
                 batch_rows, note=f"Newest first, up to {BATCH_LIST_LIMIT}; the CSV has all of them.",
                 empty="No imports started in this period."),
        _section("reasons", "Most common rejection reasons", _cols("Reason", "Field", "Stored errors|num"), reason_rows,
                 note="Counts stored error rows. An import keeps only its first errors; the rejected-row total "
                      "above is the true count.",
                 empty="No rejected rows were recorded for imports in this period."),
        _section("sources", "Events by log source", _cols("Log source", "Events|num", "First event (UTC)|mono",
                                                          "Last event (UTC)|mono", "Failure outcomes|num"),
                 source_rows, note="Events stored by the imports in this period.",
                 empty="No events were stored by imports in this period."),
    ]
    return {
        "figures": figures, "sections": sections,
        "empty_message": None if batches else "No imports started in this period.",
        "basis": "Imports are selected by their start time (ingestion_batches.started_at). Event figures "
                 "describe the events those imports stored.",
    }


def _ingestion_export(db, period: Period, now: datetime, limit: int):
    columns = ["Batch", "File", "Status", "Rows read", "Rows accepted", "Rows rejected", "Events stored",
               "Started (UTC)", "Finished (UTC)", "Failure reason"]
    rows = [list(r) for r in db.execute(
        f"""SELECT b.id, b.source_name, b.status, b.rows_total, b.rows_accepted, b.rows_rejected,
                   (SELECT COUNT(*) FROM security_events e WHERE e.batch_id = b.id), b.started_at, b.completed_at,
                   b.failure_reason
              FROM ingestion_batches b WHERE {_per('b.started_at')}
             ORDER BY b.started_at, b.id LIMIT :lim""", {**period.params, "lim": limit + 1})]
    return columns, rows


# --------------------------------------------------------------------------- #
# 6. Executive / Shift Summary
# --------------------------------------------------------------------------- #

def _pick(report: Dict[str, Any], *keys: str) -> List[Dict[str, Any]]:
    by_key = {f["key"]: f for f in report["figures"]}
    return [dict(by_key[k]) for k in keys]


def _executive_summary(db, period: Period, now: datetime) -> Dict[str, Any]:
    alerts = _alert_summary(db, period, now)
    incidents = _incident_report(db, period, now)
    rules = _rule_performance(db, period, now)
    intel = _threat_intel(db, period, now)
    ingestion = _ingestion_quality(db, period, now)

    attention = (
        _pick(alerts, "awaiting") + _pick(incidents, "unassigned_open") + _pick(rules, "disabled", "silent")
        + _pick(intel, "expired") + _pick(ingestion, "failed")
    )
    groups = [
        {"title": "Needs attention", "slug": None, "note": "Counts taken from the reports below.", "figures": attention},
        {"title": "Alerts", "slug": "alert-summary", "figures": _pick(alerts, "total", "acknowledged", "mtta", "max_risk")},
        {"title": "Incidents", "slug": "incident-report", "figures": _pick(incidents, "created", "open", "mttr", "false_positives")},
        {"title": "Detection rules", "slug": "rule-performance", "figures": _pick(rules, "enabled", "with_alerts", "false_positives")},
        {"title": "Threat intelligence", "slug": "threat-intelligence", "figures": _pick(intel, "indicators", "active", "hit_alerts")},
        {"title": "Ingestion & data quality", "slug": "ingestion-quality", "figures": _pick(ingestion, "imports", "rows_rejected", "events")},
    ]
    anything = bool(alerts["figures"][0]["raw"] or incidents["figures"][0]["raw"] or ingestion["figures"][0]["raw"]
                    or intel["figures"][0]["raw"] or rules["figures"][0]["raw"])
    return {
        "figures": [], "sections": [], "groups": groups,
        "empty_message": None if anything else "There is no data in this period yet.",
        "basis": "Every figure is taken from the individual reports and follows their definitions: alerts by "
                 "first_event_time, incidents by created_at, imports by started_at; rules and indicators are a "
                 "current snapshot.",
    }


def _executive_export(db, period: Period, now: datetime, limit: int):
    report = _executive_summary(db, period, now)
    rows = []
    for group in report["groups"]:
        for f in group["figures"]:
            rows.append([group["title"], f["label"], f["value"], f["note"]])
    return ["Section", "Figure", "Value", "Note"], rows


# --------------------------------------------------------------------------- #
# Catalogue and public API
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ReportSpec:
    slug: str
    title: str
    description: str
    builder: Callable[..., Dict[str, Any]]
    exporter: Callable[..., Tuple[List[str], List[List[Any]]]]
    csv_note: str


_SPECS: Tuple[ReportSpec, ...] = (
    ReportSpec("alert-summary", "Alert Summary",
               "Alerts by severity, status and rule, the busiest sources, and how quickly alerts are acknowledged.",
               _alert_summary, _alert_export, "One row per alert."),
    ReportSpec("incident-report", "Incident Report",
               "Incidents created in the period: status, severity, resolutions, time to resolve, open incidents by age and workload.",
               _incident_report, _incident_export, "One row per incident."),
    ReportSpec("rule-performance", "Detection Rule Performance",
               "Every detection rule with its alert volume and the analyst verdicts reached on its alerts.",
               _rule_performance, _rule_export, "One row per rule."),
    ReportSpec("threat-intelligence", "Threat Intelligence Report",
               "The indicator watchlist by status, type and confidence, and which indicators actually raised alerts.",
               _threat_intel, _intel_export, "One row per indicator."),
    ReportSpec("ingestion-quality", "Ingestion & Data Quality",
               "Imports, accepted and rejected rows, rejection reasons and the events each log source contributed.",
               _ingestion_quality, _ingestion_export, "One row per import."),
    ReportSpec("executive-summary", "Executive / Shift Summary",
               "One page of headline figures from all the other reports, with what needs attention. Suited to a shift handover.",
               _executive_summary, _executive_export, "One row per figure."),
)
_BY_SLUG = {s.slug: s for s in _SPECS}

CATALOG: List[Dict[str, str]] = [
    {"slug": s.slug, "title": s.title, "description": s.description, "csv_note": s.csv_note} for s in _SPECS
]


def get_spec(slug: str) -> Optional[ReportSpec]:
    return _BY_SLUG.get(slug)


def build_report(db, slug: str, period: Period, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """Build one report. ``None`` for an unknown slug."""
    spec = _BY_SLUG.get(slug)
    if spec is None:
        return None
    now = now or utc_now()
    report = spec.builder(db, period, now)
    report.pop("_total_alerts", None)
    report.update(slug=spec.slug, title=spec.title, description=spec.description,
                  period_label=period.label, generated_at=f"{_stamp(_iso(now))} UTC",
                  csv_note=spec.csv_note)
    report.setdefault("groups", [])
    return report


# --------------------------------------------------------------------------- #
# CSV
# --------------------------------------------------------------------------- #

def csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formulas in untrusted text.

    A text cell that starts with ``= + - @`` (or a tab, CR or LF) is prefixed
    with an apostrophe so Excel and Sheets read it as text. Numbers pass through.
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def render_csv(columns: Sequence[str], rows: Sequence[Sequence[Any]]) -> bytes:
    """UTF-8 with a byte-order mark (so Excel opens it correctly), CRLF line ends, RFC 4180 quoting."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([csv_safe(cell) for cell in row])
    return ("﻿" + buffer.getvalue()).encode("utf-8")


def export_csv(db, slug: str, period: Period, now: Optional[datetime] = None,
               limit: Optional[int] = None) -> Optional[Tuple[str, bytes]]:
    """``(filename, bytes)`` for one report, or ``None`` for an unknown slug.

    The filename is built only from the whitelisted slug and validated dates.
    More than ``limit`` rows raises ``ExportTooLarge``: a silently shortened
    export would be mistaken for the whole truth.
    """
    spec = _BY_SLUG.get(slug)
    if spec is None:
        return None
    limit = EXPORT_ROW_LIMIT if limit is None else limit
    columns, rows = spec.exporter(db, period, now or utc_now(), limit)
    if len(rows) > limit:
        raise ExportTooLarge(limit)
    return f"sentinel-{spec.slug}-{period.file_tag}.csv", render_csv(columns, rows)