
"""CSV log ingestion utilities for SENTINEL."""

import csv


REQUIRED_COLUMNS = {
    "event_time",
    "log_source",
    "event_type",
    "outcome",
    "username",
    "host",
    "src_ip",
    "dst_ip",
}


def read_csv_file(file_path):
    """Read a CSV file and validate its column headers."""

    with open(file_path, "r", encoding="utf-8-sig", newline="") as csv_file:
        reader = csv.DictReader(csv_file)

        if not reader.fieldnames:
            raise ValueError("The CSV file is empty or has no header.")

        missing_columns = REQUIRED_COLUMNS - set(reader.fieldnames)

        if missing_columns:
            missing = ", ".join(sorted(missing_columns))
            raise ValueError(f"Missing required columns: {missing}")

        return list(reader)

from datetime import datetime


ALLOWED_OUTCOMES = {"success", "failed", "allowed", "blocked"}


def validate_event(row):
    """Validate one security event record."""

    errors = []

    if not row.get("event_time", "").strip():
        errors.append("Missing event_time")
    else:
        try:
            datetime.fromisoformat(
                row["event_time"].replace("Z", "+00:00")
            )
        except ValueError:
            errors.append("Invalid event_time format")

    if row.get("outcome", "").strip().lower() not in ALLOWED_OUTCOMES:
        errors.append("Invalid outcome")

    if not row.get("src_ip", "").strip():
        errors.append("Missing src_ip")

    if not row.get("dst_ip", "").strip():
        errors.append("Missing dst_ip")

    return errors
def validate_events(rows):
    """Separate valid and invalid security event records."""

    valid_events = []
    invalid_events = []

    for line_number, row in enumerate(rows, start=2):
        errors = validate_event(row)

        if errors:
            invalid_events.append({
                "line_number": line_number,
                "errors": errors,
                "raw_data": row,
            })
        else:
            valid_events.append(row)

    return valid_events, invalid_events