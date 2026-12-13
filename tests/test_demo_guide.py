"""DEMO_GUIDE.md must stay true to the files and commands it names."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDE = (ROOT / "DEMO_GUIDE.md").read_text(encoding="utf-8")


def test_guide_names_files_and_commands_that_exist():
    assert "app/database/demo_security_events.csv" in GUIDE
    assert (ROOT / "app/database/demo_security_events.csv").is_file()
    for command in ("python -m flask --app app init-db", "python -m flask --app app seed-db", "python run.py"):
        assert command in GUIDE
    assert "SENTINEL_DATABASE" in GUIDE and "SENTINEL_DEBUG" in GUIDE


def test_guide_covers_every_requested_part():
    for part in ("Data ingestion", "Run detection", "Alerts", "Incidents", "Threat intel", "Reports",
                 "If something goes wrong", "Database not initialized", "already imported"):
        assert part in GUIDE


def test_guide_numbers_match_the_dataset_tests():
    for text in ("408 accepted, 0 rejected", "**11 alerts**", "**15 alerts**", "**7 high, 4 critical**"):
        assert text in GUIDE
    assert "sqlmap/1.7.2#stable (https://sqlmap.org)" in (ROOT / "tests/test_demo_dataset.py").read_text(encoding="utf-8")


def test_guide_never_tells_the_user_to_delete_the_normal_database_blindly():
    assert "Never delete your normal" in GUIDE


def test_guide_and_readme_are_crlf_utf8():
    for name in ("DEMO_GUIDE.md", "README.md"):
        raw = (ROOT / name).read_bytes()
        raw.decode("utf-8")
        assert b"\r\n" in raw and not re.search(rb"(?<!\r)\n", raw)
        assert not raw.startswith(b"\xef\xbb\xbf")
