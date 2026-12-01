"""
results.csv - one row per evaluation, so every run is kept for Chapter 4.

Re-evaluating the same Run ID replaces its row instead of adding a duplicate.
Open the file in Excel to make charts.
"""
import csv
from datetime import datetime
from pathlib import Path

RESULTS_FILE = Path(__file__).resolve().parent.parent / "results.csv"
COLUMNS = [
    "timestamp", "run_id", "profile", "malicious_actions", "detected", "detection_rate_pct",
    "mean_time_to_detect_s", "max_time_to_detect_s", "incident_after_s",
    "files_still_damaged", "false_positives", "speed_only_rule_pct",
]


def read_rows() -> list[dict]:
    if not RESULTS_FILE.exists():
        return []
    with open(RESULTS_FILE, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def save_row(row: dict):
    row = {k: ("" if row.get(k) is None else row.get(k)) for k in COLUMNS}
    row["timestamp"] = row["timestamp"] or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rows = [r for r in read_rows() if r.get("run_id") != row["run_id"]]
    rows.append(row)
    with open(RESULTS_FILE, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
