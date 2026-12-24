"""
Normal, NON-malicious user activity in the sandbox - used to measure the
defender's FALSE POSITIVE rate. Run it while defender.py is running.
A good defender should take no action ('restored' / 'quarantined') on any of this.

    python benign_workload.py
"""
import json
import shutil
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from modules.results import save_row
from modules.validator import PathValidator, SecurityException, load_config

BASE_DIR = Path(__file__).resolve().parent
CFG = load_config()
SANDBOX = Path(CFG["sandbox_root"])
ALERTS = Path(CFG["defender"]["alert_log"])


STEPS = []


def step(msg):
    STEPS.append(msg)
    print(f"  [benign] {msg}")
    time.sleep(0.4)


def main():
    PathValidator(CFG["sandbox_root"]).assert_tree_safe()
    start = datetime.now(timezone.utc)
    print("[*] Running benign workload...")

    log = SANDBOX / "data" / "system_logs.txt"
    if log.exists():
        with open(log, "a", encoding="utf-8") as f:
            f.write("2026-12-01 INFO: Backup job completed.\n" * 5)
        step("appended lines to system_logs.txt")

    # Works whether or not an earlier run already renamed the report
    rep = SANDBOX / "documents" / "quarterly_report.txt"
    final = rep.with_name("quarterly_report_final.txt")
    current = rep if rep.exists() else final
    if current.exists():
        current.write_text(current.read_text(encoding="utf-8").replace("Q3", "Q4"), encoding="utf-8")
        step(f"edited {current.name} (Q3 -> Q4)")

    csv = SANDBOX / "data" / "employee_records.csv"
    if csv.exists():
        with open(csv, "a", encoding="utf-8") as f:
            f.write("999,New_Hire,Field Ops,Mentor\n")
        step("added a row to employee_records.csv")

    notes = SANDBOX / "documents" / "meeting_notes.txt"
    notes.write_text("Agenda: peer mentor schedule, fuel budget.\n" * 20, encoding="utf-8")
    step("created meeting_notes.txt")

    # A real compressed file (high entropy BY NATURE) - must not be mistaken for encryption
    z = SANDBOX / "documents" / "field_photos_archive.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme.txt", "Field photos index\n" * 50)
        zf.writestr("blob.bin", bytes(range(256)) * 400)
    step("created a .zip archive (naturally high entropy)")

    img = SANDBOX / "images" / "network_diagram.png"
    if img.exists():
        shutil.copy2(img, SANDBOX / "images" / "network_diagram_v2.png")
        step("made ONE copy of network_diagram.png")

    if rep.exists() and not final.exists():
        rep.rename(final)
        step("renamed quarterly_report.txt -> quarterly_report_final.txt")
    elif final.exists() and not rep.exists():
        final.rename(rep)
        step("renamed quarterly_report_final.txt -> quarterly_report.txt")

    notes.unlink()
    step("deleted meeting_notes.txt")

    time.sleep(1.0)
    acting = []
    if ALERTS.exists():
        for line in ALERTS.read_text(encoding="utf-8").splitlines():
            a = json.loads(line)
            if datetime.fromisoformat(a["timestamp"]) >= start and a["severity"] != "INFO":
                acting.append(a)
    print(f"\n[=] Benign actions: {len(STEPS)} | Defender interventions (false positives): {len(acting)}")
    save_row({"run_id": "benign-" + start.strftime("%H%M%S"), "profile": "benign",
              "malicious_actions": 0, "detected": "", "files_still_damaged": 0,
              "false_positives": len(acting)})
    print("[=] Saved to results.csv")
    for a in acting:
        print(f"    FP -> {a['path']} {a['reasons']} {a['action']}")


if __name__ == "__main__":
    try:
        main()
    except SecurityException as e:
        raise SystemExit(f"[SECURITY BLOCK] {e}")
