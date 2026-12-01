"""
Scores the LIVE defender against the simulator's ground truth.

  ground truth : telemetry.json        (what the simulator actually did)
  detections   : defender_alerts.jsonl (what defender.py actually caught)

Metrics: detection rate, mean / max time-to-detect, files still damaged after
the run, time until an incident was declared, and false positives.

Usage (defender.py must be running during the attack):
    python main.py --run --profile stealth
    python evaluate_defender.py
"""
import json
import sys
from datetime import datetime
from pathlib import Path

from modules.results import save_row

BASE_DIR = Path(__file__).resolve().parent
CFG = json.loads((BASE_DIR / "config.json").read_text(encoding="utf-8"))
DCFG = CFG.get("defender", {})
TELEMETRY = BASE_DIR / CFG.get("telemetry_file", "telemetry.json")
ALERTS = BASE_DIR / DCFG.get("alert_log", "defender_alerts.jsonl")
SANDBOX = BASE_DIR / CFG.get("sandbox_root", "sandbox_dir")
GRACE_SECONDS = 30  # alerts this long after the last attack event still count
MARKERS = (b"SRBS_LOCKED::", b"\x00\x00\x00\x00SRBS_WIPER::")


def ts(s: str) -> float:
    return datetime.fromisoformat(s).timestamp()


def main(as_json: bool = False):
    if not TELEMETRY.exists() or not ALERTS.exists():
        sys.exit("[!] Need telemetry.json and defender_alerts.jsonl - run defender.py, then an attack.")

    events = json.loads(TELEMETRY.read_text(encoding="utf-8"))
    start = ts(events[0]["timestamp"])
    end = ts(events[-1]["timestamp"]) + GRACE_SECONDS
    profile = events[0].get("profile", "?")
    run_id = events[0].get("run_id", "?")

    # Ground truth: each malicious action -> (time, file name the defender should flag)
    truth = []
    read_at = {}  # the simulator reads a file just before copying/encrypting it
    for e in events:
        et = e.get("event_type", "")
        if et == "FILE_READ":
            read_at[e["target_path"]] = ts(e["timestamp"])
        elif et.startswith("HIGH_ENTROPY_WRITE"):
            truth.append((ts(e["timestamp"]), e["target_path"], "tamper"))
            if "EXFIL" in et:
                # The stolen copy is written BEFORE the (slow) encryption of the original,
                # so time it from the read, not from the encrypted write.
                t0 = read_at.get(e["target_path"], ts(e["timestamp"]))
                truth.append((t0, f"STOLEN_{e['target_path']}", "exfil"))
        elif et == "NOTE_DROP":
            truth.append((ts(e["timestamp"]), e["target_path"], "note"))

    alerts = [json.loads(l) for l in ALERTS.read_text(encoding="utf-8").splitlines() if l.strip()]
    alerts = [a for a in alerts if start <= ts(a["timestamp"]) <= end]
    acting = [a for a in alerts if a["severity"] != "INFO" and a["event"] != "INCIDENT_DECLARED"]

    detected, latencies, missed = 0, [], []
    for t, name, kind in truth:
        hits = [a for a in acting if a["file_name"] == name and ts(a["timestamp"]) >= t - 1]
        if hits:
            detected += 1
            latencies.append(max(0.0, ts(hits[0]["timestamp"]) - t))
        else:
            missed.append(f"{name} ({kind})")

    truth_names = {n for _, n, _ in truth}
    false_pos = [a for a in acting if a["file_name"] not in truth_names]
    incident = next((a for a in alerts if a["event"] == "INCIDENT_DECLARED"), None)
    first_hit = min((t for t, _, k in truth if k == "tamper"), default=start)
    if incident is None and acting and acting[0].get("incident_active"):
        incident = {"timestamp": datetime.fromtimestamp(first_hit).astimezone().isoformat()}  # already in incident mode from an earlier run

    still_damaged = [
        p.name for p in SANDBOX.rglob("*")
        if p.is_file() and p.read_bytes()[:20].startswith(MARKERS)
    ]

    rate = round(100 * detected / len(truth), 1) if truth else 0.0
    # The "untuned" baseline many simple tools use: alert above 25 file ops per second
    writes = [e for e in events if e.get("event_type", "").startswith("HIGH_ENTROPY_WRITE")]
    notes = [e for e in events if e.get("event_type") == "NOTE_DROP"]
    fast = sum(1 for e in writes if e.get("ops_per_sec", 0) > 25)
    speed_only = round(100 * fast / (len(writes) + len(notes)), 1) if (writes or notes) else 0.0
    result = {
        "run_id": run_id,
        "profile": profile,
        "malicious_actions": len(truth),
        "detected": detected,
        "detection_rate_pct": rate,
        "mean_time_to_detect_s": round(sum(latencies) / len(latencies), 3) if latencies else None,
        "max_time_to_detect_s": round(max(latencies), 3) if latencies else None,
        "incident_declared_after_s": round(ts(incident["timestamp"]) - first_hit, 3) if incident else None,
        "files_still_damaged": still_damaged,
        "false_positives": len(false_pos),
        "missed": missed,
        "speed_only_rule_pct": speed_only,
    }
    save_row({
        "run_id": run_id, "profile": profile, "malicious_actions": len(truth),
        "detected": detected, "detection_rate_pct": rate,
        "mean_time_to_detect_s": result["mean_time_to_detect_s"],
        "max_time_to_detect_s": result["max_time_to_detect_s"],
        "incident_after_s": result["incident_declared_after_s"],
        "files_still_damaged": len(still_damaged), "false_positives": len(false_pos),
        "speed_only_rule_pct": speed_only,
    })
    if as_json:
        print(json.dumps(result, indent=2))
        return result

    print("\n" + "=" * 72)
    print(f" LIVE DEFENDER EVALUATION | Run ID: {run_id} | Profile: {profile.upper()}")
    print("=" * 72)
    print(f" Malicious actions (ground truth) : {len(truth)}")
    print(f" Detected & acted on             : {detected}  ({rate}%)")
    print(f" Mean / max time-to-detect       : {result['mean_time_to_detect_s']}s / {result['max_time_to_detect_s']}s")
    print(f" Incident declared after         : {result['incident_declared_after_s']}s")
    print(f" Files still damaged after run   : {len(still_damaged)} {still_damaged or ''}")
    print(f" False positives in window       : {len(false_pos)}")
    print(f" Speed-only rule (>25 ops/s)     : {speed_only}%  (for comparison)")
    print(f" Saved to results.csv")
    if missed:
        print(f" Missed                          : {', '.join(missed)}")
    print("=" * 72 + "\n")
    return result


if __name__ == "__main__":
    main(as_json="--json" in sys.argv)
