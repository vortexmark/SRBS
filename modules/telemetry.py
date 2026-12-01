import html
import json
import time
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

class TelemetryLogger:
    def __init__(self, log_file: str = "telemetry.json"):
        self.log_path = Path(log_file).resolve()
        self.events = []
        self.start_time = None
        self.profile = "burst"

    def start_session(self, run_id: str, profile: str = "burst"):
        self.start_time = time.perf_counter()
        self.profile = profile
        self.log_event(run_id, "SESSION_START", "N/A", status=f"PROFILE:{profile.upper()}")

    def log_event(
        self,
        run_id: str,
        event_type: str,
        target_path: str,
        status: str = "SUCCESS",
        bytes_processed: int = 0,
        orig_entropy: float = 0.0,
        new_entropy: float = 0.0
    ):
        elapsed = time.perf_counter() - self.start_time if self.start_time else 0.0
        ops_per_sec = round((len(self.events) + 1) / elapsed, 2) if elapsed > 0 else 0.0
        entropy_delta = round(new_entropy - orig_entropy, 4)

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_id": run_id,
            "profile": self.profile,
            "event_type": event_type,
            "target_path": str(target_path),
            "bytes_processed": bytes_processed,
            "orig_entropy": orig_entropy,
            "new_entropy": new_entropy,
            "entropy_delta": entropy_delta,
            "cumulative_ops": len(self.events) + 1,
            "ops_per_sec": ops_per_sec,
            "status": status
        }
        self.events.append(event)

    def save_logs(self):
        with open(self.log_path, "w", encoding="utf-8") as f:
            json.dump(self.events, f, indent=4)
        print(f"[+] Telemetry saved ({len(self.events)} events) to: {self.log_path}")

    def generate_report(self):
        if not self.log_path.exists():
            print("[!] No telemetry log found. Run 'python main.py --run' first.")
            return

        events = json.loads(self.log_path.read_text(encoding="utf-8"))
        run_id = events[0].get("run_id", "UNKNOWN")
        profile = events[0].get("profile", "unknown").upper()
        peak_ops = max((e.get("ops_per_sec", 0.0) for e in events), default=0.0)
        final_ops = events[-1].get("ops_per_sec", 0.0)

        print("\n" + "=" * 72)
        print(f" SRBS TELEMETRY REPORT | Run ID: {run_id} | Profile: {profile}")
        print("=" * 72)
        print(f" Total Logged Events : {len(events)}")
        print(f" Peak Velocity       : {peak_ops} ops/sec")
        print(f" Average Velocity    : {final_ops} ops/sec")
        print("-" * 72)
        print(f" {'Target Artifact':<32} | {'Orig Ent':<10} | {'Sim Ent':<10} | {'Delta'}")
        print("-" * 72)

        for e in events:
            if e.get("event_type", "").startswith("HIGH_ENTROPY_WRITE"):
                target = e.get("target_path", "")
                orig_e = e.get("orig_entropy", 0.0)
                new_e = e.get("new_entropy", 0.0)
                delta = e.get("entropy_delta", 0.0)
                print(f" {target:<32} | {orig_e:<10.4f} | {new_e:<10.4f} | +{delta:.4f}")

        print("=" * 72 + "\n")

    def evaluate_rules(self):
        if not self.log_path.exists():
            print("[!] No telemetry log found. Run 'python main.py --run' first.")
            return

        events = json.loads(self.log_path.read_text(encoding="utf-8"))
        write_events = [e for e in events if e.get("event_type", "").startswith("HIGH_ENTROPY_WRITE")]
        note_events = [e for e in events if e.get("event_type") == "NOTE_DROP"]
        total_malicious_actions = len(write_events) + len(note_events)

        if total_malicious_actions == 0:
            print("[!] No write events found to evaluate.")
            return

        baseline_hits = sum(1 for e in write_events if e.get("ops_per_sec", 0.0) > 25.0)
        calibrated_hits = sum(1 for e in write_events if e.get("entropy_delta", 0.0) > 0.25) + len(note_events)

        base_rate = round((baseline_hits / total_malicious_actions) * 100, 1)
        cal_rate = round((calibrated_hits / total_malicious_actions) * 100, 1)
        profile = events[0].get("profile", "unknown").upper()

        print("\n" + "=" * 72)
        print(f" EDR/IDS CALIBRATION EVALUATION | Active Profile: {profile}")
        print("=" * 72)
        print(f" Simulated Ransomware Actions : {total_malicious_actions}")
        print(f" [BEFORE] Untuned Rule (Velocity > 25 ops/s)     : {baseline_hits}/{total_malicious_actions} detected ({base_rate}%)")
        print(f" [AFTER]  SRBS-Tuned Rule (Entropy + Canary)     : {calibrated_hits}/{total_malicious_actions} detected ({cal_rate}%)")
        print("-" * 72)
        print(f" Calibration Improvement      : +{round(cal_rate - base_rate, 1)}% detection accuracy")
        print("=" * 72 + "\n")

    def generate_dashboard(self, output_html: str = "srbs_dashboard.html"):
        """Generates a standalone, zero-dependency HTML visual SOC dashboard and opens it."""
        if not self.log_path.exists():
            print("[!] No telemetry log found. Run 'python main.py --run' first.")
            return

        events = json.loads(self.log_path.read_text(encoding="utf-8"))
        write_events = [e for e in events if e.get("event_type", "").startswith("HIGH_ENTROPY_WRITE")]
        note_events = [e for e in events if e.get("event_type") == "NOTE_DROP"]
        total_actions = len(write_events) + len(note_events)

        run_id = events[0].get("run_id", "UNKNOWN")
        profile = events[0].get("profile", "unknown").upper()
        peak_ops = max((e.get("ops_per_sec", 0.0) for e in events), default=0.0)

        baseline_hits = sum(1 for e in write_events if e.get("ops_per_sec", 0.0) > 25.0)
        calibrated_hits = sum(1 for e in write_events if e.get("entropy_delta", 0.0) > 0.25) + len(note_events)
        base_rate = round((baseline_hits / total_actions) * 100, 1) if total_actions else 0.0
        cal_rate = round((calibrated_hits / total_actions) * 100, 1) if total_actions else 0.0

        rows_html = ""
        for e in write_events:
            orig_pct = round((e["orig_entropy"] / 8.0) * 100, 1)
            new_pct = round((e["new_entropy"] / 8.0) * 100, 1)
            rows_html += f"""
            <tr>
                <td><strong>{html.escape(str(e['target_path']))}</strong></td>
                <td>{e['bytes_processed']} B</td>
                <td>
                    <div class="bar-wrap"><div class="bar-orig" style="width:{orig_pct}%"></div></div>
                    <span class="mono">{e['orig_entropy']:.4f}</span>
                </td>
                <td>
                    <div class="bar-wrap"><div class="bar-sim" style="width:{new_pct}%"></div></div>
                    <span class="mono">{e['new_entropy']:.4f} / 8.0</span>
                </td>
                <td class="delta">+{e['entropy_delta']:.4f}</td>
                <td>{e['ops_per_sec']} ops/s</td>
            </tr>"""

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SRBS Telemetry & EDR Calibration Dashboard</title>
<style>
    body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 16px; margin-bottom: 24px; }}
    .badge {{ background: #1e293b; border: 1px solid #38bdf8; color: #38bdf8; padding: 6px 14px; border-radius: 6px; font-weight: 600; }}
    .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }}
    .card {{ background: #1e293b; padding: 18px; border-radius: 8px; border: 1px solid #334155; }}
    .card h4 {{ margin: 0 0 8px 0; color: #94a3b8; font-size: 13px; text-transform: uppercase; }}
    .card .val {{ font-size: 26px; font-weight: 700; color: #f8fafc; }}
    .card .sub {{ font-size: 12px; color: #38bdf8; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid #334155; font-size: 14px; }}
    th {{ background: #0f172a; color: #94a3b8; text-transform: uppercase; font-size: 12px; }}
    .bar-wrap {{ width: 120px; height: 8px; background: #334155; border-radius: 4px; display: inline-block; margin-right: 8px; vertical-align: middle; }}
    .bar-orig {{ height: 100%; background: #38bdf8; border-radius: 4px; }}
    .bar-sim {{ height: 100%; background: #f43f5e; border-radius: 4px; }}
    .delta {{ color: #4ade80; font-weight: 700; font-family: monospace; }}
    .mono {{ font-family: monospace; font-size: 13px; }}
</style>
</head>
<body>
    <div class="header">
        <div>
            <h1 style="margin:0; font-size:22px;">SRBS: Safe Ransomware Behaviour Simulator — SOC Telemetry View</h1>
            <p style="margin:4px 0 0 0; color:#94a3b8; font-size:14px;">Offline Static Analysis & EDR Rule Calibration Report</p>
        </div>
        <div class="badge">Run ID: {html.escape(str(run_id))} | Profile: {html.escape(str(profile))}</div>
    </div>
    <div class="cards">
        <div class="card"><h4>Total Logged Events</h4><div class="val">{len(events)}</div><div class="sub">100% Sandbox Confined</div></div>
        <div class="card"><h4>Peak File Velocity</h4><div class="val">{peak_ops} ops/s</div><div class="sub">I/O Throughput</div></div>
        <div class="card"><h4>Untuned EDR Detection</h4><div class="val" style="color:#f43f5e;">{base_rate}%</div><div class="sub">Velocity Rule (>25 ops/s)</div></div>
        <div class="card"><h4>SRBS-Calibrated Detection</h4><div class="val" style="color:#4ade80;">{cal_rate}%</div><div class="sub">Entropy Delta + Canary Rule</div></div>
    </div>
    <table>
        <thead>
            <tr>
                <th>Target Artifact</th>
                <th>Size</th>
                <th>Baseline Entropy (Plaintext)</th>
                <th>Simulated Entropy (Raw AES)</th>
                <th>Entropy Delta</th>
                <th>Velocity</th>
            </tr>
        </thead>
        <tbody>{rows_html}</tbody>
    </table>
</body>
</html>"""

        out_path = Path(output_html).resolve()
        out_path.write_text(html_content, encoding="utf-8")
        print(f"[+] Visual SOC Dashboard generated at: {out_path}")
        webbrowser.open(out_path.as_uri())