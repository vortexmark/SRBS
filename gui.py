"""
SRBS Control Center (v3) - every SRBS action as a button, live in your browser.

  python gui.py            -> opens http://127.0.0.1:8080 on this computer only
  python gui.py --lan      -> also reachable from your phone on the same Wi-Fi
                              (prints a link with a secret token; share it with no one)
  python gui.py --port 9000
  Or just double-click "Start SRBS.bat" (Windows).

The page itself lives in web/index.html; this file is the small server behind it.
"""
import argparse
import io
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from contextlib import redirect_stdout
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)  # every module uses relative paths; make them work from anywhere

from modules.escrow import KeyEscrow  # noqa: E402
from modules.results import RESULTS_FILE, read_rows  # noqa: E402
from modules.sandbox import SandboxManager  # noqa: E402
from modules.simulator import BehaviorSimulator  # noqa: E402
from modules.telemetry import TelemetryLogger  # noqa: E402
from modules.validator import PathValidator, SecurityException  # noqa: E402

PY = sys.executable
PAGE_FILE = BASE_DIR / "web" / "index.html"
MARKERS = (b"SRBS_LOCKED::", b"\x00\x00\x00\x00SRBS_WIPER::")
NOTE_NAME = "HOW_TO_RECOVER_SRBS_TEST.txt"
EXFIL_DIR = "stolen_exfiltrated_data"
DEFENDER_LOG = BASE_DIR / "defender_output.log"
HEARTBEAT = BASE_DIR / ".srbs_defender.json"
STOP_FLAG = BASE_DIR / ".srbs_defender_stop"
SLOWMO_FLAG = BASE_DIR / ".srbs_slowmo"
SLOWMO = {"attack_delay_s": 1.5, "restore_delay_s": 2.0}
PROFILES = ["burst", "stealth", "wiper", "exfiltrate"]


def load_config() -> dict:
    return json.loads((BASE_DIR / "config.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Shared state
# --------------------------------------------------------------------------- #
class State:
    lock = threading.Lock()
    job_name = ""
    job_running = False
    job_output = "Ready. Pick an action above."
    job_started = 0.0
    last_attack = ""          # profile of the last attack launched from here
    current_attack = ""       # the attack running right now (the theatre follows it)
    last_run_id = ""
    last_eval = None
    defender_proc = None
    token = None              # set in --lan mode
    server = None
    shutting_down = False


def append_output(text: str):
    with State.lock:
        State.job_output += text


def run_job(name: str, fn) -> bool:
    """Run fn in the background so the page stays live while it works."""
    with State.lock:
        if State.job_running:
            return False
        State.job_name, State.job_running = name, True
        State.job_output, State.job_started = "", time.time()

    def worker():
        try:
            fn()
        except SecurityException as e:
            append_output(f"\n[SECURITY BLOCK] {e}\n")
        except Exception as e:
            append_output(f"\n[ERROR] {e!r}\n")
        finally:
            append_output(f"\n--- finished in {time.time() - State.job_started:.1f} s ---\n")
            with State.lock:
                State.job_running = False

    threading.Thread(target=worker, daemon=True).start()
    return True


def stream_command(args: list[str]) -> int:
    """Run a real command and stream its output into the page."""
    append_output(f">>> python {' '.join(args)}\n")
    proc = subprocess.Popen(
        [PY, "-u", *args], cwd=BASE_DIR, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
    )
    for line in proc.stdout:
        append_output(line)
    proc.wait()
    return proc.returncode


def capture(fn, *a):
    """Run an in-process function and copy what it prints into the page."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        result = fn(*a)
    append_output(buf.getvalue())
    return result


def objects():
    cfg = load_config()
    validator = PathValidator(cfg["sandbox_root"])
    sandbox = SandboxManager(cfg["sandbox_root"], cfg.get("test_corpus", "test_corpus"))
    escrow = KeyEscrow(cfg["escrow_file"])
    telemetry = TelemetryLogger(cfg["telemetry_file"])
    simulator = BehaviorSimulator(validator, telemetry, cfg)
    return cfg, validator, sandbox, escrow, telemetry, simulator


# --------------------------------------------------------------------------- #
# Defender process control (works for a Defender started here OR in a terminal)
# --------------------------------------------------------------------------- #
def heartbeat() -> dict | None:
    try:
        hb = json.loads(HEARTBEAT.read_text(encoding="utf-8"))
        return hb if time.time() - hb.get("ts", 0) < 3.5 else None
    except (OSError, ValueError):
        return None


def own_defender_alive() -> bool:
    p = State.defender_proc
    return p is not None and p.poll() is None


def defender_running() -> bool:
    return own_defender_alive() or heartbeat() is not None


def start_defender():
    if defender_running():
        return
    STOP_FLAG.unlink(missing_ok=True)
    log = open(DEFENDER_LOG, "w", encoding="utf-8")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    State.defender_proc = subprocess.Popen(
        [PY, "-u", "defender.py"], cwd=BASE_DIR, stdout=log, stderr=subprocess.STDOUT,
        creationflags=flags,
    )
    for _ in range(50):  # wait until it has protected the files (heartbeat appears)
        if heartbeat():
            break
        time.sleep(0.1)


def stop_defender():
    if own_defender_alive():
        STOP_FLAG.write_text("stop", encoding="utf-8")  # graceful first
        try:
            State.defender_proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            State.defender_proc.terminate()
            try:
                State.defender_proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                State.defender_proc.kill()
    elif heartbeat():  # a Defender someone started in a terminal
        STOP_FLAG.write_text("stop", encoding="utf-8")
        for _ in range(40):
            if not heartbeat():
                break
            time.sleep(0.1)
    State.defender_proc = None
    HEARTBEAT.unlink(missing_ok=True)


def wait_for_defender_resync(seconds: float = 6.0):
    """After Setup, the Defender re-learns the fresh files; give it a moment."""
    time.sleep(1.0)
    deadline = time.time() + seconds
    while time.time() < deadline:
        hb = heartbeat()
        if hb and hb.get("watching", 0) > 0:
            return
        time.sleep(0.3)


# --------------------------------------------------------------------------- #
# Actions
# --------------------------------------------------------------------------- #
def act_setup():
    _, _, sandbox, *_ = objects()
    append_output(">>> python main.py --setup\n")
    capture(sandbox.reset)
    if defender_running():
        append_output("\n[*] The Defender paused during the reset and is re-learning the fresh files.\n")
        wait_for_defender_resync()


def act_safety():
    _, validator, *_ = objects()
    append_output(">>> python test_safety.py   (traversal check)\n\n")
    try:
        validator.validate("../outside_file.txt")
        append_output("[FAIL] Traversal was NOT blocked!\n")
    except SecurityException as e:
        append_output(f"[SUCCESS] Guardrail blocked an attempt to leave the sandbox:\n{e}\n")


def attack(profile: str):
    State.last_attack = State.current_attack = profile
    try:
        stream_command(["main.py", "--run", "--profile", profile])
    finally:
        State.current_attack = ""
    store = json.loads((BASE_DIR / load_config()["escrow_file"]).read_text(encoding="utf-8"))
    if store:
        State.last_run_id = list(store.keys())[-1]


def act_attack(profile: str):
    attack(profile)
    if SLOWMO_FLAG.exists():
        append_output("\n[i] Slow motion is ON: the Defender repairs each file 2 s after it is hit,\n"
                      "    so this run is not scored (its timings would be wrong). Turn slow motion\n"
                      "    off, or use Run full evaluation, for real numbers.\n")
        return
    if defender_running():
        append_output("\n[i] Defender is armed - giving it 3 s, then scoring it...\n\n")
        time.sleep(3)
        act_evaluate()
    else:
        append_output("\n[i] The Defender was OFF, so the files stay damaged.\n"
                      "    Use 'Unlock all' (or Verify SHA & recover) to get them back.\n")


def act_evaluate(quiet: bool = False):
    if not quiet:
        append_output(">>> python evaluate_defender.py\n")
    proc = subprocess.run([PY, "-u", "evaluate_defender.py", "--json"], cwd=BASE_DIR,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    try:
        State.last_eval = json.loads(proc.stdout)
    except json.JSONDecodeError:
        append_output(proc.stdout + proc.stderr)
        return None
    e = State.last_eval
    append_output(
        f"Attack                : {e['profile'].upper()}  (run {e['run_id']})\n"
        f"Detected & acted on   : {e['detected']}/{e['malicious_actions']} ({e['detection_rate_pct']}%)\n"
        f"Mean / max detect time: {e['mean_time_to_detect_s']} s / {e['max_time_to_detect_s']} s\n"
        f"Incident declared     : {e['incident_declared_after_s']} s after the first hit\n"
        f"Files still damaged   : {len(e['files_still_damaged'])}\n"
        f"False positives       : {e['false_positives']}\n"
        f"Speed-only rule       : {e['speed_only_rule_pct']}% (for comparison)\n"
        + (f"Missed                : {', '.join(e['missed'])}\n" if e["missed"] else "")
        + "Saved to results.csv\n"
    )
    return e


def act_recover(run_id: str):
    cfg, validator, _, escrow, _, simulator = objects()
    run_id = run_id or State.last_run_id
    if run_id:
        append_output(f">>> python main.py --recover {run_id}\n\n")
        try:
            capture(simulator.recover_sandbox, run_id, escrow.retrieve_session(run_id),
                    validator.sandbox_root)
        except Exception as e:
            append_output(f"\n[!] Recovery with run {run_id} stopped early: {e!r}\n"
                          "    (usually a file locked by an EARLIER run - its key is different)\n")
    if damaged_files():
        append_output("\n[*] Some files are still locked - trying every escrowed key.\n")
        act_unlock_all()
    else:
        append_output("\n[OK] Sandbox verified clean - 0 damaged files.\n")


def act_unlock_all():
    append_output(">>> python unlock_all.py\n\n")
    import unlock_all
    capture(unlock_all.unlock_everything)
    left = damaged_files()
    append_output(f"\n[X] Still damaged: {', '.join(left)}\n" if left
                  else "\n[OK] Sandbox verified clean - 0 damaged files.\n")


def benign_ready() -> str | None:
    if not defender_running():
        return "Arm the Defender first - this test measures its false positives."
    hb = heartbeat()
    if hb and hb.get("incident"):
        return ("The Defender is still on high alert from the last attack (30 s). "
                "Wait for the green ARMED status, then try again.")
    return None


def act_benign():
    msg = benign_ready()
    if msg:
        append_output(f"[!] {msg}\n")
        return
    stream_command(["benign_workload.py"])


def act_rules():
    _, _, _, _, telemetry, _ = objects()
    append_output(">>> python main.py --report  &&  python main.py --evaluate\n")
    capture(telemetry.generate_report)
    capture(telemetry.evaluate_rules)


def act_cleanup():
    cfg = load_config()
    d = cfg.get("defender", {})
    quarantine = BASE_DIR / d.get("quarantine_dir", ".srbs_quarantine")
    alerts = BASE_DIR / d.get("alert_log", "defender_alerts.jsonl")
    n = sum(1 for p in quarantine.rglob("*") if p.is_file()) if quarantine.exists() else 0
    if quarantine.exists():
        shutil.rmtree(quarantine, ignore_errors=True)
    if alerts.exists():
        alerts.write_text("", encoding="utf-8")
    append_output(f"[OK] Emptied quarantine ({n} files) and cleared the alert log.\n"
                  "     results.csv and the key escrow were kept.\n")


def act_full_evaluation():
    """Setup -> each attack (Defender armed) -> benign test. One row per run in results.csv."""
    _, _, sandbox, *_ = objects()
    append_output("=== FULL EVALUATION: 4 attacks + benign test, fresh sandbox before each ===\n\n")
    was_slow = SLOWMO_FLAG.exists()
    if was_slow:
        SLOWMO_FLAG.unlink(missing_ok=True)
        append_output("[i] Slow motion paused for the evaluation (real timings only).\n")
    try:
        _full_evaluation(sandbox)
    finally:
        if was_slow:
            SLOWMO_FLAG.write_text(json.dumps(SLOWMO), encoding="utf-8")


def _full_evaluation(sandbox):
    if not defender_running():
        append_output("[*] Arming the Defender...\n")
        start_defender()
    summary = []
    for profile in PROFILES:
        append_output(f"\n--- {profile.upper()} ---\n")
        capture(sandbox.reset)
        wait_for_defender_resync()
        attack(profile)
        time.sleep(3)
        e = act_evaluate(quiet=True)
        if e:
            summary.append((profile, f"{e['detected']}/{e['malicious_actions']}",
                            f"{e['detection_rate_pct']}%", f"{e['mean_time_to_detect_s']} s",
                            str(len(e['files_still_damaged'])), str(e['false_positives']),
                            f"{e['speed_only_rule_pct']}%"))
    append_output("\n--- BENIGN TEST ---\n")
    capture(sandbox.reset)  # a reset also ends the Defender's high-alert period
    wait_for_defender_resync()
    stream_command(["benign_workload.py"])
    capture(sandbox.reset)
    wait_for_defender_resync()

    append_output("\n=== SUMMARY ===\n")
    head = ("attack", "caught", "rate", "mean time", "damaged", "false pos", "speed-only")
    rows = [head, *summary]
    widths = [max(len(r[i]) for r in rows) for i in range(len(head))]
    for r in rows:
        append_output("  ".join(c.ljust(w) for c, w in zip(r, widths)) + "\n")
    append_output("\nAll rows saved to results.csv. Sandbox reset to clean files.\n")


def open_sandbox_folder():
    path = BASE_DIR / load_config()["sandbox_root"]
    path.mkdir(exist_ok=True)
    if os.name == "nt":
        os.startfile(path)  # opens File Explorer on this PC
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


ACTIONS = {
    "setup": act_setup,
    "safety": act_safety,
    **{f"run_{p}": (lambda p=p: act_attack(p)) for p in PROFILES},
    "benign": act_benign,
    "evaluate": act_evaluate,
    "rules": act_rules,
    "unlock_all": act_unlock_all,
    "cleanup": act_cleanup,
    "full_eval": act_full_evaluation,
}


# --------------------------------------------------------------------------- #
# Live status
# --------------------------------------------------------------------------- #
def damaged_files() -> list[str]:
    root = BASE_DIR / load_config()["sandbox_root"]
    out = []
    if root.exists():
        for f in root.rglob("*"):
            if f.is_file() and EXFIL_DIR not in f.parts:
                try:
                    with open(f, "rb") as fh:
                        if fh.read(32).startswith(MARKERS):
                            out.append(f.name)
                except OSError:
                    pass
    return out


def tail(path: Path, n: int) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
    except OSError:
        return []


def status() -> dict:
    cfg = load_config()
    dcfg = cfg.get("defender", {})
    root = BASE_DIR / cfg["sandbox_root"]
    quarantine = BASE_DIR / dcfg.get("quarantine_dir", ".srbs_quarantine")
    hb = heartbeat()
    running = own_defender_alive() or hb is not None
    since = hb.get("started", 0) if hb else 0

    alerts = []
    for line in tail(BASE_DIR / dcfg.get("alert_log", "defender_alerts.jsonl"), 400):
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if datetime.fromisoformat(a["timestamp"]).timestamp() >= since - 1:
            alerts.append(a)
    restored = sum(1 for a in alerts if a["action"] == "restored")
    quarantined = sum(1 for a in alerts if a["action"].startswith("quarantined"))

    events = []
    try:
        events = json.loads((BASE_DIR / cfg["telemetry_file"]).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    writes = [e for e in events if e.get("event_type", "").startswith("HIGH_ENTROPY_WRITE")]
    notes = [e for e in events if e.get("event_type") == "NOTE_DROP"]
    total = len(writes) + len(notes)
    fast = sum(1 for e in writes if e.get("ops_per_sec", 0) > 25)
    all_files = sorted(p for p in root.rglob("*") if p.is_file()) if root.exists() else []
    files = [p for p in all_files if EXFIL_DIR not in p.parts]
    file_list = []
    for p in all_files[:80]:
        try:
            with open(p, "rb") as fh:
                locked = fh.read(32).startswith(MARKERS)
            size = p.stat().st_size
        except OSError:
            continue
        file_list.append({"rel": p.relative_to(root).as_posix(), "name": p.name, "size": size,
                          "locked": locked, "stolen": EXFIL_DIR in p.parts})

    with State.lock:
        job = {"name": State.job_name, "running": State.job_running, "output": State.job_output[-60000:]}

    return {
        "damaged": damaged_files(),
        "file_list": file_list,
        "slowmo": SLOWMO_FLAG.exists(),
        "current_attack": State.current_attack,
        "files": len(files),
        "note": (root / NOTE_NAME).exists(),
        "exfil": (root / EXFIL_DIR).exists() and any(p.is_file() for p in (root / EXFIL_DIR).rglob("*")),
        "defender": {
            "running": running,
            "external": running and not own_defender_alive(),
            "incident": bool(hb and hb.get("incident")),
            "watching": hb.get("watching", 0) if hb else 0,
            "canaries": hb.get("canaries", 0) if hb else 0,
            "restored": restored,
            "quarantined": quarantined,
            "log": tail(DEFENDER_LOG, 40),
        },
        "quarantine_files": sum(1 for p in quarantine.rglob("*") if p.is_file()) if quarantine.exists() else 0,
        "alerts": list(reversed(alerts[-40:])),
        "job": job,
        "last_attack": State.last_attack or (events[0].get("profile", "") if events else ""),
        "run_id": State.last_run_id or (events[0].get("run_id", "") if events else ""),
        "speed_only_pct": round(100 * fast / total, 1) if total else None,
        "eval": State.last_eval,
        "history": list(reversed(read_rows()))[:12],
        "benign_block": benign_ready(),
    }


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code: int, body, ctype: str, extra: dict | None = None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _authorised(self, params) -> bool:
        if State.token is None:
            return True
        return secrets.compare_digest(params.get("t", [""])[0], State.token)

    def do_GET(self):
        url = urlparse(self.path)
        params = parse_qs(url.query)
        if not self._authorised(params):
            return self._send(403, "Forbidden: open the link printed by gui.py (it has ?t=...)",
                              "text/plain; charset=utf-8")
        if url.path == "/":
            page = PAGE_FILE.read_text(encoding="utf-8").replace("__TOKEN__", State.token or "")
            return self._send(200, page, "text/html; charset=utf-8")
        if url.path == "/api/status":
            return self._send(200, json.dumps(status()), "application/json")
        if url.path == "/results.csv":
            data = RESULTS_FILE.read_bytes() if RESULTS_FILE.exists() else b"no results yet\n"
            return self._send(200, data, "text/csv; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="results.csv"'})
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        url = urlparse(self.path)
        params = parse_qs(url.query)
        if not self._authorised(params):
            return self._send(403, '{"ok":false}', "application/json")
        action = params.get("action", [""])[0]
        ok, msg = True, ""
        if action == "defender_start":
            threading.Thread(target=start_defender, daemon=True).start()
        elif action == "defender_stop":
            threading.Thread(target=stop_defender, daemon=True).start()
        elif action == "slowmo_on":
            SLOWMO_FLAG.write_text(json.dumps(SLOWMO), encoding="utf-8")
        elif action == "slowmo_off":
            SLOWMO_FLAG.unlink(missing_ok=True)
        elif action == "open_folder":
            try:
                open_sandbox_folder()
            except Exception as e:
                ok, msg = False, f"Could not open File Explorer: {e}"
        elif action == "shutdown":
            State.shutting_down = True
            threading.Thread(target=shutdown, daemon=True).start()
        elif action == "recover":
            run_id = params.get("run_id", [""])[0].strip()
            ok = run_job("recover", lambda: act_recover(run_id))
        elif action in ACTIONS:
            ok = run_job(action, ACTIONS[action])
        else:
            ok, msg = False, "Unknown action."
        if not ok and not msg:
            msg = "Another operation is still running - wait for it to finish."
        self._send(200, json.dumps({"ok": ok, "msg": msg}), "application/json")


def shutdown():
    time.sleep(0.4)  # let the page receive its answer first
    print("\n[*] Shut down requested from the page - stopping the Defender...")
    stop_defender()
    print("[*] SRBS is off. You can close the browser tab.")
    State.server.shutdown()


def lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))  # no packets are sent; just picks the Wi-Fi interface
            return s.getsockname()[0]
    except OSError:
        return "YOUR-PC-IP"


def srbs_already_on(port: int) -> bool:
    """Is the thing on this port another copy of SRBS?"""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=2) as r:
            return "job" in json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code == 403 and b"gui.py" in e.read()
    except Exception:
        return False


def main():
    ap = argparse.ArgumentParser(description="SRBS Control Center")
    ap.add_argument("--lan", action="store_true", help="allow phones on the same Wi-Fi")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()

    SLOWMO_FLAG.unlink(missing_ok=True)  # always start at real speed
    host = "0.0.0.0" if args.lan else "127.0.0.1"
    port = args.port
    for attempt in range(10):
        try:
            State.server = ThreadingHTTPServer((host, port), Handler)
            break
        except OSError:
            if srbs_already_on(port):
                url = f"http://127.0.0.1:{port}/?notice=already-running"
                print(f"[i] SRBS is already running at http://127.0.0.1:{port} - opening that "
                      "window instead of starting a second copy.")
                if not args.no_browser:
                    webbrowser.open(url)
                return
            print(f"[i] Port {port} is used by another program - trying {port + 1}.")
            port += 1
    else:
        sys.exit("[X] Could not find a free port between 8080 and 8089.")

    local = f"http://127.0.0.1:{port}"
    if args.lan:
        State.token = secrets.token_urlsafe(9)
        local += f"/?t={State.token}"
        print(f"[+] Phone link (same Wi-Fi): http://{lan_ip()}:{port}/?t={State.token}")
        print("    Keep this link private - anyone with it can run the simulator.")
    print(f"[+] SRBS Control Center: {local}")
    print("    Use the SHUT DOWN button on the page to stop everything.")
    if not args.no_browser:
        webbrowser.open(local)
    try:
        State.server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
        stop_defender()
    finally:
        State.server.server_close()


if __name__ == "__main__":
    main()
