import argparse
import json
import sys
import webbrowser
from pathlib import Path

from modules.escrow import KeyEscrow
from modules.sandbox import SandboxManager
from modules.simulator import BehaviorSimulator
from modules.telemetry import TelemetryLogger
from modules.validator import PROJECT_DIR, PathValidator, SecurityException, load_config


def main():
    parser = argparse.ArgumentParser(
        description="Safe Adversarial & Ransomware Behaviour Simulator (SRBS)"
    )
    parser.add_argument("--setup", action="store_true", help="Reset the sandbox with fresh copies from test_corpus/")
    parser.add_argument("--run", action="store_true", help="Execute an adversarial simulation profile")
    parser.add_argument(
        "--profile",
        type=str,
        default="stealth",
        choices=["stealth", "burst", "wiper", "exfiltrate"],
        help="Attack behavior profile to simulate",
    )
    parser.add_argument("--report", action="store_true", help="Print terminal telemetry report")
    parser.add_argument("--evaluate", action="store_true", help="Compare Untuned vs. Calibrated EDR rules")
    parser.add_argument("--dashboard", action="store_true", help="Generate and open visual HTML dashboard")
    parser.add_argument("--recover", type=str, metavar="RUN_ID", help="Decrypt and verify files using Run ID")

    args = parser.parse_args()
    try:
        config = load_config()
    except SecurityException as e:
        print(f"[SECURITY BLOCK] {e}")
        sys.exit(1)
    sandbox_root = config["sandbox_root"]

    # Demo "slow motion" (set from the GUI): pace the attack so it can be watched in
    # File Explorer. Only the timing changes; never used for evaluations.
    slowmo = PROJECT_DIR / ".srbs_slowmo"
    if args.run and slowmo.exists():
        pause = json.loads(slowmo.read_text(encoding="utf-8")).get("attack_delay_s", 1.5)
        for prof in config.get("profiles", {}).values():
            prof["delay_seconds"] = max(prof.get("delay_seconds", 0), pause)
        print(f"[i] Slow motion ON: {pause} s between files (demo pacing, not for evaluation).")

    try:
        validator = PathValidator(sandbox_root)
        sandbox = SandboxManager(sandbox_root, config.get("test_corpus", "test_corpus"))
        escrow = KeyEscrow(config["escrow_file"])
        telemetry = TelemetryLogger(config["telemetry_file"])
        simulator = BehaviorSimulator(validator, telemetry, config)

        if args.setup:
            print("[*] Resetting isolated SRBS sandbox environment...")
            sandbox.reset()
            print(f"[+] Sandbox ready at: {Path(sandbox_root).resolve()}")

        elif args.run:
            files = sandbox.list_files(config.get("artifact_extension", ".srbs_sim"))
            if not files:
                sandbox.reset()
                files = sandbox.list_files(config.get("artifact_extension", ".srbs_sim"))

            print(f"[*] Launching SRBS Simulation | Profile: {args.profile.upper()}")
            run_id, key = escrow.create_session_key(files, args.profile)
            simulator.run_simulation(run_id, key, files, args.profile)
            print(f"\n[+] Simulation Complete | Run ID: {run_id}")
            print(f"[*] To restore files manually, run: python main.py --recover {run_id}")

        elif args.report:
            telemetry.generate_report()

        elif args.evaluate:
            telemetry.evaluate_rules()

        elif args.dashboard:
            dashboard_path = Path(config.get("dashboard_file", "dashboard.html"))
            telemetry.generate_dashboard(dashboard_path)
            print(f"[+] Dashboard generated: {dashboard_path.resolve()}")
            webbrowser.open(dashboard_path.resolve().as_uri())

        elif args.recover:
            print(f"[*] Initiating Key Escrow recovery for Run ID: {args.recover}...")
            session_data = escrow.retrieve_session(args.recover)
            validator.assert_tree_safe()
            simulator.recover_sandbox(args.recover, session_data, validator.sandbox_root)

        else:
            parser.print_help()

    except SecurityException as e:
        print(f"[SECURITY BLOCK] {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()