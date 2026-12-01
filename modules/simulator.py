import base64
import math
import shutil
import time
from collections import Counter
from pathlib import Path
from cryptography.fernet import Fernet
from modules.validator import PathValidator
from modules.telemetry import TelemetryLogger
from modules.escrow import KeyEscrow

class BehaviorSimulator:
    def __init__(self, validator: PathValidator, telemetry: TelemetryLogger, config: dict):
        self.validator = validator
        self.telemetry = telemetry
        self.config = config
        self.target_exts = [ext.lower() for ext in config.get("target_extensions", [])]

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        length = len(data)
        return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 4)

    def run_simulation(self, run_id: str, key: bytes, files: list[Path], profile_name: str = "burst"):
        profiles = self.config.get("profiles", {})
        profile = profiles.get(profile_name, profiles.get("burst", {}))
        delay = profile.get("delay_seconds", 0.0)
        mode = profile.get("mode", "full")
        partial_bytes = profile.get("partial_bytes", 512)
        drop_note = profile.get("drop_note", True)

        cipher = Fernet(key)
        self.telemetry.start_session(run_id, profile_name)

        exfil_dir = self.validator.sandbox_root / "stolen_exfiltrated_data"
        if mode == "exfiltrate":
            exfil_dir.mkdir(parents=True, exist_ok=True)

        for file_path in files:
            # Case-insensitive extension check so .JPG, .PNG, .jpg all get attacked
            if self.target_exts and file_path.suffix.lower() not in self.target_exts:
                continue
            if "stolen_exfiltrated_data" in file_path.parts:
                continue

            safe_source = self.validator.validate(file_path)
            raw_data = safe_source.read_bytes()

            # Skip if already attacked in a previous unrecovered run
            if raw_data.startswith(b"SRBS_LOCKED::") or raw_data.startswith(b"\x00\x00\x00\x00SRBS_WIPER::"):
                continue

            orig_entropy = self.calculate_entropy(raw_data)

            self.telemetry.log_event(
                run_id=run_id,
                event_type="FILE_READ",
                target_path=safe_source.name,
                bytes_processed=len(raw_data),
                orig_entropy=orig_entropy,
                new_entropy=orig_entropy
            )

            # 1. WIPER / SABOTAGE ATTACK (Destroys header with null bytes so images/docs break)
            if mode == "wiper":
                cut = min(len(raw_data), partial_bytes)
                saved_header = base64.urlsafe_b64decode(cipher.encrypt(raw_data[:cut]))
                dead_zeroes = b"\x00" * 256
                simulated_payload = (
                    b"\x00\x00\x00\x00SRBS_WIPER::" + saved_header + b"::END_HDR::" + dead_zeroes + raw_data[cut:]
                )
                event_label = "HIGH_ENTROPY_WRITE (WIPER_SABOTAGE)"

            # 2. EXFILTRATION / SPYWARE ATTACK (Steals file to stolen_exfiltrated_data + tampers original)
            elif mode == "exfiltrate":
                stolen_copy = self.validator.validate(exfil_dir / f"STOLEN_{safe_source.name}")
                stolen_copy.write_bytes(raw_data)
                raw_cipher = base64.urlsafe_b64decode(cipher.encrypt(raw_data))
                simulated_payload = b"SRBS_LOCKED::" + raw_cipher
                event_label = "HIGH_ENTROPY_WRITE (EXFIL_AND_TAMPER)"

            # 3. RANSOMWARE ATTACK (Full in-place AES encryption)
            else:
                raw_cipher = base64.urlsafe_b64decode(cipher.encrypt(raw_data))
                simulated_payload = b"SRBS_LOCKED::" + raw_cipher
                event_label = f"HIGH_ENTROPY_WRITE ({mode.upper()})"

            new_entropy = self.calculate_entropy(simulated_payload)

            # OVERWRITE THE ACTUAL FILE IN PLACE SO IT BREAKS WHEN OPENED
            safe_source.write_bytes(simulated_payload)

            self.telemetry.log_event(
                run_id=run_id,
                event_type=event_label,
                target_path=safe_source.name,
                bytes_processed=len(simulated_payload),
                orig_entropy=orig_entropy,
                new_entropy=new_entropy
            )

            if delay > 0:
                time.sleep(delay)

        if drop_note:
            note_path = self.validator.validate(self.validator.sandbox_root / "HOW_TO_RECOVER_SRBS_TEST.txt")
            note_text = (
                f"=== SAFE ADVERSARIAL BEHAVIOUR SIMULATOR (SRBS) ===\n"
                f"Attack Vector  : {profile_name.upper()}\n"
                f"Session Run ID : {run_id}\n"
                f"Your sandbox files have been directly modified by this simulation.\n"
                f"To restore all files and verify SHA-256 integrity, run:\n"
                f"python main.py --recover {run_id}\n"
            )
            note_path.write_text(note_text, encoding="utf-8")
            self.telemetry.log_event(
                run_id=run_id,
                event_type="NOTE_DROP",
                target_path=note_path.name,
                bytes_processed=len(note_text)
            )

        self.telemetry.save_logs()
        print(f"[+] Attack simulation '{run_id}' (Vector: {profile_name}) modified files in-place.")

    def recover_sandbox(self, run_id: str, session_data: dict, sandbox_root: Path):
        """Restores in-place attacked files back to their original state and checks SHA-256."""
        key = session_data["key"].encode("utf-8")
        expected_hashes = session_data.get("original_sha256", {})
        cipher = Fernet(key)

        exfil_dir = sandbox_root / "stolen_exfiltrated_data"
        if exfil_dir.exists():
            shutil.rmtree(self.validator.validate(exfil_dir))
            print("  [OK] Cleaned up stolen_exfiltrated_data staging folder.")

        verified_count = 0
        all_files = [p for p in sandbox_root.rglob("*") if p.is_file() and p.name != "HOW_TO_RECOVER_SRBS_TEST.txt"]

        for file_path in all_files:
            safe_file = self.validator.validate(file_path)
            payload = safe_file.read_bytes()

            if payload.startswith(b"SRBS_LOCKED::"):
                raw_cipher = payload[len(b"SRBS_LOCKED::"):]
                fernet_token = base64.urlsafe_b64encode(raw_cipher)
                decrypted_bytes = cipher.decrypt(fernet_token)
            elif payload.startswith(b"\x00\x00\x00\x00SRBS_WIPER::"):
                rest = payload[len(b"\x00\x00\x00\x00SRBS_WIPER::"):]
                saved_header, tail_with_zeroes = rest.split(b"::END_HDR::", 1)
                orig_tail = tail_with_zeroes[256:]
                fernet_token = base64.urlsafe_b64encode(saved_header)
                decrypted_bytes = cipher.decrypt(fernet_token) + orig_tail
            else:
                continue

            actual_hash = KeyEscrow.sha256_bytes(decrypted_bytes)
            expected_hash = expected_hashes.get(safe_file.name)

            if expected_hash and actual_hash == expected_hash:
                safe_file.write_bytes(decrypted_bytes)
                print(f"  [OK] Restored & SHA-256 Verified: {safe_file.name} ({actual_hash[:12]}...)")
                verified_count += 1
            else:
                safe_file.write_bytes(decrypted_bytes)
                print(f"  [OK] Restored file: {safe_file.name}")
                verified_count += 1

        note_file = sandbox_root / "HOW_TO_RECOVER_SRBS_TEST.txt"
        if note_file.exists():
            self.validator.validate(note_file).unlink()

        print(f"[+] Recovery Complete: {verified_count} files restored to original working state.")