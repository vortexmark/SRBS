import math
import shutil
import time
from collections import Counter
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

SANDBOX_DIR = Path("sandbox_dir").resolve()
SHADOW_VAULT = Path(".srbs_shadow_vault").resolve()


def calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_compromised_bytes(data: bytes) -> bool:
    return data.startswith(b"SRBS_LOCKED::") or data.startswith(
        b"\x00\x00\x00\x00SRBS_WIPER::"
    )


def build_shadow_cache():
    SHADOW_VAULT.mkdir(parents=True, exist_ok=True)
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)

    # Clean up any leftover ransom note on startup
    leftover_note = SANDBOX_DIR / "HOW_TO_RECOVER_SRBS_TEST.txt"
    if leftover_note.exists():
        leftover_note.unlink(missing_ok=True)
        print("[SHIELD] Removed leftover ransom note on startup.")

    protected_count = 0
    restored_count = 0

    for f in SANDBOX_DIR.rglob("*"):
        if (
            not f.is_file()
            or f.name == "HOW_TO_RECOVER_SRBS_TEST.txt"
            or "stolen_exfiltrated_data" in f.parts
        ):
            continue

        rel = f.relative_to(SANDBOX_DIR)
        dest = SHADOW_VAULT / rel
        dest.parent.mkdir(parents=True, exist_ok=True)

        data = f.read_bytes()
        if is_compromised_bytes(data):
            # Never overwrite a clean shadow copy with a compromised file
            if dest.exists() and not is_compromised_bytes(dest.read_bytes()):
                shutil.copy2(dest, f)
                restored_count += 1
                print(f"[SHIELD] Auto-restored leftover compromised file: '{f.name}'")
            else:
                print(f"[SHIELD][WARN] '{f.name}' is already compromised with no clean shadow backup. Run Setup or Recover.")
        else:
            shutil.copy2(f, dest)
            protected_count += 1

    print(
        f"[SHIELD] Shadow vault synchronized ({protected_count} clean files protected, "
        f"{restored_count} restored on startup)."
    )


class RansomwareRollbackHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        target = Path(event.src_path).resolve()
        if target.name == "HOW_TO_RECOVER_SRBS_TEST.txt":
            time.sleep(0.05)
            try:
                target.unlink(missing_ok=True)
                print(f"[ALERT -> BLOCKED] Ransom note '{target.name}' removed.")
            except Exception:
                pass

    def on_modified(self, event):
        if event.is_directory:
            return
        target = Path(event.src_path).resolve()
        if not target.exists() or "stolen_exfiltrated_data" in target.parts:
            return

        if target.name == "HOW_TO_RECOVER_SRBS_TEST.txt":
            try:
                target.unlink(missing_ok=True)
            except Exception:
                pass
            return

        for _ in range(5):
            try:
                data = target.read_bytes()
                entropy = calc_entropy(data)

                if is_compromised_bytes(data) or (len(data) > 64 and entropy > 7.85):
                    rel = target.relative_to(SANDBOX_DIR)
                    backup_file = SHADOW_VAULT / rel
                    if backup_file.exists() and not is_compromised_bytes(backup_file.read_bytes()):
                        shutil.copy2(backup_file, target)
                        print(
                            f"[ALERT -> ROLLBACK] Burst/Wiper Blocked on '{target.name}' "
                            f"(Entropy: {entropy:.4f})! Restored."
                        )
                break
            except PermissionError:
                time.sleep(0.05)
            except Exception:
                break


if __name__ == "__main__":
    build_shadow_cache()
    observer = Observer()
    observer.schedule(RansomwareRollbackHandler(), str(SANDBOX_DIR), recursive=True)
    observer.start()
    print(f"[SHIELD] Active EDR Rollback Agent monitoring: {SANDBOX_DIR}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()