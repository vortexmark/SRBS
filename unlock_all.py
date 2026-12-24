"""
Universal recovery: decrypts every locked file in the sandbox using ANY escrowed key,
newest run first, and proves each recovery with SHA-256.

    python unlock_all.py

Why it exists: "Verify SHA & Recover" uses ONE Run ID's key. If files were locked by
an EARLIER run (attack, no recovery, attack again), that key doesn't fit them. This
tool tries every key on record, so nothing stays locked.
"""
import base64
import hashlib
import json
import shutil
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from modules.validator import PathValidator, SecurityException, load_config

BASE_DIR = Path(__file__).resolve().parent
LOCK = b"SRBS_LOCKED::"
WIPE = b"\x00\x00\x00\x00SRBS_WIPER::"
NOTES = ("HOW_TO_RECOVER_SRBS_TEST.txt", "WARNING_DATA_WIPED.txt")


def _decrypt(data: bytes, cipher: Fernet) -> bytes:
    """Undo one SRBS payload with one key (raises InvalidToken if the key is wrong)."""
    if data.startswith(LOCK):
        return cipher.decrypt(base64.urlsafe_b64encode(data[len(LOCK):]))
    rest = data[len(WIPE):]
    saved_header, tail_with_zeroes = rest.split(b"::END_HDR::", 1)
    return cipher.decrypt(base64.urlsafe_b64encode(saved_header)) + tail_with_zeroes[256:]


def unlock_everything() -> dict:
    cfg = load_config()
    escrow_path = Path(cfg["escrow_file"])
    validator = PathValidator(cfg["sandbox_root"])
    validator.assert_tree_safe()  # this function writes and deletes, so no links allowed
    sandbox_root = validator.sandbox_root
    result = {"verified": 0, "restored_unverified": 0, "mismatch": 0, "no_key": 0}

    if not escrow_path.exists():
        print("[!] key_escrow.json not found - nothing to unlock with.")
        return result

    escrow = json.loads(escrow_path.read_text(encoding="utf-8"))
    # Newest first: the most recent run is by far the most likely owner of a locked file
    runs = sorted(escrow.items(), key=lambda kv: kv[1].get("created_at", ""), reverse=True)
    keys = [(rid, Fernet(s["key"].encode("utf-8")), s.get("original_sha256", {}))
            for rid, s in runs if "key" in s]
    print(f"[*] {len(keys)} escrowed keys loaded (newest first). Scanning {sandbox_root.name}/ ...")

    exfil_dir = sandbox_root / "stolen_exfiltrated_data"
    if exfil_dir.exists():
        shutil.rmtree(exfil_dir)
        print("  [OK] Removed stolen_exfiltrated_data/ staging folder.")

    for path in sorted(sandbox_root.rglob("*")):
        if not path.is_file():
            continue
        if path.name in NOTES or path.suffix in (".srbs_sim", ".wiper_sim"):
            path.unlink()
            print(f"  [OK] Removed simulation note: {path.name}")
            continue
        data = path.read_bytes()
        if not (data.startswith(LOCK) or data.startswith(WIPE)):
            continue
        for run_id, cipher, hashes in keys:
            try:
                plain = _decrypt(data, cipher)
            except (InvalidToken, ValueError):
                continue
            path.write_bytes(plain)
            expected = hashes.get(path.name)
            actual = hashlib.sha256(plain).hexdigest()
            if expected == actual:
                result["verified"] += 1
                print(f"  [OK] {path.name}: unlocked with run {run_id}, SHA-256 verified ({actual[:12]}...)")
            elif expected:
                result["mismatch"] += 1
                print(f"  [!!] {path.name}: unlocked with run {run_id}, but SHA-256 does NOT match the original")
            else:
                result["restored_unverified"] += 1
                print(f"  [OK] {path.name}: unlocked with run {run_id} (no hash on record to verify)")
            break
        else:
            result["no_key"] += 1
            print(f"  [X]  {path.name}: no escrowed key fits this file")

    total = sum(result.values())
    print(f"\n[+] Unlock All finished: {result['verified']} verified by SHA-256, "
          f"{result['restored_unverified']} restored without a hash, "
          f"{result['mismatch']} hash mismatches, {result['no_key']} still locked"
          + ("" if total else " (nothing was locked)") + ".")
    return result


if __name__ == "__main__":
    try:
        unlock_everything()
    except SecurityException as e:
        raise SystemExit(f"[SECURITY BLOCK] {e}")
