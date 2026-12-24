"""
SRBS Defender v2.1 - behaviour-based detection & rollback agent for the SRBS sandbox.

Protects ANY file you put in the sandbox, whatever its format: every file gets a
clean backup in the vault plus a baseline "fingerprint", and every change is
compared against that file's own baseline.

Design rule: detection NEVER relies on the simulator's own "SRBS_LOCKED::" /
"SRBS_WIPER::" markers (a real EDR would never get such a label). Those markers
are only recorded as `ground_truth` in the alert log so the defender can be
scored honestly by evaluate_defender.py.

Detectors (each compares a file against its own clean baseline):
  content_scrambled   FORMAT-AGNOSTIC: header rewritten + almost every sampled block
                      changed + now near-random. Works for formats we've never heard of.
  entropy_jump        sampled Shannon entropy rose sharply and is now near-random
  magic_broken        a known file signature (PNG, JPEG, MP4, ZIP/Office, PDF...) vanished
  null_wipe           a long run of zero bytes appeared in the file header area
  text_became_binary  a plain-text file is suddenly mostly non-printable bytes
  canary_tripped      a decoy (honeyfile) was touched - nobody legitimate edits these
  suspicious_rename   protected file renamed to an extension no normal app uses
  ransom_note         new .txt/.html file whose name looks like a recovery note
  exfil_staging       new files byte-identical to protected files (bulk = staging)
  mass_delete         several protected files deleted within seconds

Correlation: several suspicious events within a short OR a long window declares
an INCIDENT. The long window is what catches the slow "stealth" profile.

Run from the project folder:   python defender.py
"""
import hashlib
import json
import math
import os
import re
import shutil
import signal
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from modules.validator import is_link, load_config

# --------------------------------------------------------------------------- #
# Configuration (paths are anchored to this file, not the current directory)
# --------------------------------------------------------------------------- #
BASE_DIR = Path(__file__).resolve().parent


CFG = load_config()  # refuses any path that leaves the project folder
DCFG = CFG["defender"]
SANDBOX_DIR = (BASE_DIR / CFG.get("sandbox_root", "sandbox_dir")).resolve()
VAULT_DIR = (BASE_DIR / DCFG.get("vault_dir", ".srbs_shadow_vault")).resolve()
QUARANTINE_DIR = (BASE_DIR / DCFG.get("quarantine_dir", ".srbs_quarantine")).resolve()
ALERT_LOG = (BASE_DIR / DCFG.get("alert_log", "defender_alerts.jsonl")).resolve()
MAINT_FLAG = BASE_DIR / ".srbs_maintenance"  # written by Setup while it resets the sandbox
GEN_FILE = BASE_DIR / ".srbs_generation"     # Setup writes a new ID on every reset
HEARTBEAT = BASE_DIR / ".srbs_defender.json"  # lets the GUI see a Defender started anywhere
STOP_FLAG = BASE_DIR / ".srbs_defender_stop"  # the GUI creates this to stop that Defender
SLOWMO_FLAG = BASE_DIR / ".srbs_slowmo"       # demo only: pause before repairing, so people can watch


def slowmo_delay() -> float:
    """Seconds to wait before repairing (0 = normal). Never on during evaluations."""
    try:
        return float(json.loads(SLOWMO_FLAG.read_text(encoding="utf-8")).get("restore_delay_s", 2.0))
    except (OSError, ValueError):
        return 0.0

ENTROPY_JUMP = DCFG.get("entropy_jump", 1.0)          # bits/byte rise vs baseline
ENTROPY_FLOOR = DCFG.get("entropy_floor", 7.2)        # "looks random" level
MIN_ENTROPY_SIZE = DCFG.get("min_entropy_size", 1024) # entropy is unreliable below this
NULL_RUN_BYTES = DCFG.get("null_run_bytes", 256)
SAMPLE_BYTES = DCFG.get("sample_bytes", 65536)        # per head/middle/tail chunk
BLOCK = 256                                           # block size for change comparison
SETTLE_SECONDS = DCFG.get("settle_seconds", 0.15)     # wait for writes to finish
BURST_WINDOW, BURST_COUNT = DCFG.get("burst_window_s", 10), DCFG.get("burst_count", 3)
SLOW_WINDOW, SLOW_COUNT = DCFG.get("slow_window_s", 120), DCFG.get("slow_count", 4)
INCIDENT_COOLDOWN = DCFG.get("incident_cooldown_s", 30)
EXFIL_BULK_COUNT, EXFIL_WINDOW = DCFG.get("exfil_bulk_count", 3), DCFG.get("exfil_window_s", 30)
DELETE_BULK_COUNT, DELETE_WINDOW = DCFG.get("delete_bulk_count", 3), DCFG.get("delete_window_s", 10)
CANARY_FILES = DCFG.get(
    "canary_files",
    ["documents/~$Budget_2026_FINAL.docx", "data/00_payroll_backup.csv"],
)

NOTE_NAME = re.compile(r"(recover|decrypt|restore|ransom|how_to|readme|unlock|your_files)", re.I)
NOTE_EXTS = {".txt", ".html", ".htm", ".hta", ".rtf", ".url"}
PRINTABLE = set(range(32, 127)) | {9, 10, 13}
KNOWN_EXTS = set(DCFG.get("known_extensions", [
    ".txt", ".md", ".csv", ".json", ".log", ".xml", ".html", ".htm", ".docx", ".doc",
    ".xlsx", ".xls", ".pptx", ".ppt", ".pdf", ".odt", ".ods", ".rtf", ".png", ".jpg",
    ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".svg", ".ico",
    ".mp4", ".mov", ".mkv", ".avi", ".webm", ".mp3", ".wav", ".ogg", ".flac", ".m4a",
    ".zip", ".7z", ".rar", ".gz", ".tar", ".exe", ".dll", ".msi", ".apk", ".py", ".js",
    ".java", ".c", ".cpp", ".sql", ".db", ".sqlite", ".bak", ".old", ".tmp", "",
]))

# (offset, signature, name). Used only as one signal among several.
MAGIC = [
    (0, b"\x89PNG\r\n\x1a\n", "png"), (0, b"\xff\xd8\xff", "jpeg"), (0, b"GIF8", "gif"),
    (0, b"PK\x03\x04", "zip/office"), (0, b"%PDF", "pdf"), (0, b"\xd0\xcf\x11\xe0", "ole/office97"),
    (4, b"ftyp", "mp4/mov/heic"), (0, b"\x1a\x45\xdf\xa3", "mkv/webm"), (0, b"ID3", "mp3"),
    (0, b"\xff\xfb", "mp3"), (0, b"\xff\xf3", "mp3"), (0, b"OggS", "ogg"), (0, b"fLaC", "flac"),
    (0, b"RIFF", "riff(wav/avi/webp)"), (0, b"7z\xbc\xaf\x27\x1c", "7z"), (0, b"Rar!", "rar"),
    (0, b"\x1f\x8b", "gzip"), (0, b"MZ", "exe/dll"), (0, b"\x7fELF", "elf"),
    (0, b"SQLite format 3\x00", "sqlite"), (0, b"II*\x00", "tiff"), (0, b"MM\x00*", "tiff"),
    (0, b"{\\rtf", "rtf"), (0, b"\x00\x00\x01\x00", "ico"), (0, b"BM", "bmp"),
]

# Simulator markers: used ONLY to label alerts for scoring, never for decisions.
_GT_MARKERS = (b"SRBS_LOCKED::", b"\x00\x00\x00\x00SRBS_WIPER::")


# --------------------------------------------------------------------------- #
# File analysis helpers (sampled, so a 2 GB video is as cheap as a 2 KB note)
# --------------------------------------------------------------------------- #
@dataclass
class Profile:
    size: int
    head: bytes      # first 4 KB
    sample: bytes    # head + middle + tail chunks (or the whole file if small)
    fp: str          # fingerprint: SHA-256 of size + sample (full file if <= 3 samples)

    @classmethod
    def read(cls, path: Path) -> "Profile":
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(0)
            if size <= SAMPLE_BYTES * 3:
                sample = f.read()
            else:
                head = f.read(SAMPLE_BYTES)
                f.seek(size // 2)
                mid = f.read(SAMPLE_BYTES)
                f.seek(size - SAMPLE_BYTES)
                sample = head + mid + f.read(SAMPLE_BYTES)
        fp = hashlib.sha256(str(size).encode() + b"|" + sample).hexdigest()
        return cls(size=size, head=sample[:4096], sample=sample, fp=fp)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def magic_of(head: bytes) -> str | None:
    for off, sig, name in MAGIC:
        if head[off:off + len(sig)] == sig:
            return name
    return None


def longest_zero_run(data: bytes) -> int:
    best = run = 0
    for b in data:
        run = run + 1 if b == 0 else 0
        best = max(best, run)
    return best


def printable_ratio(data: bytes) -> float:
    if not data:
        return 1.0
    return sum(1 for b in data if b in PRINTABLE) / len(data)


def header_similarity(a: bytes, b: bytes, n: int = 16) -> float:
    n = min(n, len(a), len(b))
    if n == 0:
        return 0.0
    return sum(1 for i in range(n) if a[i] == b[i]) / n


def changed_block_ratio(a: bytes, b: bytes) -> float:
    blocks = max(1, min(len(a), len(b)) // BLOCK)
    diff = sum(1 for i in range(blocks) if a[i * BLOCK:(i + 1) * BLOCK] != b[i * BLOCK:(i + 1) * BLOCK])
    return diff / blocks


@dataclass
class Baseline:
    fp: str
    size: int
    entropy: float
    magic: str | None
    zero_run: int
    printable: float
    head: bytes
    sample: bytes

    @classmethod
    def of(cls, p: Profile) -> "Baseline":
        return cls(fp=p.fp, size=p.size, entropy=entropy(p.sample), magic=magic_of(p.head),
                   zero_run=longest_zero_run(p.head), printable=printable_ratio(p.head),
                   head=p.head[:64], sample=p.sample)

    @property
    def is_text(self) -> bool:
        return self.printable > 0.95


def compare(new: Profile, base: Baseline) -> tuple[list[str], float]:
    """Return (reasons, new_entropy). Empty reasons = looks benign."""
    reasons = []
    new_ent = entropy(new.sample)
    big_enough = new.size >= MIN_ENTROPY_SIZE

    # Format-agnostic: the start of the file was rewritten AND nearly every
    # sampled block changed AND the result looks random. A normal edit or
    # re-save keeps its format header; encryption does not.
    if (new.size >= BLOCK and header_similarity(new.head, base.head) < 0.5
            and changed_block_ratio(new.sample, base.sample) >= 0.9 and new_ent >= 7.0):
        reasons.append("content_scrambled")
    if big_enough and new_ent >= ENTROPY_FLOOR and new_ent - base.entropy >= ENTROPY_JUMP:
        reasons.append("entropy_jump")
    if base.magic and not base.is_text and magic_of(new.head) != base.magic:
        reasons.append("magic_broken")
    if longest_zero_run(new.head) >= NULL_RUN_BYTES > base.zero_run:
        reasons.append("null_wipe")
    if base.is_text and printable_ratio(new.head) < 0.70:
        reasons.append("text_became_binary")
    return reasons, new_ent


def looks_random_unknown(p: Profile) -> bool:
    """High-entropy content in a format we can't identify (could be media OR ciphertext)."""
    return p.size >= MIN_ENTROPY_SIZE and entropy(p.sample) >= 7.5 and magic_of(p.head) is None


def ground_truth(p: Profile | None) -> bool:
    return bool(p) and p.head.startswith(_GT_MARKERS)


# --------------------------------------------------------------------------- #
# The agent
# --------------------------------------------------------------------------- #
class Defender:
    def __init__(self):
        self.lock = threading.RLock()
        self.baselines: dict[str, Baseline] = {}      # rel path -> clean baseline
        self.by_fp: dict[str, str] = {}               # fingerprint -> rel path
        self.suspicious_times: deque[float] = deque()
        self.dup_times: deque = deque()
        self.del_times: deque = deque()
        self.incident_until = 0.0
        self.canaries = {c.replace("\\", "/") for c in CANARY_FILES}
        self.stats = Counter()

    # ---------- paths ----------
    @staticmethod
    def rel(p: Path) -> str:
        return p.resolve().relative_to(SANDBOX_DIR).as_posix()

    @staticmethod
    def vault_path(rel: str) -> Path:
        return VAULT_DIR / rel

    @staticmethod
    def ignored(p: Path) -> bool:
        try:
            p.resolve().relative_to(SANDBOX_DIR)
        except ValueError:
            return True
        return is_link(p)

    # ---------- logging ----------
    def alert(self, event: str, path: str, reasons, action: str, severity="HIGH", **extra):
        rec = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "path": path,
            "file_name": Path(path).name,
            "reasons": list(reasons),
            "action": action,
            "severity": severity,
            "incident_active": self.incident_active(),
            **extra,
        }
        with open(ALERT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        self.stats[action.split(":")[0]] += 1
        tag = {"HIGH": "ALERT", "CRITICAL": "CRITICAL", "INFO": "INFO"}.get(severity, severity)
        why = ", ".join(reasons) if reasons else "-"
        print(f"[{tag}] {event:<18} {path:<45} [{why}] -> {action}")

    # ---------- vault ----------
    def protect(self, rel: str, src: Path, prof: Profile):
        dest = self.vault_path(rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)  # streamed copy - fine for big files
        old = self.baselines.get(rel)
        if old and self.by_fp.get(old.fp) == rel:
            del self.by_fp[old.fp]
        b = Baseline.of(prof)
        self.baselines[rel] = b
        self.by_fp.setdefault(b.fp, rel)  # first owner keeps the fingerprint

    def restore(self, rel: str, target: Path | None = None) -> bool:
        src = self.vault_path(rel)
        if not src.exists():
            return False
        target = target or (SANDBOX_DIR / rel)
        if self.ignored(target):  # never write through a link to somewhere else
            return False
        target.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(10):  # the attacker (or Windows) may still hold the file open
            try:
                shutil.copy2(src, target)
                return True
            except PermissionError:
                time.sleep(0.1)
        return False

    def quarantine(self, p: Path) -> str:
        """Move (not delete) evidence out of the sandbox for later analysis."""
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        dest = QUARANTINE_DIR / stamp / self.rel(p)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(p), str(dest))
        return str(dest.relative_to(BASE_DIR))

    # ---------- correlation ----------
    def later(self, fn):
        """Run fn now, or after the slow-motion pause (demo mode) without blocking other files."""
        delay = slowmo_delay()
        if not delay:
            fn()
            return

        def run():
            with self.lock:
                fn()
        threading.Timer(delay, run).start()

    def incident_active(self) -> bool:
        return time.time() < self.incident_until

    def record_suspicious(self):
        now = time.time()
        self.suspicious_times.append(now)
        while self.suspicious_times and now - self.suspicious_times[0] > SLOW_WINDOW:
            self.suspicious_times.popleft()
        burst = sum(1 for t in self.suspicious_times if now - t <= BURST_WINDOW)
        slow = len(self.suspicious_times)
        was_active = self.incident_active()
        if burst >= BURST_COUNT or slow >= SLOW_COUNT:
            self.incident_until = now + INCIDENT_COOLDOWN
            if not was_active:
                kind = "burst" if burst >= BURST_COUNT else "low-and-slow"
                print("\n" + "!" * 72)
                print(f"  INCIDENT DECLARED ({kind}): {burst} events/{BURST_WINDOW}s, "
                      f"{slow} events/{SLOW_WINDOW}s")
                print("!" * 72 + "\n")
                self.alert("INCIDENT_DECLARED", "*", [kind], "incident_mode", "CRITICAL",
                           burst_count=burst, slow_count=slow)

    # ---------- startup ----------
    def plant_canaries(self):
        for rel in self.canaries:
            p = SANDBOX_DIR / rel
            if not self.ignored(p) and not p.exists() and not self.vault_path(rel).exists():
                p.parent.mkdir(parents=True, exist_ok=True)
                if p.suffix == ".csv":
                    body = "staff_id,name,net_pay\n" + "".join(
                        f"{i},Staff_{i:03d},{40000 + i * 137}\n" for i in range(1, 120))
                else:
                    body = "Draft budget - do not circulate.\n" * 60
                p.write_text(body, encoding="utf-8")

    def startup(self, fresh: bool = False):
        """fresh=True: Setup just reset the sandbox, so every file is a new clean original."""
        with self.lock:
            gen = GEN_FILE.read_text(encoding="utf-8").strip() if GEN_FILE.exists() else ""
            vault_gen = VAULT_DIR / ".generation"
            seen = vault_gen.read_text(encoding="utf-8").strip() if vault_gen.exists() else ""
            if not fresh and gen and gen != seen:
                print("[SHIELD] Sandbox was reset by Setup since the last run - "
                      "discarding old backups and learning the fresh files.")
                fresh = True
            if fresh:
                if VAULT_DIR.exists():
                    shutil.rmtree(VAULT_DIR, ignore_errors=True)
                self.baselines.clear()
                self.by_fp.clear()
                # New sandbox, new story: forget the previous run's attack history
                self.suspicious_times.clear()
                self.dup_times.clear()
                self.del_times.clear()
                self.incident_until = 0.0
            SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
            VAULT_DIR.mkdir(parents=True, exist_ok=True)
            self.plant_canaries()
            protected = restored = 0
            formats = Counter()
            for p in sorted(SANDBOX_DIR.rglob("*")):
                if not p.is_file() or self.ignored(p):
                    continue
                rel = self.rel(p)
                prof = Profile.read(p)
                if p.suffix.lower() in NOTE_EXTS and NOTE_NAME.search(p.stem):
                    where = self.quarantine(p)
                    self.alert("STARTUP_SCAN", rel, ["ransom_note"], f"quarantined:{where}",
                               ground_truth=True)
                    continue
                vault = self.vault_path(rel)
                if vault.exists():
                    base = Baseline.of(Profile.read(vault))
                    reasons, _ = compare(prof, base)
                    if rel in self.canaries and prof.fp != base.fp:
                        reasons.append("canary_tripped")
                    if reasons:
                        self.baselines[rel] = base
                        self.by_fp.setdefault(base.fp, rel)
                        self.restore(rel)
                        restored += 1
                        self.alert("STARTUP_SCAN", rel, reasons, "restored",
                                   ground_truth=ground_truth(prof))
                        continue
                self.protect(rel, p, prof)
                protected += 1
                formats[magic_of(prof.head) or ("text" if printable_ratio(prof.head) > 0.95
                                                else "other/unknown")] += 1
            if gen:
                vault_gen.write_text(gen, encoding="utf-8")
            print(f"[SHIELD] Vault synced: {protected} files protected, {restored} restored, "
                  f"{len(self.canaries)} canaries armed.")
            print(f"[SHIELD] Formats: {dict(formats)}")

    # ---------- event handling ----------
    def on_changed(self, p: Path, created: bool):
        if self.ignored(p) or not p.exists() or not p.is_file():
            return
        rel = self.rel(p)
        try:
            prof = Profile.read(p)
        except (PermissionError, FileNotFoundError):
            return
        with self.lock:
            base = self.baselines.get(rel)

            # ---- Brand-new file: protect it, whatever the format ----
            if base is None:
                if p.suffix.lower() in NOTE_EXTS and NOTE_NAME.search(p.stem):
                    self.record_suspicious()
                    gt = b"SRBS" in prof.head[:200]

                    def q_note():
                        if p.exists():
                            where = self.quarantine(p)
                            self.alert("FILE_CREATED", rel, ["ransom_note"], f"quarantined:{where}",
                                       ground_truth=gt)
                    self.later(q_note)
                    return
                if prof.fp in self.by_fp and self.by_fp[prof.fp] != rel:
                    self.handle_duplicate(p, rel, self.by_fp[prof.fp], prof)
                    return
                if self.incident_active() and looks_random_unknown(prof):
                    # During an attack, a brand-new random-looking file is most likely
                    # an encrypted copy the attacker just wrote.
                    self.record_suspicious()
                    where = self.quarantine(p)
                    self.alert("FILE_CREATED", rel, ["encrypted_copy_during_incident"],
                               f"quarantined:{where}", ground_truth=ground_truth(prof))
                    return
                self.protect(rel, p, prof)
                fmt = magic_of(prof.head) or ("text" if printable_ratio(prof.head) > 0.95
                                              else "unknown format")
                self.alert("FILE_CREATED", rel, [f"new file ({fmt}, {prof.size:,} B)"],
                           "protected", "INFO")
                return

            if prof.fp == base.fp:  # unchanged (e.g. our own restore)
                return

            reasons, new_ent = compare(prof, base)
            if rel in self.canaries:
                reasons.append("canary_tripped")
            if not reasons:
                # A big copy that was still being written when first seen can only be
                # recognised as a duplicate once it is complete.
                owner = self.by_fp.get(prof.fp)
                if owner and owner != rel:
                    self.baselines.pop(rel, None)
                    self.handle_duplicate(p, rel, owner, prof)
                    return
                self.protect(rel, p, prof)  # legit edit: keep the vault current
                self.stats["benign_update"] += 1
                return

            self.record_suspicious()
            sev = "CRITICAL" if "canary_tripped" in reasons else "HIGH"
            gt, before = ground_truth(prof), round(base.entropy, 4)

            def repair():
                ok = self.restore(rel)
                self.alert("FILE_MODIFIED", rel, reasons, "restored" if ok else "RESTORE_FAILED",
                           sev, entropy_before=before, entropy_after=round(new_ent, 4),
                           ground_truth=gt)
            self.later(repair)

    def handle_duplicate(self, p: Path, rel: str, original: str, prof: Profile):
        now = time.time()
        self.dup_times.append((now, rel, original))
        while self.dup_times and now - self.dup_times[0][0] > EXFIL_WINDOW:
            self.dup_times.popleft()
        if len(self.dup_times) >= EXFIL_BULK_COUNT or self.incident_active():
            # Quarantine this copy AND the earlier ones we let through as "normal".
            batch = list(self.dup_times)
            self.dup_times.clear()
            for _, r, _orig in batch:
                self.record_suspicious()
                self.baselines.pop(r, None)

            def q_copies():
                for _, r, orig in batch:
                    q = SANDBOX_DIR / r
                    if q.exists():
                        where = self.quarantine(q)
                        self.alert("FILE_CREATED", r, ["exfil_staging"], f"quarantined:{where}",
                                   copy_of=orig, ground_truth=True)
            self.later(q_copies)
        else:
            # A single copy is normal user behaviour: log it, don't interfere.
            self.protect(rel, p, prof)
            self.alert("FILE_CREATED", rel, ["copy_of_protected"], "logged_only", "INFO",
                       copy_of=original)

    def on_deleted(self, p: Path):
        if self.ignored(p):
            return
        rel = self.rel(p)
        with self.lock:
            if rel not in self.baselines:
                return
            now = time.time()
            self.del_times.append((now, rel))
            while self.del_times and now - self.del_times[0][0] > DELETE_WINDOW:
                self.del_times.popleft()

            if rel in self.canaries or self.incident_active():
                reasons = ["canary_tripped"] if rel in self.canaries else ["delete_during_incident"]
                self.record_suspicious()
                ok = self.restore(rel)
                self.alert("FILE_DELETED", rel, reasons, "restored" if ok else "RESTORE_FAILED")
            elif len(self.del_times) >= DELETE_BULK_COUNT:
                # Many protected files vanishing at once: bring them all back.
                for _, r in list(self.del_times):
                    if not (SANDBOX_DIR / r).exists():
                        self.record_suspicious()
                        ok = self.restore(r)
                        self.alert("FILE_DELETED", r, ["mass_delete"],
                                   "restored" if ok else "RESTORE_FAILED")
                self.del_times.clear()
            else:
                # Normal deletion: keep the vault copy so it is still recoverable.
                self.alert("FILE_DELETED", rel, [], "vault_copy_kept", "INFO")

    def on_moved(self, src: Path, dest: Path):
        if self.ignored(src):
            return
        src_rel = self.rel(src)
        with self.lock:
            base = self.baselines.get(src_rel)
            if base is None:
                if not self.ignored(dest):
                    self.on_changed(dest, created=True)
                return
            new_ext = dest.suffix.lower()
            prof = Profile.read(dest) if dest.exists() and not self.ignored(dest) else None
            reasons, _ = compare(prof, base) if prof else ([], 0.0)
            # Renaming to an extension no normal app uses (e.g. ".srbs_sim", ".locked")
            if new_ext != src.suffix.lower() and new_ext not in KNOWN_EXTS:
                reasons.append("suspicious_rename")
            if src_rel in self.canaries:
                reasons.append("canary_tripped")
            if reasons:
                self.record_suspicious()
                ok = self.restore(src_rel)
                if dest.exists() and not self.ignored(dest):
                    self.quarantine(dest)
                self.alert("FILE_RENAMED", f"{src_rel} -> {dest.name}", reasons,
                           "restored" if ok else "RESTORE_FAILED",
                           ground_truth=ground_truth(prof))
            elif prof is not None:
                # Ordinary rename: move the baseline with the file.
                self.protect(self.rel(dest), dest, prof)
                self.baselines.pop(src_rel, None)


class _Handler(FileSystemEventHandler):
    """Collects events; a worker processes each path once it has settled."""

    def __init__(self, defender: Defender):
        self.d = defender
        self.pending: dict[Path, tuple[float, bool]] = {}
        self.plock = threading.Lock()
        self.in_maintenance = False
        self.seen_gen = self._gen()
        threading.Thread(target=self._worker, daemon=True).start()

    @staticmethod
    def _gen() -> str:
        try:
            return GEN_FILE.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def _maint(self) -> bool:
        return MAINT_FLAG.exists()

    def _queue(self, path: str, created: bool):
        p = Path(path)
        with self.plock:
            prev = self.pending.get(p)
            self.pending[p] = (time.time(), created or (prev[1] if prev else False))

    def on_created(self, e):
        if not e.is_directory:
            self._queue(e.src_path, True)

    def on_modified(self, e):
        if not e.is_directory:
            self._queue(e.src_path, False)

    def on_deleted(self, e):
        if e.is_directory or self._maint():
            return
        with self.plock:
            self.pending.pop(Path(e.src_path), None)
        self.d.on_deleted(Path(e.src_path))

    def on_moved(self, e):
        if e.is_directory or self._maint():
            return
        with self.plock:
            self.pending.pop(Path(e.src_path), None)
        self.d.on_moved(Path(e.src_path), Path(e.dest_path))

    def _worker(self):
        while True:
            time.sleep(0.05)
            # Setup is resetting the sandbox: stand aside, then re-learn everything.
            if self._maint():
                if not self.in_maintenance:
                    print("[SHIELD] Setup in progress - pausing protection...")
                self.in_maintenance = True
                with self.plock:
                    self.pending.clear()
                continue
            # A very fast Setup can start and finish between two checks of the flag;
            # its new generation stamp still tells us the sandbox was reset.
            if not self.in_maintenance and self._gen() != self.seen_gen:
                self.in_maintenance = True
            if self.in_maintenance:
                self.in_maintenance = False
                self.seen_gen = self._gen()
                time.sleep(0.3)
                with self.plock:
                    self.pending.clear()
                print("[SHIELD] Setup finished - re-learning the fresh sandbox files.")
                self.d.startup(fresh=True)
                continue
            now = time.time()
            with self.plock:
                ready = [(p, c) for p, (t, c) in self.pending.items() if now - t >= SETTLE_SECONDS]
                for p, _ in ready:
                    del self.pending[p]
            for p, created in ready:
                try:
                    self.d.on_changed(p, created)
                except Exception as exc:  # never let one bad file kill the agent
                    print(f"[SHIELD][ERROR] {p.name}: {exc!r}")


def write_heartbeat(started: float, d: "Defender"):
    try:
        HEARTBEAT.write_text(json.dumps({
            "pid": os.getpid(), "started": started, "ts": time.time(),
            "watching": len(d.baselines), "canaries": len(d.canaries),
            "incident": d.incident_active(),
        }), encoding="utf-8")
    except OSError:
        pass


def main():
    MAINT_FLAG.unlink(missing_ok=True)  # a crashed Setup must not disable protection forever
    STOP_FLAG.unlink(missing_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    started = time.time()
    d = Defender()
    d.startup()
    observer = Observer()
    observer.schedule(_Handler(d), str(SANDBOX_DIR), recursive=True)
    observer.start()
    print(f"[SHIELD] SRBS Defender v2.1 monitoring: {SANDBOX_DIR}")
    print(f"[SHIELD] Alerts -> {ALERT_LOG.name}   Quarantine -> {QUARANTINE_DIR.name}/")
    try:
        while True:
            write_heartbeat(started, d)
            if STOP_FLAG.exists():
                STOP_FLAG.unlink(missing_ok=True)
                print("[SHIELD] Stop requested from the GUI.")
                break
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        HEARTBEAT.unlink(missing_ok=True)
    observer.stop()
    observer.join()
    print(f"[SHIELD] Stopped. Actions taken: {dict(d.stats)}")


if __name__ == "__main__":
    main()
