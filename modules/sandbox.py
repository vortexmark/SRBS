import os
import shutil
import uuid
from pathlib import Path

from modules.validator import PathValidator, project_path

NOTE_NAME = "HOW_TO_RECOVER_SRBS_TEST.txt"
EXFIL_DIR = "stolen_exfiltrated_data"
PROJECT_DIR = Path(__file__).resolve().parent.parent
MAINT_FLAG = PROJECT_DIR / ".srbs_maintenance"    # tells a running Defender to stand aside
GEN_FILE = PROJECT_DIR / ".srbs_generation"       # changes on every reset


class SandboxManager:
    def __init__(self, sandbox_root: str = "sandbox_dir", corpus_root: str = "test_corpus"):
        self.validator = PathValidator(sandbox_root)
        self.root = self.validator.sandbox_root
        self.corpus = project_path(corpus_root, "test_corpus")

    # ------------------------------------------------------------------ #
    # Setup
    # ------------------------------------------------------------------ #
    def corpus_files(self) -> list[Path]:
        if not self.corpus.exists():
            return []
        # Skip symlinks and junctions so files from elsewhere are never pulled into the sandbox.
        return [p for p in self.corpus.rglob("*")
                if p.is_file() and not p.name.startswith(".")
                and os.path.normcase(os.path.realpath(p)) == os.path.normcase(str(p))]

    def reset(self):
        """
        Wipes the sandbox and refills it with fresh, clean copies of the files in
        test_corpus/. The corpus is the master set and is never touched by an attack.
        If test_corpus/ is empty, falls back to the built-in dummy files.
        """
        project = PROJECT_DIR
        if (self.root == project or self.root in project.parents or self.root == self.corpus
                or self.root in self.corpus.parents or self.root == Path(self.root.anchor)):
            raise RuntimeError(
                f"[SAFETY] Refusing to wipe '{self.root}': sandbox_root must be its own "
                "folder inside the project, separate from test_corpus.")

        self.validator.assert_tree_safe()
        self.corpus.mkdir(parents=True, exist_ok=True)
        self.root.mkdir(parents=True, exist_ok=True)
        MAINT_FLAG.write_text("setup in progress", encoding="utf-8")
        try:
            self._reset_contents()
            GEN_FILE.write_text(uuid.uuid4().hex, encoding="utf-8")
        finally:
            MAINT_FLAG.unlink(missing_ok=True)

    def _reset_contents(self):
        removed = 0
        for item in list(self.root.iterdir()):
            safe = self.validator.validate(item)  # never delete anything outside the sandbox
            if safe.is_dir():
                shutil.rmtree(safe)
            else:
                safe.unlink()
            removed += 1

        files = self.corpus_files()
        if not files:
            print(f"[i] '{self.corpus.name}/' is empty - using the built-in dummy files instead.")
            print(f"    Put your own test files in: {self.corpus}")
            self.create_dummy_files()
            return

        total_bytes = 0
        for src in files:
            rel = src.relative_to(self.corpus)
            dest = self.validator.validate(self.root / rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            total_bytes += src.stat().st_size
        print(f"[+] Sandbox reset: cleared {removed} old item(s), copied {len(files)} clean file(s) "
              f"({total_bytes / 1024:,.0f} KB) from '{self.corpus.name}/'.")
        for src in sorted(files):
            print(f"    - {src.relative_to(self.corpus).as_posix()}")

    def create_dummy_files(self):
        """Fallback: populates the sandbox with generated multi-kilobyte sample files."""
        self.validator.assert_tree_safe()
        self.root.mkdir(parents=True, exist_ok=True)

        test_structure = {
            "documents/quarterly_report.txt": (
                "Confidential financial and operational metrics for Q3.\n" * 80
            ),
            "documents/audit_notes.docx": (
                "Internal security audit review and compliance checklist.\n" * 80
            ),
            "images/network_diagram.png": ("PNG_HEADER_SIMULATION_DATA_STREAM_" * 120),
            "data/employee_records.csv": "id,name,department,role\n"
            + "".join([f"{i},User_{i},Engineering,Analyst\n" for i in range(1, 150)]),
            "data/system_logs.txt": (
                "2026-10-21 INFO: Routine service heartbeat check passed.\n" * 90
            ),
        }

        for rel_path, content in test_structure.items():
            full_path = self.root / rel_path
            safe_path = self.validator.validate(full_path)
            safe_path.parent.mkdir(parents=True, exist_ok=True)
            safe_path.write_text(content, encoding="utf-8")

        print(
            f"[+] Sandbox populated with {len(test_structure)} dummy test files at: {self.root}"
        )

    # ------------------------------------------------------------------ #
    def list_files(self, exclude_ext: str = ".srbs_sim"):
        """Lists all original test files in the sandbox, ignoring simulation artifacts."""
        self.validator.assert_tree_safe()
        files = []
        for p in self.root.rglob("*"):
            if (
                p.is_file()
                and p.suffix != exclude_ext
                and p.name != NOTE_NAME
                and EXFIL_DIR not in p.parts
            ):
                files.append(self.validator.validate(p))
        return files
