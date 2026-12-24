"""
Containment rules. Every module that writes or deletes goes through here.

* The sandbox is always <project>/sandbox_dir. Config cannot move it, and the other
  paths in config.json are fixed to their default names inside the project folder.
* Nothing inside the sandbox may be a symlink, Windows junction or hard link, because
  writing to one of those changes a file that lives somewhere else.
"""
import json
import os
import stat
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
SANDBOX_NAME = "sandbox_dir"
FIXED_PATHS = {
    "sandbox_root": SANDBOX_NAME,
    "test_corpus": "test_corpus",
    "escrow_file": "key_escrow.json",
    "telemetry_file": "telemetry.json",
    "dashboard_file": "dashboard.html",
}
FIXED_DEFENDER_PATHS = {
    "vault_dir": ".srbs_shadow_vault",
    "quarantine_dir": ".srbs_quarantine",
    "alert_log": "defender_alerts.jsonl",
}


class SecurityException(Exception):
    """Raised when an operation attempts to access files outside the sandbox."""
    pass


def is_link(path: str | Path) -> bool:
    """True for a symlink, a Windows junction, or a file with more than one hard link."""
    path = os.path.abspath(path)
    try:
        info = os.lstat(path)
    except OSError:
        return False  # does not exist
    if stat.S_ISLNK(info.st_mode):
        return True
    if stat.S_ISREG(info.st_mode) and os.stat(path).st_nlink > 1:
        return True
    # A junction is not reported as a symlink, but it does resolve to somewhere else.
    parent, name = os.path.split(path)
    expected = os.path.join(os.path.realpath(parent), name)
    return os.path.normcase(os.path.realpath(path)) != os.path.normcase(expected)


def project_path(value: str | Path, expected: str) -> Path:
    """Returns <project>/<expected>, refusing any configured value that means something else."""
    wanted = PROJECT_DIR / expected
    given = PROJECT_DIR / value  # an absolute value replaces PROJECT_DIR
    if os.path.normcase(str(given)) != os.path.normcase(str(wanted)):
        raise SecurityException(f"[SAFETY VIOLATION] '{value}' is not allowed: this path must be '{expected}'.")
    if is_link(wanted):
        raise SecurityException(f"[SAFETY VIOLATION] '{wanted}' is a link to another location.")
    return wanted


def load_config() -> dict:
    """config.json from the project folder, with every path checked and made absolute."""
    cfg = json.loads((PROJECT_DIR / "config.json").read_text(encoding="utf-8"))
    for section, fixed in ((cfg, FIXED_PATHS), (cfg.setdefault("defender", {}), FIXED_DEFENDER_PATHS)):
        for key, name in fixed.items():
            section[key] = str(project_path(section.get(key, name), name))
    return cfg


class PathValidator:
    def __init__(self, sandbox_root: str = SANDBOX_NAME):
        self.sandbox_root = project_path(sandbox_root, SANDBOX_NAME)

    def validate(self, target_path: str | Path) -> Path:
        """
        Validates that target_path strictly resides within sandbox_root.
        Returns the safe resolved Path object or raises SecurityException.
        """
        resolved_target = Path(target_path).resolve()

        try:
            resolved_target.relative_to(self.sandbox_root)
        except ValueError:
            raise SecurityException(
                f"[SAFETY VIOLATION] Path '{resolved_target}' is outside sandbox '{self.sandbox_root}'!"
            )
        if is_link(target_path):
            raise SecurityException(f"[SAFETY VIOLATION] '{target_path}' is a link to another file or folder.")

        return resolved_target

    def assert_tree_safe(self):
        """Call before any bulk operation: refuses the whole sandbox if it holds a link."""
        pending = [self.sandbox_root] if self.sandbox_root.is_dir() else []
        while pending:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    if is_link(entry.path):
                        raise SecurityException(
                            f"[SAFETY VIOLATION] '{entry.path}' is a symlink, junction or hard link. "
                            "Remove it from the sandbox by hand, then try again.")
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(entry.path)
