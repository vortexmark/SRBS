from pathlib import Path

class SecurityException(Exception):
    """Raised when an operation attempts to access files outside the sandbox."""
    pass

class PathValidator:
    def __init__(self, sandbox_root: str = "sandbox_dir"):
        # Resolve to an absolute path (blocks symlinks and ../ traversal)
        self.sandbox_root = Path(sandbox_root).resolve()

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
        
        return resolved_target