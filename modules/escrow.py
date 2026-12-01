import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from cryptography.fernet import Fernet

class KeyEscrow:
    def __init__(self, escrow_file: str = "key_escrow.json"):
        self.escrow_path = Path(escrow_file).resolve()
        self._initialize_store()

    def _initialize_store(self):
        if not self.escrow_path.exists():
            self.escrow_path.write_text(json.dumps({}, indent=4), encoding="utf-8")

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def create_session_key(self, files: list[Path], profile_name: str) -> tuple[str, bytes]:
        """Generates a Run ID, Fernet key, and stores SHA-256 hashes of original files."""
        run_id = str(uuid.uuid4())[:8]
        key = Fernet.generate_key()

        file_hashes = {
            f.name: self.sha256_bytes(f.read_bytes()) for f in files
        }

        store = json.loads(self.escrow_path.read_text(encoding="utf-8"))
        store[run_id] = {
            "created_at": datetime.now(timezone.utc).isoformat(),
            "profile": profile_name,
            "key": key.decode("utf-8"),
            "original_sha256": file_hashes
        }
        self.escrow_path.write_text(json.dumps(store, indent=4), encoding="utf-8")
        print(f"[+] Escrowed key & {len(file_hashes)} SHA-256 file hashes for Run ID '{run_id}'")
        return run_id, key

    def retrieve_session(self, run_id: str) -> dict:
        """Retrieves the escrowed session dictionary (key, profile, and SHA-256 hashes)."""
        store = json.loads(self.escrow_path.read_text(encoding="utf-8"))
        if run_id not in store:
            raise KeyError(f"Run ID '{run_id}' not found in key escrow.")
        return store[run_id]