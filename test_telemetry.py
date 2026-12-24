"""Key escrow and telemetry, using temporary files only. Run with:  pytest"""
import json

from modules.escrow import KeyEscrow
from modules.telemetry import TelemetryLogger


def test_session_key_is_escrowed_and_events_are_saved(tmp_path):
    sample = tmp_path / "report.txt"
    sample.write_text("hello\n" * 50, encoding="utf-8")
    escrow = KeyEscrow(str(tmp_path / "key_escrow.json"))
    telemetry = TelemetryLogger(str(tmp_path / "telemetry.json"))

    run_id, key = escrow.create_session_key([sample], "burst")
    session = escrow.retrieve_session(run_id)
    assert session["key"].encode("utf-8") == key
    assert session["original_sha256"]["report.txt"] == KeyEscrow.sha256_bytes(sample.read_bytes())

    telemetry.start_session(run_id)
    telemetry.log_event(run_id=run_id, event_type="FILE_READ_SIMULATION", target_path=sample.name,
                        bytes_processed=sample.stat().st_size)
    telemetry.save_logs()
    events = json.loads((tmp_path / "telemetry.json").read_text(encoding="utf-8"))
    assert [e["event_type"] for e in events] == ["SESSION_START", "FILE_READ_SIMULATION"]
    assert events[1]["bytes_processed"] == sample.stat().st_size
