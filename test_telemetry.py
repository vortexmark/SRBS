from modules.sandbox import SandboxManager
from modules.escrow import KeyEscrow
from modules.telemetry import TelemetryLogger

# 1. Initialize modules
sandbox = SandboxManager()
escrow = KeyEscrow()
telemetry = TelemetryLogger()

# 2. Ensure dummy files exist
sandbox.create_dummy_files()
files = sandbox.list_files()

# 3. Create escrowed session key
run_id, key = escrow.create_session_key(files, "burst")

# 4. Log simulated discovery and read telemetry
telemetry.start_session(run_id)

for file_path in files:
    content = file_path.read_bytes()
    telemetry.log_event(
        run_id=run_id,
        event_type="FILE_READ_SIMULATION",
        target_path=file_path.name,
        bytes_processed=len(content)
    )

# 5. Save structured JSON telemetry and verify key retrieval
telemetry.save_logs()
recovered_key = escrow.retrieve_session(run_id)["key"]
print(f"[+] Successfully verified escrowed key retrieval for Run ID: {run_id}")