# SRBS: map

Read this file first, then open only the files you need.

**What it is:** Safe Ransomware Behaviour Simulator: four simulated attacks and a Defender that detects and restores.

## Where to look

| To work on | Go to |
|---|---|
| GUI | `gui.py`, `web/index.html` |
| Simulated attacks | `main.py`, `modules/simulator.py` |
| Sandbox safety checks | `modules/sandbox.py`, `modules/validator.py` |
| Keys and restore | `modules/escrow.py`, `unlock_all.py` |
| Defender | `defender.py`, `DEFENDER_NOTES.md` |
| Evaluation | `evaluate_defender.py`, `benign_workload.py` |
| Settings | `config.json` |
| Tests | `test_safety.py`, `test_telemetry.py` |

## Run

`pip install -r requirements.txt`, then `python gui.py`, or double-click `Start SRBS.bat`.

## Keep in mind

- Never weaken the sandbox checks. It must only touch `sandbox_dir/` and every change must be reversible.
- Use the current `defender.py`, not `defender_v1_original.py`.
- Put only non-personal files in `test_corpus/`.
- Update this map when files move.
