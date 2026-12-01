# SRBS: Safe Ransomware Behaviour Simulator

A safe, sandboxed simulator of four ransomware behaviours (**burst**, **stealth**, **wiper**, **exfiltration**) and a **behaviour-based Defender** that detects and rolls back every attack. It is a final-year Computer Science project at St. Paul's University.

| Attack | Caught | Mean time to restore | Files left damaged | Speed-only rule (>25 ops/s) |
|---|---|---|---|---|
| Burst | 100% | 0.22 s | 0 | 15.8% |
| Stealth | 100% | 0.18 s | 0 | 5.6% |
| Wiper | 100% | 0.21 s | 0 | 15.8% |
| Exfiltration | 100% | 0.38 s | 0 | 16.7% |
| Benign activity | 0 false positives | | | |

## Quick start
```
python -m venv venv
venv\Scripts\activate          # Windows  (source venv/bin/activate on Linux/macOS)
pip install -r requirements.txt
python gui.py                   # or double-click "Start SRBS.bat"
```
Click **Setup sandbox**, then **ARM**, then launch an attack. **Run full evaluation** reproduces the table above into `results.csv`.

## How it works
- **Simulator** (`main.py`, `modules/simulator.py`): encrypts, wipes or copies files **only inside `sandbox_dir/`**. Every path is validated, and each run's key and SHA-256 hashes are escrowed *before* any file is touched.
- **Defender** (`defender.py`): compares every changed file with its own clean baseline. It uses format-agnostic scrambling, entropy jump, broken file signature, null wipe, text-to-binary, canaries, exfil staging, ransom notes, mass delete and renames. It restores files from its vault, and declares incidents on a short (10 s) or long (120 s) window, which is what catches the slow stealth attack.
- **Evaluator** (`evaluate_defender.py`): scores the live Defender against the simulator's own record of what it did. The Defender never sees that record.
- **GUI** (`gui.py`, `web/index.html`): every action as a button, live updates, and a phone mode (`--lan`).

See `DEFENDER_NOTES.md` for the full details, commands and limitations.

> Safety: SRBS never touches files outside its sandbox, never uses the network, and every change is reversible (`unlock_all.py`). Put only non-personal test files in `test_corpus/`.
