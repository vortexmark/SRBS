# SRBS: what changed and how to use it (GUI v3, Defender v2.1)

Only defensive files and the sandbox setup were changed. The attack logic in `modules/simulator.py`, plus `unlock_all.py` and `escrow.py`, are untouched.

## Files
| File | Status |
|---|---|
| `defender.py` | Rewritten: behaviour-based detection and rollback agent |
| `evaluate_defender.py` | New: scores the live defender against the simulator's ground truth |
| `benign_workload.py` | New: normal user activity, used to measure false positives |
| `config.json` | New `"defender"` section with all thresholds (tune here, not in code) |
| `modules/telemetry.py` | Dashboard now HTML-escapes file names (a crafted file name could inject script) |
| `test_telemetry.py` | Fixed: was calling `create_session_key()` / `retrieve_key()`, which no longer exist |
| `modules/sandbox.py`, `main.py` | Setup now resets the sandbox from `test_corpus/` (see below) |
| `gui.py` + `web/index.html` | GUI v3: redesigned page, animated emblem per attack, Shut Down, Unlock All, Run full evaluation, results history, Clean up, confirm popups, detects a Defender started from a terminal, handles "already running" |
| `unlock_all.py` | Tries newest keys first and verifies every recovered file's SHA-256 |
| `modules/results.py` | Saves every evaluation (and benign test) to `results.csv` |
| `Start SRBS.bat`, `Start SRBS (phone).bat` | Double-click to start; no terminal typing |

## Your own test files: `test_corpus/`
`test_corpus/` is your **master set** of test files. It is never attacked. Every **Setup Sandbox** (`python main.py --setup`):
1. wipes `sandbox_dir` completely (including ransom notes, stolen-data folders and leftover encrypted files), then
2. copies fresh, clean copies of everything in `test_corpus/` into `sandbox_dir`.

To add files, drop them into `test_corpus/` (subfolders are fine) and click Setup. **Any format works.** If `test_corpus/` is empty, Setup falls back to the 5 built-in dummy files.
You can also drop a file straight into `sandbox_dir` while the Defender runs. It is backed up and protected immediately (you'll see an INFO "protected" line), but it disappears at the next Setup unless it's also in `test_corpus/`.

If the Defender is running during Setup, it pauses, then re-learns the fresh files on its own. The sandbox is always `sandbox_dir/`: SRBS refuses to start if `config.json` points any path somewhere else, or if the sandbox holds a symlink, junction or hard link.

The shipped corpus has your files (minus the MindLog dataset) plus generated format samples: `media/field_visit.mp4`, `media/song.mp3`, `other/backup.7z`, `other/tool.exe`, `other/records.sqlite`, `other/mystery_format.xyz`, `documents/notes.md`, `documents/tiny.txt`. The samples are random filler with real headers; delete any you don't want.

## How "any format" protection works
Every file gets a vault backup and a baseline fingerprint, taken from the head, middle and tail of the file, so a 2 GB video is as cheap to check as a note. A change is flagged when it breaks that file's own baseline:
- **`content_scrambled` (format-agnostic):** the first bytes were rewritten **and** almost every sampled block changed **and** the result looks random. A normal edit or re-save keeps the format's header; encryption does not. In testing, this was the only rule that caught attacks on unknown formats (`.xyz`, `.blob`, `.parquet`).
- **`magic_broken`:** the file-type signature disappeared. It recognises about 25 types: PNG, JPEG, GIF, BMP, TIFF, ICO, MP4/MOV/HEIC, MKV/WebM, MP3, OGG, FLAC, WAV/AVI/WebP, ZIP/Office, 7z, RAR, GZIP, PDF, RTF, old Office, EXE/DLL, ELF and SQLite.
- `entropy_jump`, `null_wipe` and `text_became_binary`, as before.
- **`mass_delete` (new):** 3 or more protected files deleted within 10 s are all restored. A single deletion is only logged; the vault copy is kept.

**Known limitation (worth stating in Chapter 4):** for a file in an *unknown* format that is *already random-looking*, a complete legitimate rewrite by its own app can't be told apart from encryption, so the Defender restores it. Normal edits to known formats (re-encoded video, an added database row, appended audio) raised no false alarms in testing.

## Easiest: the GUI (everything is a button)
Double-click **`Start SRBS.bat`** (or run `python gui.py`). Use **`Start SRBS (phone).bat`** (or `python gui.py --lan`) to open it on your phone too.
**Slow motion (demo only):** the switch above the attack cards puts 1.5 s between files, and makes the Defender wait 2 s before each repair. Then you can watch files get locked, copied into `stolen_exfiltrated_data/` and restored, in **File Explorer** (**Open in File Explorer** button) or in the **Sandbox files · live** panel. Attacks run in slow motion are not scored, and Run full evaluation always uses real speed.

Stop everything with the **SHUT DOWN** button: it stops the Defender and the server, so no Ctrl+C is needed.

Suggested demo order: **Setup sandbox → Burst with the Defender OFF → Unlock all → ARM → Burst → Stealth → Exfiltration → Benign test → Run full evaluation → Shut down**.
With the Defender armed, every attack is scored automatically 3 s later, and the result is saved to `results.csv` and shown under *Evaluation history*. **Export results.csv** downloads it for Excel.

**"Verify SHA & Recover" fix:** recovery used to stop at the first file locked by an *earlier* run, because that file needs a different key. Every file after it stayed locked, so the page kept saying COMPROMISED. Now it tries the Run ID in the box first (with SHA-256 checks), then falls back to every escrowed key (`unlock_all.py`), and finishes by confirming 0 damaged files.

## Same thing with commands
| Button | Command |
|---|---|
| Setup Sandbox | `python main.py --setup` (fresh copies from `test_corpus/`) |
| Test Guardrail | `pytest` |
| Start Defender | `python defender.py` (in its own terminal; Ctrl+C stops it) |
| Burst / Stealth / Wiper / Exfiltration | `python main.py --run --profile burst` (or `stealth` / `wiper` / `exfiltrate`) |
| (automatic after each attack) | `python evaluate_defender.py` (add `--json` for raw numbers; saves to results.csv) |
| Unlock all | `python unlock_all.py` |
| Run full evaluation | (GUI only: Setup, 4 attacks and the benign test in a row, about 1 minute) |
| Clean up | (GUI only: empties `.srbs_quarantine/` and the alert log) |
| Shut down | (GUI only) |
| Benign Test | `python benign_workload.py` (Defender must be running, not in incident mode) |
| Rule Report | `python main.py --report` then `python main.py --evaluate` |
| Verify SHA & Recover | `python main.py --recover RUN_ID`, then `python unlock_all.py` if anything is still locked |
| Dashboard file | `python main.py --dashboard` |

First-time install: `pip install cryptography watchdog`

## Running on a phone
- **Recommended:** run on your PC with `python gui.py --lan` and open the printed link on your phone. Phone and PC must be on the same Wi-Fi. If Windows Firewall asks, allow Python on **Private** networks only. The link has a secret token; without it the page refuses (403).
- **Fully on Android (not tested on a device):** install Termux, then `pkg install python python-cryptography` and `pip install watchdog`, copy the project folder over, and run `python gui.py`. Open http://127.0.0.1:8080 in the phone's browser.
- **iPhone:** not practical. Use the `--lan` option.
Alerts go to `defender_alerts.jsonl`. Ransom notes and exfil copies are moved to `.srbs_quarantine/` as evidence, not deleted.

## Problems found in the original defender
1. **It detected the simulator's own label, not the behaviour.** `is_compromised_bytes()` looked for `SRBS_LOCKED::` / `SRBS_WIPER::`. No real EDR gets that label, so detection results based on it don't support the research claim. v2 uses the markers only as `ground_truth` in the log, for scoring.
2. **False positives on normal files.** The rule `entropy > 7.85` on the whole file fires on any compressed format (.docx, .jpg, .png, .zip, .pdf). A normally re-saved .docx has entropy of about 7.99, so v1 would have rolled back legitimate edits. v2 compares each file against **its own baseline** (entropy jump, broken file signature, null-byte wipe, text that became binary).
3. **Exfiltration was ignored.** v1 skipped `stolen_exfiltrated_data` entirely. v2 flags new files that are byte-identical to protected files. One copy is just logged, because people copy files. Bulk copying, or copying during an incident, is quarantined, including earlier copies that were let through.
4. **Renames and deletions were not handled.** A real ransomware that renames to `.locked`, or deletes after encrypting, would get past v1.
5. **The vault was only synced at startup.** A legitimate edit made later would be lost on the next rollback. v2 updates the vault on every clean change.
6. **No correlation.** v1 judged each file alone. v2 declares an INCIDENT on 3 events in 10 s (burst) or 4 events in 120 s (low-and-slow). The long window is what catches `stealth`.
7. **`--evaluate` scores the simulator's own logs, not the defender.** It counts events the simulator already labelled HIGH_ENTROPY_WRITE, so the "after" rate is close to 100% by construction. Also, the "Canary" in that rule is really counting ransom-note drops. `evaluate_defender.py` measures what the defender actually caught and how fast.
8. Paths depended on the current folder, and `except: pass` hid errors.

## Test results
Mixed-format corpus: 16 files plus 2 canaries, including a 60 MB video, mp4, mp3, 7z, exe, SQLite and an unknown-format file. Fresh Setup before each run.
| Profile | Actions | Detected | Mean time-to-detect | Incident after | Left damaged | False positives |
|---|---|---|---|---|---|---|
| burst | 19 | 100% | 0.20 s | 0.23 s | 0 | 0 |
| stealth | 18 | 100% | 0.18 s | 1.82 s | 0 | 0 |
| wiper | 19 | 100% | 0.21 s | 0.25 s | 0 | 0 |
| exfiltrate | 36 | 100% | 0.38 s | 0.30 s | 0 | 0 |
| benign workload (8 normal actions) | - | - | - | - | - | **0** |
| normal edits to mp4 / mp3 / SQLite / markdown | - | - | - | - | - | **0** |
| 4 new odd-format files added live, then burst | 23 | 100% | - | - | 0 | 0 |
| mass delete of 4 files | 4 | all restored | - | - | 0 | - |

## Suggestions not yet implemented
- **Contain the process, not just the files.** v2 restores each file after it's hit, but the attacker keeps running. On Windows, use `psutil` to find the process writing into the sandbox and suspend it when an incident is declared. This would be a strong Chapter 4 result ("files lost before containment").
- **Protect the vault itself.** Real ransomware targets backups first. Keep the vault outside the sandbox with read-only permissions, or under a different user account, and keep the last N versions of each file instead of only the latest.
- **Canary placement.** In tests, the images folder was attacked before either canary was reached. Put one canary in every folder, with a name that sorts first (e.g. `!000_...`).
- **Test against partial encryption.** v2 samples the head, middle and tail of large files. Your evaluation should include a case where only some parts of a file are modified, to measure where sampling stops working. Report that as a limitation or tune `sample_bytes`.
- **Use only non-personal test data (ethics).** The MindLog dataset was left out of `test_corpus/`. Every run copies corpus files into the vault, the stolen-data folder and quarantine, so keep personal data out of it.
- **Report in Chapter 4:** detection rate, time-to-detect, time-to-incident, files lost, and false-positive rate, per profile. Report these instead of the velocity vs. entropy before/after comparison.
