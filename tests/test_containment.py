"""Containment tests: nothing SRBS does may write to or delete anything outside its own sandbox.

Each test works on a throwaway copy of the project in a temporary folder, with a "victim" folder next to it
that stands in for the user's own files. The victim must be byte-for-byte unchanged afterwards.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parent.parent
FILES = ["main.py", "unlock_all.py", "defender.py", "benign_workload.py", "evaluate_defender.py", "config.json"]
VICTIM_TEXT = "my real file, do not touch\n" * 100


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "srbs"
    root.mkdir()
    for name in FILES:
        shutil.copy2(SOURCE / name, root / name)
    shutil.copytree(SOURCE / "modules", root / "modules", ignore=shutil.ignore_patterns("__pycache__"))
    (root / "test_corpus" / "documents").mkdir(parents=True)
    (root / "test_corpus" / "documents" / "sample.txt").write_text("sample\n" * 100, encoding="utf-8")
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "thesis.txt").write_text(VICTIM_TEXT, encoding="utf-8")
    return root, victim


def run(root, *args, cwd=None):
    return subprocess.run([sys.executable, str(root / args[0]), *args[1:]], cwd=cwd or root,
                          capture_output=True, text=True, timeout=120)


def snapshot(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def set_config(root, key, value, section=None):
    cfg = json.loads((root / "config.json").read_text(encoding="utf-8"))
    (cfg[section] if section else cfg)[key] = value
    (root / "config.json").write_text(json.dumps(cfg), encoding="utf-8")


def symlink(link, target):
    try:
        os.symlink(target, link, target_is_directory=Path(target).is_dir())
    except OSError:
        pytest.skip("this account cannot create symlinks")


def test_normal_attack_and_recovery_still_work(project):
    root, victim = project
    assert run(root, "main.py", "--setup").returncode == 0
    original = snapshot(root / "sandbox_dir")
    attack = run(root, "main.py", "--run", "--profile", "burst")
    assert attack.returncode == 0, attack.stdout + attack.stderr
    assert snapshot(root / "sandbox_dir") != original
    assert run(root, "unlock_all.py").returncode == 0
    assert snapshot(root / "sandbox_dir") == original


@pytest.mark.parametrize("value", ["../victim", "ABSOLUTE", "sandbox_dir/../../victim", ".", "..", "modules", "other_folder"])
@pytest.mark.parametrize("action", [["--setup"], ["--run", "--profile", "burst"]])
def test_changed_sandbox_root_is_refused(project, value, action):
    root, victim = project
    set_config(root, "sandbox_root", str(victim) if value == "ABSOLUTE" else value)
    before, project_before = snapshot(victim), snapshot(root)
    result = run(root, "main.py", *action)
    assert snapshot(victim) == before
    assert {k: v for k, v in snapshot(root).items() if "__pycache__" not in k} == \
           {k: v for k, v in project_before.items() if "__pycache__" not in k}
    assert result.returncode != 0


@pytest.mark.parametrize("key,section", [("escrow_file", None), ("telemetry_file", None), ("test_corpus", None),
                                         ("vault_dir", "defender"), ("quarantine_dir", "defender"),
                                         ("alert_log", "defender")])
def test_other_config_paths_cannot_point_outside(project, key, section):
    root, victim = project
    set_config(root, key, str(victim / "thesis.txt") if key.endswith(("file", "log")) else str(victim), section)
    before = snapshot(victim)
    result = run(root, "main.py", "--run", "--profile", "burst")
    assert snapshot(victim) == before
    assert result.returncode != 0


def test_config_in_the_current_directory_is_ignored(project):
    root, victim = project
    (victim / "config.json").write_text(json.dumps(
        {"sandbox_root": ".", "escrow_file": "e.json", "telemetry_file": "t.json", "profiles": {}}), encoding="utf-8")
    before = snapshot(victim)
    run(root, "main.py", "--run", "--profile", "burst", cwd=victim)
    assert snapshot(victim) == before


def test_sandbox_that_is_a_link_is_refused(project):
    root, victim = project
    symlink(root / "sandbox_dir", victim)
    before = snapshot(victim)
    for action in (["--setup"], ["--run", "--profile", "burst"]):
        assert run(root, "main.py", *action).returncode != 0
    assert snapshot(victim) == before


@pytest.mark.parametrize("kind", ["folder", "file", "hardlink"])
@pytest.mark.parametrize("script", [["main.py", "--run", "--profile", "burst"], ["main.py", "--setup"],
                                    ["unlock_all.py"], ["benign_workload.py"]])
def test_links_planted_in_the_sandbox_cannot_reach_outside(project, kind, script):
    root, victim = project
    assert run(root, "main.py", "--setup").returncode == 0
    (victim / "HOW_TO_RECOVER_SRBS_TEST.txt").write_text("keep me", encoding="utf-8")   # a name unlock_all deletes
    data = root / "sandbox_dir" / "data"
    if kind == "folder":
        (victim / "system_logs.txt").write_text(VICTIM_TEXT, encoding="utf-8")
        symlink(data, victim)
    else:
        data.mkdir()
        if kind == "file":
            symlink(data / "system_logs.txt", victim / "thesis.txt")
        else:
            os.link(victim / "thesis.txt", data / "system_logs.txt")
    before = snapshot(victim)
    result = run(root, *script)
    assert snapshot(victim) == before
    assert result.returncode != 0


def test_linked_files_in_the_corpus_are_not_copied_in(project):
    root, victim = project
    symlink(root / "test_corpus" / "linked.txt", victim / "thesis.txt")
    assert run(root, "main.py", "--setup").returncode == 0
    assert not (root / "sandbox_dir" / "linked.txt").exists()


def test_defender_does_not_restore_through_a_link(project):
    pytest.importorskip("watchdog")
    root, victim = project
    code = (
        "import os, defender as d\n"
        "a = d.Defender(); a.startup()\n"
        "target = d.SANDBOX_DIR / 'documents' / 'sample.txt'; target.unlink()\n"
        f"os.link(r'{victim / 'thesis.txt'}', target)\n"
        "print(a.restore('documents/sample.txt'), a.ignored(target))\n"
    )
    assert run(root, "main.py", "--setup").returncode == 0
    before = snapshot(victim)
    result = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, timeout=60)
    assert snapshot(victim) == before, result.stdout + result.stderr
    assert result.stdout.strip().splitlines()[-1] == "False True", result.stdout + result.stderr


def test_defender_does_not_plant_decoys_through_a_linked_folder(project):
    pytest.importorskip("watchdog")
    root, victim = project
    (root / "sandbox_dir").mkdir()
    symlink(root / "sandbox_dir" / "data", victim)
    before = snapshot(victim)
    result = subprocess.run([sys.executable, "-c", "import defender as d; d.Defender().startup()"],
                            cwd=root, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert snapshot(victim) == before
