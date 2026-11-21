"""tools.lock must pin every tool the Docker image downloads (golden rule 3)."""

import re
from pathlib import Path

from egavd.store import read_tools_lock

ROOT = Path(__file__).parents[1]
DEFERRED = {"iccbot"}  # pinned when M4 adds it (docs/DECISIONS.md)


def test_tools_are_pinned() -> None:
    lock = read_tools_lock(ROOT / "tools.lock")
    for name in ("jadx", "apktool", "flowdroid-cmd", "android-platforms", "semgrep", "base-image"):
        assert name in lock, name
    for name, entry in lock.items():
        if name in DEFERRED:
            continue
        assert "PIN_ME" not in entry["version"], name
        assert entry["sha256"] == "-" or re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", entry["sha256"]), name


def test_dockerfile_uses_lock_versions() -> None:
    lock = read_tools_lock(ROOT / "tools.lock")
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    for name, arg in [("jadx", "JADX"), ("apktool", "APKTOOL"), ("flowdroid-cmd", "FLOWDROID"),
                      ("semgrep", "SEMGREP")]:
        assert f"ARG {arg}_VERSION={lock[name]['version']}" in dockerfile, name
        if lock[name]["sha256"] != "-":
            assert lock[name]["sha256"] in dockerfile, name
