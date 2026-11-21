"""M0 acceptance inside the Docker image: every pinned tool runs and matches tools.lock."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from egavd.store import read_tools_lock

pytestmark = pytest.mark.integration
LOCK = read_tools_lock()


def _run(*cmd: str) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    return res.stdout + res.stderr


def test_jadx_version() -> None:
    assert LOCK["jadx"]["version"] in _run("jadx", "--version")


def test_apktool_version() -> None:
    assert LOCK["apktool"]["version"] in _run("apktool", "--version")


def test_flowdroid_jar_runs() -> None:
    jar = Path(os.environ["FLOWDROID_JAR"])
    assert jar.is_file()
    out = _run("java", "-jar", str(jar), "--help")
    assert "-a" in out and "-p" in out  # apk / platforms options are listed


def test_android_platforms_present() -> None:
    root = Path(os.environ["ANDROID_PLATFORMS"])
    jars = [p for p in root.glob("android-*") if (p / "android.jar").is_file()]
    levels = sorted(int(p.name.split("-")[1]) for p in jars)
    assert levels and min(levels) <= 19 and max(levels) >= 34


def test_semgrep_version() -> None:
    assert LOCK["semgrep"]["version"] in _run("semgrep", "--version")


def test_java_17() -> None:
    assert 'version "17' in _run("java", "-version")
