from __future__ import annotations

import sys
from pathlib import Path

import pytest

from egavd import store
from egavd.extract import apktool
from egavd.extract.manifest import parse_manifest, sdk_from_apktool_yml
from egavd.extract.proc import ToolRun, run_tool
from egavd.store import RunPaths

FIX = Path(__file__).parent / "fixtures" / "manifests"
XML = (FIX / "AndroidManifest.xml").read_bytes()
YML = (FIX / "apktool.yml").read_text(encoding="utf-8")
SHA = "e" * 64


def test_parse_manifest_fields() -> None:
    m = parse_manifest(XML, YML)
    assert (m.package, m.min_sdk, m.target_sdk, m.sdk_source) == ("com.ex.app", 19, 27, "apktool_yml")
    assert m.flags.debuggable is True and m.flags.allow_backup is True
    assert m.flags.uses_cleartext_traffic is None
    assert m.flags.network_security_config == "@xml/network_security_config"
    assert m.application_permission == "com.ex.app.NORMAL"
    assert [(p.name, p.protection_level) for p in m.declared_permissions] == [
        ("com.ex.app.SIG", "signature"), ("com.ex.app.NORMAL", "normal")]
    assert m.uses_permissions == ["android.permission.INTERNET", "android.permission.READ_PHONE_STATE"]
    by = {c.name: c for c in m.components}
    assert list(by) == ["com.ex.app.MainActivity", "com.ex.app.LinkActivity", "com.ex.app.Alias",
                        "com.ex.app.Worker", "com.ex.app.Recv", "com.ex.app.Prov"]
    assert by["com.ex.app.MainActivity"].exported_attr is None
    assert by["com.ex.app.MainActivity"].xml_path == "/manifest/application/activity[1]"
    link = by["com.ex.app.LinkActivity"]
    assert link.xml_path == "/manifest/application/activity[2]" and link.exported_attr == "true"
    f = link.intent_filters[0]
    assert f.priority == 5 and f.data[0].scheme == "https" and f.data[0].path_prefix == "/p"
    alias = by["com.ex.app.Alias"]
    assert alias.target_activity == "com.ex.app.MainActivity" and alias.enabled_attr == "false"
    assert by["com.ex.app.Worker"].exported_attr == "false"
    assert by["com.ex.app.Recv"].permission == "com.ex.app.SIG"
    prov = by["com.ex.app.Prov"]
    assert prov.read_permission == "com.ex.app.NORMAL" and prov.grant_uri_permissions
    assert prov.authorities == "com.ex.app.prov" and prov.xml_path == "/manifest/application/provider[1]"
    store.validate(m, "manifest")


def test_sdk_from_manifest_wins() -> None:
    sdk = b'<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30"/><application'
    m = parse_manifest(XML.replace(b"<application", sdk, 1), YML)
    assert (m.min_sdk, m.target_sdk, m.sdk_source) == (21, 30, "manifest")
    assert parse_manifest(XML, None).sdk_source == "none"
    assert sdk_from_apktool_yml("sdkInfo:\n  minSdkVersion: '16'\n") == (16, None)


def test_run_tool_timeout_and_missing_binary() -> None:
    slow = run_tool("py", [sys.executable, "-c", "import time; time.sleep(10)"], timeout_s=0.5)
    assert slow.timed_out and not slow.ok and slow.exit_code is None
    missing = run_tool("nope", ["definitely-not-a-binary-xyz"], timeout_s=5)
    assert not missing.ok and missing.exit_code is None
    fail = run_tool("py", [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"], 10)
    assert fail.exit_code == 3 and "boom" in fail.error_tail
    assert run_tool("py", [sys.executable, "-c", "pass"], 10).ok


def _fake_apktool(monkeypatch: pytest.MonkeyPatch, manifest: bytes) -> None:
    def fake(tool: str, cmd: list[str], timeout_s: float, cwd: Path | None = None) -> ToolRun:
        out = Path(cmd[cmd.index("-o") + 1])
        (out / "res" / "xml").mkdir(parents=True)
        (out / "AndroidManifest.xml").write_bytes(manifest)
        (out / "apktool.yml").write_text(YML, encoding="utf-8")
        (out / "res" / "xml" / "network_security_config.xml").write_text("<x/>", encoding="utf-8")
        return ToolRun(tool, cmd, 0, 0.1, False, "")

    monkeypatch.setattr(apktool, "run_tool", fake)


def test_extract_manifest_writes_artifacts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_apktool(monkeypatch, XML)
    paths = RunPaths(tmp_path / "run").apk(SHA)
    run = apktool.extract_manifest(tmp_path / "a.apk", paths, timeout_s=60)
    assert run.ok
    assert paths.manifest_xml.read_bytes() == XML
    assert store.read_json(paths.manifest_json, "manifest")["target_sdk"] == 27
    assert (paths.artifacts / "res" / "xml" / "network_security_config.xml").is_file()
    assert not (paths.root / ".work" / "apktool").exists()  # work dir cleaned up


def test_extract_manifest_reports_post_processing_failure(tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_apktool(monkeypatch, b"<manifest><broken")
    paths = RunPaths(tmp_path / "run").apk(SHA)
    run = apktool.extract_manifest(tmp_path / "a.apk", paths, timeout_s=60)
    assert not run.ok and run.exit_code == 0 and run.post_error
    assert not paths.manifest_json.exists()


def test_decode_cmd_flags() -> None:
    cmd = apktool.decode_cmd(Path("x.apk"), Path("/w"))
    assert cmd[:2] == ["apktool", "d"] and "-s" in cmd and "--no-assets" in cmd and cmd[-1] == "x.apk"
    assert cmd[cmd.index("-j") + 1] == "1"
    assert cmd[cmd.index("-p") + 1].replace("\\", "/") == "/w/framework"
