from __future__ import annotations

import json
from pathlib import Path

from egavd import store
from egavd.analysis import flowdroid as fdm
from egavd.analysis.candidates import (
    MethodLocator,
    assign_ids,
    build_candidates,
    flowdroid_candidates,
    manifest_candidates,
    semgrep_candidates,
)
from egavd.analysis.manifest_rules import component_of, evaluate
from egavd.analysis.semgrep import app_targets, parse_results
from egavd.config import load_config
from egavd.extract.manifest import parse_manifest
from egavd.store import RunPaths

ROOT = Path(__file__).parents[1]
FIX = Path(__file__).parent / "fixtures"
SHA = "9" * 64
CLASSES = load_config(ROOT / "configs" / "default.yaml").classes
LOG_I = "<android.util.Log: int i(java.lang.String,java.lang.String)>"
DEVID = "<android.telephony.TelephonyManager: java.lang.String getDeviceId()>"
SMS = (
    "<android.telephony.SmsManager: void sendTextMessage(java.lang.String,java.lang.String,java.lang.String,"
    "android.app.PendingIntent,android.app.PendingIntent)>"
)


def test_categories_and_generated_file_in_sync() -> None:
    cats = fdm.load_categories()
    assert (ROOT / "rules" / "flowdroid" / "sources_sinks.txt").read_text(
        encoding="utf-8"
    ) == fdm.render_sources_sinks(cats)
    assert cats.classes_for(DEVID, LOG_I) == ["log_leak"]
    assert cats.classes_for(DEVID, SMS) == ["data_leak"]
    get_extra = "<android.content.Intent: java.lang.String getStringExtra(java.lang.String)>"
    raw_q = ("<android.database.sqlite.SQLiteDatabase: android.database.Cursor "
             "rawQuery(java.lang.String,java.lang.String[])>")
    assert cats.classes_for(get_extra, raw_q) == ["sqli"]
    assert cats.classes_for(get_extra, LOG_I) == []  # attacker data to the log is not a class
    edit = "<android.widget.EditText: android.text.Editable getText()>"
    assert cats.classes_for(edit, LOG_I) == ["log_leak"] and cats.classes_for(edit, raw_q) == ["sqli"]
    assert set(fdm.load_categories().flows.values()) <= set(CLASSES)


def test_parse_flowdroid_xml() -> None:
    rec = fdm.parse_results((FIX / "flowdroid" / "loop1.xml").read_bytes())
    store.validate(rec, "flowdroid_paths")
    assert rec["termination_state"] == "Success" and len(rec["paths"]) == 1
    p = rec["paths"][0]
    assert p["sink_method"] == "<de.ecspride.LoopExample1: void onCreate(android.os.Bundle)>"
    assert p["source_api"] == DEVID and p["sink_api"] == SMS and p["sink_line"] == 35
    assert p["steps"][0]["statement"].startswith("$r3 = virtualinvoke") and len(p["steps"]) > 3


def test_flowdroid_cmd_uses_config() -> None:
    cfg = load_config(ROOT / "configs" / "default.yaml").tools.flowdroid
    cmd = fdm.flowdroid_cmd(Path("a.apk"), Path("o.xml"), cfg, Path("ss.txt"))
    assert cmd[1] == f"-Xmx{cfg.java_xmx}" and cmd[cmd.index("-dt") + 1] == str(cfg.dataflow_timeout_s)
    assert "-cp" in cmd and cmd[cmd.index("-s") + 1] == "ss.txt"


def test_manifest_rules() -> None:
    m = parse_manifest(
        (FIX / "manifests" / "AndroidManifest.xml").read_bytes(),
        (FIX / "manifests" / "apktool.yml").read_text(encoding="utf-8"),
    )
    found = {(f["rule_id"], f["component"]) for f in evaluate(m)}
    assert ("manifest-debuggable", None) in found and ("manifest-allow-backup", None) in found
    # LinkActivity: behind the app-level NORMAL permission; launcher and signature-guarded Recv skipped
    assert ("manifest-exported-weak-permission", "com.ex.app.LinkActivity") in found
    assert not any(c == "com.ex.app.MainActivity" for _, c in found)
    assert not any(c == "com.ex.app.Recv" for _, c in found)
    assert (
        component_of(
            "<com.ex.app.MainActivity$1: void onClick(android.view.View)>", {"com.ex.app.MainActivity"}
        )
        == "com.ex.app.MainActivity"
    )


def test_semgrep_parse_and_targets(tmp_path: Path) -> None:
    src = tmp_path / "sources"
    for d in ("android/support/v4", "android/myapp", "com/google/gson", "com/ex", "androidx/core", "kotlin"):
        (src / d).mkdir(parents=True)
    names = [p.relative_to(src).as_posix() for p in app_targets(src)]
    assert names == ["android/myapp", "com/ex"]
    data = {
        "results": [
            {
                "check_id": "rules.semgrep.weak-crypto-ecb",
                "path": str(src / "com/ex/A.java"),
                "start": {"line": 7},
                "end": {"line": 7},
                "extra": {
                    "lines": 'Cipher.getInstance("AES");',
                    "metadata": {"class_id": "weak_crypto", "cwe": "CWE-327"},
                },
            }
        ]
    }
    got = parse_results(data, src.resolve())
    assert got == [
        {
            "rule_id": "weak-crypto-ecb",
            "class_id": "weak_crypto",
            "cwe": "CWE-327",
            "file": "com/ex/A.java",
            "line": 7,
            "end_line": 7,
            "code": 'Cipher.getInstance("AES");',
        }
    ]


def test_method_locator_prefers_innermost() -> None:
    loc = MethodLocator(
        [
            {"signature": "<a.B: void <init>()>", "file": "a/B.java", "start_line": 1, "end_line": 50},
            {"signature": "<a.B: void f()>", "file": "a/B.java", "start_line": 10, "end_line": 20},
            {"signature": "<a.B$1: void run()>", "file": "a/B.java", "start_line": 12, "end_line": 14},
            {"signature": "<a.B: void g()>", "file": None, "start_line": None, "end_line": None},
        ]
    )
    assert loc.method_at("a/B.java", 13) == "<a.B$1: void run()>"
    assert loc.method_at("a/B.java", 18) == "<a.B: void f()>"
    assert loc.method_at("a/B.java", 3) == "<a.B: void <init>()>"  # field initialiser
    assert loc.method_at("x/Y.java", 3) is None


def test_candidates_merge_and_ids(tmp_path: Path) -> None:
    run = RunPaths(tmp_path)
    paths = run.apk(SHA)
    fd = fdm.parse_results((FIX / "flowdroid" / "loop1.xml").read_bytes())
    store.write_json(paths.analysis / "flowdroid_paths.json", fd, "flowdroid_paths")
    store.write_json(
        paths.analysis / "manifest_findings.json",
        {
            "findings": [
                {
                    "rule_id": "manifest-exported-no-permission",
                    "class_id": "exported_component",
                    "component": "a.R",
                    "xml_path": "/manifest/application/receiver[1]",
                    "attribute": "android:exported",
                    "value": "true",
                    "detail": "x",
                },
                {
                    "rule_id": "manifest-debuggable",
                    "class_id": None,
                    "component": None,
                    "xml_path": "/manifest/application",
                    "attribute": "android:debuggable",
                    "value": "true",
                    "detail": "x",
                },
            ]
        },
        "manifest_findings",
    )
    n = build_candidates(paths, SHA, CLASSES.keys())
    cands = store.read_jsonl(paths.candidates, "candidate")
    assert n == len(cands) == 2  # flowdroid data_leak + manifest exported_component (debuggable has no class)
    assert [c["candidate_id"] for c in cands] == [f"C-{SHA[:8]}-1", f"C-{SHA[:8]}-2"]
    by = {c["producer"]: c for c in cands}
    assert by["flowdroid"]["class_id"] == "data_leak" and by["flowdroid"]["taint_path"]
    assert by["manifest_rules"]["component"] == "a.R" and by["manifest_rules"]["sink_method"] is None
    # deterministic regardless of input order
    cats = fdm.load_categories()
    raw = flowdroid_candidates(fd, cats, set()) + manifest_candidates(
        store.read_json(paths.analysis / "manifest_findings.json", "manifest_findings")["findings"]
    )
    assert assign_ids(SHA, raw, CLASSES) == assign_ids(SHA, list(reversed(raw)), CLASSES)


def test_semgrep_candidates_map_lines_to_methods() -> None:
    loc = MethodLocator(
        [{"signature": "<a.B: void f()>", "file": "a/B.java", "start_line": 5, "end_line": 9}]
    )
    findings = [
        {
            "rule_id": "storage-external",
            "class_id": "insecure_storage",
            "file": "a/B.java",
            "line": 6,
            "code": "Environment.getExternalStorageDirectory()",
        },
        {"rule_id": "x", "class_id": None, "file": "a/B.java", "line": 6, "code": ""},
    ]
    got = semgrep_candidates(findings, loc, {"a.B"})
    assert len(got) == 1 and got[0]["sink_method"] == "<a.B: void f()>" and got[0]["component"] == "a.B"
    assert json.dumps(got[0]["raw"])  # raw tool output kept


def test_semgrep_code_read_from_sources_when_redacted(tmp_path: Path) -> None:
    src = tmp_path / "sources" / "com" / "ex"
    src.mkdir(parents=True)
    (src / "A.java").write_text("package com.ex;\nclass A {\n    void f() { Log.d(t, id); }\n}\n", encoding="utf-8")
    data = {"results": [{"check_id": "x.leak-log-variable", "path": "/runs/m2/abc/artifacts/sources/com/ex/A.java",
                         "start": {"line": 3}, "end": {"line": 3},
                         "extra": {"lines": "requires login", "metadata": {"class_id": "log_leak"}}}]}
    got = parse_results(data, (tmp_path / "sources").resolve())
    assert got[0]["file"] == "com/ex/A.java" and got[0]["code"] == "void f() { Log.d(t, id); }"
