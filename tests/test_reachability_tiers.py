from __future__ import annotations

from pathlib import Path

from egavd import store
from egavd.extract.manifest import parse_manifest
from egavd.reachability.tiers import run_reachability
from egavd.store import RunPaths

SHA = "7" * 64
NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
MANIFEST = f"""<manifest {NS} package="a">
<uses-sdk android:minSdkVersion="19" android:targetSdkVersion="27"/>
<permission android:name="a.SIG" android:protectionLevel="signature"/>
<application>
  <activity android:name=".Main"><intent-filter><action android:name="android.intent.action.MAIN"/>
    <category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>
  <activity android:name=".Secret" android:exported="false"/>
  <service android:name=".Guarded" android:exported="true" android:permission="a.SIG"/>
</application></manifest>"""
SRC_MAIN = """package a;
public class Main extends Activity {
    void onCreate(Bundle b) {
        button.setOnClickListener(new View.OnClickListener() { // from class: a.Main.1
            public void onClick(View v) {
                startActivity(new Intent(Main.this, Secret.class));
            }
        });
    }
}
"""


def _m(sig: str, file: str | None = None, start: int | None = None, end: int | None = None) -> dict:
    return {"signature": sig, "class_name": sig[1:].split(":")[0], "file": file, "start_line": start,
            "end_line": end, "body_sha256": None, "decompiled_ok": file is not None, "is_lifecycle": False}


def _setup(tmp_path: Path) -> RunPaths:
    run = RunPaths(tmp_path)
    p = run.apk(SHA)
    store.write_json(p.manifest_json, parse_manifest(MANIFEST), "manifest")
    (p.sources / "a").mkdir(parents=True)
    (p.sources / "a" / "Main.java").write_text(SRC_MAIN, encoding="utf-8")
    on_create = "<a.Main: void onCreate(android.os.Bundle)>"
    click = "<a.Main$1: void onClick(android.view.View)>"
    methods = [
        _m(on_create, "a/Main.java", 3, 9), _m("<a.Main$1: void <init>(a.Main)>"), _m(click, "a/Main.java", 5, 7),
        _m("<a.Secret: void onCreate(android.os.Bundle)>"), _m("<a.Secret: void leak()>"),
        _m("<a.Guarded: void onStartCommand()>"), _m("<a.Guarded: void doIt()>"),
        _m("<a.Util: void orphan()>"), _m("<a.Util: void internal()>"), _m("<a.Util: void caller()>"),
        _m("<a.Listener: void <init>()>"), _m("<a.Listener: void onLocationChanged(android.location.Location)>"),
    ]
    store.write_jsonl(p.methods, methods, "method")
    store.write_json(p.callgraph, {"nodes": [], "edges": [
        [on_create, "<a.Main$1: void <init>(a.Main)>"],
        [on_create, "<a.Listener: void <init>()>"],
        [click, "<android.content.Context: void startActivity(android.content.Intent)>"],
        ["<a.Secret: void onCreate(android.os.Bundle)>", "<a.Secret: void leak()>"],
        ["<a.Guarded: void onStartCommand()>", "<a.Guarded: void doIt()>"],
        ["<a.Util: void caller()>", "<a.Util: void internal()>"],
        ["<a.Secret: void leak()>", "<android.content.Context: int checkCallingPermission(java.lang.String)>"],
    ]}, "callgraph")
    store.write_jsonl(p.strings, [], "string_ref")
    cands = [
        {"candidate_id": "C-77777777-1", "apk_sha256": SHA, "class_id": "log_leak", "producer": "flowdroid",
         "sink_method": click},
        {"candidate_id": "C-77777777-2", "apk_sha256": SHA, "class_id": "log_leak", "producer": "flowdroid",
         "sink_method": "<a.Secret: void leak()>"},
        {"candidate_id": "C-77777777-3", "apk_sha256": SHA, "class_id": "log_leak", "producer": "semgrep",
         "sink_method": "<a.Guarded: void doIt()>"},
        {"candidate_id": "C-77777777-4", "apk_sha256": SHA, "class_id": "log_leak", "producer": "semgrep",
         "sink_method": "<a.Util: void orphan()>"},
        {"candidate_id": "C-77777777-5", "apk_sha256": SHA, "class_id": "log_leak", "producer": "semgrep",
         "sink_method": "<a.Util: void internal()>"},
        {"candidate_id": "C-77777777-6", "apk_sha256": SHA, "class_id": "exported_component",
         "producer": "manifest_rules", "sink_method": None, "component": "a.Guarded"},
        {"candidate_id": "C-77777777-7", "apk_sha256": SHA, "class_id": "data_leak", "producer": "flowdroid",
         "sink_method": "<a.Listener: void onLocationChanged(android.location.Location)>"},
    ]
    store.write_jsonl(p.candidates, cands, "candidate")
    return run


def test_tiers(tmp_path: Path) -> None:
    run = _setup(tmp_path)
    counts = run_reachability(run.apk(SHA))
    recs = {r["candidate_id"]: r for r in store.read_jsonl(run.apk(SHA).reachability, "reachability")}
    assert recs["C-77777777-1"]["tier"] == "T2"  # launcher's nested class: one lifecycle step
    assert [e["edge"] for e in recs["C-77777777-1"]["path"]] == ["lifecycle"]
    listener = recs["C-77777777-7"]  # launcher -> onCreate -> new Listener() -> onLocationChanged
    assert listener["tier"] == "T2" and [e["edge"] for e in listener["path"]] == ["lifecycle", "call"]
    secret = recs["C-77777777-2"]  # not exported, but reached via explicit ICC from the click handler
    assert secret["tier"] == "T2" and "icc_explicit" in [e["edge"] for e in secret["path"]]
    assert secret["guards"] and secret["guards"][0]["kind"] == "checkCallingPermission"
    assert recs["C-77777777-3"]["tier"] == "T3"  # only reachable from a signature-protected service
    assert recs["C-77777777-4"]["tier"] == "UNKNOWN" and recs["C-77777777-4"]["unresolved"]
    assert recs["C-77777777-5"]["tier"] == "T3"  # has a caller, but no entry point reaches it
    assert recs["C-77777777-6"]["tier"] == "T3"  # manifest candidate on a signature-protected component
    assert counts == {"T2": 3, "T3": 3, "UNKNOWN": 1}
    assert recs["C-77777777-1"]["entry_points"][0]["component"] == "a.Main"


def test_reachability_is_deterministic(tmp_path: Path) -> None:
    a = _setup(tmp_path / "a")
    b = _setup(tmp_path / "b")
    run_reachability(a.apk(SHA))
    run_reachability(b.apk(SHA))
    assert a.apk(SHA).reachability.read_bytes() == b.apk(SHA).reachability.read_bytes()
