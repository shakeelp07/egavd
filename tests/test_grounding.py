from __future__ import annotations

from pathlib import Path

from egavd import store
from egavd.config import load_config
from egavd.extract.manifest import parse_manifest
from egavd.grounding.rag import Chunk, Retriever, masvs_chunks, query_for
from egavd.grounding.slicer import build_slice, run_slicing
from egavd.store import RunPaths

ROOT = Path(__file__).parents[1]
CFG = load_config(ROOT / "configs" / "default.yaml")
SHA = "5" * 64
NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
MANIFEST = (f'<manifest {NS} package="a"><uses-sdk android:targetSdkVersion="27"/><application>'
            '<receiver android:name=".R" android:exported="true"/></application></manifest>')
SRC = """package a;
public class R extends BroadcastReceiver {
    public void onReceive(Context c, Intent i) {
        String id = tm.getDeviceId();
        helper(id);
    }

    void helper(String id) {
        Log.d("TAG", id);
    }
}
"""
SINK = "<a.R: void helper(java.lang.String)>"
CALLER = "<a.R: void onReceive(android.content.Context,android.content.Intent)>"


def _retriever() -> Retriever:
    return Retriever([
        Chunk("CWE-532", "CWE-532: Insertion of Sensitive Information into Log File", "sensitive data log file"),
        Chunk("MASVS-STORAGE-2", "MASVS-STORAGE-2: The app prevents leakage of sensitive data.",
              "unintentional leaks logs backups"),
        Chunk("MASVS-NETWORK-1", "MASVS-NETWORK-1: secure network", "tls network traffic"),
    ])


def _ctx(tmp_path: Path) -> RunPaths:
    run = RunPaths(tmp_path)
    p = run.apk(SHA)
    p.artifacts.mkdir(parents=True)
    p.manifest_xml.write_text(MANIFEST, encoding="utf-8")
    store.write_json(p.manifest_json, parse_manifest(MANIFEST), "manifest")
    (p.sources / "a").mkdir(parents=True)
    (p.sources / "a" / "R.java").write_text(SRC, encoding="utf-8")
    meths = [
        {"signature": CALLER, "class_name": "a.R", "file": "a/R.java", "start_line": 3, "end_line": 6,
         "body_sha256": None, "decompiled_ok": True, "is_lifecycle": True},
        {"signature": SINK, "class_name": "a.R", "file": "a/R.java", "start_line": 8, "end_line": 10,
         "body_sha256": None, "decompiled_ok": True, "is_lifecycle": False},
    ]
    store.write_jsonl(p.methods, meths, "method")
    store.write_json(p.callgraph, {"nodes": [CALLER, SINK], "edges": [[CALLER, SINK]]}, "callgraph")
    cand = {"candidate_id": "C-55555555-1", "apk_sha256": SHA, "class_id": "log_leak", "producer": "flowdroid",
            "rule_id": "sensitive->log", "sink_method": SINK, "sink_statement": "virtualinvoke Log.d",
            "taint_path": [{"method": CALLER, "statement": "$r1 = getDeviceId()"},
                           {"method": SINK, "statement": "staticinvoke Log.d($r1)"}],
            "component": "a.R", "raw": {"sink_api": "<android.util.Log: int d(java.lang.String,java.lang.String)>"}}
    store.write_jsonl(p.candidates, [cand], "candidate")
    store.write_jsonl(p.reachability, [{"candidate_id": "C-55555555-1", "tier": "T2", "entry_points": [],
                                        "path": [], "guards": [{"method": CALLER, "statement": "x",
                                                                "kind": "checkCallingPermission"}]}],
                      "reachability")
    return run


def test_slice_contents_and_ids(tmp_path: Path) -> None:
    run = _ctx(tmp_path)
    assert run_slicing(run.apk(SHA), CFG, _retriever()) == 1
    sl = store.read_json(run.apk(SHA).slice("C-55555555-1"), "slice")
    ev = sl["evidence"]
    assert [e["id"] for e in ev] == [f"E{i}" for i in range(1, len(ev) + 1)]
    assert ev[0]["type"] == "code" and ev[0]["method"] == SINK and ev[0]["lines"] == [8, 10]
    assert 'Log.d("TAG", id);' in ev[0]["text"]  # exact JADX text
    types = [e["type"] for e in ev]
    assert types.count("taint_step") == 2 and "manifest" in types and "guard" in types
    man = next(e for e in ev if e["type"] == "manifest")
    assert man["xml_path"] == "/manifest/application/receiver[1]" and man["attribute"] == "android:exported"
    assert 'android:exported="true"' in man["text"]
    callers = [e for e in ev if e["type"] == "code" and e["method"] == CALLER]
    assert callers and callers[0]["lines"] == [3, 6]
    std = [e["standard_ref"] for e in ev if e["type"] == "standard"]
    assert std[0] == "CWE-532" and "MASVS-STORAGE-2" in std
    assert sl["deterministic_tier"] == "T2" and not sl["truncated"]


def test_budget_trims_callers_first(tmp_path: Path) -> None:
    run = _ctx(tmp_path)
    from egavd.grounding.slicer import ApkContext

    ctx = ApkContext.load(run.apk(SHA))
    cand = store.read_jsonl(run.apk(SHA).candidates, "candidate")[0]
    tiny = CFG.model_copy(update={"grounding": CFG.grounding.model_copy(update={"slice_token_budget": 60})})
    sl = build_slice(cand, ctx, None, tiny, _retriever())
    assert sl["truncated"] and not any(e.get("method") == CALLER and e["type"] == "code" for e in sl["evidence"])
    ablated = CFG.model_copy(update={"grounding": CFG.grounding.model_copy(update={"use_taint_facts": False})})
    assert not any(e["type"] == "taint_step" for e in build_slice(cand, ctx, None, ablated, None)["evidence"])
    whole = CFG.model_copy(update={"grounding": CFG.grounding.model_copy(update={"whole_class": True})})
    assert "public class R" in build_slice(cand, ctx, None, whole, None)["evidence"][0]["text"]


def test_retriever_and_masvs(tmp_path: Path) -> None:
    r = _retriever()
    got = r.retrieve(["CWE-532"], query_for("log_leak", ["sensitive log"], None, None), 2)
    assert [c.id for c in got] == ["CWE-532", "MASVS-STORAGE-2"]
    y = tmp_path / "m.yaml"
    y.write_text("groups:\n- id: MASVS-CODE\n  controls:\n  - id: MASVS-CODE-4\n    statement: Validates input.\n"
                 "    description: Injection flaws.\n", encoding="utf-8")
    assert masvs_chunks(y)[0].id == "MASVS-CODE-4"


def test_taint_evidence_drops_flowdroid_harness_steps() -> None:
    from egavd.grounding.slicer import taint_evidence

    cand = {"taint_path": [
        {"method": "<dummyMainClass: android.app.Activity dummyMainMethod_a_B(android.content.Intent)>",
         "statement": "$r0 = new a.B"},
        {"method": "<a.B: void onCreate(android.os.Bundle)>", "statement": "$r1 = getDeviceId()"},
        {"method": "<a.B: void onCreate(android.os.Bundle)>", "statement": "sendTextMessage($r1)"},
    ]}
    steps = taint_evidence(cand)
    assert [s["text"] for s in steps] == ["$r1 = getDeviceId()", "sendTextMessage($r1)"]
    assert all(not s["method"].startswith("<dummyMainClass:") for s in steps)
