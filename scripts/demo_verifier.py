"""Live demo of the citation verifier: a real finding passes, hallucinated variants of it are rejected.

Read-only: loads one APK's slice, judgement and decompiled artifacts from a finished run and calls the same
``verify()`` the pipeline uses. Nothing is written. The variants are built by changing one field of the real
finding, the way an ungrounded model might (unknown evidence id, invented quote, invented method, wrong CWE,
inflated tier).

Usage:
    python scripts/demo_verifier.py --run D:/egavd-data/runs/m2 \
        --apk b25f3fa0a270bd87bbbae492e04efa4c365a4db0f065ad792dc7c6f4f614af6c --candidate C-b25f3fa0-1
"""

from __future__ import annotations

import argparse
import copy
import json
import logging
from pathlib import Path
from typing import Any

from egavd import store as io
from egavd.config import load_config
from egavd.store import RunPaths
from egavd.verify.citation_verifier import ArtifactStore, verify

log = logging.getLogger("demo_verifier")


def variants(f: dict[str, Any], sl: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """The real finding plus five one-field hallucinations of it."""
    code = next((e for e in sl["evidence"] if e["type"] == "code" and e.get("method")), None)
    cls = code["method"].split(":")[0].lstrip("<") if code else "com.example.App"
    out: list[tuple[str, dict[str, Any]]] = [("real finding from the model", copy.deepcopy(f))]

    v = copy.deepcopy(f)
    v["evidence_ids"] = list(v.get("evidence_ids", [])) + ["E99"]
    out.append(("cites evidence E99, which was never issued", v))

    if code:
        v = copy.deepcopy(f)
        v["quotes"] = [{"evidence_id": code["id"], "text": "TrustManager trustAll = new TrustAllManager();"}]
        out.append(("quotes code that is not in the method", v))

    v = copy.deepcopy(f)
    v["reasoning"] = (v.get("reasoning") or "") + f" The flaw is in <{cls}: void trustAllCertificates()>."
    out.append(("explains with a method that does not exist", v))

    v = copy.deepcopy(f)
    v["cwe"] = "CWE-89"
    out.append(("claims the wrong CWE (SQL injection)", v))

    v = copy.deepcopy(f)
    v["reachability"] = {**(v.get("reachability") or {}), "tier": "T1"}
    out.append((f"claims tier T1 instead of {sl['deterministic_tier']}", v))
    return out


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--apk", required=True, help="APK sha256 (folder name in the run)")
    ap.add_argument("--candidate", required=True, help="candidate id, e.g. C-b25f3fa0-1")
    ap.add_argument("--config", default="configs/default.yaml")
    a = ap.parse_args()

    paths = RunPaths(a.run).apk(a.apk)
    sl = io.read_json(paths.slice(a.candidate), "slice")
    j = io.read_json(paths.judgement(a.candidate), "judgement")
    if j["status"] != "ok" or not j["parsed"]:
        raise SystemExit(f"judgement {a.candidate} has status {j['status']}: pick another candidate")
    st = ArtifactStore.load(paths, load_config(a.config).classes)

    log.info("Candidate %s (%s), deterministic tier %s", a.candidate, sl["class_id"],
             sl["deterministic_tier"])
    log.info("Evidence issued to the model: %s\n", ", ".join(e["id"] for e in sl["evidence"]))
    shown = {k: j["parsed"][k] for k in ("verdict", "cwe", "evidence_ids", "reasoning") if k in j["parsed"]}
    log.info("Model's answer:\n%s\n", json.dumps(shown, indent=2))
    for label, f in variants(j["parsed"], sl):
        v = verify(f, sl, st)
        result = "ACCEPTED" if v["verified"] else "REJECTED " + ", ".join(v["hard_failed"])
        log.info("%-46s -> %s", label, result)
        for c in v["checks"]:
            if c["hard"] and not c["passed"]:
                log.info("%48s %s", "", c["reason"])


if __name__ == "__main__":
    main()
