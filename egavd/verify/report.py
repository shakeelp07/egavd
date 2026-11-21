"""Per-APK report (HTML + JSON) of verified findings, grouped by reachability tier (M7)."""

from __future__ import annotations

import html
import json
from typing import Any

from egavd import store
from egavd.store import ApkPaths

TIER_ORDER = {"T1": 0, "T2": 1, "T3": 2, "UNKNOWN": 3}
TIER_NAME = {
    "T1": "Reachable from outside (web/link)",
    "T2": "Needs another app on the device",
    "T3": "Internal only",
    "UNKNOWN": "Reachability unknown",
}

_CSS = """
:root {--bg:#fbfbfa; --fg:#1d1d1b; --muted:#6b6b66; --card:#fff; --line:#e4e2dc; --t1:#a2361f;
  --t2:#b36b00; --t3:#2d6a3e;  --code:#f3f1ea}
@media (prefers-color-scheme:dark) {:root {--bg:#171716; --fg:#e8e6e1; --muted:#9a978f;
  --card:#202020; --line:#34332f;  --t1:#e48a74; --t2:#e0b05c; --t3:#86c595; --code:#262624}
}
body {background:var(--bg); color:var(--fg); font:15px/1.5 system-ui,sans-serif; margin:0;
  padding:24px 16px}
main {max-width:1000px; margin:0 auto}
.card {background:var(--card); border:1px solid var(--line); border-radius:8px;  padding:12px 16px;
  margin:12px 0}
.meta {color:var(--muted); font-size:.9rem}
code,pre {font:12.5px/1.45 ui-monospace, Consolas,monospace}
pre {background:var(--code); padding:8px 10px; border-radius:6px; overflow-x:auto;
  white-space:pre-wrap}
.T1 {color:var(--t1)}
.T2 {color:var(--t2)}
.T3 {color:var(--t3)}
.warn {border-left:4px solid var(--t2); padding-left:8px}
"""


def build_report(paths: ApkPaths, sha: str) -> dict[str, Any]:
    verified = (
        store.read_jsonl(paths.findings_verified, "verified_finding")
        if paths.findings_verified.is_file()
        else []
    )
    rejected = (
        store.read_jsonl(paths.findings_rejected, "verified_finding")
        if paths.findings_rejected.is_file()
        else []
    )
    package = ""
    if paths.manifest_json.is_file():
        package = store.read_json(paths.manifest_json, "manifest")["package"]
    reach = {}
    if paths.reachability.is_file():
        reach = {r["candidate_id"]: r for r in store.read_jsonl(paths.reachability, "reachability")}
    items = []
    for rec in verified:
        f = rec["finding"]
        if f["verdict"] != "vulnerable":
            continue
        cid = f["candidate_id"]
        sl = store.read_json(paths.slice(cid), "slice")
        ev = {e["id"]: e for e in sl["evidence"]}
        code = next((e for e in sl["evidence"] if e["type"] == "code"), None)
        items.append(
            {
                "candidate_id": cid,
                "class_id": rec.get("class_id") or sl["class_id"],
                "tier": f["reachability"]["tier"],
                "cwe": f["cwe"],
                "masvs": f.get("masvs"),
                "confidence": f["confidence"],
                "location": (code or {}).get("method")
                or next((e.get("xml_path") for e in sl["evidence"] if e["type"] == "manifest"), None),
                "quotes": [
                    {"evidence_id": q["evidence_id"], "text": q["text"]} for q in f.get("quotes") or []
                ],
                "taint_path": [ev[i]["text"] for i in f.get("taint_path") or [] if i in ev],
                "icc_path": [
                    e for e in (reach.get(cid) or {}).get("path", []) if e["edge"].startswith("icc_")
                ],
                "reasoning": f["reasoning"],
                "checks": f["checks"],
                "unverified_patch_suggestion": f.get("patch_suggestion"),
                "soft_warnings": rec["verification"]["soft_failed"],
            }
        )
    items.sort(key=lambda x: (TIER_ORDER.get(x["tier"], 9), -x["confidence"], x["candidate_id"]))
    return {
        "apk_sha256": sha,
        "package": package,
        "findings": items,
        "counts": {
            "verified_vulnerable": len(items),
            "verified_total": len(verified),
            "rejected_by_verifier": len(rejected),
        },
    }


def render_html(rep: dict[str, Any]) -> str:
    e = html.escape
    out = [
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
        f"content='width=device-width,initial-scale=1'><title>EGAVD report</title>"
        f"<style>{_CSS}</style></head>"
        f"<body><main><h1>EGAVD report: {e(rep['package'] or rep['apk_sha256'][:12])}</h1>"
        f"<p class='meta'>APK {e(rep['apk_sha256'])} · {rep['counts']['verified_vulnerable']} verified "
        f"vulnerabilities · {rep['counts']['rejected_by_verifier']} findings rejected by the "
        f"citation verifier"
        f"</p>"
    ]
    current = None
    for f in rep["findings"]:
        if f["tier"] != current:
            current = f["tier"]
            out.append(f"<h2 class='{e(current)}'>{e(current)}: {e(TIER_NAME.get(current, current))}</h2>")
        out.append(
            f"<div class='card'><b>{e(f['class_id'])}</b> · {e(f['cwe'])}"
            f"{' · ' + e(f['masvs']) if f.get('masvs') else ''} · confidence {f['confidence']:.2f}"
            f"<div class='meta'><code>{e(str(f['location']))}</code></div>"
        )
        for q in f["quotes"]:
            out.append(f"<pre>[{e(q['evidence_id'])}] {e(q['text'])}</pre>")
        if f["taint_path"]:
            out.append("<p class='meta'>Taint path</p><pre>" + e("\n→ ".join(f["taint_path"])) + "</pre>")
        if f["icc_path"]:
            out.append(
                "<p class='meta'>ICC path</p><pre>"
                + e("\n".join(f"{x['from']} -> {x['to']} ({x['edge']})" for x in f["icc_path"]))
                + "</pre>"
            )
        out.append(f"<p>{e(f['reasoning'])}</p>")
        c = f["checks"]
        out.append(
            f"<p class='meta'>Checked: sanitisation: {e(c['sanitisation'])}; permission: "
            f"{e(c['permission_check'])}; crypto: {e(c['crypto_parameters'])}</p>"
        )
        if f.get("unverified_patch_suggestion"):
            out.append(
                f"<p class='warn'><b>Unverified suggestion:</b> {e(f['unverified_patch_suggestion'])}</p>"
            )
        if f["soft_warnings"]:
            out.append(f"<p class='meta'>Verifier warnings: {e(', '.join(f['soft_warnings']))}</p>")
        out.append("</div>")
    if not rep["findings"]:
        out.append("<p>No verified vulnerabilities.</p>")
    out.append("</main></body></html>")
    return "\n".join(out)


def write_report(paths: ApkPaths, sha: str) -> dict[str, int]:
    rep = build_report(paths, sha)
    paths.report_json.write_text(
        json.dumps(rep, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    paths.report_html.write_text(render_html(rep), encoding="utf-8", newline="\n")
    return rep["counts"]  # type: ignore[no-any-return]
