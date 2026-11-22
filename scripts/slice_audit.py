"""M5 acceptance: sample 30 val slices for manual review (does the slice contain the root cause?).

Writes data/review/slice_audit.html (decide y/n per slice, "Download decisions" -> slice_audit_decisions.csv)
and, with --decisions, reports the share of "y" (target >= 90%).
"""

from __future__ import annotations

import csv
import hashlib
import html
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.cli import split_apks
from egavd.dataset.review import _CSS, _JS
from egavd.store import REPO_ROOT, RunPaths


def sample(run: RunPaths, shas: list[str], n: int) -> list[tuple[str, str]]:
    items = [
        (sha, c["candidate_id"])
        for sha in shas
        if run.apk(sha).candidates.is_file()
        for c in store.read_jsonl(run.apk(sha).candidates, "candidate")
        if run.apk(sha).slice(c["candidate_id"]).is_file()
    ]
    items.sort(key=lambda x: hashlib.sha256(x[1].encode()).hexdigest())
    return sorted(items[:n], key=lambda x: x[1])


def render(run: RunPaths, items: list[tuple[str, str]]) -> str:
    e = html.escape
    out = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>Slice audit</title><style>{_CSS}</style></head><body><main><h1>Slice audit</h1>"
        "<div class='box'>For each slice: <b>y</b> if the evidence contains the root cause of the candidate "
        "(the line/config that would make it vulnerable, or show it is safe), <b>n</b> otherwise.</div>"
        "<div class='bar'><b id='progress'></b><button id='next'>Next undecided</button>"
        "<button id='export' class='primary'>Download decisions</button></div>"
    ]
    for sha, cid in items:
        cand = next(
            c for c in store.read_jsonl(run.apk(sha).candidates, "candidate") if c["candidate_id"] == cid
        )
        sl = store.read_json(run.apk(sha).slice(cid), "slice")
        out.append(
            f"<div class='box' data-label='{cid}'><b>{cid}</b> <span class='meta'>{e(cand['class_id'])} · "
            f"{e(cand['producer'])} {e(cand.get('rule_id') or '')} · tier {sl['deterministic_tier']}</span>"
        )
        for ev in sl["evidence"]:
            head = (
                f"[{ev['id']}] {ev['type']}"
                + (f" · {ev['method']}" if ev.get("method") else "")
                + (f" · {ev['xml_path']}" if ev.get("xml_path") else "")
            )
            out.append(f"<p class='meta'>{e(head)}</p><pre><span>{e(ev['text'][:1500])}</span></pre>")
        radios = "".join(
            f"<label><input type='radio' name='d-{cid}' value='{v}'> {v}</label>" for v in ("y", "n")
        )
        out.append(
            f"<div class='decide'><b>Root cause in slice?</b>{radios}"
            "<textarea placeholder='comment'></textarea>"
            "</div></div>"
        )
    js = _JS.replace("__STORE_KEY__", "egavd-slice-audit").replace(
        "__DOWNLOAD__", "slice_audit_decisions.csv"
    )
    out.append(f"</main><script>{js}</script></body></html>")
    return "\n".join(out)


def main(
    run: Annotated[Path, typer.Option(help="Run directory")] = Path("runs/dev"),
    n: Annotated[int, typer.Option(help="Slices to sample")] = 30,
    decisions: Annotated[Path | None, typer.Option(help="slice_audit_decisions.csv to score")] = None,
) -> None:
    rp = RunPaths(run)
    if decisions is not None:
        with decisions.open(encoding="utf-8-sig", newline="") as fh:
            rows = [r for r in csv.DictReader(fh) if (r.get("decision") or "").strip()]
        y = sum(r["decision"].strip().lower() == "y" for r in rows)
        typer.echo(
            f"root cause inside the slice: {y}/{len(rows)} = "
            f"{100 * y / max(1, len(rows)):.1f}% (target >= 90%)"
        )
        return
    items = sample(rp, [s for s, _ in split_apks("val")], n)
    out = REPO_ROOT / "data" / "review" / "slice_audit.html"
    out.write_text(render(rp, items), encoding="utf-8", newline="\n")
    typer.echo(f"{len(items)} slices -> {out}")


if __name__ == "__main__":
    typer.run(main)
