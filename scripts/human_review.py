"""Blind two-person review of the merged validation candidates (docs/DECISIONS.md, 2026-11-30).

``make`` writes one offline HTML sheet with every merged candidate in hash order. It shows only the class
and the decompiled evidence: no label, verdict, explanation, producer, tier or app name. Each reviewer opens
it alone and downloads a CSV. ``score`` joins two CSVs with the answer key, which the sheet does not contain.

    python scripts/human_review.py make --run D:/egavd-data/runs/m2 --out review.html --key review_key.json
    python scripts/human_review.py score --key review_key.json --a a.csv --b b.csv --out review_result.json

The sheet quotes decompiled code: do not commit or publish it (golden rule 7).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import logging
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from val_analysis import merge

from egavd.cli import split_apks
from egavd.eval import runner
from egavd.eval.match import from_candidate, label_matches, load_eval_labels
from egavd.store import REPO_ROOT, RunPaths

log = logging.getLogger("human_review")
ANSWERS = ("yes", "no", "unsure")
# Ghera names the package after the variant, which would reveal (or wrongly suggest) the answer
VARIANT = re.compile(r"(?<![a-zA-Z])(benign|secure|malicious)(?![a-z])", re.I)
QUESTION = {
    "exported_component": "Can another app misuse this component? Being exported is not enough: it must do "
                          "or reveal something sensitive, without a permission or caller check.",
    "log_leak": "Is sensitive or personal data written to the log (password, IMEI, location, message)? "
                "Fixed text, exception text and process ids are not sensitive.",
    "data_leak": "Does sensitive data leave the app (SMS, network, shared file, another app)?",
    "intent_redirection": "Can another app make this app send or start an intent that the other "
                          "app controls?",
    "sqli": "Can untrusted input change the SQL query (no placeholders or selectionArgs)?",
    "webview": "Can untrusted content or an untrusted URL reach this WebView, or is a dangerous setting on?",
    "weak_crypto": "Is the cryptography weak here (broken cipher, ECB, fixed key or IV)?",
    "insecure_tls": "Is certificate or host name checking switched off or bypassed?",
    "insecure_storage": "Is sensitive data stored where other apps can read it?",
    "hardcoded_secret": "Is a real secret (password, key, token) written in the code?",
    "cleartext_traffic": "Is data sent over the network without encryption?",
}
SCRIPT = """
const K='egavd_review_'+document.body.dataset.sheet, boxes=[...document.querySelectorAll('article')];
let s={};try{s=JSON.parse(localStorage.getItem(K)||'{}')}catch(e){}
const val=a=>(a.querySelector('input[type=radio]:checked')||{}).value||'';
function show(){const n=boxes.filter(val).length;
 document.getElementById('n').textContent=n+' of '+boxes.length}
for(const a of boxes){const v=s[a.id]||{};if(v.a){a.querySelector('input[value='+v.a+']').checked=true}
 a.querySelector('textarea').value=v.t||'';
 a.addEventListener('input',()=>{s[a.id]={a:val(a),t:a.querySelector('textarea').value};
  try{localStorage.setItem(K,JSON.stringify(s))}catch(e){};show()})}
show();
document.getElementById('save').onclick=()=>{const who=document.getElementById('who').value.trim();
 if(!who){alert('Type your name at the top first');return}
 const left=boxes.filter(a=>!val(a)).length;
 if(left&&!confirm(left+' items are not answered. Download anyway?'))return;
 const q=x=>'"'+String(x).replaceAll('"','""')+'"';
 const rows=['item,answer,reviewer,note'].concat(boxes.map(a=>[a.id,val(a),who,
  a.querySelector('textarea').value.replace(/\\s+/g,' ')].map(q).join(',')));
 const l=document.createElement('a');
 l.href=URL.createObjectURL(new Blob([rows.join('\\n')],{type:'text/csv'}));
 l.download='review_'+who.replace(/\\W+/g,'_')+'.csv';l.click()};
"""


def item_order(cands: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order that carries no information about app, class or verdict, and never changes."""
    return sorted(cands, key=lambda c: hashlib.sha256(f"review:{c['candidate_id']}".encode()).hexdigest())


def render(items: Sequence[tuple[str, dict[str, Any], dict[str, Any]]]) -> str:
    e = html.escape
    sheet = hashlib.sha256("".join(c["candidate_id"] for _, c, _ in items).encode()).hexdigest()[:8]
    out = ["<!doctype html><html lang='en'><meta charset='utf-8'><title>EGAVD blind review</title><style>"
           "body{font:16px/1.5 sans-serif;max-width:980px;margin:0 auto;padding:0 1em 4em}"
           "header{position:sticky;top:0;background:#fff;border-bottom:2px solid #444;padding:.6em 0}"
           "article{border:1px solid #bbb;padding:1em;margin:1.5em 0}pre{background:#f3f3f0;padding:10px;"
           "white-space:pre-wrap;overflow-wrap:anywhere;font-size:14px}textarea{width:100%}"
           f"label{{margin-right:2em}}</style><body data-sheet='{sheet}'><header>Your name: <input id='who'> "
           "Answered: <b id='n'></b> <button id='save'>Download my answers</button></header>"
           "<h1>EGAVD blind review</h1><p>Work alone. Judge each item only from the code shown. Choose "
           "<b>yes</b> if it is a real weakness, <b>no</b> if it is not, <b>unsure</b> if the code shown is "
           "not enough. Do not look at any EGAVD report or label. Your answers are saved in this "
           "browser.</p>"]
    for item, c, sl in items:
        out.append(f"<article id='{item}'><h2>{item}: {e(c['class_id'].replace('_', ' '))}</h2>"
                   f"<p><b>{e(QUESTION[c['class_id']])}</b></p>")
        for x in sl["evidence"]:
            if x["type"] != "standard":
                where = x.get("method") or x.get("xml_path") or ""
                where, text = VARIANT.sub("app", where), VARIANT.sub("app", x.get("text", ""))
                kind = x["type"].replace("_", " ")
                out.append(f"<p>{e(kind)}: {e(where)}</p><pre>{e(text)}</pre>")
        radios = [f"<label><input type='radio' name='{item}' value='{a}'> {a}</label>" for a in ANSWERS]
        out.append("".join(radios)
                   + "<p>Reason (optional)<br><textarea rows='2'></textarea></p></article>")
    return "\n".join(out) + f"<script>{SCRIPT}</script></body></html>"


def kappa(a: Sequence[str], b: Sequence[str]) -> float:
    """Cohen's kappa of two equally long answer lists."""
    n = len(a)
    po = sum(x == y for x, y in zip(a, b, strict=True)) / n
    pe = sum((list(a).count(k) / n) * (list(b).count(k) / n) for k in set(a) | set(b))
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def prf(reported: set[str], label_items: dict[str, set[str]], extra: set[str]) -> dict[str, Any]:
    """A label counts once however many items match it; ``extra`` are items people added as real."""
    tp = sum(bool(reported & items) for items in label_items.values()) + len(reported & extra)
    total = len(label_items) + len(extra)
    p, r = tp / len(reported) if reported else 0.0, tp / total if total else 0.0
    return {"tp": tp, "fp": len(reported) - tp, "fn": total - tp, "precision": round(p, 4),
            "recall": round(r, 4), "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}


def make(run_root: Path, out: Path, key: Path) -> None:
    run = RunPaths(run_root)
    shas = [s for s, _ in split_apks("val")]
    labels = [x for x in load_eval_labels(REPO_ROOT)[0] if x["apk_sha256"] in set(shas)]
    data = [runner._apk_data(run, s) for s in shas]
    slices = {k: v for d in data for k, v in d["slices"].items()}
    pool = [c for d in data for c in d["cands"]]
    vul = {r["finding"]["candidate_id"] for d in data for r in d["verified"]
           if r["finding"]["verdict"] == "vulnerable"}
    keep = item_order(merge(pool))

    def group(c: dict[str, Any]) -> tuple[Any, ...]:
        p = from_candidate(c)
        return (p.apk_sha256, p.class_id, p.method, p.component)

    members: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for c in pool:
        members.setdefault(group(c), []).append(c)
    systems = {
        "ALL": {group(c) for c in pool},
        "B3": {group(c) for c in pool if c["producer"] == "semgrep"},
        "OURS_7B": {group(c) for c in pool if c["candidate_id"] in vul},
    }
    items, answers = [], {}
    for i, c in enumerate(keep, 1):
        name = f"R{i:03d}"
        items.append((name, c, slices[c["candidate_id"]]))
        answers[name] = {"candidate_id": c["candidate_id"], "class_id": c["class_id"],
                         "labels": sorted(x["label_id"] for x in labels if x["is_vulnerable"] and any(
                             label_matches(from_candidate(m), x) for m in members[group(c)])),
                         "systems": sorted(k for k, v in systems.items() if group(c) in v)}
    out.write_text(render(items), encoding="utf-8")
    key.write_text(json.dumps(answers, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    log.info("%d items -> %s", len(items), out)


def read_answers(path: Path, key: dict[str, Any]) -> dict[str, str]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        got = {r["item"]: r["answer"].strip().lower() for r in csv.DictReader(f)}
    bad = [i for i in key if got.get(i) not in ANSWERS]
    if bad:
        raise SystemExit(f"{path}: {len(bad)} items without a valid answer, e.g. {bad[:5]}")
    return got


def score(key: dict[str, Any], a: dict[str, str], b: dict[str, str]) -> dict[str, Any]:
    ids = sorted(key)
    label_items: dict[str, set[str]] = {}
    for i in ids:
        for x in key[i]["labels"]:
            label_items.setdefault(x, set()).add(i)
    label = set().union(*label_items.values())
    both_yes = {i for i in ids if a[i] == b[i] == "yes"}
    both_no = {i for i in ids if a[i] == b[i] == "no"}
    sys_ = {s: {i for i in ids if s in key[i]["systems"]} for s in ("ALL", "B3", "OURS_7B")}
    return {
        "items": len(ids), "kappa": round(kappa([a[i] for i in ids], [b[i] for i in ids]), 4),
        "agreement": round(sum(a[i] == b[i] for i in ids) / len(ids), 4),
        "labelled_but_both_say_no": sorted(label & both_no),
        "unlabelled_but_both_say_yes": sorted(both_yes - label),
        "undecided": len(ids) - len(both_yes) - len(both_no),
        "original_labels": {s: prf(v, label_items, set()) for s, v in sys_.items()},
        "labels_plus_human_additions": {s: prf(v, label_items, both_yes - label) for s, v in sys_.items()},
        "human_only_decided_items": {s: prf(v & (both_yes | both_no), {}, both_yes) for s, v in sys_.items()},
    }


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("--run", type=Path, required=True)
    m.add_argument("--out", type=Path, required=True)
    m.add_argument("--key", type=Path, required=True)
    s = sub.add_parser("score")
    for n in ("key", "a", "b", "out"):
        s.add_argument(f"--{n}", type=Path, required=True)
    x = ap.parse_args()
    if x.cmd == "make":
        make(x.run, x.out, x.key)
        return
    key = json.loads(x.key.read_text(encoding="utf-8"))
    res = score(key, read_answers(x.a, key), read_answers(x.b, key))
    x.out.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    log.info("kappa %.2f, %d unlabelled items both reviewers call real -> %s", res["kappa"],
             len(res["unlabelled_but_both_say_yes"]), x.out)


if __name__ == "__main__":
    main()
