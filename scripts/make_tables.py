"""results/<config>/<date>/metrics_<split>.json (+ ablations) -> paper/tables/*.tex (M9)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer

from egavd.store import REPO_ROOT


def latest(pattern: str) -> Path | None:
    files = sorted((REPO_ROOT / "results").glob(pattern))
    return files[-1] if files else None


def tex_escape(s: str) -> str:
    return s.replace("_", r"\_").replace("%", r"\%").replace("&", r"\&")


def detection_table(r: dict[str, Any], key: str, caption: str) -> str:
    rows = [
        r"\begin{table}[t]\centering\small",
        r"\begin{tabular}{lrrrrrr}\toprule",
        r"System & Pred. & P & R & F1 & macro-F1 & FPR$_{\text{twins}}$ \\ \midrule",
    ]
    for name, s in r[key].items():
        m = s["micro"]
        fpr = "--" if s["fpr_secure_twins"] is None else f"{s['fpr_secure_twins']:.2f}"
        rows.append(
            f"{tex_escape(name)} & {s['predictions']} & {m['precision']:.2f} & {m['recall']:.2f} & "
            f"{m['f1']:.2f} & {s['macro']['f1']:.2f} & {fpr} \\\\"
        )
    rows += [r"\bottomrule\end{tabular}", f"\\caption{{{caption}}}", r"\end{table}"]
    return "\n".join(rows) + "\n"


def per_class_table(r: dict[str, Any], system: str) -> str:
    s = r["systems"][system]
    rows = [
        r"\begin{table}[t]\centering\small",
        r"\begin{tabular}{lrrrr}\toprule",
        r"Class & P & R & F1 & labels \\ \midrule",
    ]
    for cls, m in s["per_class"].items():
        rows.append(
            f"{tex_escape(cls)} & {m['precision']:.2f} & {m['recall']:.2f} & {m['f1']:.2f} & "
            f"{m['tp'] + m['fn']} \\\\"
        )
    rows += [
        r"\bottomrule\end{tabular}",
        f"\\caption{{Per-class results ({tex_escape(system)}, {r['split']}).}}",
        r"\end{table}",
    ]
    return "\n".join(rows) + "\n"


def ablation_table(a: dict[str, Any]) -> str:
    rows = [
        r"\begin{table}[t]\centering\small",
        r"\begin{tabular}{lrrrrr}\toprule",
        r"Setting & Pred. & P & R & F1 & McNemar $p$ \\ \midrule",
    ]
    for name, s in a["ablations"].items():
        if "f1" not in s:
            rows.append(
                f"{tex_escape(name)} & \\multicolumn{{5}}{{l}}{{{tex_escape(next(iter(s.values())))}}} \\\\"
            )
            continue
        p = s.get("mcnemar_vs_full", {}).get("p_value", "--")
        rows.append(
            f"{tex_escape(name)} & {s['predictions']} & {s['precision']:.2f} & {s['recall']:.2f} & "
            f"{s['f1']:.2f} & {p} \\\\"
        )
    rows += [
        r"\bottomrule\end{tabular}",
        f"\\caption{{Ablations on a fixed subsample of {a['subsample_candidates']} val candidates.}}",
        r"\end{table}",
    ]
    return "\n".join(rows) + "\n"


def main(
    split: Annotated[str, typer.Option(help="val | test")] = "val",
    out: Annotated[Path, typer.Option(help="Output directory")] = REPO_ROOT / "paper" / "tables",
) -> None:
    out.mkdir(parents=True, exist_ok=True)
    m = latest(f"*/*/metrics_{split}.json")
    if m is None:
        raise typer.BadParameter(f"no results/*/*/metrics_{split}.json; run `egavd eval` first")
    r = json.loads(m.read_text(encoding="utf-8"))
    (out / f"detection_{split}.tex").write_text(
        detection_table(r, "systems", f"Detection on {split} (deterministic systems, all analysed APKs)."),
        "utf-8",
    )
    if r.get("judged_subset"):
        (out / f"detection_judged_{split}.tex").write_text(
            detection_table(r, "judged_subset", f"OURS vs baselines on fully judged {split} APKs."), "utf-8"
        )
    (out / f"per_class_ALL_{split}.tex").write_text(per_class_table(r, "ALL"), "utf-8")
    a = latest(f"ablations/*/ablations_{split}.json")
    if a is not None:
        (out / f"ablations_{split}.tex").write_text(
            ablation_table(json.loads(a.read_text(encoding="utf-8"))), "utf-8"
        )
    typer.echo(f"tables from {m} -> {out}")


if __name__ == "__main__":
    typer.run(main)
