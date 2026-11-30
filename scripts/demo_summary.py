"""One-file PDF summary of the scanned apps: review priority, measured accuracy, verified findings.

No LLM and no network: every number comes from the run's files or from ``scripts/demo_scores.py`` (--scores).
The priority score is a fixed formula, not a probability of attack (docs/DECISIONS.md, 2026-11-30).

    python scripts/demo_summary.py --run runs/demo --scores scores.json --out egavd_summary.pdf
"""

from __future__ import annotations

import argparse
import json
import logging
import textwrap
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from egavd import store as io
from egavd.store import REPO_ROOT, RunPaths

log = logging.getLogger("demo_summary")
TIER = {"T1": 1.0, "T2": 0.7, "UNKNOWN": 0.5, "T3": 0.3}
SEVERITY = {
    "insecure_tls": 1.0, "sqli": 1.0, "intent_redirection": 1.0, "data_leak": 0.8, "insecure_storage": 0.8,
    "webview": 0.8, "exported_component": 0.8, "weak_crypto": 0.8, "hardcoded_secret": 0.8, "log_leak": 0.5,
    "cleartext_traffic": 0.5,
}
CAVEAT = (
    "The priority score says which app to review first. It is NOT the probability that an app is vulnerable. "
    "On our 54 labelled validation apps (7B judge) vulnerable apps averaged 75 and secure (fixed) apps 61, "
    "so a high score does not show that an app is unsafe. 'Verified' means the cited evidence exists in "
    "the app; it does not mean the verdict is right."
)


def priority(findings: Iterable[tuple[str, str]]) -> float:
    """0-100 score from (class_id, tier) of the verified vulnerable findings."""
    rest = 1.0
    for class_id, tier in findings:
        rest *= 1 - TIER[tier] * SEVERITY[class_id]
    return 100 * (1 - rest)


def accuracy_text(card: dict[str, Any] | None, frozen: bool) -> str:
    """Measured OURS accuracy for one app, or why there is none."""
    if frozen:
        return "not scored: frozen test split"
    if not card or "error" in card:
        return "not scored"
    lab, ours = card["labels"], card["systems"].get("OURS")
    if lab["vulnerable"] + lab["secure_twin"] == 0:
        return "unknown (no answer key)"
    if not ours:
        return "not fully judged"
    if lab["vulnerable"] == 0:
        return f"secure app: {ours['predictions']} alarm(s), 0 is right"
    return f"P {ours['P']:.2f}  R {ours['R']:.2f}  F1 {ours['F1']:.2f}"


def load_app(run: Path, sha: str) -> dict[str, Any] | None:
    """Verified vulnerable findings of one finished APK; None if its scan did not finish."""
    p = RunPaths(run).apk(sha)
    if not p.findings_verified.is_file():
        return None
    recs = io.read_jsonl(p.findings_verified, "verified_finding")
    vul = [r for r in recs if r["finding"]["verdict"] == "vulnerable"]
    score = priority((r["class_id"], r["finding"]["reachability"]["tier"]) for r in vul)
    return {"sha": sha, "findings": vul, "score": score}


def text_lines(apps: list[dict[str, Any]], unfinished: list[str], scores: dict[str, Any],
               names: dict[str, str], test: set[str]) -> list[str]:
    lines: list[str] = []
    for a in apps:
        sha = a["sha"]
        lines += ["", f"{names.get(sha, sha[:12])[:40]}   priority {a['score']:.0f}/100",
                  f"  accuracy: {accuracy_text(scores['per_apk'].get(sha), sha in test)}"]
        for r in a["findings"]:
            f = r["finding"]
            lines.append(f"  - {r['class_id']}  {f['cwe']}  tier {f['reachability']['tier']}")
            lines += textwrap.wrap(f.get("reasoning") or "", 92, initial_indent="      ",
                                   subsequent_indent="      ")
        if not a["findings"]:
            lines.append("  no verified vulnerable finding")
    return lines + [f"{names.get(s, s[:12])}: scan did not finish, not scored" for s in unfinished]


def write_pdf(apps: list[dict[str, Any]], lines: list[str], names: dict[str, str], out: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_pdf import PdfPages

    size = (8.27, 11.69)
    with PdfPages(out, metadata={"CreationDate": None}) as pdf:
        for start in range(0, len(apps), 20):
            part = apps[start:start + 20]
            fig, ax = plt.subplots(figsize=size)
            fig.subplots_adjust(left=0.36, right=0.93, top=0.76, bottom=max(0.08, 0.7 - 0.05 * len(part)))
            fig.text(0.06, 0.95, "EGAVD scan summary", fontsize=20, weight="bold")
            fig.text(0.06, 0.935, "\n".join(textwrap.wrap(CAVEAT, 100)), fontsize=9, va="top")
            fig.text(0.06, 0.86, "score = 100 x (1 - product of (1 - tier weight x severity weight))\n"
                     "tier: T1 1.0, T2 0.7, UNKNOWN 0.5, T3 0.3\n"
                     "severity: 1.0 TLS, SQL, intent redirection; 0.5 log leak, cleartext; 0.8 all others",
                     fontsize=8, va="top", family="monospace")
            # positions, not labels: two apps may share a name
            pos = list(range(len(part)))
            bars = ax.barh(pos, [a["score"] for a in part], color="#2557B8", height=0.6)
            ax.set_yticks(pos, [names.get(a["sha"], a["sha"][:12])[:34] for a in part], fontsize=8)
            ax.bar_label(bars, [f"{a['score']:.0f}" for a in part], padding=3)
            ax.set(xlim=(0, 110), xlabel="review priority (0-100), not a probability")
            ax.set_ylim(len(part) - 0.5, -0.5)
            pdf.savefig(fig)
            plt.close(fig)
        for start in range(0, len(lines), 72):
            fig = plt.figure(figsize=size)
            text = "\n".join(lines[start:start + 72]).replace("$", r"\$")
            fig.text(0.06, 0.96, text, fontsize=8, va="top", family="monospace")
            pdf.savefig(fig)
            plt.close(fig)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--scores", type=Path, required=True)
    ap.add_argument("--names", type=Path, help="JSON map sha256 -> file name")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    scores = json.loads(a.scores.read_text(encoding="utf-8"))
    names = json.loads(a.names.read_text(encoding="utf-8")) if a.names else {}
    test = set((REPO_ROOT / "data/splits/test.txt").read_text(encoding="utf-8").split())
    loaded = {s: load_app(a.run, s) for s in sorted(scores["per_apk"])}
    apps = sorted((x for x in loaded.values() if x), key=lambda x: (-x["score"], x["sha"]))
    unfinished = [s for s, x in loaded.items() if not x]
    write_pdf(apps, text_lines(apps, unfinished, scores, names, test), names, a.out)
    log.info("wrote %s (%d apps)", a.out, len(apps))


if __name__ == "__main__":
    main()
