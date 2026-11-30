"""Evidence report (HTML) for the APKs scanned in the live demo.

    python scripts/demo_evidence.py --run runs/demo --names names.json --out evidence.html SHA [SHA ...]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from val_analysis import evidence_report


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--names", type=Path, help="JSON map sha256 -> file name")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("shas", nargs="+")
    a = ap.parse_args()
    names = json.loads(a.names.read_text(encoding="utf-8")) if a.names else {}
    a.out.write_text(evidence_report(a.run, f"{len(a.shas)} scanned apps", a.shas, names), encoding="utf-8")


if __name__ == "__main__":
    main()
