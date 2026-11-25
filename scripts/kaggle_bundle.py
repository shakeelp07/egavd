"""Pack the live-demo bundle for kaggle/egavd_live_demo.ipynb into one zip (upload it as a Kaggle dataset).

The zip holds the committed repo (``git archive HEAD`` under ``egavd/``), the cached standards corpus used for
retrieval (``egavd/.cache/rag/corpus.json``) and a few public benchmark APKs under ``demo_apks/``. No run
data, no decompiled sources and no LLM cache are included, so the demo calls the model live.

    python scripts/kaggle_bundle.py --out "../../egavd_kaggle_bundle.zip"
"""

from __future__ import annotations

import argparse
import io
import logging
import subprocess
import zipfile
from pathlib import Path

log = logging.getLogger("kaggle_bundle")

# (file name in the bundle, sha256 of the benchmark APK in data/apks, what it contains); see docs/DEMO.md
DEMO_APKS = [
    ("01_insecure_tls_ghera.apk", "b25f3fa0a270bd87bbbae492e04efa4c365a4db0f065ad792dc7c6f4f614af6c",
     "Ghera: WebViewClient.onReceivedSslError calls handler.proceed() (CWE-295)"),
    ("02_imei_log_leak_iccbench.apk", "0454b17c97f35f3062336aa5656e5d56018bcab19ae6d6ab2452422f94d235fe",
     "ICC-Bench icc_explicit1: device IMEI written to the log (CWE-532)"),
    ("03_sql_injection_ghera.apk", "54d0f97148166b1979b8d5be8c0cb674fe2a79828cac58326a00eae45c048038",
     "Ghera: user input concatenated into an SQL query (CWE-89)"),
    ("04_webview_untrusted_url_ghera.apk", "d2846c6dc04157de425db812f90f086706f9e734d9faeb2c41f4da0bd4fd7bb2",
     "Ghera: WebView loads a URL from an untrusted intent extra (CWE-79)"),
    ("05_exported_provider_ghera.apk", "018349e8217f0e1d7dba55e5769c3340922780da0df827c967063c5173b6aec8",
     "Ghera: content provider exported without a permission (CWE-926)"),
    ("06_secure_twin_ghera.apk", "ff48029e6682cc185c643ee0823a6a54ac67202f2499c9c57e0d0da6509cf6ee",
     "Ghera secure twin: exported component protected by a permission (expected: not vulnerable)"),
]


def readme() -> str:
    lines = ["Public benchmark APKs for the EGAVD live demo (validation split).", ""]
    lines += [f"{name}  {desc}" for name, _sha, desc in DEMO_APKS]
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    repo = Path(__file__).resolve().parents[1]
    if subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True,
                      timeout=60, check=True).stdout.strip():
        log.warning("working tree has uncommitted changes; the bundle contains HEAD only")
    head = subprocess.run(["git", "archive", "--format=zip", "--prefix=egavd/", "HEAD"], cwd=repo,
                          capture_output=True, timeout=300, check=True).stdout
    corpus = repo / ".cache" / "rag" / "corpus.json"
    apks = [(name, repo / "data" / "apks" / f"{sha}.apk") for name, sha, _ in DEMO_APKS]
    missing = [str(p) for p in [corpus] + [p for _, p in apks] if not p.is_file()]
    if missing:
        raise SystemExit(f"missing: {missing}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.out, "w", zipfile.ZIP_DEFLATED) as z:
        with zipfile.ZipFile(io.BytesIO(head)) as src:
            for info in src.infolist():
                z.writestr(info, src.read(info))
        z.write(corpus, "egavd/.cache/rag/corpus.json")
        z.write(corpus, "rag_corpus.json")  # visible copy: dataset uploads may drop hidden folders
        for name, path in apks:
            z.write(path, f"demo_apks/{name}")
        z.writestr("demo_apks/README.txt", readme())
    log.info("wrote %s (%d demo APKs, %.1f MB)", args.out, len(apks), args.out.stat().st_size / 1e6)


if __name__ == "__main__":
    main()
