# EGAVD

Evidence-grounded AI-based detection of Android application vulnerabilities using static analysis.

Static analysis finds candidates → manifest/ICC reasoning assigns a reachability tier → an LLM judges each
candidate from numbered evidence only → a verifier rejects any claim not backed by the decompiled APK.

- Plan and status: `docs/PLAN.md` · decisions: `docs/DECISIONS.md`
- Contracts: `docs/ARCHITECTURE.md`, `schemas/` · reachability rules: `docs/REACHABILITY.md`
- Evaluation protocol: `docs/EVALUATION.md`

Static analysis only. APKs are never installed or executed; every APK is processed inside the Docker image.

## Reproduce

Requirements: Docker (≥ 10 GB RAM for FlowDroid), Python 3.11+, GNU make (or run the commands below
directly), an OpenAI-compatible LLM endpoint (vLLM, Ollama, or a hosted API).

```bash
make setup                                   # venv + package + dev tools
make docker                                  # analysis image: JDK 17, JADX 1.5.6, Apktool 3.0.3, FlowDroid 2.15.1, Semgrep
make lint test                               # ruff + mypy + unit tests (no Java needed)
make test-integration                        # real tools inside Docker
```

### 1. Data (see `docs/DATASETS.md`, provenance in `data/SOURCES.md`)
Download the benchmarks to a raw directory outside the repo (e.g. `C:\egavd-data\raw`), then:
```bash
make ingest RAW=/path/to/raw                 # data/apks/<sha256>.apk + data/apk_index.csv (in Docker)
make prefill RAW=/path/to/raw                # Ghera label drafts (+ --source droidbench|iccbench|insecurebank)
python scripts/prefill_tiers.py              # tier suggestions (in Docker; reads APK manifests)
```
Review drafts on `data/review/*_review.html`, then `scripts/apply_review.py` / `scripts/apply_tiers.py`.
Protocol (AI review + human spot-check) is in `docs/DECISIONS.md`. Freeze the splits once:
`python scripts/make_splits.py --write` (refuses to replace an existing `data/splits/test.txt`).

### 2. Pipeline (per split; `RUN` should be outside any synced folder)
```bash
docker run --rm -v "$PWD:/work" -v "$RUN:/runs" -w /work egavd \
  sh -c "python -m egavd batch --split val --stage extract  --out /runs/r1 --workers 3 && \
         python -m egavd batch --split val --stage analysis --out /runs/r1 --workers 2 --flowdroid-parallel 1 && \
         python -m egavd batch --split val --stage reachability --out /runs/r1"
python -m egavd batch --split val --stage slice  --out $RUN/r1   # EGAVD_RAW_DIR points at the standards corpus
python -m egavd batch --split val --stage judge  --out $RUN/r1   # LLM endpoint from configs/default.yaml
python -m egavd batch --split val --stage verify --out $RUN/r1
python -m egavd batch --split val --stage report --out $RUN/r1   # report.html / report.json per APK
```

### 3. Evaluation
```bash
python scripts/candidate_recall.py --split val --run $RUN/r1     # M3 acceptance (>= 85%)
python scripts/tier_agreement.py  --split val --run $RUN/r1      # M4 acceptance (>= 85%)
python -m egavd eval --split val --run $RUN/r1                   # results/default/<date>/
python scripts/run_ablations.py --split val --run $RUN/r1        # results/ablations/<date>/
python scripts/make_tables.py && python scripts/make_figures.py  # paper/tables, paper/figures
```
`--split test` is for the single final run only (golden rule 5).

## Current status (see `docs/PLAN.md` for the checklist)
- The split files are not frozen yet (freezing needs the project owner's approval); val/train scripts use the
  identical provisional split computed in memory and say so.
- The LLM stage was run with the only model available on the development machine: a 3B model on CPU
  (`egavd-llama3.2-6k` via Ollama). Its numbers are a lower bound; the client works unchanged with vLLM or a
  hosted API.
- Labels: Ghera labels confirmed by AI review (`review_method: ai`), the rest are drafts pending review; every
  result reports the label provenance it used.
