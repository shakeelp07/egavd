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
Download the benchmarks to a raw directory outside the repo (e.g. `D:\egavd-data\raw`), then:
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

### 4. Second judge: Qwen2.5-Coder-14B (`configs/qwen14b.yaml`)
Copy the val + test_sub artefacts to a new run directory without `judgements/`, build the model from
`configs/ollama/egavd-qwen14b-6k.Modelfile`, then run the judge, verify and report stages with
`--config configs/qwen14b.yaml`. To judge on Google Colab instead of a slow CPU (only judge inputs leave the
machine; see `docs/DECISIONS.md`):
```bash
python scripts/colab_bundle.py --run $RUN/m2_qwen14b --out egavd_colab.zip     # upload to MyDrive/egavd/
# run colab/egavd_judge.ipynb (Runtime -> Run all), download egavd_judgements.zip
python scripts/colab_unpack.py --zip egavd_judgements.zip --run $RUN/m2_qwen14b  # schema-validated
python -m egavd batch --config configs/qwen14b.yaml --split val --stage verify --out $RUN/m2_qwen14b --force
python -m egavd eval  --config configs/qwen14b.yaml --split val --run $RUN/m2_qwen14b
python scripts/compare_models.py --run-a $RUN/m2 --name-a 7B --run-b $RUN/m2_qwen14b --name-b 14B \
  --out results/qwen14b/<date>/compare_7b_14b.json
```

### 5. Check the reported numbers from the saved runs
With the run directories (`D:\egavd-data\runs\m2` for 7B, `D:\egavd-data\runs\m2_qwen14b` for 14B), evaluation
needs no Docker and no LLM:
```bash
python -m egavd eval --config configs/default.yaml --split val --run D:/egavd-data/runs/m2
python -m egavd eval --config configs/qwen14b.yaml --split test --run D:/egavd-data/runs/m2_qwen14b
```
On 2026-11-24 this was run from a fresh clone: all metrics for both models and both splits matched the reported
results field for field. Re-running the judge reuses `.cache/llm`; without that cache, LLM output can differ
slightly between backends (CPU and GPU agreed on 146 of 154 verdicts, see `docs/DECISIONS.md`).

## Current status (see `docs/PLAN.md` for the checklist)
- Splits are frozen (`data/splits/`, 134/56/54 APKs). The test split was evaluated **once**
  (`results/default/2026-11-22/`, gitignored; tables in `paper/tables/`).
- Labels: 270 confirmed by AI review (`review_method: ai`). An AI re-check of the 25% sample (68 labels)
  agrees 68/68. The same model reviewed 49 of them, so this is weak evidence. Reachability tiers are
  AI-reviewed from manifests and benchmark source: all 232 are T2. **No human has validated labels or tiers.**
- LLM: Qwen2.5-Coder-7B (`egavd-qwen7b-6k`, Ollama, CPU, temperature 0, ~90-100 s per call), plus a
  Qwen2.5-Coder-14B comparison (below). Treat these numbers as a lower bound; the client works unchanged with
  vLLM or a hosted API.
- Paper draft: `paper/egavd.tex`; UROP report (SRM University-AP format): `report/egavd_report.tex`.

### Results

Val (56 APKs, all judged; 171 candidates, 118 LLM calls):

| system | P | R | F1 | FPR secure twins |
|---|---|---|---|---|
| ALL candidates | 0.26 | 1.00 | 0.42 | 0.67 |
| B2 FlowDroid + manifest rules | 0.43 | 0.60 | 0.50 | 0.33 |
| B3 Semgrep only | 0.42 | 1.00 | 0.59 | 0.44 |
| **OURS** (judge + verifier) | 0.30 | 0.96 | 0.45 | 0.56 |

Test (frozen; deterministic systems on all 54 APKs, OURS on the 20-APK content-blind subsample `test_sub`
plus 4 APKs without candidates):

| system (fully judged APKs) | P | R | F1 | FPR secure twins |
|---|---|---|---|---|
| ALL candidates | 0.23 | 0.82 | 0.35 | 0.43 |
| B2 | 0.15 | 0.12 | 0.13 | 0.00 |
| B3 | 0.27 | 0.76 | 0.39 | 0.43 |
| **OURS** | 0.20 | 0.59 | 0.30 | 0.14 |

On all 54 test APKs: ALL F1 0.16, B2 0.29, B3 0.16.

Faithfulness (OURS): citation validity 1.00, hallucination rate 0.00 on val and test. Root-cause accuracy is
0.84 on val and 1.00 on test.

What this shows:
- **The M7 gate is not met.** On val, OURS reaches F1 0.45 against B2's 0.50. The 7B CPU model calls most
  candidates "vulnerable" (val: 97 of 118 calls), so it adds little discrimination over the candidate set.
  On test it rejects more: FPR on secure twins drops from 0.43 to 0.14, but recall falls to 0.59.
- **The grounding guarantees hold.** Evidence ids are constrained to the slice, and the verifier rejected
  0 findings after the slicer fix. Before the fix it rejected 8 of 171: 6 cited FlowDroid's synthetic
  `dummyMainClass` harness, which the slicer had wrongly issued as evidence; 2 cited taint steps out of
  order. See `docs/DECISIONS.md`.
- **Ablations (val, all 171 candidates):** `no_verifier` and `no_reachability` are identical to the full
  system, with McNemar p = 1.0. With no rejections there is nothing for the verifier to remove, and the
  reachability tiers do not affect detection metrics. LLM ablations that need new calls were not run; see
  `docs/DECISIONS.md`.
- **Reachability (matched vulnerable labels):** the deterministic tier engine agrees with the reference on
  0.98 of val labels (n=45) and 0.88 of test labels (n=42). The naive "exported means reachable" baseline
  scores 0.78 and 0.67, and wrongly demotes 22% and 33% of true positives to T3, because it ignores calls
  from exported components into non-exported ones. Every reference tier is T2, so this measures whether
  the engine avoids wrong demotions and promotions, not whether it separates the tiers.

### Larger judge: Qwen2.5-Coder-14B (`configs/qwen14b.yaml`, `results/qwen14b/2026-11-24/`)

Same prompt, slices and verifier; judge stage run on Google Colab (see `docs/DECISIONS.md`). OURS on the APKs
both models judged fully (`scripts/compare_models.py`; McNemar on per-label hits):

| split | judge | P | R | F1 | FPR secure twins |
|---|---|---|---|---|---|
| val (56 APKs, 45 labels) | 7B | 0.30 | 0.96 | 0.45 | 0.56 |
| | 14B | 0.29 | 0.91 | 0.45 | 0.44 |
| test_sub (20 APKs, 14 labels) | 7B | 0.20 | 0.71 | 0.32 | 0.20 |
| | 14B | 0.27 | 0.93 | 0.42 | 0.20 |

McNemar: val p = 0.69 (7B-only hits 4, 14B-only 2); test p = 0.25 (0 vs 3). The 14B model still accepts
most candidates (val: 139 of 171), so **the M7 gate is still not met**. Verifier rejections: 0 of 229 findings.
Citation validity is 1.00 and the hallucination rate 0.00. Root-cause accuracy is 0.90 (val) and 0.92 (test).
4 val outputs did not parse.

Open items: human validation of the AI-reviewed labels and tiers, the MobSF baseline (B1), the F-Droid
two-rater review, and a much stronger (hosted) model to test whether the judge can beat B2/B3.
