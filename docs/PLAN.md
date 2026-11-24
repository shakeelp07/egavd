# Implementation plan

Milestones run in order. Each has tasks, the files it creates, and an **acceptance check** that must pass
before ticking it. Weeks match the project timeline (26 weeks; gate at week 18).

Legend: `[ ]` todo · `[x]` done · **(USER)** = needs a human (data download, labelling, GPU, keys).

---

## M0: Scaffold and environment (weeks 1–2)
- [x] `pyproject.toml` deps install; `egavd --help` works (typer app with stub commands).
- [x] `egavd/config.py`: load YAML, validate it with pydantic, and fail on unknown keys.
- [x] `egavd/store.py`: run-directory helpers. `write_json(path, obj, schema)` and `append_jsonl` validate
      against `schemas/`. `read_*` mirror them.
- [x] Pydantic models for every schema in `egavd/models.py`, plus a test that each model's JSON Schema is compatible with
      the file in `schemas/`, or that the models are generated from them.
- [x] `Dockerfile` builds an image with JDK 17, JADX, Apktool, the FlowDroid cmd jar, android-platforms,
      Semgrep and Python. Fill in `tools.lock` with the exact versions and SHA-256 of the downloaded jars.
- [x] `Makefile` targets: setup, docker, test, test-integration, lint.
- [x] CI-like local check: `make lint test` is green.

**Acceptance:** `make lint test` passes; `docker run egavd jadx --version` and the FlowDroid jar run.

## M1: Dataset and ground truth (weeks 2–7)
- [x] **(USER)** Get the APKs or source into `data/raw/` (see `docs/DATASETS.md`). Ghera ships source, so build its
      apps with Gradle inside Docker (`scripts/build_ghera.sh`).
- [x] `scripts/ingest.py`: copy each APK to `data/apks/<sha256>.apk` and write `data/apk_index.csv`
      (sha256, source, app_name, version, family, has_source).
- [x] Label format = `schemas/label.schema.json`. Write `scripts/validate_labels.py`.
- [ ] **(USER, with assist)** Label method-level ground truth. Claude Code can pre-fill candidate labels from
      Ghera/DroidBench READMEs, but a human confirms each one. Include each vulnerable app's secure twin.
      *Status: 270 labels confirmed by AI review (user decision, `docs/DECISIONS.md`); AI re-check of the 25%
      sample agrees 68/68; human confirmation still pending.*
- [x] Reachability tier label for every vulnerable instance (T1/T2/T3, `docs/REACHABILITY.md`).
      *AI-reviewed (ai:claude-opus-5.5) from manifests and benchmark source; all 232 are T2.*
- [x] `scripts/make_splits.py`: split by **family** (no app family in more than one split), 60/20/20, fixed seed.
      Write `data/splits/{train,val,test}.txt`. Freeze: commit and record the hash in `docs/DECISIONS.md`.

**Acceptance:** `labels.jsonl` validates; at least 150 vulnerable instances plus matched secure samples; per-class counts are
printed by `scripts/dataset_stats.py`; splits are committed.

## M2: Decompilation and artifact store (weeks 4–7)
- [x] `extract/apktool.py`: decode the manifest and resources, then produce `artifacts/manifest.xml`, plus `artifacts/manifest.json`
      (components, intent filters, permissions incl. declared `protectionLevel`, sdk versions, flags).
- [x] `extract/jadx.py`: decompile to `artifacts/sources/`, with a fixed JADX version and flags recorded.
- [x] `extract/androguard_index.py`: write `methods.jsonl` (one record per method: signature in Soot format,
      class, file, start/end line in JADX output, body SHA-256, whether decompiled OK), `strings.jsonl`, and
      `callgraph.json`.
- [x] Map Soot/FlowDroid signatures to JADX file and line ranges (`extract/sigmap.py`). Unit-test it on a fixture.
- [x] `status.json` per APK: per-tool exit code, duration, timeout flag, error tail, `obfuscation_suspected`.
- [x] `egavd extract --apk ...` and `egavd batch --stage extract`.

**Acceptance:** at least 95% of dataset APKs produce a complete artifact store; `egavd lookup --sig "<sig>"` returns the
file and lines; the integration test on 3 Ghera APKs passes.

## M3: Deterministic analysis and candidates (weeks 6–11)
- [x] `analysis/flowdroid.py`: run with `rules/flowdroid/sources_sinks.txt`. Use the timeouts from the config and
      parse the XML results into `analysis/flowdroid_paths.json` (source stmt, sink stmt, path stmts, methods).
- [x] `analysis/semgrep.py`: run `rules/semgrep/*.yaml` on `artifacts/sources/` and save the JSON.
- [x] `analysis/manifest_rules.py`: debuggable, allowBackup, cleartext traffic, exported-without-permission,
      custom permission with weak protectionLevel.
- [x] `analysis/candidates.py`: merge into `candidates.jsonl` (`schemas/candidate.schema.json`), with stable IDs
      `C-<sha8>-<n>` ordered deterministically. Each candidate keeps its raw tool evidence.
- [x] Extend the rule coverage per vulnerability class in `docs/EVALUATION.md` until candidate recall on **val**
      is 85% or more.

**Acceptance:** `scripts/candidate_recall.py --split val` reports recall of 85% or more; runs are byte-identical when repeated.

## M4: Reachability: manifest + ICC (weeks 9–14)
- [x] `reachability/manifest_resolver.py`: effective `exported` per component following the targetSdk rules,
      effective permission and its protection level, deep-link (BROWSABLE) filters.
      **Make `tests/test_reachability_spec.py` pass.**
- [x] Dynamic receivers: detect `registerReceiver` call sites and their flags (`RECEIVER_EXPORTED`,
      `RECEIVER_NOT_EXPORTED`) from the method index.
- [x] `reachability/icc.py`: an ICC edge list from ICCBot or IccTA output, falling back to Androguard matching of explicit
      `setClass/setComponent/new Intent(ctx, X.class)` and action strings against intent filters.
      Mark intent redirection (an Intent extra passed into `startActivity`/`sendBroadcast`) and mutable
      `PendingIntent` as forwarding edges.
- [x] `reachability/tiers.py`: for each candidate, search from entry points (exported components, dynamic
      receivers) over call-graph and ICC edges to the candidate's sink method, then assign the tier and record the path
      as evidence. Detect code guards (`checkCallingPermission`, `checkCallingOrSelfPermission`,
      `getCallingPackage`/signature checks, `enforce*Permission`) on the path. Guards are recorded, not auto-applied.
- [x] Write `reachability.jsonl` (`schemas/reachability.schema.json`).

**Acceptance:** spec tests pass; tier agreement with hand labels on **val** is 85% or more (`scripts/tier_agreement.py`).

## M5: Grounding: slicing, evidence IDs, RAG (weeks 9–13)
- [x] `grounding/slicer.py`: per candidate, collect the sink method, its callers up to depth 2, the taint path statements,
      the related manifest component, the reachability path, and any guard/sanitiser statements found. Token budget
      comes from the config (default 6000). Trim callers before path statements.
- [x] `grounding/evidence.py`: assign IDs `E1..En` per slice. Each evidence item has a type
      (`code|manifest|taint_step|icc_edge|guard`), an exact location, and the exact text. Write `slices/<cid>.json`
      (`schemas/slice.schema.json`).
- [x] `grounding/rag/`: build an index from the MASVS, MASTG and CWE texts in `data/standards/` (**USER** downloads).
      Use sentence-transformers + FAISS. Retrieve the top-k by CWE + sink API. Store the retrieved chunk IDs in the slice.

**Acceptance:** every val candidate has a valid slice; `scripts/slice_audit.py` samples 30 for manual review
(**USER** confirms the root cause is inside at least 90% of them).

## M6: LLM judge (weeks 12–17)
- [x] `reasoning/llm_client.py`: OpenAI-compatible client (vLLM local, or a hosted API). Use guided/structured JSON
      output against `schemas/finding.schema.json`, temperature 0, a seed when supported, and a disk cache.
- [x] `reasoning/judge.py`: render `egavd/reasoning/prompts/judge.md` with the slice and standards, call the model,
      and parse and validate the result. On invalid JSON, retry once with the error message, then record `parse_failed`.
- [x] Verdicts: `vulnerable | not_vulnerable | insufficient_evidence`. The model must state what it checked for
      sanitisation, permission checks and crypto parameters.
- [x] The model may propose a reachability **downgrade** only by citing a `guard` evidence ID.
- [ ] Optional (only if time remains before the week-18 gate): a GraphCodeBERT/GNN scorer in `reasoning/scorer/`.

**Acceptance:** an end-to-end run on val gives a schema-valid judgement for 100% of candidates
(parse_failed under 2%).

## M7: Citation verifier and report (weeks 14–18)
- [x] `verify/citation_verifier.py` implements every check in `docs/ARCHITECTURE.md#verifier`. Each check
      returns pass/fail plus a reason code. A finding is **verified** only if all hard checks pass.
- [x] Write `findings.verified.jsonl` and `findings.rejected.jsonl` (with reason codes, used for faithfulness metrics).
- [x] Reachability: the verifier re-checks that the tier is consistent with the cited manifest/ICC evidence, and that any
      LLM downgrade cites a real guard.
- [x] `verify/report.py`: a self-contained HTML + JSON report per APK. Group findings by tier (T1 first), show CWE,
      MASVS, snippet, taint path, ICC path, and the patch suggestion labelled "unverified suggestion".
- [x] Unit tests: deliberately corrupted findings (wrong line, fake method, wrong manifest attr, fake evidence ID)
      must each be rejected with the right reason code.

**Acceptance:** corruption tests pass; 5 demo reports render; **gate (week 18):** full pipeline F1 on val is
above B2 (FlowDroid + manifest rules). If not, drop optional work and iterate on M3–M6.

## M8: Baselines, evaluation, ablations (weeks 18–23)
- [ ] Baselines in `eval/baselines/`: B1 MobSF (**USER** runs MobSF via Docker, Claude parses its JSON), B2
      FlowDroid + manifest rules, B3 Semgrep only, B4 ungrounded LLM (whole classes, no evidence IDs,
      no verifier), B5 learned scorer (if built), plus a naive "exported means reachable" tier baseline.
- [x] `eval/match.py`: matching rule from `docs/EVALUATION.md`.
- [x] `eval/metrics.py`: P/R/F1 per class and macro, FPR on secure twins, citation validity, root-cause
      accuracy, hallucination rate, tier confusion matrix, precision@k by tier, cost (time, tokens, timeouts).
- [x] `eval/ablations.py` driven by `configs/ablations.yaml`; 3 repeats for LLM settings; McNemar tests.
- [x] `make eval SPLIT=test` runs **once** per final config and writes `results/<config>/<date>/`.
- [ ] **(USER)** Manual review of 50–100 F-Droid findings by two raters; `scripts/kappa.py`.

**Acceptance:** `results/` holds the tables for RQ1–RQ5, produced by one command from a clean checkout.

## M9: Paper artifacts and release (weeks 21–26)
- [x] `scripts/make_tables.py`, `scripts/make_figures.py` → `paper/tables/*.tex`, `paper/figures/*.pdf`.
- [x] README with a reproduction recipe (fresh-clone check 2026-11-24: metrics identical for 7B and 14B, val and test).
- [ ] **(USER)** Release labels, schemas, prompts and rules (not third-party APKs): all are committed; choosing a
  licence and publishing the repository is the user's decision.
- [x] Responsible disclosure for any real vulnerabilities found in F-Droid apps before publication: not applicable,
  no F-Droid apps were analysed (the F-Droid review in M8 was not run; see `docs/DECISIONS.md`).

**Acceptance:** a fresh clone plus documented data reproduces the headline table within run-to-run variance.
