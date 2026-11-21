# Decisions log

| Date | Decision | Reason |
|---|---|---|
| 2026-11-21 | Ground truth is method-level; line numbers are secondary | JADX line numbers vary by version |
| 2026-11-21 | Reachability tier is computed deterministically; LLM may only propose a guard-backed downgrade | Reproducibility; keeps the AI from inventing reachability |
| 2026-11-21 | Splits are by app family | Avoid near-duplicate leakage between train and test |
| 2026-11-21 | Docker base is `python:3.11-slim-bookworm` (pinned by digest) + `openjdk-17-jdk-headless` from apt, not `eclipse-temurin:17-jdk-jammy` | Jammy's `python3.11` package is a release candidate; bookworm ships OpenJDK 17 and the official image ships a final Python 3.11 |
| 2026-11-21 | Pinned JADX 1.5.6 (not 1.5.7), Apktool 3.0.3, FlowDroid 2.15.1, Semgrep 1.184.0 | Latest releases at least two weeks old on 2026-11-21 (JADX 1.5.7 was 3 days old) |
| 2026-11-21 | FlowDroid cmd jar comes from Maven Central (`de.fraunhofer.sit.sse.flowdroid:soot-infoflow-cmd:<v>:jar-with-dependencies`) | GitHub releases since 2.14 have no jar assets |
| 2026-11-21 | android-platforms: only `android-<N>/android.jar` for N = 16..36 (no 20, which doesn't exist upstream), from Sable/android-platforms at commit `1e98db1a`; per-jar SHA-256 in `docker/android-platforms.sha256` | The full repo is several GB; these levels cover DroidBench (old) through current apps |
| 2026-11-21 | ICCBot pinning is deferred to M4 (`tools.lock` keeps `PIN_ME`; `tests/test_tools_lock.py` allows only that) | It is only needed for `reachability/icc.py`, and the location must be verified then |
| 2026-11-21 | `sentence-transformers` and `faiss-cpu` move to an optional `rag` extra (`pip install -e ".[dev,rag]"`), added to the Docker image in M5 | They pull in torch (GBs); M0–M4 don't need them |
| 2026-11-21 | Pydantic models are hand-written in `egavd/models.py`; `tests/test_models.py` compares each model's JSON Schema with the file in `schemas/` (properties, required, types, enums, patterns, bounds, additionalProperties) | Readable models, with drift caught by tests. Schemas remain the source of truth |
| 2026-11-21 | Optional, non-nullable schema fields get valid non-null defaults in the models (e.g. `Label.family=""`, `confirmed=False`, `taint_path=[]`) | `to_record()` output then always validates. `scripts/validate_labels.py` (M1) will additionally require a non-empty `family` |
| 2026-11-21 | Nested schema objects without `additionalProperties: false` (candidate `taint_path` items, reachability `entry_points`/`path`/`guards` items) use `extra="allow"` | Mirror the schema exactly. Tightening is a schema change, to be done deliberately |
| 2026-11-21 | Ablation-only config keys (`grounding.use_taint_facts`, `grounding.whole_class`, `llm.prompt_variant`) are added to the config model now with full-system defaults | The config rejects unknown keys, so `configs/ablations.yaml` must validate from day one (`tests/test_config.py`) |
| 2026-11-21 | `findings.verified.jsonl`/`findings.rejected.jsonl` cannot validate against `finding.schema.json` plus a verification block (that schema has `additionalProperties: false`). M7 adds `schemas/verified_finding.schema.json` = `{finding, verification}` | ARCHITECTURE.md says "finding schema + verification block", which contradicts the closed schema |
| 2026-11-21 | `status.json` and `run.json` have no schema yet; they are written with `store.write_json(..., schema=None)`. M2 adds `status.schema.json` | Their fields are defined by M2 (status) and are free-form metadata (run) |
| 2026-11-21 | Dataset raw files live at `C:\egavd-data\raw` (outside OneDrive, short path); scripts take `--raw-dir` / env `EGAVD_RAW_DIR` (default `data/raw`). Provenance is in the tracked `data/SOURCES.md` | Ghera's deep paths exceed Windows MAX_PATH under the project path, and OneDrive shouldn't sync GBs of benchmark data. `data/raw/` is gitignored, so SOURCES.md there would not be versioned |
| 2026-11-21 | Windows dev: `make setup` reinstalls mypy from source (pure Python); use `python -m egavd` instead of the `egavd.exe` shim | Windows Application Control on the dev machine blocks mypyc-compiled DLLs and the unsigned pip launcher |
| 2026-11-21 | `.gitattributes` forces LF for text files | Dockerfile, Makefile and shell scripts run inside Linux containers; `core.autocrlf` on Windows would otherwise give them CRLF |
| 2026-11-21 | The `make eval` test-split warning moved from a shell `if` into `egavd eval` | Keeps the Makefile shell-agnostic (cmd and sh) |
