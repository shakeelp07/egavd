# EGAVD: Evidence-Grounded Android Vulnerability Detection

Research codebase for the project *"Evidence-Grounded AI-Based Detection of Android Application
Vulnerabilities Using Static Analysis"*.

The pipeline works in four steps:
1. Static analysis (decompilation, taint analysis, rules, manifest/ICC reachability) produces candidate vulnerabilities.
2. An LLM judges each candidate, but only from a numbered evidence slice.
3. A verifier rejects every claim whose citations do not exist in the decompiled APK.
4. Findings carry a reachability tier: reachable from outside, needs another app, internal only, or unknown.

## Read these first
- `docs/PLAN.md`: milestones, tasks, acceptance checks, and current status (checkboxes).
- `docs/ARCHITECTURE.md`: stage contracts and the on-disk layout of every run.
- `docs/REACHABILITY.md`: exact rules for exported/permission/ICC reasoning.
- `docs/EVALUATION.md`: how detections are matched to labels, the metrics, and the ablations.
- `schemas/*.schema.json`: the JSON contracts between stages. They are the source of truth.

## Golden rules (do not break these)
1. **Never invent evidence.** The LLM may cite only the evidence IDs the pipeline issued. The verifier
   (`egavd/verify/`) is authoritative. Never weaken a verifier check to make a test or a metric pass.
2. **Stages talk only through files** that validate against `schemas/`. Validate on write, and fail loudly if validation fails.
3. **Deterministic stages must be reproducible.** That covers extract, analysis, reachability, slicing and verify.
   Pin tool versions in `tools.lock`, avoid randomness, sort output, and use stable IDs.
4. **Static only.** Never install, launch or execute an APK. Treat APKs as untrusted input. Process them
   inside the Docker image, and pass paths as arguments.
5. **The test split is frozen** (`data/splits/test.txt`). Never tune rules, prompts or thresholds on it. Use `val`.
   Only `make eval SPLIT=test` touches it.
6. **Every external tool call has a timeout.** Record failures in that APK's `status.json`. Never let one
   APK crash a batch.
7. Never commit APKs, decompiled output, model weights, `.env`, or API keys.
8. Any decision the docs leave open goes in `docs/DECISIONS.md` (date, decision, reason) before you code it.

## Commands
```bash
make setup                # create venv, install package + dev deps
make docker               # build the analysis image (JDK, JADX, Apktool, FlowDroid, Semgrep)
make test                 # unit tests (no Java tools needed)
make test-integration     # tests that call JADX/FlowDroid (inside Docker)
make lint                 # ruff + mypy
egavd run --apk path/to/app.apk --config configs/default.yaml --out runs/<run_id>
egavd batch --split val --config configs/default.yaml
make eval CONFIG=configs/default.yaml SPLIT=val
```
Missing make targets and CLI commands are part of the milestone that introduces them.

## How to work in this repo
- Work **one milestone at a time** from `docs/PLAN.md`, in order. A milestone is done only when its
  acceptance check passes. Tick its boxes in the same commit.
- Write the tests with the code. Unit tests use tiny hand-written fixtures in `tests/fixtures/`
  (manifests, Java snippets, fake tool outputs) and must run without Java. Mark tests that need real tools
  with `@pytest.mark.integration`.
- `tests/test_reachability_spec.py` is a spec written before any code exists. Make it pass. Don't rewrite its
  expectations unless `docs/REACHABILITY.md` changes first.
- Each run writes `runs/<run_id>/run.json` (config, git commit, tool versions, model id, timestamps).
- Keep the LLM behind `egavd/reasoning/llm_client.py`, which supports a local vLLM/OpenAI-compatible
  endpoint and one hosted API. Cache every LLM call on disk, keyed by a hash of (model, prompt, params).
- Commit small. Commit messages say `M<n>: <what>`.

## Code style
Python 3.11. Type hints everywhere. Pydantic v2 models that mirror `schemas/` (generate them or keep them in
sync, and test that they match). Typer for the CLI. `logging`, not `print`. ruff + mypy clean.
Pure functions where possible; subprocess wrappers live in one module per tool.

## Layout
```
egavd/
  cli.py            typer entry point
  config.py         load + validate configs/*.yaml
  store.py          run/artifact-store paths, JSON(L) read/write with schema validation
  extract/          apktool.py, jadx.py, androguard_index.py   -> artifacts/
  analysis/         flowdroid.py, semgrep.py, manifest_rules.py, candidates.py
  reachability/     manifest_resolver.py, icc.py, tiers.py     -> reachability.jsonl
  grounding/        slicer.py, evidence.py, rag/               -> slices/
  reasoning/        llm_client.py, judge.py, prompts/          -> judgements/
  verify/           citation_verifier.py, report.py            -> findings.*.jsonl, report.html
  eval/             match.py, metrics.py, baselines/, ablations.py
rules/              flowdroid sources/sinks, semgrep rules
schemas/            JSON Schemas (contracts)
configs/            run + ablation configs
data/               apks/ (gitignored), labels.jsonl, splits/
docs/               plan and specs
tests/              unit + integration tests, fixtures/
```

## Domain gotchas
- JADX line numbers change between versions. Anchor evidence on **method signature + quoted code**.
  Lines are secondary. Pin the JADX version.
- Exported defaults depend on `targetSdkVersion` (see `docs/REACHABILITY.md`). Read it from the merged
  manifest that Apktool decodes, falling back to `apktool.yml` sdkInfo.
- FlowDroid needs the `android-platforms` jars and lots of memory (`-Xmx8g` or more). Always set its timeouts. Check
  the flags against `--help` of the pinned jar rather than trusting memory.
- Androguard 4.x has a different API from 3.x. Use 4.x only.
- Obfuscated apps (ProGuard/R8) break name-based rules. Record `obfuscation_suspected` in status and report
  results with and without such apps.
