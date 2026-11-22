"""CLI entry point. Commands are stubs until their milestone implements them (see docs/PLAN.md)."""

import logging
from pathlib import Path

import typer

from egavd import __version__
from egavd.config import Config, ConfigError, load_config
from egavd.dataset.ingest import read_index
from egavd.store import RunPaths, utc_now, write_run_json

app = typer.Typer(help="Evidence-grounded Android vulnerability detection", no_args_is_help=True)
log = logging.getLogger("egavd")


@app.callback()
def main(verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug logging")) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


@app.command()
def version() -> None:
    """Print the package version."""
    typer.echo(__version__)


@app.command("check-config")
def check_config(config: str = "configs/default.yaml") -> None:
    """Validate a config file (unknown keys are errors)."""
    try:
        load_config(config)
    except ConfigError as exc:
        log.error("%s", exc)
        raise typer.Exit(code=1) from exc
    typer.echo(f"{config}: OK")


@app.command()
def run(apk: str, config: str = "configs/default.yaml", out: str = "runs/dev") -> None:
    """Run the full pipeline on one APK: extract, analysis, reachability, slice, judge, verify, report."""
    import threading

    from egavd.analysis.flowdroid import load_categories
    from egavd.analysis.pipeline import analyze_apk
    from egavd.extract.pipeline import extract_apk, read_status, write_status
    from egavd.grounding.rag import default_retriever
    from egavd.grounding.slicer import run_slicing
    from egavd.reachability.tiers import run_reachability
    from egavd.reasoning.judge import run_judging
    from egavd.reasoning.llm_client import LLMClient
    from egavd.verify.citation_verifier import run_verification
    from egavd.verify.report import write_report

    cfg = _load(config)
    rp = RunPaths(Path(out))
    started = utc_now()
    st = extract_apk(Path(apk), rp, cfg)
    sha = st["apk_sha256"]
    paths = rp.apk(sha)
    if not st["complete"]:
        log.error("%s: extraction incomplete; see %s", sha[:12], paths.status)
        raise typer.Exit(code=1)
    analyze_apk(Path(apk), rp, sha, cfg, load_categories(), threading.Semaphore(1))
    stages = dict((read_status(paths) or {"stages": {}})["stages"])
    stages["reachability"] = {"usable": True, **run_reachability(paths, cfg.reachability.max_path_depth)}
    retriever = default_retriever(cfg.grounding.rag.corpus_dir) if cfg.grounding.rag.enabled else None
    stages["slice"] = {"usable": True, "slices": run_slicing(paths, cfg, retriever)}
    stages["judge"] = {"usable": True, **run_judging(paths, cfg, LLMClient(cfg.llm))}
    stages["verify"] = {"usable": True, **run_verification(paths, sha, cfg.classes,
                                                           tuple(cfg.verify.soft_checks), cfg.verify.enabled)}
    stages["report"] = {"usable": True, **write_report(paths, sha)}
    write_status(paths, sha, stages)
    write_run_json(rp, cfg, started_at=started, ended_at=utc_now(), extra={"stage": "run", "apk": sha})
    typer.echo(f"{sha}: report at {paths.report_html}")


def _load(config: str) -> Config:
    try:
        return load_config(config)
    except ConfigError as exc:
        log.error("%s", exc)
        raise typer.Exit(code=1) from exc


def split_apks(split: str, apks_dir: Path = Path("data/apks"), index: Path = Path("data/apk_index.csv"),
               split_dir: Path = Path("data/splits")) -> list[tuple[str, Path]]:
    """(sha256, apk path) for a split name, or every indexed APK for ``all``."""
    if split == "all":
        shas = [r.sha256 for r in read_index(index)]
    elif split == "test_sub":
        # fixed, content-blind subsample of the frozen test split for LLM judging (docs/DECISIONS.md)
        import hashlib

        log.warning("Using the FROZEN test split subsample (only for the final M8 run)")
        test = [x.strip() for x in (split_dir / "test.txt").read_text(encoding="utf-8").split() if x.strip()]
        shas = sorted(test, key=lambda s: hashlib.sha256(f"13:{s}".encode()).hexdigest())[:20]
    else:
        f = split_dir / f"{split}.txt"
        if f.is_file():
            if split == "test":
                log.warning("Using the FROZEN test split (only for the final M8 run)")
            shas = [x.strip() for x in f.read_text(encoding="utf-8").split() if x.strip()]
        elif split in ("train", "val"):
            from egavd.dataset.splits import provisional_splits

            log.warning("%s not frozen yet: using the provisional in-memory %s split", f, split)
            shas = provisional_splits()[split]
        else:
            raise FileNotFoundError(f"no split file {f} (the test split must be frozen before use)")
    return [(s, apks_dir / f"{s}.apk") for s in sorted(shas)]


@app.command()
def extract(apk: str, config: str = "configs/default.yaml", out: str = "runs/dev") -> None:
    """Decompile one APK into the artifact store (M2)."""
    from egavd.extract.pipeline import extract_apk

    cfg = _load(config)
    run = RunPaths(Path(out))
    started = utc_now()
    status = extract_apk(Path(apk), run, cfg)
    write_run_json(run, cfg, started_at=started, ended_at=utc_now(), extra={"stage": "extract"})
    typer.echo(f"{status['apk_sha256']}: {'complete' if status['complete'] else 'INCOMPLETE'}")
    raise typer.Exit(code=0 if status["complete"] else 1)


@app.command()
def batch(split: str = "val", config: str = "configs/default.yaml", stage: str = "all",
          out: str = "runs/dev", workers: int = 4, force: bool = False,
          flowdroid_parallel: int = 1) -> None:
    """Run a stage or the full pipeline over a split (M2+)."""
    cfg = _load(config)
    run = RunPaths(Path(out))
    if stage == "extract":
        from egavd.extract.pipeline import batch_extract

        started = utc_now()
        counts = batch_extract(split_apks(split), run, cfg, workers=workers, force=force)
        write_run_json(run, cfg, started_at=started, ended_at=utc_now(),
                       extra={"stage": "extract", "split": split, "counts": counts})
        typer.echo(" ".join(f"{k}={v}" for k, v in counts.items()))
        return
    if stage == "analysis":
        from egavd.analysis.pipeline import batch_analysis

        started = utc_now()
        counts = batch_analysis(split_apks(split), run, cfg, workers=workers,
                                flowdroid_parallel=flowdroid_parallel, force=force)
        write_run_json(run, cfg, started_at=started, ended_at=utc_now(),
                       extra={"stage": "analysis", "split": split, "counts": counts})
        typer.echo(" ".join(f"{k}={v}" for k, v in counts.items()))
        return
    if stage == "reachability":
        from egavd.reachability.tiers import batch_reachability

        started = utc_now()
        counts = batch_reachability([s for s, _ in split_apks(split)], Path(out),
                                    cfg.reachability.max_path_depth)
        write_run_json(run, cfg, started_at=started, ended_at=utc_now(),
                       extra={"stage": "reachability", "split": split, "counts": counts})
        typer.echo(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        return
    if stage == "slice":
        from egavd.extract.pipeline import read_status, write_status
        from egavd.grounding.rag import default_retriever
        from egavd.grounding.slicer import run_slicing

        retriever = default_retriever(cfg.grounding.rag.corpus_dir) if cfg.grounding.rag.enabled else None
        total = 0
        for sha, _ in split_apks(split):
            paths = run.apk(sha)
            st = read_status(paths)
            if not st:
                continue
            stages = dict(st["stages"])
            try:
                n = run_slicing(paths, cfg, retriever)
                stages["slice"] = {"usable": True, "slices": n}
                total += n
            except Exception as exc:  # golden rule 6
                log.exception("%s: slicing failed", sha[:8])
                stages["slice"] = {"usable": False, "post_error": f"{type(exc).__name__}: {exc}"[-2000:]}
            write_status(paths, sha, stages)
        typer.echo(f"slices={total}")
        return
    if stage == "judge":
        from egavd.extract.pipeline import read_status, write_status
        from egavd.reasoning.judge import run_judging
        from egavd.reasoning.llm_client import LLMClient

        client = LLMClient(cfg.llm)
        totals: dict[str, int] = {}
        for sha, _ in split_apks(split):
            paths = run.apk(sha)
            st = read_status(paths)
            if not st:
                continue
            counts = run_judging(paths, cfg, client, force=force)
            stages = dict(st["stages"])
            stages["judge"] = {"usable": True, **counts}
            write_status(paths, sha, stages)
            for k, v in counts.items():
                totals[k] = totals.get(k, 0) + v
        typer.echo(" ".join(f"{k}={v}" for k, v in sorted(totals.items())))
        return
    if stage in ("verify", "report"):
        from egavd.extract.pipeline import read_status, write_status
        from egavd.verify.citation_verifier import run_verification
        from egavd.verify.report import write_report

        totals = {}
        for sha, _ in split_apks(split):
            paths = run.apk(sha)
            st = read_status(paths)
            if not st or not paths.candidates.is_file():
                continue
            stages = dict(st["stages"])
            try:
                if stage == "verify":
                    counts = run_verification(paths, sha, cfg.classes, tuple(cfg.verify.soft_checks),
                                              enabled=cfg.verify.enabled)
                else:
                    counts = write_report(paths, sha)
                stages[stage] = {"usable": True, **counts}
                for k, v in counts.items():
                    totals[k] = totals.get(k, 0) + v
            except Exception as exc:  # golden rule 6
                log.exception("%s: %s failed", sha[:8], stage)
                stages[stage] = {"usable": False, "post_error": f"{type(exc).__name__}: {exc}"[-2000:]}
            write_status(paths, sha, stages)
        typer.echo(" ".join(f"{k}={v}" for k, v in sorted(totals.items())))
        return
    raise typer.Exit(code=_todo(f"batch --stage {stage}"))


@app.command()
def lookup(sig: str, run: str = "runs/dev", apk: str | None = None) -> None:
    """Print the JADX file and lines of a Soot signature (M2)."""
    from egavd.extract.pipeline import lookup as do_lookup

    hits = do_lookup(RunPaths(Path(run)), sig, apk)
    if not hits:
        typer.echo("not found")
        raise typer.Exit(code=1)
    for h in hits:
        lines = f"{h['start_line']}-{h['end_line']}" if h["start_line"] else "?"
        typer.echo(f"{h['apk_sha256'][:12]}  {h['file'] or '(no source)'}:{lines}  "
                   f"decompiled_ok={h['decompiled_ok']}")


@app.command(name="eval")
def eval_(config: str = "configs/default.yaml", split: str = "val", run: str = "runs/dev") -> None:
    """Score a run against labels and write results/<config>/<date>/ (M8)."""
    from egavd.eval.runner import evaluate, write_results

    if split == "test":
        log.warning("Running on the FROZEN test split (only for the final M8 run)")
    _load(config)
    shas = [s for s, _ in split_apks(split)]
    res = evaluate(Path(run), shas, split)
    out = write_results(res, Path(config).stem)
    typer.echo((out / f"tables_{split}.md").read_text(encoding="utf-8"))


def _todo(name: str) -> int:
    log.error("'%s' is not implemented yet; see docs/PLAN.md", name)
    return 2
