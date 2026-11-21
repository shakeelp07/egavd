"""CLI entry point. Commands are stubs until their milestone implements them (see docs/PLAN.md)."""

import logging

import typer

from egavd import __version__
from egavd.config import ConfigError, load_config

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
    """Run the full pipeline on one APK (implemented across M2-M7)."""
    raise typer.Exit(code=_todo("run"))


@app.command()
def extract(apk: str, config: str = "configs/default.yaml", out: str = "runs/dev") -> None:
    """Decompile one APK into the artifact store (M2)."""
    raise typer.Exit(code=_todo("extract"))


@app.command()
def batch(split: str = "val", config: str = "configs/default.yaml", stage: str = "all") -> None:
    """Run a stage or the full pipeline over a split (M2+)."""
    raise typer.Exit(code=_todo("batch"))


@app.command(name="eval")
def eval_(config: str = "configs/default.yaml", split: str = "val") -> None:
    """Score a run against labels (M8)."""
    if split == "test":
        log.warning("Running on the FROZEN test split (only for the final M8 run)")
    raise typer.Exit(code=_todo("eval"))


def _todo(name: str) -> int:
    log.error("'%s' is not implemented yet; see docs/PLAN.md", name)
    return 2
