"""CLI entry point. Commands are stubs until their milestone implements them (see docs/PLAN.md)."""

import typer

from egavd import __version__

app = typer.Typer(help="Evidence-grounded Android vulnerability detection", no_args_is_help=True)


@app.command()
def version() -> None:
    """Print the package version."""
    typer.echo(__version__)


@app.command()
def run(apk: str, config: str = "configs/default.yaml", out: str = "runs/dev") -> None:
    """Run the full pipeline on one APK (implemented across M2-M7)."""
    raise typer.Exit(code=_todo("run"))


@app.command()
def batch(split: str = "val", config: str = "configs/default.yaml", stage: str = "all") -> None:
    """Run a stage or the full pipeline over a split (M2+)."""
    raise typer.Exit(code=_todo("batch"))


@app.command(name="eval")
def eval_(config: str = "configs/default.yaml", split: str = "val") -> None:
    """Score a run against labels (M8)."""
    raise typer.Exit(code=_todo("eval"))


def _todo(name: str) -> int:
    typer.echo(f"'{name}' is not implemented yet; see docs/PLAN.md", err=True)
    return 2
