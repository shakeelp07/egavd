from pathlib import Path

from typer.testing import CliRunner

from egavd import __version__
from egavd.cli import app

runner = CliRunner()
DEFAULT = str(Path(__file__).parents[1] / "configs" / "default.yaml")


def test_help_lists_commands() -> None:
    res = runner.invoke(app, ["--help"])
    assert res.exit_code == 0
    for cmd in ("run", "extract", "batch", "eval", "check-config", "version"):
        assert cmd in res.output


def test_version() -> None:
    res = runner.invoke(app, ["version"])
    assert res.exit_code == 0 and __version__ in res.output


def test_check_config() -> None:
    assert runner.invoke(app, ["check-config", "--config", DEFAULT]).exit_code == 0
    assert runner.invoke(app, ["check-config", "--config", "missing.yaml"]).exit_code == 1


def test_stubs_exit_2() -> None:
    assert runner.invoke(app, ["batch"]).exit_code == 2
