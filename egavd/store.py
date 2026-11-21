"""Run-directory layout and schema-validated JSON / JSONL I/O.

Every stage writes through these helpers, so nothing reaches disk without passing its schema
(golden rule 2). Output is deterministic: sorted keys, fixed indentation, UTF-8, LF line endings.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from pydantic import BaseModel

REPO_ROOT = Path(__file__).resolve().parents[1]


def schemas_dir() -> Path:
    return Path(os.environ.get("EGAVD_SCHEMAS_DIR", REPO_ROOT / "schemas"))


class SchemaValidationError(ValueError):
    """A record failed validation against its schema."""

    def __init__(self, schema: str, path: Path | None, errors: list[str]):
        self.schema, self.path, self.errors = schema, path, errors
        where = f" ({path})" if path else ""
        super().__init__(f"{schema}{where}: " + "; ".join(errors))


@cache
def _validator(schema: str) -> Draft202012Validator:
    file = schemas_dir() / f"{schema}.schema.json"
    if not file.is_file():
        raise FileNotFoundError(f"unknown schema '{schema}': {file}")
    spec = json.loads(file.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(spec)
    return Draft202012Validator(spec)


def _as_dict(obj: BaseModel | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(obj, BaseModel):
        return obj.model_dump(mode="json", by_alias=True)
    return dict(obj)


def validate(obj: BaseModel | Mapping[str, Any], schema: str, path: Path | None = None) -> dict[str, Any]:
    """Validate ``obj`` against ``schemas/<schema>.schema.json``; return it as a plain dict."""
    data = _as_dict(obj)
    errors = sorted(_validator(schema).iter_errors(data), key=lambda e: list(e.absolute_path))
    if errors:
        msgs = [f"/{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errors]
        raise SchemaValidationError(schema, path, msgs)
    return data


def dumps(data: Any, *, indent: int | None = 2) -> str:
    sep = (",", ": ") if indent is not None else (",", ":")
    return json.dumps(data, sort_keys=True, ensure_ascii=False, indent=indent, separators=sep)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def write_json(path: str | Path, obj: BaseModel | Mapping[str, Any], schema: str | None) -> None:
    """Validate (unless ``schema`` is None, for unschema'd files like status.json) and write atomically."""
    p = Path(path)
    data = validate(obj, schema, p) if schema else _as_dict(obj)
    _atomic_write(p, dumps(data) + "\n")


def read_json(path: str | Path, schema: str | None) -> dict[str, Any]:
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    return validate(data, schema, p) if schema else data


def write_jsonl(path: str | Path, objs: Iterable[BaseModel | Mapping[str, Any]], schema: str) -> int:
    """Validate every record, then write the whole file atomically. Returns the record count."""
    p = Path(path)
    lines = [dumps(validate(o, schema, p), indent=None) for o in objs]
    _atomic_write(p, "".join(line + "\n" for line in lines))
    return len(lines)


def append_jsonl(path: str | Path, obj: BaseModel | Mapping[str, Any], schema: str) -> None:
    p = Path(path)
    line = dumps(validate(obj, schema, p), indent=None)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line + "\n")


def read_jsonl(path: str | Path, schema: str) -> list[dict[str, Any]]:
    p = Path(path)
    out: list[dict[str, Any]] = []
    with p.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                out.append(validate(json.loads(line), schema, p))
            except SchemaValidationError as exc:
                raise SchemaValidationError(schema, p, [f"line {lineno}: {m}" for m in exc.errors]) from exc
    return out


# --- run directory layout (docs/ARCHITECTURE.md) ---------------------------------------------------


@dataclass(frozen=True)
class ApkPaths:
    root: Path

    @property
    def status(self) -> Path:
        return self.root / "status.json"

    @property
    def artifacts(self) -> Path:
        return self.root / "artifacts"

    @property
    def manifest_xml(self) -> Path:
        return self.artifacts / "manifest.xml"

    @property
    def manifest_json(self) -> Path:
        return self.artifacts / "manifest.json"

    @property
    def sources(self) -> Path:
        return self.artifacts / "sources"

    @property
    def methods(self) -> Path:
        return self.artifacts / "methods.jsonl"

    @property
    def strings(self) -> Path:
        return self.artifacts / "strings.jsonl"

    @property
    def callgraph(self) -> Path:
        return self.artifacts / "callgraph.json"

    @property
    def analysis(self) -> Path:
        return self.root / "analysis"

    @property
    def candidates(self) -> Path:
        return self.root / "candidates.jsonl"

    @property
    def reachability(self) -> Path:
        return self.root / "reachability.jsonl"

    def slice(self, candidate_id: str) -> Path:
        return self.root / "slices" / f"{candidate_id}.json"

    def judgement(self, candidate_id: str) -> Path:
        return self.root / "judgements" / f"{candidate_id}.json"

    @property
    def findings_verified(self) -> Path:
        return self.root / "findings.verified.jsonl"

    @property
    def findings_rejected(self) -> Path:
        return self.root / "findings.rejected.jsonl"

    @property
    def report_html(self) -> Path:
        return self.root / "report.html"

    @property
    def report_json(self) -> Path:
        return self.root / "report.json"


@dataclass(frozen=True)
class RunPaths:
    root: Path

    @property
    def run_json(self) -> Path:
        return self.root / "run.json"

    def apk(self, apk_sha256: str) -> ApkPaths:
        if len(apk_sha256) != 64 or any(c not in "0123456789abcdef" for c in apk_sha256):
            raise ValueError(f"not a lowercase sha256: {apk_sha256!r}")
        return ApkPaths(self.root / apk_sha256)


def git_commit(repo: Path = REPO_ROOT) -> str | None:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    return res.stdout.strip() or None


def read_tools_lock(path: Path = REPO_ROOT / "tools.lock") -> dict[str, dict[str, str]]:
    """Parse ``tools.lock`` lines ``name version sha256 source``; '#' starts a comment."""
    tools: dict[str, dict[str, str]] = {}
    if not path.is_file():
        return tools
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 3)
        if len(parts) < 3:
            raise ValueError(f"malformed tools.lock line: {raw!r}")
        name, version, sha = parts[:3]
        tools[name] = {"version": version, "sha256": sha, "source": parts[3] if len(parts) > 3 else ""}
    return tools


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def write_run_json(run: RunPaths, config: BaseModel, *, started_at: str, ended_at: str | None = None,
                   extra: Mapping[str, Any] | None = None) -> None:
    """Record config snapshot, git commit, tool versions, model id and timestamps for a run."""
    cfg = config.model_dump(mode="json")
    data: dict[str, Any] = {
        "config": cfg,
        "git_commit": git_commit(),
        "tools": read_tools_lock(),
        "model_id": cfg.get("llm", {}).get("model"),
        "started_at": started_at,
        "ended_at": ended_at,
    }
    if extra:
        data.update(extra)
    write_json(run.run_json, data, schema=None)
