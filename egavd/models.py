"""Pydantic v2 models that mirror ``schemas/*.schema.json``.

The JSON Schemas are the source of truth. ``tests/test_models.py`` checks that every model's JSON Schema
is structurally equivalent to its file (properties, required keys, types, enums, patterns, bounds,
``additionalProperties``). Fields that a schema lists as optional *and* non-nullable get a valid non-null
default here, so ``to_record()`` output always validates.
"""

from __future__ import annotations

from typing import Annotated, Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field

Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
EvidenceId = Annotated[str, Field(pattern=r"^E[0-9]+$")]
CweId = Annotated[str, Field(pattern=r"^CWE-[0-9]+$")]
Tier = Literal["T1", "T2", "T3", "UNKNOWN"]


class Record(BaseModel):
    """Base for top-level records written by a stage. ``SCHEMA`` names the file in ``schemas/``."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    SCHEMA: ClassVar[str]

    def to_record(self) -> dict[str, Any]:
        return self.model_dump(mode="json", by_alias=True)


class _Open(BaseModel):
    """Nested object whose schema does not set ``additionalProperties: false``."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# --- candidate.schema.json -------------------------------------------------------------------------


class TaintStep(_Open):
    method: str
    statement: str


class Candidate(Record):
    SCHEMA: ClassVar[str] = "candidate"

    candidate_id: str = Field(pattern=r"^C-[0-9a-f]{8}-[0-9]+$")
    apk_sha256: Sha256
    class_id: str
    producer: Literal["flowdroid", "semgrep", "manifest_rules"]
    rule_id: str | None = None
    sink_method: str | None
    sink_statement: str | None = None
    source_statement: str | None = None
    taint_path: list[TaintStep] = Field(default_factory=list)
    component: str | None = None
    manifest_xml_path: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


# --- finding.schema.json ---------------------------------------------------------------------------


class Quote(_Closed):
    evidence_id: EvidenceId
    text: str


class FindingReachability(_Closed):
    tier: Tier
    agrees_with_deterministic: bool
    downgrade_guard_id: Annotated[str, Field(pattern=r"^E[0-9]+$")] | None = None


class FindingChecks(_Closed):
    sanitisation: str
    permission_check: str
    crypto_parameters: str


class Finding(Record):
    SCHEMA: ClassVar[str] = "finding"

    candidate_id: str
    verdict: Literal["vulnerable", "not_vulnerable", "insufficient_evidence"]
    cwe: CweId
    masvs: str | None = None
    confidence: float = Field(ge=0, le=1)
    evidence_ids: list[EvidenceId] = Field(min_length=1)
    quotes: list[Quote] = Field(default_factory=list)
    taint_path: list[EvidenceId]
    reachability: FindingReachability
    checks: FindingChecks
    reasoning: str = Field(max_length=2000)
    patch_suggestion: str | None = Field(default=None, max_length=2000)


# --- label.schema.json -----------------------------------------------------------------------------


class Label(Record):
    SCHEMA: ClassVar[str] = "label"

    label_id: str = Field(pattern=r"^L-[0-9a-f]{8}-[0-9]+$")
    apk_sha256: Sha256
    source: Literal["ghera", "droidbench", "iccbench", "diva", "insecurebank", "mastg", "fdroid", "other"]
    family: str = ""
    is_vulnerable: bool
    class_id: str
    cwe: list[CweId] = Field(default_factory=list)
    component: str | None = None
    method_signature: str | None = None
    sink_api: str | None = None
    manifest_xml_path: str | None = None
    reachability_tier: Tier | None = None
    notes: str = ""
    labelled_by: str = ""
    confirmed: bool = False
    review_method: Literal["human", "ai", "ai_spotchecked"] | None = None


# --- method.schema.json ----------------------------------------------------------------------------


class Method(Record):
    SCHEMA: ClassVar[str] = "method"

    signature: str
    class_name: str
    file: str | None = None
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    body_sha256: str | None = None
    decompiled_ok: bool
    is_lifecycle: bool = False


# --- reachability.schema.json ----------------------------------------------------------------------


class EntryPoint(_Open):
    component: str
    kind: Literal["manifest", "dynamic_receiver", "deep_link"]
    xml_path: str | None = None
    permission: str | None = None
    protection_level: str | None = None


class PathEdge(_Open):
    from_: str = Field(alias="from")
    to: str
    edge: Literal["call", "icc_explicit", "icc_implicit", "icc_forward", "lifecycle"]
    call_site: str | None = None


class Guard(_Open):
    method: str
    statement: str
    kind: str


class Reachability(Record):
    SCHEMA: ClassVar[str] = "reachability"

    candidate_id: str
    tier: Tier
    barrier: Literal["none", "normal", "user_grant_required", "signature", "unknown_external"] | None = None
    entry_points: list[EntryPoint]
    path: list[PathEdge]
    guards: list[Guard]
    unresolved: list[str] = Field(default_factory=list)
    manifest_invalid: bool = False


# --- slice.schema.json -----------------------------------------------------------------------------


class Evidence(_Closed):
    id: EvidenceId
    type: Literal["code", "manifest", "taint_step", "icc_edge", "guard", "standard"]
    method: str | None = None
    file: str | None = None
    lines: list[int] | None = Field(default=None, min_length=2, max_length=2)
    xml_path: str | None = None
    attribute: str | None = None
    value: str | None = None
    standard_ref: str | None = None
    text: str


class Slice(Record):
    SCHEMA: ClassVar[str] = "slice"

    candidate_id: str
    class_id: str
    deterministic_tier: Tier
    token_estimate: int = Field(ge=0)
    truncated: bool = False
    evidence: list[Evidence] = Field(min_length=1)


# --- manifest.schema.json --------------------------------------------------------------------------


class IntentData(_Closed):
    scheme: str | None = None
    host: str | None = None
    port: str | None = None
    path: str | None = None
    path_prefix: str | None = None
    path_pattern: str | None = None
    mime_type: str | None = None


class IntentFilter(_Closed):
    actions: list[str]
    categories: list[str]
    data: list[IntentData]
    priority: int | None = None


class Component(_Closed):
    type: Literal["activity", "activity-alias", "service", "receiver", "provider"]
    name: str
    target_activity: str | None = None
    exported_attr: Literal["true", "false"] | None
    enabled_attr: Literal["true", "false"] | None = None
    permission: str | None
    read_permission: str | None = None
    write_permission: str | None = None
    authorities: str | None = None
    grant_uri_permissions: bool = False
    intent_filters: list[IntentFilter]
    xml_path: str


class ManifestFlags(_Closed):
    debuggable: bool | None
    allow_backup: bool | None
    uses_cleartext_traffic: bool | None
    network_security_config: str | None


class DeclaredPermission(_Closed):
    name: str
    protection_level: str


class Manifest(Record):
    SCHEMA: ClassVar[str] = "manifest"

    package: str
    min_sdk: int | None = Field(ge=1)
    target_sdk: int | None = Field(ge=1)
    sdk_source: Literal["manifest", "apktool_yml", "none"]
    flags: ManifestFlags
    application_permission: str | None
    declared_permissions: list[DeclaredPermission]
    uses_permissions: list[str]
    components: list[Component]


# --- string_ref.schema.json / callgraph.schema.json --------------------------------------------------


class StringRef(Record):
    SCHEMA: ClassVar[str] = "string_ref"

    value: str
    method_sig: str
    file: str | None = None
    line: int | None = Field(default=None, ge=1)


class CallGraph(Record):
    SCHEMA: ClassVar[str] = "callgraph"

    nodes: list[str]
    edges: list[Annotated[list[str], Field(min_length=2, max_length=2)]]


# --- status.schema.json ---------------------------------------------------------------------------


class Status(Record):
    SCHEMA: ClassVar[str] = "status"

    apk_sha256: Sha256
    stages: dict[str, dict[str, Any]]
    complete: bool
    obfuscation_suspected: bool
    obfuscation_ratio: float | None = Field(default=None, ge=0, le=1)
    updated_at: str


# --- flowdroid_paths.schema.json ------------------------------------------------------------------


class FlowStep(_Closed):
    method: str
    statement: str


class FlowPath(_Closed):
    sink_method: str
    sink_statement: str
    sink_api: str
    sink_line: int | None = None
    source_method: str
    source_statement: str
    source_api: str
    source_line: int | None = None
    steps: list[FlowStep]


class FlowDroidPaths(Record):
    SCHEMA: ClassVar[str] = "flowdroid_paths"

    termination_state: str
    paths: list[FlowPath]


# --- manifest_findings.schema.json ----------------------------------------------------------------


class ManifestFinding(_Closed):
    rule_id: str
    class_id: str | None
    component: str | None = None
    xml_path: str
    attribute: str
    value: str | None
    detail: str = ""


class ManifestFindings(Record):
    SCHEMA: ClassVar[str] = "manifest_findings"

    findings: list[ManifestFinding]


# --- judgement.schema.json ------------------------------------------------------------------------


class Judgement(Record):
    SCHEMA: ClassVar[str] = "judgement"

    candidate_id: str
    model: str
    status: Literal["ok", "parse_failed", "llm_error"]
    raw_response: str
    parsed: dict[str, Any] | None
    error: str | None
    cache_key: str | None
    attempts: int = Field(ge=0)
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    duration_s: float | None = None
    shared_from: str | None = None


# --- verified_finding.schema.json -----------------------------------------------------------------


class CheckOutcome(_Closed):
    code: str
    passed: bool
    hard: bool
    reason: str


class Verification(_Closed):
    verified: bool
    checks: list[CheckOutcome]
    hard_failed: list[str]
    soft_failed: list[str]


class VerifiedFinding(Record):
    SCHEMA: ClassVar[str] = "verified_finding"

    apk_sha256: Sha256
    class_id: str = ""
    finding: dict[str, Any]
    verification: Verification


ALL_RECORDS: tuple[type[Record], ...] = (
    CallGraph, Candidate, Finding, FlowDroidPaths, Judgement, Label, Manifest, ManifestFindings, Method,
    Reachability, Slice, Status, StringRef, VerifiedFinding,
)
