"""Citation verifier (docs/ARCHITECTURE.md#verifier). Authoritative: never weaken a check (golden rule 1).

Every check is a pure function ``(finding, slice, store) -> CheckResult``. A finding is verified only if all
hard checks pass; soft checks only flag details.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from lxml import etree

from egavd import store as io
from egavd.store import ApkPaths

TIER_RANK = {"T1": 3, "T2": 2, "T3": 1}
SIG_RE = re.compile(r"<[\w.$]+: [\w.$\[\]]+ [\w$<>]+\([\w.$\[\],]*\)>")
A = "{http://schemas.android.com/apk/res/android}"


def norm(text: str) -> str:
    return " ".join(text.split())


@dataclass(frozen=True)
class CheckResult:
    code: str
    passed: bool
    hard: bool
    reason: str = ""


@dataclass
class ArtifactStore:
    """Read-only view of one APK's artifacts used by the checks."""

    methods: dict[str, dict[str, Any]]
    known_sigs: set[str]
    sources: Any  # Path or None
    manifest_root: Any
    classes: Mapping[str, list[str]]
    _files: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def load(cls, paths: ApkPaths, classes: Mapping[str, list[str]]) -> ArtifactStore:
        methods = (
            {m["signature"]: m for m in io.read_jsonl(paths.methods, "method")}
            if paths.methods.is_file()
            else {}
        )
        known = set(methods)
        if paths.callgraph.is_file():
            known |= set(io.read_json(paths.callgraph, "callgraph")["nodes"])
        root = None
        if paths.manifest_xml.is_file():
            root = etree.fromstring(
                paths.manifest_xml.read_bytes(),
                parser=etree.XMLParser(resolve_entities=False, no_network=True),
            )
        return cls(methods, known, paths.sources if paths.sources.is_dir() else None, root, classes)

    def file_lines(self, rel: str) -> list[str]:
        if rel not in self._files:
            try:
                self._files[rel] = (
                    (self.sources / rel).read_text(encoding="utf-8", errors="replace").split("\n")
                )
            except (OSError, TypeError):
                self._files[rel] = []
        return self._files[rel]

    def method_body(self, sig: str) -> str | None:
        m = self.methods.get(sig)
        if not m or not m.get("file") or not m.get("start_line"):
            return None
        lines = self.file_lines(m["file"])
        return "\n".join(lines[m["start_line"] - 1 : m["end_line"]]) if lines else None

    def element(self, xml_path: str) -> Any:
        if self.manifest_root is None:
            return None
        try:
            found = self.manifest_root.xpath(xml_path.replace("/manifest", ".", 1))
        except etree.XPathError:
            return None
        return found[0] if found else None


def _ev(sl: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {e["id"]: e for e in sl["evidence"]}


def cited_ids(f: dict[str, Any]) -> list[str]:
    ids = list(f.get("evidence_ids", [])) + [q["evidence_id"] for q in f.get("quotes") or []]
    ids += list(f.get("taint_path") or [])
    g = (f.get("reachability") or {}).get("downgrade_guard_id")
    if g:
        ids.append(g)
    return ids


# --- hard checks ------------------------------------------------------------------------------------


def check_id_unknown(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    ev = _ev(sl)
    unknown = sorted({i for i in cited_ids(f) if i not in ev})
    return CheckResult("E_ID_UNKNOWN", not unknown, True, f"unknown ids: {unknown}" if unknown else "")


def check_method_missing(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    ev = _ev(sl)
    missing = []
    for i in cited_ids(f):
        e = ev.get(i)
        if e and e["type"] in ("code", "guard") and e.get("method") and e["method"] not in st.methods:
            missing.append(e["method"])
        if e and e["type"] == "taint_step" and e.get("method") and e["method"] not in st.known_sigs:
            missing.append(e["method"])
    for text in (f.get("reasoning") or "", f.get("patch_suggestion") or ""):
        missing += [s for s in SIG_RE.findall(text) if s not in st.known_sigs]
    missing = sorted(set(missing))
    return CheckResult(
        "E_METHOD_MISSING", not missing, True, f"not in methods.jsonl: {missing}" if missing else ""
    )


def check_quote_mismatch(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    ev = _ev(sl)
    bad = []
    for q in f.get("quotes") or []:
        e = ev.get(q["evidence_id"])
        quote = norm(q["text"])
        if not quote:
            bad.append(f"{q['evidence_id']}: empty quote")
            continue
        if e is None or quote not in norm(e["text"]):
            bad.append(f"{q['evidence_id']}: quote not in the evidence text")
            continue
        if e["type"] == "code" and e.get("method"):
            body = st.method_body(e["method"])
            if body is None and e.get("file") and e.get("lines"):
                lines = st.file_lines(e["file"])
                body = "\n".join(lines[e["lines"][0] - 1 : e["lines"][1]]) if lines else None
            if body is None or quote not in norm(body):
                bad.append(f"{q['evidence_id']}: quote not in the decompiled source of {e['method']}")
        elif e["type"] == "manifest" and e.get("xml_path"):
            el = st.element(e["xml_path"])
            if el is None or quote not in norm(etree.tostring(el, encoding="unicode", with_tail=False)):
                bad.append(f"{q['evidence_id']}: quote not in manifest.xml at {e['xml_path']}")
    return CheckResult("E_QUOTE_MISMATCH", not bad, True, "; ".join(bad))


def check_manifest_false(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    ev = _ev(sl)
    bad = []
    for i in sorted(set(cited_ids(f))):
        e = ev.get(i)
        if not e or e["type"] != "manifest" or not e.get("xml_path"):
            continue
        el = st.element(e["xml_path"])
        if el is None:
            bad.append(f"{i}: no element at {e['xml_path']}")
            continue
        attr = e.get("attribute") or ""
        if attr.startswith("android:") and e.get("value") is not None and attr != "android:name":
            actual = el.get(A + attr.split(":", 1)[1])
            if actual is not None and actual != e["value"]:
                bad.append(f"{i}: {attr}={actual!r}, evidence says {e['value']!r}")
            elif actual is None and attr in ("android:exported", "android:permission"):
                bad.append(f"{i}: {attr} not set at {e['xml_path']}")
    return CheckResult("E_MANIFEST_FALSE", not bad, True, "; ".join(bad))


def check_taint_order(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    ev = _ev(sl)
    order = {e["id"]: n for n, e in enumerate(sl["evidence"])}
    path = list(f.get("taint_path") or [])
    bad_type = [i for i in path if i in ev and ev[i]["type"] not in ("taint_step", "code")]
    steps = [order[i] for i in path if i in ev and ev[i]["type"] == "taint_step"]
    ordered = all(a < b for a, b in zip(steps, steps[1:], strict=False))
    ok = not bad_type and ordered
    reason = ""
    if bad_type:
        reason = f"not taint/code evidence: {bad_type}"
    elif not ordered:
        reason = "taint steps cited out of the FlowDroid path order"
    return CheckResult("E_TAINT_ORDER", ok, True, reason)


def check_tier_inconsistent(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    r = f.get("reachability") or {}
    det, tier = sl["deterministic_tier"], r.get("tier")
    if tier == det:
        return CheckResult("E_TIER_INCONSISTENT", True, True)
    guard = r.get("downgrade_guard_id")
    ev = _ev(sl)
    is_downgrade = det in TIER_RANK and tier in TIER_RANK and TIER_RANK[tier] < TIER_RANK[det]
    if is_downgrade and guard and guard in ev and ev[guard]["type"] == "guard":
        return CheckResult("E_TIER_INCONSISTENT", True, True, f"downgrade {det}->{tier} backed by {guard}")
    why = "raises or changes the deterministic tier" if not is_downgrade else "downgrade without a guard id"
    return CheckResult("E_TIER_INCONSISTENT", False, True, f"{det} -> {tier}: {why}")


def check_cwe_invalid(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    allowed = st.classes.get(sl["class_id"], [])
    ok = f.get("cwe") in allowed
    return CheckResult("E_CWE_INVALID", ok, True, "" if ok else f"{f.get('cwe')} not in {allowed}")


# --- soft checks ------------------------------------------------------------------------------------


def check_lines_out_of_range(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    ev = _ev(sl)
    bad = []
    for i in set(cited_ids(f)):
        e = ev.get(i)
        if e and e["type"] == "code" and e.get("method") and e.get("lines"):
            m = st.methods.get(e["method"])
            if (
                m
                and m.get("start_line")
                and (e["lines"][0] < m["start_line"] or e["lines"][1] > m["end_line"])
            ):
                bad.append(i)
    return CheckResult(
        "W_LINES_OUT_OF_RANGE", not bad, False, f"lines outside method range: {sorted(bad)}" if bad else ""
    )


def check_standard_uncited(f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore) -> CheckResult:
    ev = _ev(sl)
    cited = any(ev.get(i, {}).get("type") == "standard" for i in cited_ids(f))
    return CheckResult("W_STANDARD_UNCITED", cited, False, "" if cited else "no MASVS/CWE evidence cited")


HARD: tuple[Callable[[dict[str, Any], dict[str, Any], ArtifactStore], CheckResult], ...] = (
    check_id_unknown,
    check_method_missing,
    check_quote_mismatch,
    check_manifest_false,
    check_taint_order,
    check_tier_inconsistent,
    check_cwe_invalid,
)
SOFT = {"W_LINES_OUT_OF_RANGE": check_lines_out_of_range, "W_STANDARD_UNCITED": check_standard_uncited}


def verify(
    f: dict[str, Any], sl: dict[str, Any], st: ArtifactStore, soft: tuple[str, ...] = tuple(SOFT)
) -> dict[str, Any]:
    results = [c(f, sl, st) for c in HARD] + [SOFT[s](f, sl, st) for s in soft if s in SOFT]
    hard_failed = [r.code for r in results if r.hard and not r.passed]
    return {
        "verified": not hard_failed,
        "checks": [{"code": r.code, "passed": r.passed, "hard": r.hard, "reason": r.reason} for r in results],
        "hard_failed": hard_failed,
        "soft_failed": [r.code for r in results if not r.hard and not r.passed],
    }


def run_verification(
    paths: ApkPaths, sha: str, classes: Mapping[str, list[str]], soft: tuple[str, ...], enabled: bool = True
) -> dict[str, int]:
    """Verify every ok judgement; write findings.verified.jsonl / findings.rejected.jsonl.

    ``enabled=False`` is the no_verifier ablation: every parsed finding is kept, checks still recorded."""
    st = ArtifactStore.load(paths, classes)
    verified: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    cands = (
        {c["candidate_id"]: c for c in io.read_jsonl(paths.candidates, "candidate")}
        if paths.candidates.is_file()
        else {}
    )
    for cid in sorted(cands):
        jf = paths.judgement(cid)
        if not jf.is_file():
            continue
        j = io.read_json(jf, "judgement")
        if j["status"] != "ok" or not j["parsed"]:
            continue
        sl = io.read_json(paths.slice(cid), "slice")
        v = verify(j["parsed"], sl, st, soft)
        rec = {
            "apk_sha256": sha,
            "class_id": cands[cid]["class_id"],
            "finding": j["parsed"],
            "verification": v,
        }
        (verified if (v["verified"] or not enabled) else rejected).append(rec)
    io.write_jsonl(paths.findings_verified, verified, "verified_finding")
    io.write_jsonl(paths.findings_rejected, rejected, "verified_finding")
    return {"verified": len(verified), "rejected": len(rejected)}
