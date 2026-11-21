# Architecture and stage contracts

```
APK ─► M2 extract ─► M3 analysis ─► candidates ─► M4 reachability ─┐
                                                                    ├─► M5 slice + evidence IDs (+RAG)
                                                                    │        │
                                                                    │        ▼
                                                                    │   M6 LLM judge (schema-bound)
                                                                    │        │
                                                                    └──────► M7 verifier ─► verified / rejected ─► report
```
Stages M2–M5 and M7 are deterministic. M6 is the only stochastic stage, and it is cached.

## Run directory layout
```
runs/<run_id>/
  run.json                         config snapshot, git commit, tools.lock, model id, start/end
  <apk_sha256>/
    status.json                    per-stage status, durations, timeouts, errors
    artifacts/
      manifest.xml                 apktool-decoded
      manifest.json                normalised manifest (see below)
      sources/                     JADX output
      methods.jsonl                schemas/method.schema.json
      strings.jsonl                {value, method_sig, file, line}
      callgraph.json               {nodes:[sig], edges:[[caller, callee]]}
    analysis/
      flowdroid.xml, flowdroid_paths.json, semgrep.json, manifest_findings.json
    candidates.jsonl               schemas/candidate.schema.json
    reachability.jsonl             schemas/reachability.schema.json (one per candidate)
    slices/<candidate_id>.json     schemas/slice.schema.json
    judgements/<candidate_id>.json {raw_response, parsed: finding | null, error, cache_key}
    findings.verified.jsonl        schemas/finding.schema.json + verification block
    findings.rejected.jsonl        same + failed checks with reason codes
    report.html, report.json
```

## Normalised manifest (`manifest.json`)
```json
{
  "package": "com.example",
  "min_sdk": 21, "target_sdk": 30,
  "flags": {"debuggable": false, "allow_backup": true, "uses_cleartext_traffic": null},
  "declared_permissions": [{"name": "com.example.P", "protection_level": "normal"}],
  "uses_permissions": ["android.permission.INTERNET"],
  "components": [{
    "type": "activity|service|receiver|provider",
    "name": "com.example.MainActivity",
    "exported_attr": "true|false|null",
    "permission": null, "read_permission": null, "write_permission": null,
    "grant_uri_permissions": false,
    "intent_filters": [{"actions": [], "categories": [], "data": [{"scheme": "https", "host": "x", "path": null}]}],
    "xml_path": "/manifest/application/activity[3]"
  }]
}
```
`xml_path` is the stable anchor that manifest evidence cites.

## Signatures
Use Soot-style signatures everywhere: `<com.ex.Foo: java.lang.String bar(int,android.content.Intent)>`.
`extract/sigmap.py` maps them to JADX `file` + `start_line..end_line`.

## Evidence IDs
Each slice numbers its evidence `E1..En`. These are the only IDs the LLM may cite. Evidence item types:
`code` (method + line range + exact text), `manifest` (xml_path + attribute + value), `taint_step`
(statement in a FlowDroid path), `icc_edge` (from component → to component, kind, call-site evidence),
`guard` (a permission/caller check statement), `standard` (retrieved MASVS/CWE chunk id).

## Verifier
Hard checks: any failure means the finding is rejected.

| Code | Check |
|---|---|
| `E_ID_UNKNOWN` | every cited evidence id exists in the slice that was given to the model |
| `E_METHOD_MISSING` | every cited method signature exists in `methods.jsonl` |
| `E_QUOTE_MISMATCH` | quoted code (whitespace-normalised) is a substring of that method's body in `sources/` |
| `E_MANIFEST_FALSE` | every manifest claim (xml_path, attribute, value) holds in `manifest.xml` |
| `E_TAINT_ORDER` | `taint_path` ids are taint_step/code evidence and appear in the same order as a FlowDroid path, or are linked by call-graph edges |
| `E_TIER_INCONSISTENT` | the reachability tier matches the deterministic tier, or differs only by a downgrade citing a `guard` id |
| `E_CWE_INVALID` | the CWE id is in the allowed list for the candidate's class (`configs/default.yaml: classes`) |

Soft checks (finding kept, flagged `unverified_detail`):
`W_LINES_OUT_OF_RANGE` (cited lines fall outside the method range), `W_STANDARD_UNCITED` (no MASVS/CWE evidence cited).

Every check is a pure function `(finding, slice, artifact_store) -> CheckResult`. One unit test per code.
