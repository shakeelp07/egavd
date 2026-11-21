# Reachability (exploitability) rules

Goal: for every candidate, a tier backed by cited static evidence.

| Tier | Name | Meaning |
|---|---|---|
| `T1` | reachable_from_outside | A web page or link can trigger it with no app install (BROWSABLE deep link / app link entry point on a path to the sink) |
| `T2` | needs_another_app | A co-installed app can trigger it via an exported entry point; record the permission barrier, if any |
| `T3` | internal_only | No exported entry point reaches the sink, or every entry is guarded by a signature-level permission |
| `UNKNOWN` | unknown | Evidence incomplete (reflection, unresolved implicit intent, decompilation failure on the path) |

T1 implies T2-reachable as well; report the strongest tier.

## 1. Effective `exported` for a manifest component
Let `t = target_sdk` (fall back to `min_sdk`, then 1, and log a warning).

| Component | `android:exported` set | Not set |
|---|---|---|
| activity / service / receiver | use the value | `true` if it has ≥1 intent-filter **and** `t <= 30`; `false` if no intent-filter. If `t >= 31` with an intent-filter and no attribute, the app would fail to install; mark `exported=true`, `manifest_invalid=true` |
| provider | use the value | `true` if `t <= 16`, else `false` |

Launcher activity (MAIN + LAUNCHER) is exported but usually not interesting; keep it as an entry point anyway.

## 2. Permission barrier
Effective permission: the component's `permission`; for providers, also `readPermission`/`writePermission`
(record both). If absent, fall back to the `<application android:permission>`.

Protection level:
- Declared in this manifest: use its `protectionLevel` (default `normal`). Flags like `signature|privileged`:
  if `signature` is present, treat it as signature.
- An `android.permission.*` framework permission: look it up in `rules/framework_permissions.csv`
  (name, protection_level), which Claude Code fills from the AOSP platform manifest for the API level used.
- Unknown custom permission declared elsewhere: `unknown_external`. Treat it as `normal` for tiering, flag it.

Barrier mapping: `none`/`normal` → no barrier · `dangerous` → `user_grant_required` (still T2) ·
`signature` → T3 for that entry.

## 3. Entry points
- Exported manifest components (after rules 1–2), excluding entries behind a signature-level permission.
- Dynamic receivers: a `registerReceiver(...)` call site. Exported if the flag `RECEIVER_EXPORTED` is passed, or if no
  flag is passed and `t < 34`. Not exported if `RECEIVER_NOT_EXPORTED`. A receiver registered with a permission argument
  takes that permission as its barrier.
- Deep-link entries: an activity whose intent filter has action VIEW, category BROWSABLE and a `data` scheme →
  T1 candidate entry.

## 4. Paths
Graph = call-graph edges ∪ ICC edges. ICC edge kinds:
`explicit` (setClass/setComponent/`new Intent(ctx, X.class)`), `implicit` (action/category/data match against
filters), `forward` (intent redirection: an Intent read from extras is passed to startActivity/startService/
sendBroadcast; or a mutable/implicit PendingIntent handed out).
A candidate is reachable from an entry point if a path exists from any lifecycle method of the entry component
(`onCreate`, `onStartCommand`, `onBind`, `onReceive`, `query/insert/update/delete/call/openFile`, `onNewIntent`)
to the candidate's sink method. BFS, depth limit from the config (default 12). Record the shortest path.

## 5. Guards
Statements on the path that call `checkCallingPermission`, `checkCallingOrSelfPermission`,
`enforceCallingPermission`, `enforceCallingOrSelfPermission`, `getCallingPackage`/`getCallingActivity`
compared to a constant, or `PackageManager.checkSignatures`. Guards are **recorded** as evidence; the tier is
not changed automatically. The LLM may propose a downgrade citing a guard id, and the verifier checks it.

## 6. Tier assignment
```
if any path from a deep-link entry           -> T1
elif any path from a non-signature entry     -> T2 (barrier = weakest permission across those entries)
elif unresolved edges touch the sink's callers -> UNKNOWN
else                                         -> T3
```

## Spec test cases (`tests/test_reachability_spec.py`)
1. Activity, intent-filter, no exported attr, target 30 → exported.
2. Same, target 31 → exported=true, manifest_invalid=true.
3. Service, no filter, no attr → not exported.
4. Provider, no attr, target 16 → exported; target 17 → not exported.
5. Receiver exported, permission declared signature in same manifest → barrier signature (not an entry).
6. Activity with VIEW+BROWSABLE+https data → deep-link entry.
7. Activity exported with dangerous framework permission → barrier user_grant_required.
8. Application-level permission inherited when component has none.
