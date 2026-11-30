# Demo with pre-computed results

All examples come from the finished 7B run on the validation split (`D:\egavd-data\runs\m2`). The validation apps
were used while developing the rules and prompts; the frozen test split was scored once and is reported in the
README. No Docker, LLM or network is needed for this demo.

Each APK folder is `D:\egavd-data\runs\m2\<sha256>\`. Open `report.html` in a browser for the verified findings,
`slices\<candidate>.json` for what the model was allowed to see, and `judgements\<candidate>.json` for its raw
answer.

## Showcase: real vulnerabilities, found and verified (label agrees)

| # | Vulnerability | App (package) | APK folder (sha256) | Candidate | What the model said |
|---|---|---|---|---|---|
| 1 | Insecure TLS, CWE-295 | Ghera `edu.ksu.cs.benign` | `b25f3fa0a270bd87bbbae492e04efa4c365a4db0f065ad792dc7c6f4f614af6c` | C-b25f3fa0-1 | `onReceivedSslError` calls `handler.proceed()`, so any certificate is accepted |
| 2 | Log leak, CWE-532 | ICC-Bench `org.arguslab.icc_explicit1` | `0454b17c97f35f3062336aa5656e5d56018bcab19ae6d6ab2452422f94d235fe` | C-0454b17c-1 | The device IMEI is written to the system log |
| 3 | SQL injection, CWE-89 | Ghera `edu.ksu.cs.benign` | `54d0f97148166b1979b8d5be8c0cb674fe2a79828cac58326a00eae45c048038` | C-54d0f971-5 | User input is concatenated into an SQL query |
| 4 | WebView loads untrusted URL, CWE-79 | Ghera `edu.ksu.cs.benign` | `d2846c6dc04157de425db812f90f086706f9e734d9faeb2c41f4da0bd4fd7bb2` | C-d2846c6d-1 | `loadUrl` gets a URL from an untrusted intent extra |
| 5 | Exported content provider, CWE-926 | Ghera `edu.ksu.cs.benign` | `018349e8217f0e1d7dba55e5769c3340922780da0df827c967063c5173b6aec8` | C-018349e8-1 | The provider is exported with no permission, so any app can use it |

## The judge removing a false alarm (secure twin, correctly rejected)

| Vulnerability flagged by the rules | APK folder (sha256) | Candidate | What the model said |
|---|---|---|---|
| Exported component | `ff48029e6682cc185c643ee0823a6a54ac67202f2499c9c57e0d0da6509cf6ee` | C-ff48029e-1 | Exported, but protected by a permission (cites E3): not vulnerable. The rules flagged `MainActivity`; the twin label is for `MyService`, so this is not the labelled fix |
| WebView | `ec96a9f03a458a88025d819841cb5342ce14b41d48e9f38260d5caa28815717a` | C-ec96a9f0-1 | The URL is built from fixed strings, no user input: not vulnerable |

## An honest failure (show if asked about limitations)

| What happened | APK folder (sha256) | Candidate |
|---|---|---|
| Secure twin, but the model still called a log statement vulnerable (false positive) | `0847cae43091acb5dd69ea08cdec18c51b330c2a7ccec698e469e128e7f08a30` | C-0847cae4-2 |

This is the main weakness the evaluation measures: the small model accepts most candidates (97 of 118 calls).

## Hallucination check (live, takes seconds)

```powershell
.\.venv\Scripts\python.exe scripts\demo_verifier.py --run D:\egavd-data\runs\m2 --apk b25f3fa0a270bd87bbbae492e04efa4c365a4db0f065ad792dc7c6f4f614af6c --candidate C-b25f3fa0-1
```

The real finding is accepted; five hallucinated variants of it are rejected with `E_ID_UNKNOWN`,
`E_QUOTE_MISMATCH`, `E_METHOD_MISSING`, `E_CWE_INVALID` and `E_TIER_INCONSISTENT`. Any candidate id from the
tables above works the same way.
