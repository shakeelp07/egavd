# Evaluation protocol

## Vulnerability classes (initial)
| Class id | Name | CWE | MASVS |
|---|---|---|---|
| `exported_component` | Exported component without permission | CWE-926, CWE-925 | MASVS-PLATFORM |
| `log_leak` | Sensitive data to logs | CWE-532 | MASVS-STORAGE |
| `insecure_storage` | World-readable / plaintext storage | CWE-922, CWE-312 | MASVS-STORAGE |
| `sqli` | SQL injection (rawQuery/execSQL, provider) | CWE-89 | MASVS-CODE |
| `weak_crypto` | ECB, static key/IV/salt, weak algorithm | CWE-327, CWE-321, CWE-329, CWE-760 | MASVS-CRYPTO |
| `insecure_tls` | Trust-all TrustManager, hostname verifier off | CWE-295 | MASVS-NETWORK |
| `webview` | JS interface, file access, loadUrl from intent | CWE-749, CWE-79 | MASVS-PLATFORM |
| `hardcoded_secret` | Hardcoded keys/tokens | CWE-798 | MASVS-STORAGE |
| `intent_redirection` | Untrusted Intent forwarded, implicit/empty PendingIntent | CWE-926, CWE-940, CWE-927 | MASVS-PLATFORM |
| `data_leak` | Sensitive data (device ids, location, contacts...) sent off the device via SMS, network or files | CWE-359, CWE-200 | MASVS-PRIVACY |
| `cleartext_traffic` | Unencrypted HTTP/socket traffic, `usesCleartextTraffic`, permissive network security config | CWE-319 | MASVS-NETWORK |

## Matching rule
A predicted finding is a **true positive** if it matches an unmatched label on the same APK with:
same `class_id` AND (same sink method signature OR same `method_signature` of the label) AND, for manifest-only
classes, same component name. One label matches at most one prediction (greedy by confidence).
Everything else is a false positive; unmatched labels are false negatives. Predictions on secure-twin APKs are
always false positives.

## Systems
B1 MobSF · B2 FlowDroid + manifest rules · B3 Semgrep only · B4 ungrounded LLM · B5 learned scorer (optional)
· OURS full · naive tier baseline ("exported ⇒ reachable").

## Metrics
- Detection: precision, recall, F1 per class and macro; FPR on secure twins.
- Faithfulness: citation validity = verified citations / all citations (before the verifier); root-cause accuracy =
  verified findings whose cited code method equals the label method / verified TPs; hallucination rate = findings
  with ≥1 hard-check failure / all findings (report for B4 and OURS-without-verifier).
- Reachability: tier confusion matrix, accuracy, macro-F1 over T1/T2/T3; share of true positives demoted to T3;
  precision@k with findings ranked by (tier, confidence).
- Cost: seconds per APK by stage, tokens per APK, FlowDroid timeout rate.

## Ablations (`configs/ablations.yaml`)
no_taint · no_slice (whole class) · no_rag · no_verifier · no_sanitisation_prompt · no_reachability ·
open model vs API model.

## Statistics
LLM settings run 3 times (temperature 0, seed where supported); report mean ± std. Paired comparisons on the
same label set use McNemar's test (TP/FN per label). Inter-rater agreement for manual review: Cohen's kappa.
