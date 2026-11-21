# Decisions log

| Date | Decision | Reason |
|---|---|---|
| 2026-11-21 | Ground truth is method-level; line numbers are secondary | JADX line numbers vary by version |
| 2026-11-21 | Reachability tier is computed deterministically; LLM may only propose a guard-backed downgrade | Reproducibility; keeps the AI from inventing reachability |
| 2026-11-21 | Splits are by app family | Avoid near-duplicate leakage between train and test |
