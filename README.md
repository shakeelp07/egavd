# EGAVD

Evidence-grounded AI-based detection of Android application vulnerabilities using static analysis.

Static analysis finds candidates → manifest/ICC reasoning assigns a reachability tier → an LLM judges each
candidate from numbered evidence only → a verifier rejects any claim not backed by the decompiled APK.

- Start here: `KICKOFF.md`
- Plan and status: `docs/PLAN.md`
- Contracts: `docs/ARCHITECTURE.md`, `schemas/`
- Reachability rules: `docs/REACHABILITY.md`
- Evaluation: `docs/EVALUATION.md`

Static analysis only. APKs are never installed or executed.
