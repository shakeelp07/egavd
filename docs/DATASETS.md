# Datasets (USER obtains; Claude Code ingests)

The development sandbox may not have network access to these sites. Download them yourself into `data/raw/`
and Claude Code scripts take it from there. Record the source URL, commit/version and date in
`data/raw/SOURCES.md`.

| Source | What it gives | Use |
|---|---|---|
| Ghera (Kansas State University benchmark repository) | Benign (vulnerable), Secure and Malicious apps per vulnerability, as source | Main labelled set; secure twins for FPR; malicious apps = T2 reachability ground truth |
| DroidBench | Small apps with known taint flows | Taint/candidate recall |
| ICC-Bench | ICC flows | Reachability / ICC edges |
| DIVA, InsecureBankv2 | Intentionally vulnerable apps | Extra labelled cases (label manually) |
| OWASP MASTG test apps | Apps tied to MASTG tests | Extra labelled cases |
| F-Droid (apps with source) | Real apps | Unlabelled realism set, manual review |
| AndroZoo (needs API key) | Large unlabelled corpus | Optional scale/runtime test only |
| OWASP MASVS, MASTG, MITRE CWE | Standards text | RAG corpus in `data/standards/` |

Notes
- Check each source's license before redistributing anything. Release labels and hashes, not third-party APKs.
- Ghera ships Android Studio projects; `scripts/build_ghera.sh` builds them in Docker with a pinned Gradle/AGP.
  Some projects may need small Gradle fixes; record them in `docs/DECISIONS.md`.
- Verify the exact repository locations when downloading (names above are descriptive, not guaranteed URLs).
