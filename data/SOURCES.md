# Dataset and standards sources

Raw data lives outside the repo at `D:\egavd-data\raw` (see `docs/DECISIONS.md`). Point scripts at it with
`EGAVD_RAW_DIR=D:\egavd-data\raw`. All repos are shallow clones (`--depth 1`). Nothing here is redistributed.

| Folder | Source | Commit / version | Retrieved | Notes |
|---|---|---|---|---|
| `ghera/` | https://bitbucket.org/secure-it-i/android-app-vulnerability-benchmarks.git | `ea1dbe234e4d3433161a3b85e96648913a36e83c` | 2026-11-21 | Source only. Build with Gradle in Docker (`scripts/build_ghera.sh`, M1) |
| `DroidBench/` | https://github.com/secure-software-engineering/DroidBench | `a57fa6f42f278591695672f1aa8b37c275139370` | 2026-11-21 | Includes prebuilt APKs |
| `ICC-Bench/` | https://github.com/fgwei/ICC-Bench | `738f1bb908ca8827f1c3ac739efec9c61c8a4d30` | 2026-11-21 | ICC flows (M4) |
| `diva-android/` | https://github.com/payatu/diva-android | `2bb63b531ba66c22563ac0911973389e2a0cb723` | 2026-11-21 | 13 challenges; label manually |
| `InsecureBankv2/` | https://github.com/dineshshetty/Android-InsecureBankv2 | `3c8cc3a3ce45ed56d0f58f236b541b41f992e51f` | 2026-11-21 | MIT; APK included |
| `VulsTotal/` | https://github.com/android-app-sast/VulsTotal | `de1f9cbefff251278dd11f748c2762cb3eb51ba5` | 2026-11-21 | Optional real-world CVE set |
| `standards/masvs/` | https://github.com/OWASP/masvs | `bbe226fd17e6dab51927f392936deef31c816423` | 2026-11-21 | RAG corpus (M5) |
| `standards/mastg/` | https://github.com/OWASP/mastg | `e8183038d7a88c1ac962732d6e3f6e7f40a0251c` | 2026-11-21 | RAG corpus + demos as extra labelled cases |
| `standards/cwec_v5.0.xml` | https://cwe.mitre.org/data/xml/cwec_latest.xml.zip | CWE v5.0 | 2026-11-21 | RAG corpus (M5) |

Not fetched yet
- **F-Droid** realism set: choose apps (with source) when M8 needs them.
- **AndroZoo**: needs an API key from the AndroZoo team; optional scale test only.
- **MobSF**: run by the user via Docker in M8 (baseline B1).
