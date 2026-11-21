# Starting the project in Claude Code

1. Unzip this folder, `cd` into it, run `git init && git add -A && git commit -m "M0: starter"`.
2. Start Claude Code in the folder (`claude`). It reads `CLAUDE.md` automatically.
3. Paste this first prompt:

```
Read CLAUDE.md, docs/PLAN.md, docs/ARCHITECTURE.md and the schemas. Then do milestone M0 end to end:
package skeleton with pydantic models matching schemas/, config loader, store helpers with schema
validation, the Dockerfile with pinned tool versions filled into tools.lock, and Makefile targets.
Keep `make lint test` green, tick the M0 boxes, and commit. Before writing code, list anything in the
docs you find ambiguous or wrong, and record your decisions in docs/DECISIONS.md.
```

4. After M0, use `/next-task` for each step and `/check-milestone M<n>` before moving on.
5. Things only you can do (marked **(USER)** in the plan): download datasets and standards text, confirm
   labels, provide a GPU endpoint or API key (put it in `.env`, never commit it), run MobSF, and do the
   manual reviews.

Tips
- Start M4's resolver early if you like: `tests/test_reachability_spec.py` already defines it.
- Keep each Claude Code session to one milestone; start a fresh session for the next one.
- Before week 18, check the gate in M7. If the pipeline doesn't beat FlowDroid on val, cut optional work.
