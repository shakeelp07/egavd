Pick up the next piece of work in this repo.

1. Read `docs/PLAN.md` and find the first milestone with unticked tasks.
2. Skip tasks marked **(USER)**. If the next real task is blocked on one, tell me exactly what I need to
   provide (files, paths, keys) and stop.
3. For the chosen task: read the docs and schemas it depends on, then write tests and code together.
4. Run `make lint test` (and the relevant integration test inside Docker if the task touches external tools).
5. Tick the task in `docs/PLAN.md`, add any open decision to `docs/DECISIONS.md`, and commit as
   `M<n>: <what>`.
6. Report in 3–5 lines: what changed, test status, what's next.

$ARGUMENTS
