"""Regenerate rules/flowdroid/sources_sinks.txt from rules/flowdroid/categories.yaml."""

from __future__ import annotations

from egavd.analysis.flowdroid import CATEGORIES, load_categories, render_sources_sinks

if __name__ == "__main__":
    out = CATEGORIES.parent / "sources_sinks.txt"
    out.write_text(render_sources_sinks(load_categories()), encoding="utf-8", newline="\n")
    print(f"wrote {out}")
