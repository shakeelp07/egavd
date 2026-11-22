"""Render a self-contained HTML page that shows reviewers the evidence behind each draft label.

For every label: the benchmark's own description, the full Java file (or the method with context) with the
chosen line highlighted, the manifest entry for component labels, and, for secure twins, a diff against
the vulnerable app. Decisions are still recorded in the review CSV.
"""

from __future__ import annotations

import difflib
import html
import re
from pathlib import Path
from typing import Any

from egavd.dataset.prefill import ApkView, Draft, PrefillResult

WHOLE_FILE_MAX_LINES = 220
CONTEXT_LINES = 20

_CSS = """
:root{--bg:#fbfbfa;--fg:#1d1d1b;--muted:#6b6b66;--card:#fff;--line:#e4e2dc;--hl:#fff3b0;--span:#f3f1ea;
--add:#e3f6e5;--del:#fde6e4;--accent:#2f5d8a;--vuln:#a2361f;--sec:#2d6a3e}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#171716;--fg:#e8e6e1;--muted:#9a978f;
--card:#202020;--line:#34332f;--hl:#5a4b10;--span:#262624;--add:#1d3b23;--del:#45201c;--accent:#8db4dc;
--vuln:#e48a74;--sec:#86c595}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;padding:24px 16px}
main{max-width:1100px;margin:0 auto}h1{font-size:1.5rem}h2{margin-top:2.5rem;font-size:1.15rem;
border-bottom:1px solid var(--line);padding-bottom:4px}
.box{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px;margin:12px 0}
.meta{color:var(--muted);font-size:.9rem}.tag{display:inline-block;padding:1px 8px;border-radius:10px;
font-size:.8rem;font-weight:600;margin-right:6px;border:1px solid currentColor}.vuln{color:var(--vuln)}
.sec{color:var(--sec)}code,pre{font:12.5px/1.45 ui-monospace,Consolas,monospace}
pre{overflow-x:auto;margin:6px 0;background:var(--bg);border:1px solid var(--line);border-radius:6px;
padding:6px 0}
pre span{display:block;padding:0 10px;white-space:pre}.ln{color:var(--muted);user-select:none}
.in{background:var(--span)}.hit{background:var(--hl)}.add{background:var(--add)}.del{background:var(--del)}
details summary{cursor:pointer;color:var(--accent)}a{color:var(--accent)}
.bar{position:sticky;top:0;z-index:5;background:var(--card);border:1px solid var(--line);border-radius:8px;
padding:10px 14px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:12px 0}
button{font:inherit;padding:5px 12px;border-radius:6px;border:1px solid var(--line);background:var(--bg);
color:var(--fg);cursor:pointer}button.primary{background:var(--accent);color:var(--card);border-color:var(--accent)}
.decide{margin-top:10px;padding-top:10px;border-top:1px dashed var(--line);display:flex;flex-wrap:wrap;
gap:12px;align-items:center}.decide label{cursor:pointer}.decide textarea{flex:1 1 320px;min-height:2.2em;
font:inherit;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:6px;
padding:4px 8px}
.box.done{border-left:4px solid var(--sec)}.ai{font-style:italic}
"""

_JS = r"""
const KEY = '__STORE_KEY__';
let state = {};
try { state = JSON.parse(localStorage.getItem(KEY) || '{}'); } catch (e) { state = {}; }
const save = () => { try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) {} };
const boxes = [...document.querySelectorAll('[data-label]')];
function refresh() {
  let n = 0;
  for (const b of boxes) {
    const s = state[b.dataset.label];
    const done = !!(s && s.decision);
    b.classList.toggle('done', done);
    if (done) n++;
  }
  document.getElementById('progress').textContent = n + ' / ' + boxes.length + ' decided';
}
for (const b of boxes) {
  const id = b.dataset.label, s = state[id] || {};
  for (const r of b.querySelectorAll('input[type=radio]')) {
    r.checked = r.value === s.decision;
    r.addEventListener('change', () => {
      state[id] = {...(state[id] || {}), decision: r.value}; save(); refresh();
    });
  }
  const t = b.querySelector('textarea');
  t.value = s.comment || '';
  t.addEventListener('input', () => { state[id] = {...(state[id] || {}), comment: t.value}; save(); });
}
const q = v => '"' + String(v || '').replace(/"/g, '""') + '"';
document.getElementById('export').addEventListener('click', () => {
  const rows = ['label_id,decision,comment'];
  for (const b of boxes) {
    const s = state[b.dataset.label] || {};
    rows.push([b.dataset.label, s.decision, s.comment].map(q).join(','));
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob(['\ufeff' + rows.join('\n') + '\n'], {type: 'text/csv'}));
  a.download = '__DOWNLOAD__';
  a.click();
});
document.getElementById('next').addEventListener('click', () => {
  const b = boxes.find(x => !(state[x.dataset.label] || {}).decision);
  if (b) b.scrollIntoView({behavior: 'smooth', block: 'start'});
});
refresh();
"""

INTRO = """<div class="box"><b>What to decide for each label</b> (click y / n / fix under each label; your
answers are kept in this browser as you go; when finished, press <b>Download decisions</b>):
<ul>
<li>The benchmark itself already documents that the app is vulnerable; you are <i>not</i> asked to prove
exploitability. The question is: <b>is the highlighted method (or component) the root cause that a detector
should report for this benchmark, with the right class and CWE?</b></li>
<li><b>Vulnerable</b> rows: <code>y</code> if this is where the vulnerability lives; <code>n</code> if it is
a side location a detector should not be required to find; <code>fix</code> + comment if the location,
class or CWE is wrong.</li>
<li><b>Secure (fixed)</b> rows: <code>y</code> if the diff shows this is where the fix was made (or the same
place, now safe); <code>n</code> otherwise.</li>
<li>Yellow = the anchored line; grey band = the method (or class) the label points to.</li>
<li><i>Earlier AI review</i> = verdict from an automated (GPT) pass, shown for reference only; your own
click is what counts.</li>
</ul></div>"""


def readme_description(bench_dir: Path) -> str:
    try:
        text = (bench_dir / "README.md").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = re.search(r"^# Description[^\n]*\n(.*?)(?:\n# |\Z)", text, re.S | re.M)
    return m.group(1).strip() if m else ""


def _code_block(lines: list[str], hit: int, span: tuple[int, int]) -> str:
    if len(lines) <= WHOLE_FILE_MAX_LINES:
        lo, hi = 1, len(lines)
    else:
        lo = max(1, min(hit or span[0], span[0] or hit) - CONTEXT_LINES)
        hi = min(len(lines), max(span[1], hit) + CONTEXT_LINES)
    out = []
    for n in range(lo, hi + 1):
        cls = "hit" if n == hit else ("in" if span[0] <= n <= span[1] else "")
        out.append(f'<span class="{cls}"><span class="ln">{n:4d}  </span>{html.escape(lines[n - 1])}</span>')
    return "<pre>" + "".join(out) + "</pre>"


def _diff_block(a: list[str], b: list[str], a_name: str, b_name: str) -> str:
    diff = list(difflib.unified_diff(a, b, a_name, b_name, n=3, lineterm=""))
    if not diff:
        return "<p class='meta'>No differences in this file.</p>"
    out = []
    for d in diff:
        cls = "add" if d.startswith("+") and not d.startswith("+++") else (
            "del" if d.startswith("-") and not d.startswith("---") else "")
        out.append(f'<span class="{cls}">{html.escape(d)}</span>')
    return "<pre>" + "".join(out) + "</pre>"


def _read_lines(raw_dir: Path, rel: str | None) -> list[str]:
    if not rel:
        return []
    try:
        return (raw_dir / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _counterpart(raw_dir: Path, vuln: Draft, secure: Draft) -> tuple[str | None, str | None]:
    """(vulnerable file, secure file) to diff for a secure-twin label."""
    vfile = vuln.file
    sfile = secure.file
    if vfile and not sfile:
        parts = Path(secure.apk.raw_path).parts[:4]
        root = raw_dir.joinpath(*parts)
        name = Path(vfile).name
        matches = sorted(p for p in root.rglob(name) if "main" in p.parts)
        if matches:
            sfile = matches[0].relative_to(raw_dir).as_posix()
    return vfile, sfile


def _manifest_block(draft: Draft, view: ApkView | None, raw_dir: Path) -> str:
    if draft.component is None or view is None:
        return ""
    sdk = f"targetSdkVersion {view.target_sdk}" if view.target_sdk else "targetSdkVersion unknown"
    xml = view.manifest.get(draft.component)
    if xml:
        return (f"<p class='meta'>Manifest entry for <code>{html.escape(draft.component)}</code> "
                f"({sdk}):</p><pre>" + "".join(f"<span>{html.escape(x)}</span>" for x in xml.splitlines())
                + "</pre>")
    # not in the manifest: show runtime registration sites from the source
    parts = Path(draft.apk.raw_path).parts[:4]
    sites = []
    for f in sorted(raw_dir.joinpath(*parts).rglob("*.java")):
        for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if "registerReceiver(" in line:
                sites.append(f"{f.relative_to(raw_dir).as_posix()}:{n}: {line.strip()}")
    body = "".join(f"<span>{html.escape(s)}</span>" for s in sites) or "<span>(none found)</span>"
    return (f"<p class='meta'><code>{html.escape(draft.component)}</code> is not declared in the manifest "
            f"({sdk}); runtime registrations in the source:</p><pre>{body}</pre>")


def render_review_html(raw_dir: Path, res: PrefillResult, title: str = "Ghera label review",
                       only: set[str] | None = None, download: str = "ghera_decisions.csv") -> str:
    """Review page for all drafts, or only the label IDs in ``only`` (e.g. a spot-check sample)."""
    if only is not None:
        res = PrefillResult(labels=res.labels, review=[r for r in res.review if r["label_id"] in only],
                            drafts=res.drafts, views=res.views, misses=res.misses)
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
           f"content='width=device-width,initial-scale=1'><title>{html.escape(title)}</title>"
           f"<style>{_CSS}</style></head><body><main><h1>{html.escape(title)}</h1>{INTRO}"
           "<div class='bar'><b id='progress'></b><button id='next'>Next undecided</button>"
           "<button id='export' class='primary'>Download decisions</button>"
           f"<span class='meta'>saves {html.escape(download)} to your Downloads folder</span></div>"]
    by_bench: dict[str, list[str]] = {}
    for row in res.review:
        by_bench.setdefault(row["benchmark"], []).append(row["label_id"])
    out.append("<div class='box'><b>Benchmarks</b>: " + " · ".join(
        f"<a href='#{html.escape(b)}'>{html.escape(b.split('/')[-1])}</a>" for b in by_bench) + "</div>")
    for bench, ids in by_bench.items():
        bdir = raw_dir / "ghera" / bench
        rows = {r["label_id"]: r for r in res.review}
        out.append(f"<h2 id='{html.escape(bench)}'>{html.escape(bench)}</h2>")
        out.append(f"<p>{html.escape(rows[ids[0]]['readme_summary'])}</p>")
        desc = readme_description(bdir)
        if desc:
            out.append(f"<details><summary>Benchmark description (README)</summary><div class='box'>"
                       f"{html.escape(desc).replace(chr(10), '<br>')}</div></details>")
        vulns = [res.drafts[i][1] for i in ids if res.drafts[i][1].apk.variant == "benign"]
        for lid in ids:
            _, d = res.drafts[lid]
            row = rows[lid]
            secure = d.apk.variant == "secure"
            tag = ("<span class='tag sec'>secure (fixed)</span>" if secure
                   else "<span class='tag vuln'>vulnerable</span>")
            app = html.escape(d.apk.app_name)
            out.append(f"<div class='box' data-label='{lid}'><div>{tag}<b>{lid}</b> <span class='meta'>{app}"
                       f" · {d.class_id} · {' '.join(d.cwe)}</span></div>"
                       f"<div><code>{html.escape(d.location)}</code></div>"
                       f"<div class='meta'>{html.escape(row['source_ref'])}</div>")
            out.append(_manifest_block(d, res.views.get(d.apk.sha256), raw_dir))
            lines = _read_lines(raw_dir, d.file)
            if lines:
                out.append(_code_block(lines, d.line, d.span))
            if secure:
                twin = next((v for v in vulns if v.location == d.location), None)
                if twin is not None:
                    vfile, sfile = _counterpart(raw_dir, twin, d)
                    a, b = _read_lines(raw_dir, vfile), _read_lines(raw_dir, sfile)
                    if a and b:
                        out.append("<details open><summary>What the secure version changed in this file"
                                   "</summary>"
                                   + _diff_block(a, b, f"vulnerable/{Path(vfile or '').name}",
                                                 f"secure/{Path(sfile or '').name}") + "</details>")
                        if not lines:
                            out.append("<details><summary>Secure file</summary>"
                                       + _code_block(b, 0, (0, 0)) + "</details>")
            if row.get("round1_comment") or row.get("round1_decision"):
                dec = html.escape(row.get("round1_decision") or "-")
                out.append(f"<p class='meta ai'>Earlier AI review (not a human decision): <b>{dec}</b> - "
                           f"{html.escape(row.get('round1_comment') or '')}</p>")
            radios = "".join(f"<label><input type='radio' name='d-{lid}' value='{v}'> {v}</label>"
                             for v in ("y", "n", "fix"))
            out.append(f"<div class='decide'><b>Your decision:</b>{radios}"
                       f"<textarea placeholder='comment (needed for fix / n)'></textarea></div>")
            out.append("</div>")
    js = _JS.replace("__STORE_KEY__", "egavd-review-" + re.sub(r"\W", "-", download)).replace(
        "__DOWNLOAD__", download)
    out.append(f"</main><script>{js}</script></body></html>")
    return "\n".join(out)


SPOT_INTRO = """<div class="box"><b>Spot-check of AI-reviewed labels.</b> For each label below, an AI already
decided it is correct; you check whether you agree. Click one answer under each label; answers are kept in
this browser as you go. When finished, press <b>Download decisions</b>.
<ul>
<li><b>Vulnerable</b> labels: <code>y</code> if the highlighted line/method (or manifest component) is where
the benchmark's vulnerability lives and the class/CWE fit; <code>n</code> if it is not a real root cause;
<code>fix</code> + comment if the place is right but the class, CWE or method is wrong.</li>
<li><b>Secure (fixed)</b> labels: <code>y</code> if this is the place the fix was made and it is now
safe.</li>
<li>Yellow = the line the label points to. The note under each label is the AI's reason.</li>
</ul></div>"""

_SRC_REF = re.compile(r": (?P<path>[^\s:|]+\.(?:java|kt)):(?P<line>\d+):")


def source_ref(notes: str) -> tuple[str, int] | None:
    """(path relative to the raw-data dir, line) quoted in a prefilled label's notes."""
    m = _SRC_REF.search(notes or "")
    return (m.group("path"), int(m.group("line"))) if m else None


def render_spotcheck_html(labels: list[dict[str, Any]], raw_dir: Path, ids: set[str],
                          title: str = "Label spot-check", download: str = "spotcheck_decisions.csv") -> str:
    """Spot-check page for the sampled label ids: label facts, the AI's note, and the quoted source line."""
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
           f"content='width=device-width,initial-scale=1'><title>{html.escape(title)}</title>"
           f"<style>{_CSS}</style></head><body><main><h1>{html.escape(title)}</h1>{SPOT_INTRO}"
           "<div class='bar'><b id='progress'></b><button id='next'>Next undecided</button>"
           "<button id='export' class='primary'>Download decisions</button>"
           f"<span class='meta'>saves {html.escape(download)} to your Downloads folder</span></div>"]
    for lab in sorted((x for x in labels if x["label_id"] in ids), key=lambda x: x["label_id"]):
        lid = lab["label_id"]
        tag = ("<span class='tag vuln'>vulnerable</span>" if lab["is_vulnerable"]
               else "<span class='tag sec'>secure (fixed)</span>")
        where = lab.get("method_signature") or lab.get("component") or "-"
        out.append(f"<div class='box' data-label='{lid}'><div>{tag}<b>{lid}</b> <span class='meta'>"
                   f"{html.escape(lab['source'])} · {html.escape(lab.get('family') or '')} · "
                   f"{html.escape(lab['class_id'])} · "
                   f"{html.escape(' '.join(lab.get('cwe') or []))}</span></div>"
                   f"<div><code>{html.escape(where)}</code></div>")
        ref = source_ref(lab.get("notes", ""))
        lines = _read_lines(raw_dir, ref[0]) if ref else []
        if ref and lines:
            hit = ref[1]
            out.append(f"<p class='meta'>{html.escape(ref[0])}</p>" + _code_block(lines, hit, (hit, hit)))
        out.append(f"<p class='meta ai'>{html.escape(lab.get('notes', ''))}</p>")
        radios = "".join(f"<label><input type='radio' name='d-{lid}' value='{v}'> {v}</label>"
                         for v in ("y", "n", "fix"))
        out.append(f"<div class='decide'><b>Do you agree?</b>{radios}"
                   f"<textarea placeholder='comment (needed for fix / n)'></textarea></div></div>")
    js = _JS.replace("__STORE_KEY__", "egavd-review-" + re.sub(r"\W", "-", download)).replace(
        "__DOWNLOAD__", download)
    out.append(f"</main><script>{js}</script></body></html>")
    return "\n".join(out)


TIER_INTRO = """<div class="box"><b>Pick the reachability tier for each vulnerable label</b>
(docs/REACHABILITY.md):
<ul><li><b>T1</b> a web page / link can trigger it (BROWSABLE deep link on the path) ·
<b>T2</b> another installed app can trigger it via an exported entry point (the launcher activity counts) ·
<b>T3</b> no exported entry reaches it, or every entry needs a signature permission ·
<b>UNKNOWN</b> evidence incomplete (reflection, unresolved intent).</li>
<li>The suggestion only uses the label's own component in the manifest and benchmark evidence; it never
follows call paths. For <code>UNKNOWN</code> suggestions you decide whether an exported component (including
the launcher) reaches the method.</li></ul></div>"""


def render_tier_html(rows: list[dict[str, str]], title: str = "Reachability tier review",
                     download: str = "tier_decisions.csv") -> str:
    """Tier review page: one box per vulnerable label with the suggestion, its basis and manifest evidence."""
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
           f"content='width=device-width,initial-scale=1'><title>{html.escape(title)}</title>"
           f"<style>{_CSS}</style></head><body><main><h1>{html.escape(title)}</h1>{TIER_INTRO}"
           "<div class='bar'><b id='progress'></b><button id='next'>Next undecided</button>"
           "<button id='export' class='primary'>Download decisions</button>"
           f"<span class='meta'>saves {html.escape(download)} to your Downloads folder</span></div>"]
    for r in rows:
        lid = r["label_id"]
        src = html.escape(r["source"])
        out.append(f"<div class='box' data-label='{lid}'><div><b>{lid}</b> <span class='meta'>{src}"
                   f" · {html.escape(r['benchmark'])} · {html.escape(r['class_id'])}</span></div>"
                   f"<div><code>{html.escape(r['location'])}</code></div>"
                   f"<p>Suggested: <b>{html.escape(r['suggested_tier'])}</b> - {html.escape(r['basis'])}</p>")
        if r.get("manifest"):
            out.append("<details><summary>Manifest entry</summary><pre>" + "".join(
                f"<span>{html.escape(x)}</span>" for x in r["manifest"].splitlines()) + "</pre></details>")
        if r.get("notes"):
            out.append(f"<p class='meta'>{html.escape(r['notes'])}</p>")
        radios = "".join(f"<label><input type='radio' name='d-{lid}' value='{v}'> {v}</label>"
                         for v in ("T1", "T2", "T3", "UNKNOWN"))
        out.append(f"<div class='decide'><b>Tier:</b>{radios}<textarea placeholder='comment (why, if you "
                   f"change the suggestion)'></textarea></div></div>")
    js = _JS.replace("__STORE_KEY__", "egavd-review-" + re.sub(r"\W", "-", download)).replace(
        "__DOWNLOAD__", download)
    out.append(f"</main><script>{js}</script></body></html>")
    return "\n".join(out)
