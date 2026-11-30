import ast
import json
import sys

INTRO = """# EGAVD live demo (Google Colab)

Runs the full EGAVD pipeline on one Android APK, live: decompile (JADX, Apktool), taint analysis (FlowDroid),
code rules (Semgrep), reachability, evidence slicing, LLM judge (Qwen2.5-Coder-7B on the GPU), citation verifier
and report. Same tool versions (SHA-256 checked against `tools.lock`) and the same `configs/default.yaml` as the
evaluated system. The APK is only analysed, never installed or run.

**Before you start:** **Runtime -> Change runtime type -> T4 GPU -> Save.** Keep `egavd_demo_bundle.zip` on your
computer; cell 1 asks you to upload it.

**On demo day:** run cells 0-4 about 15 minutes before presenting (setup takes about 10 minutes). During the demo,
run cells 5-9. To scan another app, change `APK` in cell 5 (or set `OWN_APK = True` to upload one) and run cells
5-9 again."""

C0 = """# 0. Check the GPU and define helpers
import hashlib, html, json, os, pathlib, shutil, subprocess, sys, time, zipfile

def sh(cmd, log=None):
    # run a bash command; stop with the error text if it fails
    r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True)
    out = r.stdout + r.stderr
    if log:
        pathlib.Path(log).write_text(out)
    print(out[-2500:])
    if r.returncode != 0:
        raise RuntimeError(f'FAILED (exit {r.returncode}): {cmd[:300]}')
    return out

def stream(args, cwd=None, env=None, check=True):
    # run a command and print its output live (for the demo)
    p = subprocess.Popen(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in p.stdout:
        print(line, end='')
    if p.wait() != 0 and check:
        raise RuntimeError(f'FAILED (exit {p.returncode})')
    return p.returncode

gpu = subprocess.run(['bash', '-c', 'nvidia-smi --query-gpu=name,memory.total --format=csv'],
                     capture_output=True, text=True)
print(gpu.stdout if gpu.returncode == 0 else 'NO GPU: Runtime -> Change runtime type -> T4 GPU, then run again')
assert sys.version_info >= (3, 11), f'Python {sys.version} is too old: egavd needs 3.11+'"""

C1 = """# 1. Upload egavd_demo_bundle.zip (click "Choose files") and unpack it
W = pathlib.Path('/content')
BUNDLE = W / 'egavd_demo_bundle.zip'
if not BUNDLE.exists():
    from google.colab import files
    print('Choose egavd_demo_bundle.zip from your computer:')
    up = files.upload()
    got = W / next(iter(up))
    if got != BUNDLE:
        got.rename(BUNDLE)
B = W / 'bundle'
if not (B / 'egavd' / 'pyproject.toml').exists():
    zipfile.ZipFile(BUNDLE).extractall(B)
REPO, DEMO = B / 'egavd', B / 'demo_apks'
corpus = REPO / '.cache' / 'rag' / 'corpus.json'
if not corpus.is_file():  # restore from the visible copy if the hidden folder is missing
    corpus.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(B / 'rag_corpus.json', corpus)
print('repo:', REPO)
print('standards corpus:', corpus.stat().st_size // 1024, 'KB')
print('demo APKs:', sorted(p.name for p in DEMO.glob('*.apk')))"""

C2 = """# 2. Install the analysis tools (same pinned versions and SHA-256 hashes as the Docker image / tools.lock)
PINS = {
    'jadx': '545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974',
    'apktool.jar': 'dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423',
    'apktool': '493a9c98df968a25c373ca9df871ca77730c82954be4959b74e90adaf91a0e77',
    'flowdroid': '51dadead47a173c494c2fa4855b1e8bd3b54e702a2c4b5ed58e60153009ae218',
}
lock = (REPO / 'tools.lock').read_text()
assert all(h in lock for h in PINS.values()), 'pins differ from tools.lock: stop and report this'
PLAT_COMMIT = '1e98db1a199e8f7f85541af26bfc27019501b132'
assert PLAT_COMMIT in lock
script = f'''set -euo pipefail
apt-get -qq update > /dev/null
apt-get -qq install -y openjdk-17-jdk-headless unzip zstd pciutils > /dev/null
if [ ! -x /opt/jadx/bin/jadx ]; then
  curl -fsSL -o /tmp/jadx.zip https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip
  echo "{PINS["jadx"]}  /tmp/jadx.zip" | sha256sum -c -
  unzip -q -o /tmp/jadx.zip -d /opt/jadx && chmod +x /opt/jadx/bin/jadx && ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx
fi
if [ ! -f /usr/local/bin/apktool.jar ]; then
  curl -fsSL -o /usr/local/bin/apktool.jar https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar
  curl -fsSL -o /usr/local/bin/apktool https://raw.githubusercontent.com/iBotPeaches/Apktool/v3.0.3/scripts/linux/apktool
  echo "{PINS["apktool.jar"]}  /usr/local/bin/apktool.jar" | sha256sum -c -
  echo "{PINS["apktool"]}  /usr/local/bin/apktool" | sha256sum -c -
  chmod +x /usr/local/bin/apktool
fi
mkdir -p /opt/flowdroid
F=/opt/flowdroid/soot-infoflow-cmd-jar-with-dependencies.jar
if [ ! -f $F ]; then
  curl -fsSL -o $F https://repo1.maven.org/maven2/de/fraunhofer/sit/sse/flowdroid/soot-infoflow-cmd/2.15.1/soot-infoflow-cmd-2.15.1-jar-with-dependencies.jar
  echo "{PINS["flowdroid"]}  $F" | sha256sum -c -
fi
for l in 16 17 18 19 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36; do
  J=/opt/android-platforms/android-$l/android.jar
  if [ ! -f $J ]; then
    mkdir -p /opt/android-platforms/android-$l
    curl -fsSL -o $J https://raw.githubusercontent.com/Sable/android-platforms/{PLAT_COMMIT}/android-$l/android.jar
  fi
done
sha256sum -c --quiet {REPO}/docker/android-platforms.sha256
echo TOOLS_OK
'''
sh(script, log=str(W / 'install_tools.log'))
JAVA = '/usr/lib/jvm/java-17-openjdk-amd64/bin'
ENV = dict(os.environ,
           PATH=f'{JAVA}:{W}/venv/bin:/usr/local/bin:' + os.environ['PATH'],
           JAVA_HOME=JAVA.rsplit('/', 1)[0],
           FLOWDROID_JAR='/opt/flowdroid/soot-infoflow-cmd-jar-with-dependencies.jar',
           ANDROID_PLATFORMS='/opt/android-platforms',
           SEMGREP_SEND_METRICS='off')"""

C3 = """# 3. Install egavd and Semgrep 1.184.0 in their own virtual environment, then run the unit tests
PIP_ARGS = f'-q install -e "{REPO}[dev]" "semgrep==1.184.0"'
try:
    sh(f'{sys.executable} -m venv {W}/venv && {W}/venv/bin/pip -q install --upgrade pip '
       f'&& {W}/venv/bin/pip {PIP_ARGS}', log=str(W / 'install_egavd.log'))
    PY = f'{W}/venv/bin/python'
except RuntimeError:  # no venv module on this image: install into the notebook's own Python instead
    print('WARNING: venv unavailable; installing into the notebook Python')
    sh(f'{sys.executable} -m pip {PIP_ARGS}', log=str(W / 'install_egavd.log'))
    PY = sys.executable
    ENV['PATH'] = f'{pathlib.Path(sys.executable).parent}:' + ENV['PATH']
for cmd in ('java -version', 'jadx --version', 'apktool --version', 'semgrep --version'):
    r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, env=ENV)
    first = (r.stdout + r.stderr).strip().splitlines()
    print(f'{cmd:22s}', first[0] if first else f'exit {r.returncode}')
rc = stream([PY, '-m', 'pytest', '-q', '-m', 'not integration', '-p', 'no:cacheprovider'], cwd=REPO, env=ENV, check=False)
print('UNIT TESTS PASSED' if rc == 0 else 'WARNING: some unit tests failed (see above); the demo can still run')"""

C4 = """# 4. Start Ollama on the GPU and load the judge model (qwen2.5-coder:7b, num_ctx 6144, temperature 0)
try:
    sh('curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION=0.40.16 sh > /tmp/ollama_install.log 2>&1 '
       '|| (tail -c 2000 /tmp/ollama_install.log; exit 1)')
except RuntimeError:
    print('WARNING: Ollama 0.40.16 could not be installed; installing the current release instead')
    sh('curl -fsSL https://ollama.com/install.sh | sh > /tmp/ollama_install.log 2>&1')
oenv = dict(os.environ, OLLAMA_MODELS='/tmp/ollama-models')
srv = subprocess.Popen(['ollama', 'serve'], env=oenv, stdout=open('/tmp/ollama.log', 'w'), stderr=subprocess.STDOUT)
for _ in range(60):
    if subprocess.run(['ollama', 'list'], capture_output=True).returncode == 0:
        break
    time.sleep(2)
else:
    raise RuntimeError('Ollama did not start:\\n' + open('/tmp/ollama.log').read()[-2000:])
sh('ollama -v')
sh('ollama pull qwen2.5-coder:7b > /tmp/pull.log 2>&1 || (tail -c 2000 /tmp/pull.log; exit 1)')
sh(f'ollama create egavd-qwen7b-6k -f {REPO}/configs/ollama/egavd-qwen7b-6k.Modelfile 2>&1 | tail -n 1')
listing = subprocess.run(['ollama', 'list'], capture_output=True, text=True).stdout
print(listing)
assert 'dae161e27b0e' in listing, 'qwen2.5-coder:7b digest differs from the evaluated model: stop and report this'
sh('ollama run egavd-qwen7b-6k "Reply with OK." && ollama ps')  # warm-up; PROCESSOR should say GPU
print('READY FOR THE DEMO')"""

C5 = """# 5. Choose the APK to scan
apks = sorted(DEMO.glob('*.apk'))
print((DEMO / 'README.txt').read_text())
APK = apks[0]    # change the index (0-5) to scan another demo app
OWN_APK = False  # True: upload your own .apk instead (it goes to Google's servers: ask its owner first)
if OWN_APK:
    from google.colab import files
    up = files.upload()
    APK = W / next(iter(up))
SHA = hashlib.sha256(APK.read_bytes()).hexdigest()
print('Scanning:', APK.name, '| sha256', SHA[:16], '|', APK.stat().st_size // 1024, 'KB')"""

C6 = """# 6. LIVE: full pipeline on this APK (decompile, FlowDroid, Semgrep, reachability, slice, LLM judge, verify, report)
OUT = W / 'runs' / 'demo'
t0 = time.time()
stream([PY, '-m', 'egavd', 'run', str(APK), '--config', 'configs/default.yaml', '--out', str(OUT)], cwd=REPO, env=ENV)
A = OUT / SHA
print(f'\\nFinished in {time.time() - t0:.0f} s. Results in {A}')"""

C7 = """# 7. Results: what each stage produced, and the verified findings
def jl(p):
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.is_file() else []
st = json.loads((A / 'status.json').read_text())
for name, s in st['stages'].items():
    print(f'{name:13s}', {k: v for k, v in s.items() if k != 'post_error'}, '| ERROR' if s.get('post_error') else '')
cands, ver, rej = jl(A / 'candidates.jsonl'), jl(A / 'findings.verified.jsonl'), jl(A / 'findings.rejected.jsonl')
print(f'\\n{len(cands)} candidates from static analysis -> {len(ver)} verified findings, {len(rej)} rejected by the verifier\\n')
for r in ver:
    f = r['finding']
    print(f"{f['verdict']:>22}  {r['class_id']:<19} {f['cwe']:<8} tier {f['reachability']['tier']}  ({f['candidate_id']})")
    print('     ', (f.get('reasoning') or '')[:300])
for r in rej:
    print('REJECTED', r['finding']['candidate_id'], r['verification']['hard_failed'])"""

C8 = """# 8. The report (same report.html as on the laptop)
from IPython.display import HTML, display
page = (A / 'report.html').read_text(encoding='utf-8')
display(HTML(f'<iframe srcdoc="{html.escape(page)}" style="width:100%;height:720px;border:0"></iframe>'))
DOWNLOAD = False  # True: save report.html to your computer
if DOWNLOAD:
    from google.colab import files
    files.download(str(A / 'report.html'))"""

C9 = """# 9. Grounding: what the model saw, what it answered, and the verifier rejecting hallucinated versions
pick = next((r for r in ver if r['finding']['verdict'] == 'vulnerable'), ver[0] if ver else None)
if pick is None:
    print('No verified finding for this APK: pick another APK in cell 5')
else:
    cid = pick['finding']['candidate_id']
    sl = json.loads((A / 'slices' / f'{cid}.json').read_text())
    print(f'Evidence slice for {cid} ({sl["class_id"]}, deterministic tier {sl["deterministic_tier"]}):')
    for e in sl['evidence']:
        print(f"  {e['id']:4s} {e['type']:10s} {(e.get('method') or e.get('standard_ref') or e.get('xml_path') or '')[:90]}")
        print('       ', ' '.join(e.get('text', '').split())[:160])
    j = json.loads((A / 'judgements' / f'{cid}.json').read_text())
    print('\\nModel answer:', json.dumps({k: j['parsed'][k] for k in ('verdict', 'cwe', 'evidence_ids')}), '\\n')
    stream([PY, 'scripts/demo_verifier.py', '--run', str(OUT), '--apk', SHA, '--candidate', cid], cwd=REPO, env=ENV)"""

C10 = """# 10. Scan EVERY demo APK (about 1-2 min each; already-scanned ones are skipped)
OUT = W / 'runs' / 'demo'
for apk in sorted(DEMO.glob('*.apk')):
    sha = hashlib.sha256(apk.read_bytes()).hexdigest()
    if (OUT / sha / 'report.html').is_file():
        print('already scanned:', apk.name)
        continue
    print(f'\\n=== Scanning {apk.name} ===')
    t0 = time.time()
    rc = stream([PY, '-m', 'egavd', 'run', str(apk), '--config', 'configs/default.yaml', '--out', str(OUT)],
                cwd=REPO, env=ENV, check=False)
    print(f'--> {apk.name}: ' + ('done' if rc == 0 else f'FAILED (exit {rc})') + f' in {time.time() - t0:.0f} s')"""

MD_DEF = """## How to read the scorecards (cell 11)

| Column | Meaning |
|---|---|
| **predictions** | How many alarms the system raised for this app |
| **correct / wrong / missed** | Alarms that match a real vulnerability / alarms that don't / real vulnerabilities with no alarm |
| **P (precision)** | correct ÷ predictions: *when it raises an alarm, how often is it right?* |
| **R (recall)** | correct ÷ real vulnerabilities: *how many real bugs did it catch?* |
| **F1** | One score combining P and R (0 = worst, 1 = best) |
| **macro-F1** | F1 per vulnerability class, then averaged (every class counts equally) |
| **merged** columns | The same, with reports for the same app, class, method and component counted once (same rule for every system) |
| **FPR secure twins** | Share of *safe* (secure-twin) apps that still got an alarm: lower is better |

**Systems:** ALL = every candidate · B2 = FlowDroid + manifest rules · B3 = Semgrep only · **OURS** = EGAVD
(AI judge + verifier). Scores need an answer key: the six demo apps have labels in `data/labels.jsonl` (they are
validation apps, used during development); an app you upload yourself has none, so it gets counts only."""

C11 = """# 11. Scorecard for every scanned APK, then the total
import pandas as pd
from IPython.display import Markdown

names = {hashlib.sha256(p.read_bytes()).hexdigest(): p.name for p in [*DEMO.glob('*.apk'), *W.glob('*.apk')]}
shas = sorted(p.parent.name for p in OUT.glob('*/status.json'))
assert shas, 'nothing scanned yet: run cell 6 or cell 10 first'
SCORES = W / 'scores.json'
stream([PY, 'scripts/demo_scores.py', '--run', str(OUT), '--json', str(SCORES), *shas], cwd=REPO, env=ENV)
scores = json.loads(SCORES.read_text())

def table(card):
    rows = []
    for system, m in card['systems'].items():
        rows.append({'system': system, 'predictions': m['predictions'], 'correct': m['tp'], 'wrong': m['fp'],
                     'missed': m['fn'], 'P': m['P'], 'R': m['R'], 'F1': m['F1'], 'macro-F1': m['macro_F1'],
                     'FPR secure twins': m['FPR_secure_twins']})
        g = (card.get('merged') or {}).get(system)
        if g:
            rows[-1].update({'predictions merged': g['merged_predictions'], 'P merged': g['merged']['precision'],
                             'R merged': g['merged']['recall'], 'F1 merged': g['merged']['f1']})
    return pd.DataFrame(rows).set_index('system')

def matrices(card):
    o = card['merged']['OURS']
    out = ''
    for kind, what in (('raw', 'every report'), ('merged', 'duplicates merged')):
        c = o[kind]
        out += (f'**Confusion matrix, OURS, {what}**\\n\\n| | Reported | Not reported |\\n|---|---|---|\\n'
                f"| Labelled flaw | TP {c['tp']} | FN {c['fn']} |\\n| No label | FP {c['fp']} | TN {c['tn']} |\\n\\n")
    return out + 'TN = a candidate with no label that was not reported. FP may include real but unlabelled flaws.'

def show(title, card):
    lab = card['labels']
    display(Markdown(f"### {title}\\n{lab['vulnerable']} real vulnerabilities, {lab['secure_twin']} secure-twin labels"))
    df = table(card)
    if lab['vulnerable'] + lab['secure_twin'] == 0:
        display(df[[c for c in df if c.startswith('predictions')]])
        print('No answer key for this app: P, R and F1 cannot be computed. Treat OURS as verified findings to review.')
        return
    display(df.style.format(precision=2, na_rep='n/a').apply(
        lambda r: ['background-color:#dce6f8' if r.name == 'OURS' else '' for _ in r], axis=1))
    if card.get('merged'):
        display(Markdown(matrices(card)))
    o = card['systems'].get('OURS')
    if o and lab['vulnerable']:
        best = ', '.join(df.index[df['F1'] == df['F1'].max()])
        print(f"OURS raised {o['predictions']} alarm(s): {o['tp']} correct, {o['fp']} wrong, "
              f"missed {o['fn']} of {lab['vulnerable']} real vulnerabilities (F1 {o['F1']:.2f}; best F1 here: {best}).")
    elif o:
        print(f"This is a secure (fixed) app: the right answer is no alarm. OURS raised {o['predictions']}.")
    if o:
        if lab['secure_twin']:
            print(f"Secure-twin false-alarm rate: {o['FPR_secure_twins']:.2f} (0 means the safe app was left alone).")
    else:
        print('OURS: not every candidate was judged, so only the rule-based systems are shown.')

for sha in shas:
    card = scores['per_apk'][sha]
    title = names.get(sha, sha[:16])
    if 'error' in card:
        print(title, 'could not be scored:', card['error'])
    else:
        show(title, card)
if scores['overall'] and len(shas) > 1:
    n = scores['overall']['apks']['in_split']
    show(f'TOTAL over the {n} fully judged apps that have an answer key', scores['overall'])
    f = scores['overall'].get('faithfulness') or {}
    if f:
        print(f"Citations: validity {f.get('citation_validity')}, findings failing a check {f.get('hallucination_rate')} "
              '(mostly guaranteed by the output format; it does not check the explanation or the verdict)')"""

C12 = """# 12. PDF summary of every scanned app (run cell 11 first). Plain Python: no AI, no API key
PDF, NAMES = W / 'egavd_summary.pdf', W / 'names.json'
NAMES.write_text(json.dumps(names))
sh(f'{PY} -m pip -q install matplotlib==3.10.0')
stream([PY, 'scripts/demo_summary.py', '--run', str(OUT), '--scores', str(SCORES), '--names', str(NAMES),
        '--out', str(PDF)], cwd=REPO, env=ENV)
from google.colab import files
files.download(str(PDF))"""

C13 = """# 13. Evidence report of every scanned app (run cell 11 first): open it in a browser, Ctrl+P saves a PDF
# It quotes the apps' decompiled code, so do not publish it for an app that is not yours
EVID, NAMES = W / 'egavd_evidence_report.html', W / 'names.json'
NAMES.write_text(json.dumps(names))
stream([PY, 'scripts/demo_evidence.py', '--run', str(OUT), '--names', str(NAMES), '--out', str(EVID), *shas],
       cwd=REPO, env=ENV)
from google.colab import files
files.download(str(EVID))"""

cells = [("md", INTRO), ("code", C0), ("code", C1), ("code", C2), ("code", C3), ("code", C4),
         ("code", C5), ("code", C6), ("code", C7), ("code", C8), ("code", C9),
         ("code", C10), ("md", MD_DEF), ("code", C11), ("code", C12), ("code", C13)]
for kind, text in cells:
    if kind == "code":
        ast.parse(text)


def src(t):
    lines = t.split("\n")
    return [ln + "\n" for ln in lines[:-1]] + [lines[-1]]


nb = {
    "cells": [
        {"cell_type": "markdown", "metadata": {}, "source": src(t)} if k == "md" else
        {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [], "source": src(t)}
        for k, t in cells
    ],
    "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
                 "language_info": {"name": "python"},
                 "accelerator": "GPU", "colab": {"provenance": [], "gpuType": "T4"}},
    "nbformat": 4, "nbformat_minor": 0,
}
open(sys.argv[1], "w", encoding="utf-8").write(json.dumps(nb, indent=1) + "\n")
print("cells ok:", len(cells))
