from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

import pytest
from lxml import etree

from egavd.dataset import ingest as ing

NS = "http://schemas.android.com/apk/res/android"


def _apk(raw: Path, rel: str, content: str | None = None) -> Path:
    """A fake APK: a zip without a manifest, unique content per path unless given."""
    p = raw / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(p, "w") as zf:
        zi = zipfile.ZipInfo("classes.txt", date_time=(2020, 1, 1, 0, 0, 0))
        zf.writestr(zi, content if content is not None else rel)
    return p


def _src(raw: Path, rel: str) -> None:
    (raw / rel).mkdir(parents=True, exist_ok=True)


@pytest.fixture
def raw(tmp_path: Path) -> Path:
    r = tmp_path / "raw"
    b = "ghera/ICC/Sticky-DataInjection-Lean"
    for v in ("Benign", "Secure", "Malicious"):
        _apk(r, f"{b}/{v}/x-{v.lower()}.apk")
        _src(r, f"{b}/{v}/app/src")
    _apk(r, "ghera/Crypto/ECB-Lean/Benign-V2/e-v2.apk")
    _apk(r, "ghera/ICC/Unprot-Fat/Mms.apk")
    _apk(r, "ghera/Crypto/Key-Lean/Malicious/app/app-debug.apk")
    _apk(r, "DroidBench/apk/Aliasing/Merge1.apk")
    _apk(r, "DroidBench/apk/Aliasing/Merge2.apk")
    _src(r, "DroidBench/projects/Aliasing/Merge1")
    _apk(r, "DroidBench/apk/InterAppCommunication/Device Id leakage/DeviceId_Service1.apk")
    _apk(r, "ICC-Bench/apks/IccHandling/icc_explicit1.apk")
    _src(r, "ICC-Bench/icc_explicit1")
    _apk(r, "InsecureBankv2/InsecureBankv2.apk")
    _apk(r, "InsecureBankv2/InsecureBankv2/app/app-debug.apk", content="same")
    _apk(r, "InsecureBankv2/InsecureBankv2/app/debug/app-debug.apk", content="same")
    _src(r, "InsecureBankv2/InsecureBankv2/app/src")
    _apk(r, "InsecureBankv2/wip-attackercode/ExploitAES/exploitAes.apk")
    _apk(r, "VulsTotal/MSTG&PIVAA benchmark/MSTG-Android-Java.apk")
    _apk(r, "VulsTotal/MSTG&PIVAA benchmark/pivaa.apk")
    _apk(r, "standards/some/thing.apk")
    return r


def _by_path(res: ing.IngestResult) -> dict[str, ing.ApkRecord]:
    return {r.raw_path: r for r in res.records}


def test_classification(raw: Path, tmp_path: Path) -> None:
    res = ing.ingest(raw, tmp_path / "apks", copy=False)
    by = _by_path(res)
    g = "ghera/ICC/Sticky-DataInjection-Lean"
    assert {by[f"{g}/{v}/x-{v.lower()}.apk"].variant for v in ("Benign", "Secure", "Malicious")} == {
        "benign", "secure", "malicious"}
    assert {by[f"{g}/{v}/x-{v.lower()}.apk"].family for v in ("Benign", "Secure", "Malicious")} == {g}
    assert all(by[f"{g}/{v}/x-{v.lower()}.apk"].has_source for v in ("Benign", "Secure", "Malicious"))
    assert by["ghera/Crypto/ECB-Lean/Benign-V2/e-v2.apk"].variant == "benign"
    mms = by["ghera/ICC/Unprot-Fat/Mms.apk"]
    assert (mms.variant, mms.has_source, mms.family) == ("benign", False, "ghera/ICC/Unprot-Fat")
    assert by["ghera/Crypto/Key-Lean/Malicious/app/app-debug.apk"].variant == "malicious"

    m1, m2 = by["DroidBench/apk/Aliasing/Merge1.apk"], by["DroidBench/apk/Aliasing/Merge2.apk"]
    assert m1.family == m2.family == "droidbench/Aliasing/Merge"
    assert (m1.has_source, m2.has_source) == (True, False)
    dev = by["DroidBench/apk/InterAppCommunication/Device Id leakage/DeviceId_Service1.apk"]
    assert dev.family == "droidbench/InterAppCommunication/Device Id leakage"

    icc = by["ICC-Bench/apks/IccHandling/icc_explicit1.apk"]
    assert (icc.source, icc.family, icc.has_source) == ("iccbench", "iccbench/IccHandling/icc_explicit", True)

    ib = [r for r in res.records if r.source == "insecurebank"]
    assert {r.family for r in ib} == {"insecurebank"}
    assert by["InsecureBankv2/InsecureBankv2.apk"].has_source
    assert by["InsecureBankv2/wip-attackercode/ExploitAES/exploitAes.apk"].variant == "malicious"

    assert by["VulsTotal/MSTG&PIVAA benchmark/MSTG-Android-Java.apk"].source == "mastg"
    assert by["VulsTotal/MSTG&PIVAA benchmark/pivaa.apk"].source == "other"
    assert res.skipped == ["standards/some/thing.apk"]


def test_duplicates_keep_first_sorted_path(raw: Path, tmp_path: Path) -> None:
    res = ing.ingest(raw, tmp_path / "apks", copy=False)
    assert res.duplicates == [("InsecureBankv2/InsecureBankv2/app/debug/app-debug.apk",
                               "InsecureBankv2/InsecureBankv2/app/app-debug.apk")]
    assert len({r.sha256 for r in res.records}) == len(res.records) == 15


def test_copy_is_content_addressed_and_idempotent(raw: Path, tmp_path: Path) -> None:
    apks = tmp_path / "apks"
    res = ing.ingest(raw, apks)
    files = sorted(apks.iterdir())
    assert [f.name for f in files] == sorted(f"{r.sha256}.apk" for r in res.records)
    for f in files:
        assert hashlib.sha256(f.read_bytes()).hexdigest() == f.stem
    # a corrupted store entry is replaced on the next run
    files[0].write_bytes(b"corrupt")
    ing.ingest(raw, apks)
    assert hashlib.sha256(files[0].read_bytes()).hexdigest() == files[0].stem


def test_index_roundtrip_is_deterministic(raw: Path, tmp_path: Path) -> None:
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    ing.write_index(a, ing.ingest(raw, tmp_path / "apks", copy=False).records)
    ing.write_index(b, reversed(ing.ingest(raw, tmp_path / "apks", copy=False).records))
    assert a.read_bytes() == b.read_bytes()
    assert b"\r\n" not in a.read_bytes()
    assert a.read_text(encoding="utf-8").splitlines()[0] == ",".join(ing.INDEX_COLUMNS)
    recs = ing.read_index(a)
    assert [r.sha256 for r in recs] == sorted(r.sha256 for r in recs)
    assert ing.ingest(raw, tmp_path / "apks", copy=False).records == recs


def test_read_index_rejects_bad_rows(tmp_path: Path) -> None:
    p = tmp_path / "i.csv"
    p.write_text("sha256,source\nabc,ghera\n", encoding="utf-8")
    with pytest.raises(ValueError, match="columns"):
        ing.read_index(p)
    row = ["0" * 64, "ghera", "a", "", "f", "yes", "", "", "r.apk"]
    p.write_text(",".join(ing.INDEX_COLUMNS) + "\n" + ",".join(row) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="has_source"):
        ing.read_index(p)


def test_unknown_raw_folder_is_an_error(tmp_path: Path) -> None:
    _apk(tmp_path / "raw", "Mystery/app.apk")
    with pytest.raises(ValueError, match="no ingest rule"):
        ing.ingest(tmp_path / "raw", tmp_path / "apks", copy=False)


def test_unknown_ghera_variant_is_an_error(tmp_path: Path) -> None:
    _apk(tmp_path / "raw", "ghera/ICC/B-Lean/Attacker/a.apk")
    with pytest.raises(ValueError, match="Ghera variant"):
        ing.ingest(tmp_path / "raw", tmp_path / "apks", copy=False)


def test_manifest_info_from_xml() -> None:
    root = etree.fromstring(
        f'<manifest xmlns:android="{NS}" package="com.ex.app" android:versionCode="3" '
        f'android:versionName="1.2"/>'.encode())
    assert ing.info_from_manifest_xml(root) == ing.ManifestInfo("com.ex.app", "1.2")
    root = etree.fromstring(f'<manifest xmlns:android="{NS}" package="p" android:versionCode="7"/>'.encode())
    assert ing.info_from_manifest_xml(root) == ing.ManifestInfo("p", "7")


def test_unreadable_manifest_gives_none(tmp_path: Path) -> None:
    assert ing.read_manifest_info(_apk(tmp_path, "a.apk")) is None  # no manifest entry
    bad = tmp_path / "b.apk"
    bad.write_bytes(b"not a zip")
    assert ing.read_manifest_info(bad) is None
    garbage = tmp_path / "c.apk"
    with zipfile.ZipFile(garbage, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x00\x01garbage")
    assert ing.read_manifest_info(garbage) is None


def test_manifest_fields_land_in_index(raw: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ing, "read_manifest_info", lambda p: ing.ManifestInfo("pkg." + p.stem, "9"))
    rec = _by_path(ing.ingest(raw, tmp_path / "apks", copy=False))["DroidBench/apk/Aliasing/Merge1.apk"]
    assert (rec.package, rec.version, rec.app_name) == ("pkg.Merge1", "9", "Merge1")
