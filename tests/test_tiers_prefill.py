from __future__ import annotations

from egavd.dataset.tiers_prefill import component_facts, home_class, suggest_tier

NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
F = '<intent-filter><action android:name="x.Y"/></intent-filter>'
MANIFEST = f"""<manifest {NS} package="com.ex">
<permission android:name="com.ex.SIG" android:protectionLevel="signature"/>
<application>
  <activity android:name=".Main"><intent-filter><action android:name="android.intent.action.MAIN"/>
    <category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>
  <activity android:name=".Link"><intent-filter><action android:name="android.intent.action.VIEW"/>
    <category android:name="android.intent.category.BROWSABLE"/><data android:scheme="https"/>
  </intent-filter></activity>
  <receiver android:name=".Guarded" android:permission="com.ex.SIG">{F}</receiver>
  <service android:name=".Hidden"/>
  <provider android:name=".Prov" android:authorities="a"/>
  <activity android:name="com.ex.Off" android:exported="false">{F}</activity>
</application></manifest>"""


def _lab(sig: str | None = None, comp: str | None = None) -> dict:
    return {"method_signature": sig, "component": comp}


def test_component_facts() -> None:
    f = component_facts(MANIFEST, 27)
    assert f["com.ex.Main"].exported and f["com.ex.Main"].launcher
    assert f["com.ex.Link"].deep_link
    assert f["com.ex.Guarded"].protection == "signature"
    assert not f["com.ex.Hidden"].exported and not f["com.ex.Off"].exported
    assert not f["com.ex.Prov"].exported and component_facts(MANIFEST, 16)["com.ex.Prov"].exported


def test_home_class() -> None:
    assert home_class(_lab("<com.ex.Main$1: void onClick(android.view.View)>")) == "com.ex.Main"
    assert home_class(_lab(comp="com.ex.Guarded")) == "com.ex.Guarded"


def test_suggestions() -> None:
    f = component_facts(MANIFEST, 27)
    t = lambda lab, attacker=False: suggest_tier(lab, f, attacker)[0]  # noqa: E731
    assert t(_lab("<com.ex.Link: void onCreate(android.os.Bundle)>")) == "T1"
    assert t(_lab("<com.ex.Main$1: void onClick(android.view.View)>")) == "T2"
    assert t(_lab(comp="com.ex.Guarded")) == "T3"
    assert t(_lab("<com.ex.Hidden: void go()>")) == "UNKNOWN"
    assert t(_lab("<com.ex.util.Crypto: void enc()>")) == "UNKNOWN"
    assert t(_lab("<com.ex.util.Crypto: void enc()>"), attacker=True) == "T2"
    tier, basis = suggest_tier(_lab("<com.ex.Main: void f()>"), f, False)
    assert "launcher activity com.ex.Main is exported" in basis
