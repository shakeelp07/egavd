"""Spec for M4 (docs/REACHABILITY.md section 1-3). Written before the code.

Skipped until egavd/reachability/manifest_resolver.py exists; from then on it must pass.
Expected API:
    resolve_components(manifest_xml: str, framework_permissions: dict[str, str] | None = None)
        -> list[ResolvedComponent]
    ResolvedComponent has: name, type, exported (bool), manifest_invalid (bool),
        permission (str | None), barrier ("none"|"normal"|"user_grant_required"|"signature"|"unknown_external"),
        is_deep_link (bool), is_entry_point (bool)
"""

import pytest

resolver = pytest.importorskip("egavd.reachability.manifest_resolver")

NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
FRAMEWORK = {
    "android.permission.READ_CONTACTS": "dangerous",
    "android.permission.INTERNET": "normal",
}


def manifest(target: int, body: str, perms: str = "", app_attrs: str = "") -> str:
    return (
        f'<manifest {NS} package="com.ex">'
        f'<uses-sdk android:minSdkVersion="16" android:targetSdkVersion="{target}"/>'
        f"{perms}<application {app_attrs}>{body}</application></manifest>"
    )


def by_name(xml: str, name: str):
    comps = {c.name: c for c in resolver.resolve_components(xml, FRAMEWORK)}
    return comps[name]


FILTER = '<intent-filter><action android:name="com.ex.ACTION"/></intent-filter>'


def test_1_filter_no_attr_target30_is_exported():
    c = by_name(manifest(30, f'<activity android:name="com.ex.A">{FILTER}</activity>'), "com.ex.A")
    assert c.exported is True and c.manifest_invalid is False


def test_2_filter_no_attr_target31_is_invalid_but_exported():
    c = by_name(manifest(31, f'<activity android:name="com.ex.A">{FILTER}</activity>'), "com.ex.A")
    assert c.exported is True and c.manifest_invalid is True


def test_3_service_no_filter_no_attr_not_exported():
    c = by_name(manifest(30, '<service android:name="com.ex.S"/>'), "com.ex.S")
    assert c.exported is False and c.is_entry_point is False


@pytest.mark.parametrize("target,expected", [(16, True), (17, False)])
def test_4_provider_default_depends_on_target(target, expected):
    xml = manifest(target, '<provider android:name="com.ex.P" android:authorities="com.ex.p"/>')
    assert by_name(xml, "com.ex.P").exported is expected


def test_5_signature_permission_blocks_entry():
    perms = '<permission android:name="com.ex.PRIV" android:protectionLevel="signature"/>'
    body = '<receiver android:name="com.ex.R" android:exported="true" android:permission="com.ex.PRIV"/>'
    c = by_name(manifest(30, body, perms), "com.ex.R")
    assert c.exported is True and c.barrier == "signature" and c.is_entry_point is False


def test_6_browsable_view_filter_is_deep_link():
    body = (
        '<activity android:name="com.ex.Link" android:exported="true"><intent-filter>'
        '<action android:name="android.intent.action.VIEW"/>'
        '<category android:name="android.intent.category.DEFAULT"/>'
        '<category android:name="android.intent.category.BROWSABLE"/>'
        '<data android:scheme="https" android:host="ex.com"/></intent-filter></activity>'
    )
    c = by_name(manifest(33, body), "com.ex.Link")
    assert c.is_deep_link is True and c.is_entry_point is True


def test_7_dangerous_framework_permission_needs_user_grant():
    body = '<activity android:name="com.ex.A" android:exported="true" android:permission="android.permission.READ_CONTACTS"/>'
    c = by_name(manifest(30, body), "com.ex.A")
    assert c.barrier == "user_grant_required" and c.is_entry_point is True


def test_8_application_permission_is_inherited():
    perms = '<permission android:name="com.ex.APP" android:protectionLevel="signature"/>'
    body = '<activity android:name="com.ex.A" android:exported="true"/>'
    c = by_name(manifest(30, body, perms, 'android:permission="com.ex.APP"'), "com.ex.A")
    assert c.permission == "com.ex.APP" and c.barrier == "signature"


def test_no_permission_means_no_barrier():
    c = by_name(manifest(30, '<activity android:name="com.ex.A" android:exported="true"/>'), "com.ex.A")
    assert c.barrier == "none" and c.is_entry_point is True
