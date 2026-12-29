"""Synthetic APK, AAB, XAPK, APKS, IPA, HAR, and MobSF fixture builders."""

from __future__ import annotations

import io
import json
from pathlib import Path
import plistlib
from typing import Any, Mapping, Optional, Sequence
import zipfile

HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"


def make_zip_bytes(entries: Mapping[str, bytes | str]) -> bytes:
    """Build an in-memory ZIP archive from a mapping of member names to payloads."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            raw = content.encode("utf-8") if isinstance(content, str) else content
            zf.writestr(name, raw)
    return buffer.getvalue()


def write_zip_file(path: Path, entries: Mapping[str, bytes | str]) -> Path:
    """Write a ZIP archive to disk and return its path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(make_zip_bytes(entries))
    return path


def build_android_manifest_xml(
    *,
    package: str = "com.example.demo",
    debuggable: bool = True,
    allow_backup: Optional[bool] = True,
    uses_cleartext: bool = True,
    network_security_config: Optional[str] = None,
    data_extraction_rules: Optional[str] = None,
    exported_components: Optional[Sequence[dict[str, Any]]] = None,
    include_launcher: bool = True,
    launcher_exported: bool = True,
    extra_xml: str = "",
) -> str:
    """Build a synthetic UTF-8 AndroidManifest.xml document."""
    app_attrs = [f'android:debuggable="{"true" if debuggable else "false"}"']
    if allow_backup is not None:
        app_attrs.append(f'android:allowBackup="{"true" if allow_backup else "false"}"')
    if uses_cleartext:
        app_attrs.append('android:usesCleartextTraffic="true"')
    if network_security_config:
        app_attrs.append(f'android:networkSecurityConfig="{network_security_config}"')
    if data_extraction_rules:
        app_attrs.append(f'android:dataExtractionRules="{data_extraction_rules}"')

    component_blocks: list[str] = []
    if include_launcher:
        exp_val = "true" if launcher_exported else "false"
        component_blocks.append(
            f'    <activity android:name=".MainActivity" android:exported="{exp_val}">\n'
            "      <intent-filter>\n"
            '        <action android:name="android.intent.action.MAIN" />\n'
            '        <category android:name="android.intent.category.LAUNCHER" />\n'
            "      </intent-filter>\n"
            "    </activity>"
        )

    for comp in exported_components or ():
        tag = comp["tag"]
        name = comp["name"]
        attrs = [f'android:name="{name}"']
        if "exported" in comp and comp["exported"] is not None:
            attrs.append(f'android:exported="{"true" if comp["exported"] else "false"}"')
        for opt_attr in ("permission", "readPermission", "writePermission", "authorities", "enabled"):
            if comp.get(opt_attr) is not None:
                val = comp[opt_attr]
                if isinstance(val, bool):
                    val = "true" if val else "false"
                attrs.append(f'android:{opt_attr}="{val}"')
        inner = comp.get("inner", "")
        if inner:
            component_blocks.append(f"    <{tag} {' '.join(attrs)}>\n      {inner}\n    </{tag}>")
        else:
            component_blocks.append(f"    <{tag} {' '.join(attrs)} />")

    app_attr_str = " ".join(app_attrs)
    body = "\n".join(component_blocks)
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">\n'
        f"  <application {app_attr_str}>\n"
        f"{body}\n"
        f"{extra_xml}"
        "  </application>\n"
        "</manifest>\n"
    )


def build_network_security_config_xml(
    *,
    cleartext_base: bool = False,
    trust_user_certs: bool = False,
    domain_cleartext: Optional[Sequence[str]] = None,
    domain_trust_user_certs: Optional[Sequence[str]] = None,
    pin_set: Optional[Sequence[str]] = None,
    pin_expiration: Optional[str] = None,
    debug_override_user_certs: bool = False,
) -> str:
    """Build a synthetic Android network_security_config.xml document."""
    lines = ['<?xml version="1.0" encoding="utf-8"?>', "<network-security-config>"]

    base_attr = ' cleartextTrafficPermitted="true"' if cleartext_base else ""
    lines.append(f"  <base-config{base_attr}>")
    if trust_user_certs:
        lines.append("    <trust-anchors>")
        lines.append('      <certificates src="system" />')
        lines.append('      <certificates src="user" />')
        lines.append("    </trust-anchors>")
    lines.append("  </base-config>")

    if domain_cleartext or domain_trust_user_certs or pin_set:
        dc_attr = ' cleartextTrafficPermitted="true"' if domain_cleartext else ""
        lines.append(f"  <domain-config{dc_attr}>")
        for dom in domain_cleartext or ("api.example.com",):
            lines.append(f'    <domain includeSubdomains="true">{dom}</domain>')
        if domain_trust_user_certs:
            for dom in domain_trust_user_certs:
                if not domain_cleartext or dom not in domain_cleartext:
                    lines.append(f'    <domain includeSubdomains="false">{dom}</domain>')
            lines.append("    <trust-anchors>")
            lines.append('      <certificates src="user" />')
            lines.append("    </trust-anchors>")
        if pin_set:
            exp_attr = f' expiration="{pin_expiration}"' if pin_expiration else ""
            lines.append(f"    <pin-set{exp_attr}>")
            for pin in pin_set:
                lines.append(f'      <pin digest="SHA-256">{pin}</pin>')
            lines.append("    </pin-set>")
        lines.append("  </domain-config>")

    if debug_override_user_certs:
        lines.append("  <debug-overrides>")
        lines.append("    <trust-anchors>")
        lines.append('      <certificates src="user" />')
        lines.append("    </trust-anchors>")
        lines.append("  </debug-overrides>")

    lines.append("</network-security-config>")
    return "\n".join(lines) + "\n"


def build_ios_info_plist(
    *,
    bundle_id: str = "com.example.demo",
    executable: str = "Demo",
    allows_arbitrary_loads: bool = True,
    allows_arbitrary_loads_in_web_content: bool = False,
    exception_domains: Optional[dict[str, dict[str, Any]]] = None,
    url_schemes: Optional[Sequence[str]] = None,
    file_sharing_enabled: bool = False,
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Build a synthetic iOS Info.plist dictionary."""
    ats: dict[str, Any] = {}
    if allows_arbitrary_loads:
        ats["NSAllowsArbitraryLoads"] = True
    if allows_arbitrary_loads_in_web_content:
        ats["NSAllowsArbitraryLoadsInWebContent"] = True
    if exception_domains:
        ats["NSExceptionDomains"] = exception_domains

    data: dict[str, Any] = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleExecutable": executable,
        "CFBundleName": executable,
        "CFBundleShortVersionString": "1.0.0",
    }
    if ats:
        data["NSAppTransportSecurity"] = ats
    if url_schemes:
        data["CFBundleURLTypes"] = [
            {
                "CFBundleURLName": bundle_id,
                "CFBundleURLSchemes": list(url_schemes),
            }
        ]
    if file_sharing_enabled:
        data["UIFileSharingEnabled"] = True
    if extra:
        data.update(extra)
    return data


def build_mobileprovision_bytes(
    entitlements: Mapping[str, Any],
    *,
    app_id_prefix: str = "ABCDE12345",
    name: str = "Demo Provisioning Profile",
) -> bytes:
    """Wrap an entitlements plist inside fake CMS header/trailer bytes."""
    profile = {
        "Name": name,
        "ApplicationIdentifierPrefix": [app_id_prefix],
        "Entitlements": dict(entitlements),
    }
    xml_bytes = plistlib.dumps(profile, fmt=plistlib.FMT_XML)
    cms_prefix = b"\x30\x82\x12\x34\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
    cms_suffix = b"\x00\x00\x31\x0b\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a"
    return cms_prefix + xml_bytes + cms_suffix


def build_synthetic_apk(
    path: Path,
    *,
    manifest_xml: Optional[str] = None,
    network_security_xml: Optional[str] = None,
    flutter: bool = False,
    react_native_hermes: bool = False,
    capacitor: bool = False,
    cordova: bool = False,
    extra_entries: Optional[Mapping[str, bytes | str]] = None,
) -> Path:
    """Create a synthetic APK archive on disk."""
    entries: dict[str, bytes | str] = {
        "AndroidManifest.xml": manifest_xml
        if manifest_xml is not None
        else build_android_manifest_xml(
            network_security_config="@xml/network_security_config" if network_security_xml else None,
        ),
        "classes.dex": b"dex\n035\x00",
    }
    if network_security_xml is not None:
        entries["res/xml/network_security_config.xml"] = network_security_xml
    if flutter:
        entries["lib/arm64-v8a/libflutter.so"] = b"\x7fELFflutter_stub"
        entries["lib/arm64-v8a/libapp.so"] = b"\x7fELFapp_stub"
    if react_native_hermes:
        entries["assets/index.android.bundle"] = HERMES_MAGIC + b"\x5e\x00\x00\x00hermes_stub"
        entries["lib/arm64-v8a/libhermes.so"] = b"\x7fELFhermes_stub"
    if capacitor:
        entries["assets/public/index.html"] = "<html><body>cap</body></html>"
        entries["assets/capacitor.config.json"] = json.dumps({"appId": "com.example.demo"})
    if cordova:
        entries["assets/www/index.html"] = "<html><body>cordova</body></html>"
        entries["assets/www/cordova.js"] = "/* cordova stub */"
    if extra_entries:
        entries.update(extra_entries)
    return write_zip_file(path, entries)


def build_synthetic_aab(
    path: Path,
    *,
    manifest_xml: Optional[str] = None,
    network_security_xml: Optional[str] = None,
    flutter: bool = False,
    extra_entries: Optional[Mapping[str, bytes | str]] = None,
) -> Path:
    """Create a synthetic Android App Bundle (.aab) archive on disk."""
    entries: dict[str, bytes | str] = {
        "BundleConfig.pb": b"\x08\x01",
        "base/manifest/AndroidManifest.xml": manifest_xml
        if manifest_xml is not None
        else build_android_manifest_xml(debuggable=False, allow_backup=True, uses_cleartext=True),
        "base/dex/classes.dex": b"dex\n035\x00",
    }
    if network_security_xml is not None:
        entries["base/res/xml/network_security_config.xml"] = network_security_xml
    if flutter:
        entries["base/lib/arm64-v8a/libflutter.so"] = b"\x7fELFflutter_stub"
        entries["base/lib/arm64-v8a/libapp.so"] = b"\x7fELFapp_stub"
    if extra_entries:
        entries.update(extra_entries)
    return write_zip_file(path, entries)


def build_synthetic_xapk(
    path: Path,
    *,
    apk_entries: Optional[Mapping[str, bytes | str]] = None,
    package_name: str = "com.example.demo",
    base_apk_name: str = "com.example.demo.apk",
    extra_entries: Optional[Mapping[str, bytes | str]] = None,
) -> Path:
    """Create a synthetic XAPK archive wrapping a base APK and manifest.json."""
    inner = apk_entries or {
        "AndroidManifest.xml": build_android_manifest_xml(package=package_name),
        "classes.dex": b"dex\n035\x00",
    }
    xapk_manifest = {
        "xapk_version": 2,
        "package_name": package_name,
        "name": "Demo App",
        "split_apks": [{"file": base_apk_name, "id": "base"}],
    }
    entries: dict[str, bytes | str] = {
        "manifest.json": json.dumps(xapk_manifest),
        base_apk_name: make_zip_bytes(inner),
    }
    if extra_entries:
        entries.update(extra_entries)
    return write_zip_file(path, entries)


def build_synthetic_apks(
    path: Path,
    *,
    apk_entries: Optional[Mapping[str, bytes | str]] = None,
    split_apks: Optional[Mapping[str, bytes]] = None,
    extra_entries: Optional[Mapping[str, bytes | str]] = None,
) -> Path:
    """Create a synthetic bundletool .apks archive."""
    inner = apk_entries or {
        "AndroidManifest.xml": build_android_manifest_xml(),
        "classes.dex": b"dex\n035\x00",
    }
    entries: dict[str, bytes | str] = {
        "splits/base-master.apk": make_zip_bytes(inner),
    }
    if split_apks:
        entries.update(split_apks)
    if extra_entries:
        entries.update(extra_entries)
    return write_zip_file(path, entries)


def build_synthetic_ipa(
    path: Path,
    *,
    app_name: str = "Demo",
    info_plist: Optional[dict[str, Any]] = None,
    plist_format: str = "xml",
    include_privacy_manifest: bool = False,
    entitlements: Optional[Mapping[str, Any]] = None,
    include_mobileprovision: bool = True,
    flutter: bool = False,
    react_native_hermes: bool = False,
    capacitor: bool = False,
    extra_entries: Optional[Mapping[str, bytes | str]] = None,
) -> Path:
    """Create a synthetic IPA archive on disk."""
    app_dir = f"Payload/{app_name}.app"
    plist_data = info_plist if info_plist is not None else build_ios_info_plist(executable=app_name)
    fmt = plistlib.FMT_BINARY if plist_format == "binary" else plistlib.FMT_XML

    entries: dict[str, bytes | str] = {
        f"{app_dir}/Info.plist": plistlib.dumps(plist_data, fmt=fmt),
        f"{app_dir}/{app_name}": b"\xcf\xfa\xed\xfemacho_stub",
    }
    if include_privacy_manifest:
        entries[f"{app_dir}/PrivacyInfo.xcprivacy"] = plistlib.dumps(
            {"NSPrivacyTracking": False}, fmt=plistlib.FMT_XML
        )
    if include_mobileprovision:
        ent = dict(entitlements) if entitlements is not None else {"get-task-allow": True}
        entries[f"{app_dir}/embedded.mobileprovision"] = build_mobileprovision_bytes(ent)
    if flutter:
        entries[f"{app_dir}/Frameworks/Flutter.framework/Flutter"] = b"\xcf\xfa\xed\xfe"
        entries[f"{app_dir}/Frameworks/App.framework/App"] = b"\xcf\xfa\xed\xfe"
    if react_native_hermes:
        entries[f"{app_dir}/main.jsbundle"] = HERMES_MAGIC + b"\x5e\x00\x00\x00hermes_stub"
    if capacitor:
        entries[f"{app_dir}/public/index.html"] = "<html><body>cap</body></html>"
        entries[f"{app_dir}/public/capacitor.config.json"] = json.dumps({"appId": "com.example.demo"})
    if extra_entries:
        entries.update(extra_entries)
    return write_zip_file(path, entries)


def build_synthetic_har(
    *,
    entries: Optional[Sequence[dict[str, Any]]] = None,
    url: str = "http://api.example.com/v1/login?api_key=demo_test_token_1234",
    method: str = "POST",
    response_cookies: Optional[Sequence[dict[str, Any]]] = None,
    post_text: Optional[str] = None,
) -> dict[str, Any]:
    """Build a synthetic HAR 1.2 dictionary for offline traffic checks."""
    if entries is not None:
        har_entries = list(entries)
    else:
        cookies = list(response_cookies) if response_cookies is not None else [
            {"name": "sessionid", "value": "demo_sess_123456", "secure": False, "httpOnly": False}
        ]
        request_block: dict[str, Any] = {
            "method": method,
            "url": url,
            "headers": [],
            "queryString": [],
        }
        if post_text is not None:
            request_block["postData"] = {"mimeType": "application/json", "text": post_text}
        har_entries = [
            {
                "startedDateTime": "2026-12-29T12:00:00Z",
                "request": request_block,
                "response": {
                    "status": 200,
                    "headers": [],
                    "cookies": cookies,
                    "content": {"size": 2, "mimeType": "application/json", "text": "{}"},
                },
            }
        ]

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "bullet-synthetic", "version": "1.0"},
            "entries": har_entries,
        }
    }


def build_synthetic_mobsf_static_report(
    *,
    platform: str = "android",
    package_name: str = "com.example.demo",
    bundle_id: str = "com.example.demo",
    manifest_findings: Optional[Sequence[dict[str, Any]]] = None,
    network_findings: Optional[Sequence[dict[str, Any]]] = None,
    code_findings: Optional[dict[str, Any]] = None,
    secrets: Optional[Sequence[str]] = None,
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Build a synthetic raw MobSF static report JSON payload."""
    if platform == "ios":
        report: dict[str, Any] = {
            "app_type": "ipa",
            "file_name": "Demo.ipa",
            "bundle_id": bundle_id,
            "app_name": "Demo",
            "version_name": "1.0.0",
            "ats_analysis": {
                "ats_findings": [
                    {
                        "issue": "NSAllowsArbitraryLoads enabled",
                        "severity": "high",
                        "description": "App Transport Security allows cleartext HTTP connections.",
                    }
                ]
            },
            "secrets": list(secrets or ()),
        }
    else:
        report = {
            "app_type": "apk",
            "file_name": "demo.apk",
            "package_name": package_name,
            "app_name": "Demo",
            "version_name": "1.0.0",
            "manifest_analysis": {
                "manifest_findings": list(
                    manifest_findings
                    if manifest_findings is not None
                    else [
                        {
                            "rule": "app_is_debuggable",
                            "title": "Debug Enabled For App",
                            "severity": "high",
                            "description": "android:debuggable is true.",
                            "component": ["application"],
                        }
                    ]
                )
            },
            "network_security": {
                "network_findings": list(network_findings or ())
            },
            "code_analysis": {
                "findings": dict(code_findings or {})
            },
            "secrets": list(secrets or ()),
        }
    if extra:
        report.update(extra)
    return report


def build_synthetic_mobsf_distilled(
    *,
    platform: str = "android",
    findings: Optional[Sequence[dict[str, Any]]] = None,
    gaps: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Build a synthetic distilled MobSF envelope matching mobsf_client output."""
    items = list(findings or ())
    return {
        "tool": "mobsf",
        "mode": "static",
        "app_info": {
            "platform": platform,
            "package_name": "com.example.demo" if platform == "android" else None,
            "bundle_id": "com.example.demo" if platform == "ios" else None,
        },
        "scorecard": {"security_score": 45},
        "findings": items,
        "gaps": list(gaps or ()),
        "truncated": False,
        "total_raw_findings": len(items),
        "stats": {
            "total_raw_findings": len(items),
            "returned_findings": len(items),
            "truncated": False,
            "by_severity": {},
        },
    }
