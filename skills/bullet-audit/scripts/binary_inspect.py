#!/usr/bin/env python3
"""Lightweight local inspector for APK, AAB, XAPK, APKS, and IPA binaries."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import struct
import subprocess
import sys
from typing import Any, Optional, Sequence
from urllib.parse import urlparse
from xml.sax.saxutils import quoteattr
import xml.etree.ElementTree as ET
from xml.parsers import expat
import zipfile

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import _bullet_security as _bsec  # noqa: E402

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"

PLATFORM_ORDER = ("android", "ios", "flutter", "react-native", "capacitor")
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

MAX_ARCHIVE_ENTRIES = 20_000
MAX_TEXT_ENTRY_BYTES = 4 * 1024 * 1024
MAX_PLIST_BYTES = 2 * 1024 * 1024
MAX_NATIVE_EXTRACT_BYTES = 64 * 1024 * 1024
MAX_NESTED_APK_BYTES = 256 * 1024 * 1024
MAX_TOTAL_READ_BYTES = 256 * 1024 * 1024
MAX_NATIVE_BINARIES_PER_ARTIFACT = 5
MAX_BINARY_HEADER_BYTES = 64
MAX_SUBPROCESS_TIMEOUT = 30
MAX_EVIDENCE_CHARS = 400
MAX_DESCRIPTION_CHARS = 500
MAX_URL_SCHEMES_SHOWN = 12

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_ENTITY_DECL_RE = re.compile(rb"<!\s*ENTITY\b", re.IGNORECASE)
_ENTITY_DECL_STR_RE = re.compile(r"<!\s*ENTITY\b", re.IGNORECASE)
_XML_REF_RE = re.compile(r"^@xml/([A-Za-z0-9_.-]+)$")
_S_IFLNK = 0o120000
_S_IFMT = 0o170000
_READ_CHUNK_BYTES = 65_536

OPTIONAL_ANDROID_TOOLS = ("bundletool", "apktool", "jadx", "apkid", "apksigner", "rabin2", "readelf")
OPTIONAL_IOS_TOOLS = ("otool", "codesign", "plutil", "rabin2")

MAX_EMBEDDED_FRAMEWORKS = 10
MAX_FLUTTER_ASSET_SCAN_BYTES = 256 * 1024
VALID_DEPTHS = ("quick", "standard", "deep")
DEPTH_CONFIG: dict[str, dict[str, Any]] = {
    "quick": {
        "native_so_limit": 0,
        "embedded_fw_limit": 0,
        "run_apktool": False,
        "run_apksigner": False,
        "flutter_asset_scan_bytes": 64 * 1024,
        "scan_asset_urls": False,
    },
    "standard": {
        "native_so_limit": MAX_NATIVE_BINARIES_PER_ARTIFACT,
        "embedded_fw_limit": 5,
        "run_apktool": False,
        "run_apksigner": True,
        "flutter_asset_scan_bytes": MAX_FLUTTER_ASSET_SCAN_BYTES,
        "scan_asset_urls": True,
    },
    "deep": {
        "native_so_limit": 20,
        "embedded_fw_limit": 25,
        "run_apktool": True,
        "run_apksigner": True,
        "flutter_asset_scan_bytes": 1024 * 1024,
        "scan_asset_urls": True,
    },
}
_AXML_HTTP_URL_RE = re.compile(r"http://[A-Za-z0-9._-]+(?::\d+)?(?:/[^\s\"'<>)]*)?", re.IGNORECASE)
_FIREBASE_URL_RE = re.compile(r"https?://[A-Za-z0-9-]+\.firebaseio\.com\b[^\s\"'<>)]*", re.IGNORECASE)
_SECRET_EXTS = frozenset({".pem", ".p12", ".pfx", ".jks", ".keystore", ".key"})

# Android Binary XML (AXML) chunk and typed value constants.
_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_TYPE = 0x0003
_RES_XML_START_NAMESPACE_TYPE = 0x0100
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103
_RES_XML_RESOURCE_MAP_TYPE = 0x0180
_UTF8_FLAG = 1 << 8
_TYPE_REFERENCE = 0x01
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12


def _read_utf8_len(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    pos += 1
    if first & 0x80:
        second = data[pos]
        pos += 1
        return (((first & 0x7F) << 8) | second), pos
    return first, pos


def _read_utf16_len(data: bytes, pos: int) -> tuple[int, int]:
    first = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if first & 0x8000:
        second = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        return (((first & 0x7FFF) << 16) | second), pos
    return first, pos


def _parse_axml_string_pool(raw: bytes, offset: int, chunk_size: int) -> list[str]:
    if chunk_size < 28 or offset + chunk_size > len(raw):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", raw, offset + 8)
    if string_count > 100_000:
        return []
    is_utf8 = bool(flags & _UTF8_FLAG)
    offsets_pos = offset + 28
    str_base = offset + strings_start
    end_limit = offset + chunk_size
    if offsets_pos + string_count * 4 > end_limit or str_base > end_limit:
        return []
    result: list[str] = []
    for idx in range(string_count):
        rel = struct.unpack_from("<I", raw, offsets_pos + idx * 4)[0]
        pos = str_base + rel
        if pos >= end_limit:
            result.append("")
            continue
        try:
            if is_utf8:
                _char_len, pos = _read_utf8_len(raw, pos)
                byte_len, pos = _read_utf8_len(raw, pos)
                if pos + byte_len > end_limit:
                    result.append("")
                else:
                    result.append(raw[pos : pos + byte_len].decode("utf-8", errors="replace"))
            else:
                char_len, pos = _read_utf16_len(raw, pos)
                byte_len = char_len * 2
                if pos + byte_len > end_limit:
                    result.append("")
                else:
                    result.append(raw[pos : pos + byte_len].decode("utf-16-le", errors="replace"))
        except (IndexError, struct.error):
            result.append("")
    return result


def decode_axml_to_xml(raw: bytes) -> Optional[str]:
    """Decode Android binary XML (AXML) bytes into UTF-8 XML text using stdlib only."""
    if len(raw) < 8:
        return None
    doc_type, header_size, total_size = struct.unpack_from("<HHI", raw, 0)
    if doc_type != _RES_XML_TYPE or header_size < 8 or total_size > len(raw):
        return None
    end_limit = min(len(raw), total_size if total_size >= header_size else len(raw))
    strings: list[str] = []
    namespaces: dict[str, str] = {}
    emitted_ns: set[str] = set()
    lines: list[str] = ['<?xml version="1.0" encoding="utf-8"?>']
    pos = header_size
    depth = 0
    saw_element = False

    def _str_at(idx: int) -> str:
        if 0 <= idx < len(strings):
            return strings[idx]
        return ""

    def _qname(ns_idx: int, name_idx: int) -> str:
        name = _str_at(name_idx)
        ns_uri = _str_at(ns_idx) if ns_idx != 0xFFFFFFFF else ""
        if ns_uri:
            prefix = namespaces.get(ns_uri)
            if prefix:
                return f"{prefix}:{name}"
        return name

    while pos + 8 <= end_limit:
        chunk_type, chunk_hdr_size, chunk_size = struct.unpack_from("<HHI", raw, pos)
        if chunk_size < 8 or pos + chunk_size > end_limit:
            break
        if chunk_type == _RES_STRING_POOL_TYPE:
            strings = _parse_axml_string_pool(raw, pos, chunk_size)
        elif chunk_type == _RES_XML_RESOURCE_MAP_TYPE:
            pass
        elif chunk_type == _RES_XML_START_NAMESPACE_TYPE and chunk_size >= 24:
            prefix_idx, uri_idx = struct.unpack_from("<II", raw, pos + 16)
            prefix = _str_at(prefix_idx)
            uri = _str_at(uri_idx)
            if prefix and uri:
                namespaces[uri] = prefix
        elif chunk_type == _RES_XML_START_ELEMENT_TYPE and chunk_size >= 36:
            ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", raw, pos + 16)
            tag = _qname(ns_idx, name_idx)
            if not tag:
                pos += chunk_size
                continue
            saw_element = True
            attrs: list[str] = []
            if depth == 0:
                for uri, prefix in sorted(namespaces.items(), key=lambda kv: kv[1]):
                    if prefix not in emitted_ns:
                        attrs.append(f"xmlns:{prefix}={quoteattr(uri)}")
                        emitted_ns.add(prefix)
            if attr_size >= 20 and attr_count <= 200:
                attr_pos = pos + 16 + attr_start
                for i in range(attr_count):
                    ap = attr_pos + i * attr_size
                    if ap + 20 > pos + chunk_size:
                        break
                    a_ns, a_name, a_raw, _v_size, _res0, v_type, v_data = struct.unpack_from("<IIIHBBI", raw, ap)
                    attr_name = _qname(a_ns, a_name)
                    if not attr_name:
                        continue
                    if a_raw != 0xFFFFFFFF and 0 <= a_raw < len(strings):
                        attr_val = strings[a_raw]
                    elif v_type == _TYPE_STRING:
                        attr_val = _str_at(v_data)
                    elif v_type == _TYPE_INT_BOOLEAN:
                        attr_val = "true" if v_data != 0 else "false"
                    elif v_type == _TYPE_INT_DEC:
                        signed = v_data - 0x100000000 if v_data >= 0x80000000 else v_data
                        attr_val = str(signed)
                    elif v_type == _TYPE_INT_HEX:
                        attr_val = f"0x{v_data:x}"
                    elif v_type == _TYPE_REFERENCE:
                        attr_val = f"@0x{v_data:08x}"
                    else:
                        attr_val = str(v_data)
                    attrs.append(f"{attr_name}={quoteattr(attr_val)}")
            attr_str = (" " + " ".join(attrs)) if attrs else ""
            lines.append(f"{'  ' * depth}<{tag}{attr_str}>")
            depth += 1
        elif chunk_type == _RES_XML_END_ELEMENT_TYPE and chunk_size >= 24:
            ns_idx, name_idx = struct.unpack_from("<II", raw, pos + 16)
            tag = _qname(ns_idx, name_idx)
            depth = max(0, depth - 1)
            if tag:
                lines.append(f"{'  ' * depth}</{tag}>")
        pos += chunk_size

    if not saw_element:
        return None
    xml_text = "\n".join(lines)
    try:
        ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    return xml_text


def _inspect_flutter_assets(
    zf: zipfile.ZipFile,
    entries: dict[str, zipfile.ZipInfo],
    *,
    platform: str,
    budget: _ReadBudget,
    gaps: list[str],
    max_scan_bytes: int = MAX_FLUTTER_ASSET_SCAN_BYTES,
    scan_urls: bool = True,
) -> list[dict[str, Any]]:
    """Scan bundled Flutter assets for secrets, env files, debug snapshots, source maps, and HTTP URLs."""
    findings: list[dict[str, Any]] = []
    has_kernel_blob = False
    has_aot = False
    env_files: list[str] = []
    secret_files: list[str] = []
    map_files: list[str] = []
    http_urls: list[str] = []
    firebase_urls: list[str] = []

    for key in sorted(entries.keys()):
        low = key.lower()
        name = PurePosixPath(key).name.lower()
        if "flutter_assets/" not in low:
            continue
        if name == "kernel_blob.bin":
            has_kernel_blob = True
        if name == "libapp.so" or re.search(r"app\.framework/app$", low):
            has_aot = True
        if name == ".env" or name.startswith(".env."):
            env_files.append(key)
        elif Path(name).suffix in _SECRET_EXTS or (
            name.endswith(".json") and ("service-account" in name or "service_account" in name or "firebase-adminsdk" in name)
        ):
            secret_files.append(key)
        elif name.endswith(".map"):
            map_files.append(key)

        if (
            scan_urls
            and (name == ".env" or name.startswith(".env.") or Path(name).suffix in (".json", ".yaml", ".yml", ".env", ".txt", ".cfg", ".ini"))
            and entries[key].file_size <= max_scan_bytes
        ):
            try:
                raw_asset = _safe_read_zip_member(zf, entries[key], max_scan_bytes, budget)
            except _ArchiveSafetyError as exc:
                gaps.append(str(exc))
                continue
            text = raw_asset.decode("utf-8", errors="replace")
            for m in _AXML_HTTP_URL_RE.findall(text):
                host = (urlparse(m).hostname or "").lower()
                if host and host not in LOOPBACK_HOSTS and not host.endswith("schemas.android.com") and not host.endswith("w3.org"):
                    http_urls.append(m[:120])
            for m in _FIREBASE_URL_RE.findall(text):
                firebase_urls.append(m[:120])

    if secret_files:
        findings.append(
            _make_finding(
                rule_id="flutter_bundled_secret_file",
                title=f"Sensitive key or service-account file bundled in Flutter assets ({len(secret_files)})",
                severity="critical",
                confidence="high",
                platform="flutter",
                layer="config",
                description="Private key, keystore, or service-account files were shipped inside flutter_assets and are readable by anyone who unzips the app.",
                evidence=", ".join(secret_files[:8]),
                file_path=secret_files[0],
                component="flutter_assets",
                remediation="Remove private keys and service-account files from pubspec.yaml assets immediately, rotate the exposed credentials, and move privileged calls to a backend API.",
            )
        )
    if env_files:
        findings.append(
            _make_finding(
                rule_id="flutter_bundled_env_file",
                title=f"Bundled .env file found in Flutter assets ({len(env_files)})",
                severity="high",
                confidence="high",
                platform="flutter",
                layer="config",
                description="Environment (.env) files listed in pubspec.yaml ship in plaintext inside the app package.",
                evidence=", ".join(env_files[:8]),
                file_path=env_files[0],
                component="flutter_assets",
                remediation="Remove secret values from bundled .env files, rotate any exposed keys, and pass non-secret build configuration via --dart-define or a backend endpoint.",
            )
        )
    if has_kernel_blob and not has_aot:
        findings.append(
            _make_finding(
                rule_id="flutter_debug_kernel_blob",
                title="Flutter debug kernel_blob.bin shipped in package",
                severity="high",
                confidence="high",
                platform="flutter",
                layer="binary",
                description="kernel_blob.bin indicates a debug or JIT Flutter build rather than a compiled AOT release build, making Dart code easy to read.",
                evidence="flutter_assets/kernel_blob.bin present",
                file_path="flutter_assets/kernel_blob.bin",
                component="flutter_assets",
                remediation="Rebuild for distribution with --release --obfuscate --split-debug-info=<dir>.",
            )
        )
    if map_files:
        findings.append(
            _make_finding(
                rule_id="flutter_bundled_source_map",
                title=f"Source map files shipped in Flutter assets ({len(map_files)})",
                severity="medium",
                confidence="high",
                platform="flutter",
                layer="config",
                description="Source map (.map) files reveal original file structure and symbols to anyone inspecting the package.",
                evidence=", ".join(map_files[:8]),
                file_path=map_files[0],
                component="flutter_assets",
                remediation="Exclude .map files from release builds and upload symbol maps only to your private crash-reporting server.",
            )
        )
    unique_http = sorted(set(http_urls))
    if unique_http:
        findings.append(
            _make_finding(
                rule_id="flutter_asset_cleartext_url",
                title=f"Cleartext http:// URL in bundled Flutter asset ({len(unique_http)})",
                severity="medium",
                confidence="medium",
                platform=platform,
                layer="config",
                description="Bundled Flutter config assets contain plaintext http:// URLs that may transmit traffic without TLS.",
                evidence=", ".join(unique_http[:6]),
                file_path="flutter_assets",
                component="flutter_assets",
                remediation="Switch production endpoints in bundled config assets to https:// URLs.",
            )
        )
    unique_fb = sorted(set(firebase_urls))
    if unique_fb:
        findings.append(
            _make_finding(
                rule_id="flutter_asset_firebase_url",
                title="Firebase Realtime Database URL found in Flutter assets",
                severity="low",
                confidence="medium",
                platform="flutter",
                layer="config",
                description="Bundled Flutter config assets reference a Firebase Realtime Database URL. Verify server-side security rules block unauthenticated reads and writes.",
                evidence=", ".join(unique_fb[:4]),
                file_path="flutter_assets",
                component="flutter_assets",
                remediation="Confirm Firebase Security Rules require authenticated, least-privilege access and disable public read/write rules.",
            )
        )
    return findings


class _ArchiveSafetyError(ValueError):
    """Raised when a ZIP member violates traversal, symlink, or size safety checks."""


class _ReadBudget:
    """Tracks cumulative uncompressed bytes read across an archive inspection."""

    def __init__(self, max_total_bytes: int = MAX_TOTAL_READ_BYTES) -> None:
        self.max_total_bytes = max_total_bytes
        self.used = 0

    @property
    def remaining(self) -> int:
        return max(0, self.max_total_bytes - self.used)

    def consume(self, count: int) -> None:
        self.used += count
        if self.used > self.max_total_bytes:
            raise _ArchiveSafetyError(
                f"Archive read budget exceeded ({self.max_total_bytes} bytes)."
            )


def _truncate(text: str, limit: int) -> str:
    cleaned = " ".join(str(text).split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(0, limit - 3)] + "..."


def _make_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    confidence: str,
    platform: str,
    layer: str,
    description: str,
    evidence: str,
    file_path: Optional[str] = None,
    symbol: Optional[str] = None,
    component: Optional[str] = None,
    artifact: Optional[str] = None,
    remediation: Optional[str] = None,
) -> dict[str, Any]:
    finding: dict[str, Any] = {
        "rule_id": rule_id,
        "title": _truncate(title, 200),
        "severity": severity,
        "confidence": confidence if confidence in ("high", "medium", "low") else "medium",
        "platform": platform,
        "layer": layer,
        "description": _truncate(description, MAX_DESCRIPTION_CHARS),
        "evidence": _truncate(evidence, MAX_EVIDENCE_CHARS),
        "location": {
            "file": file_path,
            "symbol": symbol,
            "component": component,
            "artifact": artifact,
        },
        "source_tool": "binary_inspect",
    }
    if remediation and remediation.strip():
        finding["remediation"] = {
            "summary": _truncate(remediation, MAX_DESCRIPTION_CHARS),
        }
    return finding


def _dedupe_preserve(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _ordered_platforms(platforms: set[str]) -> list[str]:
    ordered = [p for p in PLATFORM_ORDER if p in platforms]
    extras = sorted(p for p in platforms if p not in PLATFORM_ORDER)
    return ordered + extras


def _android_attr(elem: ET.Element, name: str) -> Optional[str]:
    """Read an Android XML attribute supporting namespaced, prefixed, and plain forms."""
    for key in (f"{ANDROID_NS}{name}", f"android:{name}", name):
        if key in elem.attrib:
            return elem.attrib[key]
    return None


def _is_bool_true(value: Optional[str]) -> bool:
    return value is not None and value.strip().lower() == "true"


def _is_bool_false(value: Optional[str]) -> bool:
    return value is not None and value.strip().lower() == "false"


def _is_launcher_activity(elem: ET.Element) -> bool:
    """Return True if an activity intent-filter marks it as a launcher entry point."""
    for intent_filter in elem.findall("intent-filter"):
        has_main = False
        has_launcher = False
        for action in intent_filter.findall("action"):
            if _android_attr(action, "name") == "android.intent.action.MAIN":
                has_main = True
        for category in intent_filter.findall("category"):
            cat_name = _android_attr(category, "name")
            if cat_name in (
                "android.intent.category.LAUNCHER",
                "android.intent.category.LEANBACK_LAUNCHER",
            ):
                has_launcher = True
        if has_main and has_launcher:
            return True
    return False


def _parse_min_target_sdk(root: ET.Element) -> Optional[int]:
    uses_sdk = root.find("uses-sdk")
    if uses_sdk is None:
        return None
    raw = _android_attr(uses_sdk, "targetSdkVersion")
    if raw is None:
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def _parse_xml_safely(xml_text: str) -> ET.Element:
    return _bsec.safe_parse_xml(xml_text, max_bytes=16 * 1024 * 1024)


def analyze_android_manifest_xml(
    xml_text: str,
    source_path: str = "AndroidManifest.xml",
) -> list[dict[str, Any]]:
    """Inspect decoded AndroidManifest.xml text for common security misconfigurations."""
    findings: list[dict[str, Any]] = []
    if not xml_text or not xml_text.strip():
        return findings

    try:
        root = _parse_xml_safely(xml_text)
    except (ET.ParseError, ValueError) as exc:
        return [
            _make_finding(
                rule_id="android_manifest_parse_error",
                title="AndroidManifest.xml could not be parsed",
                severity="info",
                confidence="low",
                platform="android",
                layer="config",
                description="Manifest XML failed to parse cleanly; review it manually or decode with apktool.",
                evidence=str(exc),
                file_path=source_path,
                remediation="Decode the archive with apktool and inspect AndroidManifest.xml directly for security flags and exported components.",
            )
        ]

    target_sdk = _parse_min_target_sdk(root)
    application = root.find("application")
    if application is None:
        return findings

    app_permission = (_android_attr(application, "permission") or "").strip()

    if _is_bool_true(_android_attr(application, "debuggable")):
        findings.append(
            _make_finding(
                rule_id="android_manifest_debuggable",
                title="Android application is debuggable",
                severity="high",
                confidence="high",
                platform="android",
                layer="config",
                description=(
                    "android:debuggable is true. Attackers with local device access can attach a debugger, "
                    "read app memory, and access private data directories."
                ),
                evidence='application android:debuggable="true"',
                file_path=source_path,
                component="application",
                remediation='Remove android:debuggable="true" from the release manifest or set it only in debug build variants.',
            )
        )

    allow_backup = _android_attr(application, "allowBackup")
    data_extraction_rules = _android_attr(application, "dataExtractionRules")
    if _is_bool_true(allow_backup) or allow_backup is None:
        is_explicit = _is_bool_true(allow_backup)
        findings.append(
            _make_finding(
                rule_id="android_manifest_allow_backup",
                title=(
                    "Android application allows backup"
                    if is_explicit
                    else "Android application allows backup by default (allowBackup omitted)"
                ),
                severity="medium" if is_explicit else "low",
                confidence="high" if is_explicit else "medium",
                platform="android",
                layer="config",
                description=(
                    "android:allowBackup is true. Sensitive app data can be extracted through device backups "
                    "unless explicitly excluded."
                    if is_explicit
                    else "android:allowBackup is omitted, so Android defaults to true. Explicit backup exclusions or allowBackup=\"false\" should be declared."
                ),
                evidence=(
                    'application android:allowBackup="true"'
                    if is_explicit
                    else "application android:allowBackup omitted (defaults to true)"
                ),
                file_path=source_path,
                component="application",
                remediation='Set android:allowBackup="false" in the <application> element or exclude sensitive files via dataExtractionRules and fullBackupContent.',
            )
        )

    if not _is_bool_false(allow_backup) and not (data_extraction_rules or "").strip():
        findings.append(
            _make_finding(
                rule_id="android_manifest_missing_data_extraction_rules",
                title="Missing Android dataExtractionRules with backup enabled",
                severity="low",
                confidence="medium",
                platform="android",
                layer="config",
                description=(
                    "android:allowBackup is not false and android:dataExtractionRules is missing. "
                    "On Android 12+, define dataExtractionRules to restrict cloud backup and device transfer."
                ),
                evidence=f"allowBackup={allow_backup!r}; dataExtractionRules=missing",
                file_path=source_path,
                component="application",
                remediation='Add android:dataExtractionRules="@xml/data_extraction_rules" to exclude sensitive app data from Android 12+ cloud backup and device transfer.',
            )
        )

    uses_cleartext = _android_attr(application, "usesCleartextTraffic")
    if _is_bool_true(uses_cleartext) or (uses_cleartext is None and target_sdk is not None and target_sdk < 28):
        is_explicit_ct = _is_bool_true(uses_cleartext)
        findings.append(
            _make_finding(
                rule_id="android_manifest_cleartext_traffic",
                title=(
                    "Android application allows cleartext HTTP traffic"
                    if is_explicit_ct
                    else f"Android app allows cleartext HTTP by default (targetSdk {target_sdk})"
                ),
                severity="high",
                confidence="high",
                platform="android",
                layer="config",
                description=(
                    "android:usesCleartextTraffic is true. Unencrypted HTTP requests can expose tokens, "
                    "credentials, and user data to network interception."
                    if is_explicit_ct
                    else f"targetSdkVersion is {target_sdk} (< 28) and usesCleartextTraffic is omitted, so Android allows cleartext HTTP by default."
                ),
                evidence=(
                    'application android:usesCleartextTraffic="true"'
                    if is_explicit_ct
                    else f"targetSdkVersion={target_sdk}; usesCleartextTraffic omitted"
                ),
                file_path=source_path,
                component="application",
                remediation='Set android:usesCleartextTraffic="false" and configure HTTPS endpoints in res/xml/network_security_config.xml.',
            )
        )

    component_tags = ("activity", "activity-alias", "service", "receiver", "provider")
    for tag in component_tags:
        for elem in application.findall(tag):
            if _is_bool_false(_android_attr(elem, "enabled")):
                continue

            comp_name = (_android_attr(elem, "name") or f"<{tag}>").strip()
            exported_raw = _android_attr(elem, "exported")
            has_intent_filter = elem.find("intent-filter") is not None

            is_exported = False
            confidence = "high"
            if _is_bool_true(exported_raw):
                is_exported = True
            elif _is_bool_false(exported_raw):
                is_exported = False
            elif tag == "provider":
                if target_sdk is not None and target_sdk < 17:
                    is_exported = True
                    confidence = "medium"
            elif has_intent_filter:
                is_exported = True
                confidence = "medium"

            if not is_exported:
                continue

            if tag in ("activity", "activity-alias") and _is_launcher_activity(elem):
                continue

            comp_perm_attr = _android_attr(elem, "permission")
            effective_perm = (
                comp_perm_attr.strip() if comp_perm_attr is not None else app_permission
            )

            missing_note = "no android:permission"
            protected = bool(effective_perm)
            if tag == "provider" and not protected:
                read_perm = (_android_attr(elem, "readPermission") or "").strip()
                write_perm = (_android_attr(elem, "writePermission") or "").strip()
                if read_perm and write_perm:
                    protected = True
                elif read_perm:
                    missing_note = "readPermission set but missing writePermission"
                elif write_perm:
                    missing_note = "writePermission set but missing readPermission"
                else:
                    missing_note = "no permission, readPermission, or writePermission"

            if protected:
                continue

            norm_tag = "activity" if tag == "activity-alias" else tag
            severity = "medium" if norm_tag == "activity" else "high"
            export_desc = (
                'exported="true"' if _is_bool_true(exported_raw) else "implicitly exported via intent-filter"
            )
            findings.append(
                _make_finding(
                    rule_id=f"android_manifest_exported_{norm_tag}",
                    title=f"Exported Android {norm_tag} without permission guard",
                    severity=severity,
                    confidence=confidence,
                    platform="android",
                    layer="config",
                    description=(
                        f"{tag} {comp_name} is exported without a protecting permission. "
                        "Other apps on the device may invoke or query it directly."
                    ),
                    evidence=f"{tag} {comp_name} ({export_desc}; {missing_note})",
                    file_path=source_path,
                    component=comp_name,
                    remediation='Set android:exported="false" if the component is internal, or guard it with a signature-level android:permission (and both readPermission and writePermission for providers).',
                )
            )

    # StrandHogg / task hijacking checks on activities and activity-aliases.
    for tag in ("activity", "activity-alias"):
        for elem in application.findall(tag):
            if _is_bool_false(_android_attr(elem, "enabled")):
                continue
            comp_name = (_android_attr(elem, "name") or f"<{tag}>").strip()
            launch_mode = (_android_attr(elem, "launchMode") or "").strip()
            task_affinity = _android_attr(elem, "taskAffinity")
            allow_reparent = _is_bool_true(_android_attr(elem, "allowTaskReparenting"))
            reasons: list[str] = []
            if launch_mode in ("singleTask", "singleInstance", "2", "3", "4") and task_affinity != "":
                lm_label = {"2": "singleTask", "3": "singleInstance", "4": "singleInstancePerTask"}.get(launch_mode, launch_mode)
                reasons.append(f'launchMode="{lm_label}" without taskAffinity=""')
            if allow_reparent:
                reasons.append('allowTaskReparenting="true"')
            if reasons:
                findings.append(
                    _make_finding(
                        rule_id="android_manifest_strandhogg_task_hijacking",
                        title=f"Activity {comp_name} exposed to task hijacking (StrandHogg)",
                        severity="medium",
                        confidence="medium",
                        platform="android",
                        layer="config",
                        description=(
                            "Task affinity or reparenting settings can let a malicious app hijack "
                            "the activity task stack and display spoofed phishing screens."
                        ),
                        evidence=f"{tag} {comp_name} ({'; '.join(reasons)})",
                        file_path=source_path,
                        component=comp_name,
                        remediation='Set android:taskAffinity="" and remove android:allowTaskReparenting="true" on sensitive or singleTask activities.',
                    )
                )

            # Unverified browsable deep links / custom URL schemes.
            for intent_filter in elem.findall("intent-filter"):
                actions = {
                    (_android_attr(a, "name") or "").strip()
                    for a in intent_filter.findall("action")
                }
                categories = {
                    (_android_attr(c, "name") or "").strip()
                    for c in intent_filter.findall("category")
                }
                if (
                    "android.intent.action.VIEW" not in actions
                    or "android.intent.category.BROWSABLE" not in categories
                ):
                    continue
                auto_verify = _is_bool_true(_android_attr(intent_filter, "autoVerify"))
                data_elems = intent_filter.findall("data")
                schemes = sorted(
                    {
                        (_android_attr(d, "scheme") or "").strip()
                        for d in data_elems
                        if (_android_attr(d, "scheme") or "").strip()
                    }
                )
                if not schemes:
                    continue
                has_custom = any(s.lower() not in ("http", "https") for s in schemes)
                has_web_unverified = any(s.lower() in ("http", "https") for s in schemes) and not auto_verify
                if has_custom or has_web_unverified:
                    reason = (
                        "custom scheme can be claimed by any installed app"
                        if has_custom
                        else 'http/https deep link missing android:autoVerify="true"'
                    )
                    findings.append(
                        _make_finding(
                            rule_id="android_manifest_unverified_deeplink",
                            title=f"Unverified browsable deep link in {comp_name}",
                            severity="medium",
                            confidence="high",
                            platform="android",
                            layer="config",
                            description=(
                                f"Browsable intent-filter on {comp_name} uses schemes ({', '.join(schemes)}) "
                                f"without verified App Links ({reason})."
                            ),
                            evidence=f"{tag} {comp_name}: schemes={','.join(schemes)}; autoVerify={auto_verify}",
                            file_path=source_path,
                            component=comp_name,
                            remediation='Migrate sensitive deep links to HTTPS Android App Links with android:autoVerify="true" and a hosted assetlinks.json file.',
                        )
                    )

    # Weak custom <permission> definitions.
    for perm_elem in root.findall("permission"):
        perm_name = (_android_attr(perm_elem, "name") or "").strip()
        prot_level = (_android_attr(perm_elem, "protectionLevel") or "").strip().lower()
        if not perm_name:
            continue
        if prot_level in ("", "normal", "0", "0x0"):
            findings.append(
                _make_finding(
                    rule_id="android_manifest_weak_custom_permission",
                    title=f"Custom Android permission {perm_name} uses normal protectionLevel",
                    severity="medium",
                    confidence="high",
                    platform="android",
                    layer="config",
                    description=(
                        f"Custom permission {perm_name} is declared with protectionLevel="
                        f"{prot_level or 'normal'!r}. Any app on the device can request and obtain it automatically."
                    ),
                    evidence=f'permission {perm_name} protectionLevel="{prot_level or "default(normal)"}"',
                    file_path=source_path,
                    component=perm_name,
                    remediation='Set android:protectionLevel="signature" (or "signatureOrSystem") for internal custom permissions.',
                )
            )

    return findings


def analyze_file_provider_paths(
    xml_text: str,
    source_path: str = "res/xml/file_paths.xml",
) -> list[dict[str, Any]]:
    """Flag overly broad FileProvider path definitions (root-path or path='.')."""
    findings: list[dict[str, Any]] = []
    if not xml_text or not xml_text.strip():
        return findings
    try:
        root = _parse_xml_safely(xml_text)
    except (ET.ParseError, ValueError):
        return findings
    if root.tag != "paths":
        return findings

    broad_tags = {
        "root-path",
        "files-path",
        "cache-path",
        "external-path",
        "external-files-path",
        "external-cache-path",
        "external-media-path",
    }
    for child in list(root):
        tag = child.tag.rsplit("}", 1)[-1]
        if tag not in broad_tags:
            continue
        rel_path = (child.attrib.get("path") or "").strip()
        if tag == "root-path" or rel_path in ("", ".", "/", "./"):
            name = (child.attrib.get("name") or "").strip() or "(unnamed)"
            findings.append(
                _make_finding(
                    rule_id="android_fileprovider_broad_path",
                    title=f"Overly broad FileProvider <{tag}> exposes app storage",
                    severity="high",
                    confidence="high",
                    platform="android",
                    layer="config",
                    description=(
                        f"FileProvider entry <{tag} name=\"{name}\" path=\"{rel_path}\"> "
                        "can expose private files, databases, or shared preferences if combined with URI grants."
                    ),
                    evidence=f'<{tag} name="{name}" path="{rel_path}" />',
                    file_path=source_path,
                    component=name,
                    remediation='Replace <root-path> and path="." with a narrow subfolder such as <cache-path name="shared" path="shared/" />.',
                )
            )
    return findings


def _element_trusts_user_certs(config_elem: ET.Element) -> bool:
    for anchors in config_elem.findall("trust-anchors"):
        for cert in anchors.findall("certificates"):
            if (cert.attrib.get("src") or "").strip().lower() == "user":
                return True
    return False


def _pin_sets_without_expiration(config_elem: ET.Element) -> list[ET.Element]:
    missing: list[ET.Element] = []
    for pin_set in config_elem.findall("pin-set"):
        if not (pin_set.attrib.get("expiration") or "").strip():
            missing.append(pin_set)
    return missing


def analyze_network_security_config(
    xml_text: str,
    source_path: str = "res/xml/network_security_config.xml",
) -> list[dict[str, Any]]:
    """Inspect Android network_security_config.xml for cleartext, user CAs, and pins."""
    findings: list[dict[str, Any]] = []
    if not xml_text or not xml_text.strip():
        return findings

    try:
        root = _parse_xml_safely(xml_text)
    except (ET.ParseError, ValueError) as exc:
        return [
            _make_finding(
                rule_id="android_nsc_parse_error",
                title="network_security_config.xml could not be parsed",
                severity="info",
                confidence="low",
                platform="android",
                layer="config",
                description="Network security config XML failed to parse cleanly; review it manually.",
                evidence=str(exc),
                file_path=source_path,
                remediation="Decode res/xml/network_security_config.xml with apktool and verify cleartextTrafficPermitted and trust-anchors rules manually.",
            )
        ]

    for base_cfg in root.findall("base-config"):
        if _is_bool_true(base_cfg.attrib.get("cleartextTrafficPermitted")):
            findings.append(
                _make_finding(
                    rule_id="android_nsc_base_cleartext_permitted",
                    title="Network security config allows cleartext traffic globally",
                    severity="high",
                    confidence="high",
                    platform="android",
                    layer="config",
                    description="base-config sets cleartextTrafficPermitted=true for all domains.",
                    evidence='<base-config cleartextTrafficPermitted="true">',
                    file_path=source_path,
                    component="base-config",
                    remediation='Set cleartextTrafficPermitted="false" on <base-config> and scope any required local HTTP exceptions to loopback debug overrides.',
                )
            )
        if _element_trusts_user_certs(base_cfg):
            findings.append(
                _make_finding(
                    rule_id="android_nsc_base_trust_user_certs",
                    title="Network security config trusts user-installed CAs globally",
                    severity="high",
                    confidence="high",
                    platform="android",
                    layer="config",
                    description=(
                        "base-config includes <certificates src=\"user\"/>. Any user-installed CA "
                        "certificate can intercept TLS traffic in release builds."
                    ),
                    evidence='<base-config> trust-anchors includes <certificates src="user"/>',
                    file_path=source_path,
                    component="base-config",
                    remediation='Remove <certificates src="user"/> from <base-config> and place user CA trust only inside <debug-overrides>.',
                )
            )
        if _pin_sets_without_expiration(base_cfg):
            findings.append(
                _make_finding(
                    rule_id="android_nsc_pin_set_no_expiration",
                    title="Certificate pin-set omits expiration date",
                    severity="low",
                    confidence="high",
                    platform="android",
                    layer="config",
                    description=(
                        "A <pin-set> without an expiration attribute can lock out older clients "
                        "when certificates rotate."
                    ),
                    evidence="<base-config> contains <pin-set> without expiration",
                    file_path=source_path,
                    component="base-config",
                    remediation='Add an expiration="YYYY-MM-DD" attribute and a backup SPKI pin to the <pin-set> to prevent client lockout on rotation.',
                )
            )

    # Note: <debug-overrides> only applies when android:debuggable="true", so skip it here.
    for domain_cfg in root.findall(".//domain-config"):
        all_domains = [
            (dom.text or "").strip().lower()
            for dom in domain_cfg.findall("domain")
            if (dom.text or "").strip()
        ]
        non_loopback = [dom for dom in all_domains if dom not in LOOPBACK_HOSTS]
        scope_label = ", ".join(non_loopback or all_domains) or "domain-config"

        if _is_bool_true(domain_cfg.attrib.get("cleartextTrafficPermitted")):
            if non_loopback or not all_domains:
                findings.append(
                    _make_finding(
                        rule_id="android_nsc_domain_cleartext_permitted",
                        title="Network security config permits cleartext for specific domains",
                        severity="medium",
                        confidence="high",
                        platform="android",
                        layer="config",
                        description=(
                            "domain-config permits unencrypted HTTP traffic for non-loopback domains."
                        ),
                        evidence=f"cleartextTrafficPermitted=true for {scope_label}",
                        file_path=source_path,
                        component=scope_label,
                        remediation="Migrate the listed domains to HTTPS and remove cleartextTrafficPermitted=true from <domain-config>.",
                    )
                )

        if _element_trusts_user_certs(domain_cfg):
            findings.append(
                _make_finding(
                    rule_id="android_nsc_domain_trust_user_certs",
                    title="Network security config trusts user-installed CAs for domains",
                    severity="medium",
                    confidence="high",
                    platform="android",
                    layer="config",
                    description=(
                        "domain-config trusts user-installed CA certificates, weakening TLS validation "
                        "for those hosts in release builds."
                    ),
                    evidence=f'trust-anchors includes src="user" for {scope_label}',
                    file_path=source_path,
                    component=scope_label,
                    remediation='Remove <certificates src="user"/> from release <domain-config> entries and restrict it to <debug-overrides>.',
                )
            )

        if _pin_sets_without_expiration(domain_cfg):
            findings.append(
                _make_finding(
                    rule_id="android_nsc_pin_set_no_expiration",
                    title="Certificate pin-set omits expiration date",
                    severity="low",
                    confidence="high",
                    platform="android",
                    layer="config",
                    description=(
                        "A <pin-set> without an expiration attribute can lock out older clients "
                        "when certificates rotate."
                    ),
                    evidence=f"<domain-config> ({scope_label}) contains <pin-set> without expiration",
                    file_path=source_path,
                    component=scope_label,
                    remediation='Add an expiration="YYYY-MM-DD" attribute and a backup pin to this domain <pin-set> entry.',
                )
            )

    return findings


def analyze_ios_info_plist(
    plist_data: dict[str, Any],
    bundle_files: list[str],
    source_path: str = "Info.plist",
) -> list[dict[str, Any]]:
    """Inspect parsed iOS Info.plist contents and bundle file list for weaknesses."""
    if not isinstance(plist_data, dict):
        return []

    findings: list[dict[str, Any]] = []
    ats = plist_data.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        if ats.get("NSAllowsArbitraryLoads") is True:
            findings.append(
                _make_finding(
                    rule_id="ios_ats_allows_arbitrary_loads",
                    title="iOS ATS disables TLS enforcement globally",
                    severity="high",
                    confidence="high",
                    platform="ios",
                    layer="config",
                    description=(
                        "NSAllowsArbitraryLoads is true. The app allows plain HTTP and weaker TLS "
                        "connections across all domains."
                    ),
                    evidence="NSAppTransportSecurity.NSAllowsArbitraryLoads = true",
                    file_path=source_path,
                    component="NSAppTransportSecurity",
                    remediation="Remove NSAllowsArbitraryLoads or set it to false in Info.plist and serve all traffic over HTTPS with TLS 1.2+.",
                )
            )

        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            findings.append(
                _make_finding(
                    rule_id="ios_ats_allows_arbitrary_loads_web_content",
                    title="iOS ATS allows arbitrary loads in web content",
                    severity="medium",
                    confidence="high",
                    platform="ios",
                    layer="config",
                    description=(
                        "NSAllowsArbitraryLoadsInWebContent is true. WebViews can load unencrypted "
                        "HTTP content without ATS protection."
                    ),
                    evidence="NSAppTransportSecurity.NSAllowsArbitraryLoadsInWebContent = true",
                    file_path=source_path,
                    component="NSAppTransportSecurity",
                    remediation="Remove NSAllowsArbitraryLoadsInWebContent or set it to false and enforce HTTPS URLs in WebViews.",
                )
            )

        exceptions = ats.get("NSExceptionDomains")
        if isinstance(exceptions, dict):
            for domain_raw, cfg in sorted(exceptions.items()):
                if not isinstance(cfg, dict):
                    continue
                domain = str(domain_raw).strip()
                domain_lower = domain.lower()
                includes_subdomains = cfg.get("NSIncludesSubdomains") is True
                allows_http = (
                    cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True
                    or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True
                )
                no_pfs = (
                    cfg.get("NSExceptionRequiresForwardSecrecy") is False
                    or cfg.get("NSTemporaryExceptionRequiresForwardSecrecy") is False
                )
                min_tls = str(
                    cfg.get("NSExceptionMinimumTLSVersion")
                    or cfg.get("NSTemporaryExceptionMinimumTLSVersion")
                    or ""
                ).strip()
                weak_tls = min_tls in ("TLSv1.0", "TLSv1.1")
                is_wildcard = "*" in domain_lower

                if domain_lower in LOOPBACK_HOSTS and not includes_subdomains and not is_wildcard:
                    continue

                reasons: list[str] = []
                if is_wildcard:
                    reasons.append("wildcard domain")
                if allows_http:
                    reasons.append("allows insecure HTTP")
                if no_pfs:
                    reasons.append("disables forward secrecy")
                if weak_tls:
                    reasons.append(f"minimum TLS {min_tls}")
                if reasons and includes_subdomains:
                    reasons.append("includes subdomains")

                if reasons:
                    findings.append(
                        _make_finding(
                            rule_id="ios_ats_broad_exception_domain",
                            title="iOS ATS exception weakens transport security for domain",
                            severity="medium",
                            confidence="high",
                            platform="ios",
                            layer="config",
                            description=(
                                f"NSExceptionDomains entry for {domain} relaxes ATS protections "
                                f"({', '.join(reasons)})."
                            ),
                            evidence=f"{domain}: {', '.join(reasons)}",
                            file_path=source_path,
                            component=domain,
                            remediation="Remove the broad NSExceptionDomains entry or narrow it to specific hosts using TLS 1.2+, forward secrecy, and HTTPS only.",
                        )
                    )

    schemes: list[str] = []
    url_types = plist_data.get("CFBundleURLTypes")
    if isinstance(url_types, list):
        for entry in url_types:
            if not isinstance(entry, dict):
                continue
            raw_schemes = entry.get("CFBundleURLSchemes")
            if isinstance(raw_schemes, list):
                for scheme in raw_schemes:
                    text = str(scheme).strip()
                    if text:
                        schemes.append(text)

    unique_schemes = sorted(set(schemes))
    if unique_schemes:
        sample = ", ".join(unique_schemes[:MAX_URL_SCHEMES_SHOWN])
        extra_note = (
            f" (+{len(unique_schemes) - MAX_URL_SCHEMES_SHOWN} more)"
            if len(unique_schemes) > MAX_URL_SCHEMES_SHOWN
            else ""
        )
        findings.append(
            _make_finding(
                rule_id="ios_custom_url_schemes",
                title="iOS app registers custom URL schemes",
                severity="low",
                confidence="medium",
                platform="ios",
                layer="config",
                description=(
                    "Custom URL schemes are not bound to a verified domain and can be hijacked by "
                    "another app. Verify sensitive callbacks use Universal Links instead."
                ),
                evidence=f"CFBundleURLSchemes: {sample}{extra_note}",
                file_path=source_path,
                component="CFBundleURLTypes",
                remediation="Replace custom URL schemes for OAuth or sensitive deep links with Universal Links backed by an apple-app-site-association file.",
            )
        )

    has_privacy_manifest = any(
        PurePosixPath(path.replace("\\", "/")).name.lower() == "privacyinfo.xcprivacy"
        for path in bundle_files
    )
    if not has_privacy_manifest:
        findings.append(
            _make_finding(
                rule_id="ios_missing_privacy_manifest",
                title="iOS bundle is missing PrivacyInfo.xcprivacy",
                severity="low",
                confidence="high",
                platform="ios",
                layer="config",
                description=(
                    "No PrivacyInfo.xcprivacy manifest was found in the app bundle. Apple requires "
                    "a privacy manifest declaring tracking domains and required-reason API usage."
                ),
                evidence="PrivacyInfo.xcprivacy not present in bundle file list",
                file_path=source_path,
                component="bundle",
                remediation="Add a PrivacyInfo.xcprivacy manifest to the app target declaring tracking domains, collected data types, and required-reason API usage.",
            )
        )

    if plist_data.get("UIFileSharingEnabled") is True:
        findings.append(
            _make_finding(
                rule_id="ios_ui_file_sharing_enabled",
                title="iOS UIFileSharingEnabled exposes Documents directory",
                severity="medium",
                confidence="high",
                platform="ios",
                layer="config",
                description=(
                    "UIFileSharingEnabled is true. Files stored in the app Documents directory are "
                    "accessible via Finder or iTunes file sharing."
                ),
                evidence="UIFileSharingEnabled = true",
                file_path=source_path,
                component="UIFileSharingEnabled",
                remediation="Set UIFileSharingEnabled to false in Info.plist or move sensitive files out of Documents into Application Support with NSFileProtectionComplete.",
            )
        )

    if plist_data.get("LSSupportsOpeningDocumentsInPlace") is True:
        findings.append(
            _make_finding(
                rule_id="ios_open_documents_in_place",
                title="iOS LSSupportsOpeningDocumentsInPlace allows external editing",
                severity="low",
                confidence="high",
                platform="ios",
                layer="config",
                description="LSSupportsOpeningDocumentsInPlace lets other apps open and edit files inside this app's Documents directory.",
                evidence="LSSupportsOpeningDocumentsInPlace = true",
                file_path=source_path,
                component="LSSupportsOpeningDocumentsInPlace",
                remediation="Set LSSupportsOpeningDocumentsInPlace to false unless users must edit documents directly inside the app container.",
            )
        )

    query_schemes = plist_data.get("LSApplicationQueriesSchemes")
    if isinstance(query_schemes, list) and len(query_schemes) > 10:
        sample = ", ".join(str(s) for s in query_schemes[:12])
        findings.append(
            _make_finding(
                rule_id="ios_broad_url_query_schemes",
                title=f"Large LSApplicationQueriesSchemes list ({len(query_schemes)} schemes)",
                severity="low",
                confidence="medium",
                platform="ios",
                layer="config",
                description="Checking many installed app URL schemes can reveal user app habits and should stay limited to required integrations.",
                evidence=sample,
                file_path=source_path,
                component="LSApplicationQueriesSchemes",
                remediation="Remove unused entries from LSApplicationQueriesSchemes in Info.plist.",
            )
        )

    return findings


def analyze_entitlements_plist(
    entitlements: dict[str, Any],
    source_path: str = "entitlements.plist",
) -> list[dict[str, Any]]:
    """Inspect iOS code-signing or provisioning entitlements dictionary."""
    if not isinstance(entitlements, dict):
        return []

    findings: list[dict[str, Any]] = []
    if entitlements.get("get-task-allow") is True:
        findings.append(
            _make_finding(
                rule_id="ios_entitlement_get_task_allow",
                title="iOS app signed with get-task-allow enabled",
                severity="high",
                confidence="high",
                platform="ios",
                layer="config",
                description=(
                    "The get-task-allow entitlement permits debugger attachment and runtime "
                    "inspection. Release builds must set it to false."
                ),
                evidence="get-task-allow = true",
                file_path=source_path,
                component="get-task-allow",
                remediation="Re-sign the release build using a distribution provisioning profile that sets get-task-allow to false.",
            )
        )

    if entitlements.get("com.apple.security.get-task-allow") is True:
        findings.append(
            _make_finding(
                rule_id="ios_entitlement_security_get_task_allow",
                title="com.apple.security.get-task-allow is enabled",
                severity="high",
                confidence="high",
                platform="ios",
                layer="config",
                description=(
                    "com.apple.security.get-task-allow enables debugger attachment and should "
                    "never appear in production builds."
                ),
                evidence="com.apple.security.get-task-allow = true",
                file_path=source_path,
                component="com.apple.security.get-task-allow",
                remediation="Disable com.apple.security.get-task-allow in release entitlements and sign with a distribution profile.",
            )
        )

    keychain_groups = entitlements.get("keychain-access-groups")
    if isinstance(keychain_groups, list):
        broad_groups = [str(g).strip() for g in keychain_groups if "*" in str(g)]
        if broad_groups:
            findings.append(
                _make_finding(
                    rule_id="ios_entitlement_broad_keychain_access",
                    title="Wildcard keychain-access-groups entitlement",
                    severity="medium",
                    confidence="high",
                    platform="ios",
                    layer="config",
                    description=(
                        "Wildcard keychain access groups allow broader keychain item sharing "
                        "across apps signed by the same team than required."
                    ),
                    evidence=f"keychain-access-groups: {', '.join(broad_groups)}",
                    file_path=source_path,
                    component="keychain-access-groups",
                    remediation="Replace wildcard entries in keychain-access-groups with explicit app-identifier-prefixed group names.",
                )
            )

    assoc_domains = entitlements.get("com.apple.developer.associated-domains")
    if isinstance(assoc_domains, list):
        wildcard_domains = [str(d).strip() for d in assoc_domains if "*" in str(d)]
        if wildcard_domains:
            findings.append(
                _make_finding(
                    rule_id="ios_entitlement_wildcard_associated_domains",
                    title="Wildcard associated domains entitlement",
                    severity="medium",
                    confidence="high",
                    platform="ios",
                    layer="config",
                    description=(
                        "Wildcard associated domains widen Universal Links or shared web "
                        "credential scope beyond explicit hosts."
                    ),
                    evidence=f"associated-domains: {', '.join(wildcard_domains)}",
                    file_path=source_path,
                    component="com.apple.developer.associated-domains",
                    remediation="Replace wildcard associated-domains entries with explicit fully qualified hostnames owned by your organization.",
                )
            )

    return findings


def extract_embedded_mobileprovision_entitlements(
    mobileprovision_bytes: bytes,
) -> Optional[dict[str, Any]]:
    """Extract the Entitlements dict from a CMS-wrapped .mobileprovision file."""
    if not mobileprovision_bytes or not isinstance(mobileprovision_bytes, (bytes, bytearray)):
        return None

    data = bytes(mobileprovision_bytes)
    start = data.find(b"<?xml")
    if start == -1:
        start = data.find(b"<plist")
    end_marker = b"</plist>"
    end = data.find(end_marker, start) if start != -1 else -1
    if start == -1 or end == -1:
        return None

    xml_slice = data[start : end + len(end_marker)]
    if len(xml_slice) > MAX_PLIST_BYTES:
        return None
    if _ENTITY_DECL_RE.search(xml_slice):
        return None

    try:
        parsed = plistlib.loads(xml_slice)
    except (plistlib.InvalidFileException, ValueError, TypeError, OverflowError, expat.ExpatError):
        return None

    if not isinstance(parsed, dict):
        return None
    entitlements = parsed.get("Entitlements")
    if isinstance(entitlements, dict):
        return entitlements
    return None


def _run_tool(cmd: Sequence[str], timeout: int = MAX_SUBPROCESS_TIMEOUT) -> Optional[subprocess.CompletedProcess[str]]:
    try:
        return subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _parse_rabin2_info(output: str) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for line in output.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key, raw_val = parts[0].strip().lower(), parts[1].strip().lower()
        if raw_val in ("true", "false"):
            parsed[key] = raw_val == "true"
        else:
            parsed[key] = raw_val
    return parsed


def _native_hardening_findings(
    binary_path: Path,
    kind: str,
    checks: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    platform = "ios" if kind == "macho" else "android"
    fname = binary_path.name

    if checks.get("pie") is False:
        findings.append(
            _make_finding(
                rule_id=f"native_{kind}_no_pie",
                title=f"Native {kind.upper()} binary built without PIE/ASLR",
                severity="medium",
                confidence="high",
                platform=platform,
                layer="binary",
                description=(
                    "Position-independent executable (PIE) is disabled, reducing ASLR effectiveness "
                    "against memory corruption exploits."
                ),
                evidence=f"{fname}: pie=false",
                file_path=fname,
                component=fname,
                remediation="Rebuild the native binary with PIE enabled (-fPIE -pie for ELF or default MH_PIE linker flags for Mach-O).",
            )
        )

    if kind == "elf" and checks.get("nx") is False:
        findings.append(
            _make_finding(
                rule_id="native_elf_executable_stack",
                title="ELF binary enables an executable stack",
                severity="high",
                confidence="high",
                platform=platform,
                layer="binary",
                description="GNU_STACK is marked executable, making stack-based shellcode execution easier.",
                evidence=f"{fname}: nx=false",
                file_path=fname,
                component=fname,
                remediation="Rebuild the ELF library without executable stack flags (remove -z execstack and pass -z noexecstack to the linker).",
            )
        )

    if kind == "elf" and checks.get("relro") == "none":
        findings.append(
            _make_finding(
                rule_id="native_elf_no_relro",
                title="ELF binary built without RELRO",
                severity="medium",
                confidence="high",
                platform=platform,
                layer="binary",
                description="RELRO is disabled, leaving GOT entries writable at runtime.",
                evidence=f"{fname}: relro=none",
                file_path=fname,
                component=fname,
                remediation="Rebuild the ELF library with full RELRO enabled (-Wl,-z,relro,-z,now).",
            )
        )

    is_dart_aot = fname.lower() in ("libapp.so", "libflutter.so", "app")
    if checks.get("stack_canary") is False and not is_dart_aot:
        findings.append(
            _make_finding(
                rule_id=f"native_{kind}_no_stack_canary",
                title=f"Native {kind.upper()} binary missing stack canary",
                severity="low",
                confidence="medium",
                platform=platform,
                layer="binary",
                description="No stack canary symbol (__stack_chk_fail) was detected.",
                evidence=f"{fname}: stack_canary=false",
                file_path=fname,
                component=fname,
                remediation="Rebuild the native binary with stack protector enabled (-fstack-protector-strong).",
            )
        )

    if kind == "elf" and checks.get("page_align_16kb") is False:
        findings.append(
            _make_finding(
                rule_id="native_elf_not_16kb_aligned",
                title="ELF library not aligned for Android 15/16 16KB pages",
                severity="low",
                confidence="high",
                platform="android",
                layer="binary",
                description=(
                    "One or more PT_LOAD segments have alignment below 16384 bytes (0x4000). "
                    "Android 15/16 devices using 16KB memory pages require 16KB-aligned native libraries."
                ),
                evidence=f"{fname}: min_pt_load_align={checks.get('min_pt_load_align', 'unknown')}",
                file_path=fname,
                component=fname,
                remediation="Rebuild native libraries with NDK r28+ or linker flag -Wl,-z,max-page-size=16384.",
            )
        )

    if kind == "macho" and checks.get("encrypted") is False:
        findings.append(
            _make_finding(
                rule_id="native_macho_fairplay_unencrypted",
                title="iOS Mach-O binary is not FairPlay encrypted (cryptid=0)",
                severity="info",
                confidence="high",
                platform="ios",
                layer="binary",
                description=(
                    "LC_ENCRYPTION_INFO reports cryptid=0, meaning the binary is decrypted or ad-hoc signed. "
                    "Expected for test/sandbox builds, but App Store releases should carry FairPlay encryption."
                ),
                evidence=f"{fname}: encrypted=false (cryptid=0)",
                file_path=fname,
                component=fname,
                remediation="Confirm App Store distribution builds are encrypted via Apple FairPlay and apply runtime anti-tamper protections where required.",
            )
        )

    return findings


def _check_with_lief(binary_path: Path, kind: str) -> Optional[dict[str, Any]]:
    try:
        import lief  # type: ignore[import-not-found]
    except ImportError:
        return None

    try:
        binary = lief.parse(str(binary_path))
    except Exception:  # noqa: BLE001
        return None
    if binary is None:
        return None

    checks: dict[str, Any] = {}
    if kind == "elf":
        try:
            elf_type = str(getattr(binary.header, "file_type", "")).upper()
        except Exception:  # noqa: BLE001
            elf_type = ""
        if "DYN" in elf_type:
            # Shared objects (ET_DYN) are position-independent and match readelf Type: DYN.
            checks["pie"] = True
        elif "EXEC" in elf_type:
            checks["pie"] = False
        else:
            checks["pie"] = bool(getattr(binary, "is_pie", False))
        checks["nx"] = bool(getattr(binary, "has_nx", False))
        has_relro = False
        bind_now = False
        try:
            for seg in binary.segments:
                if "GNU_RELRO" in str(seg.type):
                    has_relro = True
            for entry in binary.dynamic_entries:
                tag_str = str(entry.tag)
                if "BIND_NOW" in tag_str:
                    bind_now = True
                if "FLAGS" in tag_str:
                    flags_str = str(getattr(entry, "flags_list", []))
                    if "BIND_NOW" in flags_str or "NOW" in flags_str:
                        bind_now = True
        except Exception:  # noqa: BLE001
            pass
        if has_relro and bind_now:
            checks["relro"] = "full"
        elif has_relro:
            checks["relro"] = "partial"
        else:
            checks["relro"] = "none"
        try:
            min_align: Optional[int] = None
            for seg in binary.segments:
                stype = str(seg.type)
                if "LOAD" in stype and "GNU_" not in stype:
                    align = int(getattr(seg, "alignment", 0) or 0)
                    if align > 0 and (min_align is None or align < min_align):
                        min_align = align
            if min_align is not None:
                checks["min_pt_load_align"] = min_align
                checks["page_align_16kb"] = min_align >= 0x4000
        except Exception:  # noqa: BLE001
            pass
        try:
            sym_names = {sym.name for sym in binary.symbols}
            checks["stack_canary"] = "__stack_chk_fail" in sym_names
        except Exception:  # noqa: BLE001
            checks["stack_canary"] = None
        return checks

    if kind == "macho":
        try:
            file_type = str(getattr(binary.header, "file_type", "")).upper()
            if "DYLIB" in file_type:
                # Embedded dynamic frameworks are inherently PIC; MH_PIE applies to MH_EXECUTE only.
                checks["pie"] = None
            else:
                flags = [str(f) for f in binary.header.flags_list]
                checks["pie"] = any("PIE" in f for f in flags)
        except Exception:  # noqa: BLE001
            checks["pie"] = None
        try:
            sym_names = {sym.name for sym in binary.symbols}
            checks["stack_canary"] = any("stack_chk_fail" in n for n in sym_names)
            checks["arc"] = any("objc_release" in n for n in sym_names)
        except Exception:  # noqa: BLE001
            checks["stack_canary"] = None
            checks["arc"] = None
        try:
            enc = getattr(binary, "encryption_info", None)
            checks["encrypted"] = bool(enc.crypt_id != 0) if enc is not None else None
        except Exception:  # noqa: BLE001
            checks["encrypted"] = None
        return checks

    return None


def _find_readelf_binary() -> Optional[str]:
    readelf_bin = shutil.which("readelf") or shutil.which("greadelf")
    if readelf_bin:
        return readelf_bin
    for cand in (
        "/opt/homebrew/opt/binutils/bin/readelf",
        "/opt/homebrew/opt/binutils/bin/greadelf",
        "/usr/local/opt/binutils/bin/readelf",
        "/usr/local/opt/binutils/bin/greadelf",
    ):
        if Path(cand).is_file():
            return cand
    return None


def _check_elf_with_readelf(binary_path: Path) -> Optional[dict[str, Any]]:
    readelf_bin = _find_readelf_binary()
    if not readelf_bin:
        return None
    proc = _run_tool([readelf_bin, "-W", "-h", "-l", "-d", "-s", str(binary_path)])
    if proc is None or proc.returncode != 0 or not proc.stdout:
        return None
    out = proc.stdout
    pie: Optional[bool] = None
    if re.search(r"Type:\s+DYN\b", out):
        pie = True
    elif re.search(r"Type:\s+EXEC\b", out):
        pie = False

    nx: Optional[bool] = None
    # Support both wide single-line output and wrapped two-line 64-bit GNU_STACK headers.
    stack_match = re.search(
        r"GNU_STACK\s+[^\n]+(?:\n[ \t]+0x[0-9a-fA-F]+\s+[^\n]+)?",
        out,
    )
    if stack_match:
        tokens = stack_match.group(0).split()
        # Flags appear right before alignment (typically second-to-last token, e.g. RW, RWE, RE).
        flags_token = tokens[-2] if len(tokens) >= 2 else ""
        nx = "E" not in flags_token

    has_relro = "GNU_RELRO" in out
    bind_now = "BIND_NOW" in out
    relro = "full" if (has_relro and bind_now) else ("partial" if has_relro else "none")
    stack_canary = "__stack_chk_fail" in out
    res_checks: dict[str, Any] = {"pie": pie, "nx": nx, "relro": relro, "stack_canary": stack_canary}
    load_aligns: list[int] = []
    for lm in re.finditer(r"^\s*LOAD\s+.*?\s+(0x[0-9a-fA-F]+)\s*$", out, re.MULTILINE):
        try:
            load_aligns.append(int(lm.group(1), 16))
        except ValueError:
            pass
    if load_aligns:
        min_align = min(load_aligns)
        res_checks["min_pt_load_align"] = min_align
        res_checks["page_align_16kb"] = min_align >= 0x4000
    return res_checks


def _check_macho_with_otool(binary_path: Path) -> Optional[dict[str, Any]]:
    hv = _run_tool(["otool", "-hv", str(binary_path)])
    if hv is None or hv.returncode != 0 or not hv.stdout:
        return None
    is_dylib = re.search(r"\bDYLIB\b", hv.stdout) is not None
    checks: dict[str, Any] = {
        "pie": None if is_dylib else ("PIE" in hv.stdout),
        "stack_canary": None,
        "arc": None,
        "encrypted": None,
    }
    iv = _run_tool(["otool", "-Iv", str(binary_path)])
    if iv is not None and iv.returncode == 0:
        checks["stack_canary"] = "___stack_chk_fail" in iv.stdout
        checks["arc"] = "_objc_release" in iv.stdout

    lc = _run_tool(["otool", "-l", str(binary_path)])
    if lc is not None and lc.returncode == 0:
        crypt_match = re.search(r"cryptid\s+(\d+)", lc.stdout)
        if crypt_match:
            checks["encrypted"] = crypt_match.group(1) != "0"
    return checks


def _check_with_rabin2(binary_path: Path, kind: str) -> Optional[dict[str, Any]]:
    proc = _run_tool(["rabin2", "-I", str(binary_path)])
    if proc is None or proc.returncode != 0 or not proc.stdout:
        return None
    info = _parse_rabin2_info(proc.stdout)
    if not info:
        return None
    checks: dict[str, Any] = {}
    if "pic" in info and isinstance(info["pic"], bool):
        checks["pie"] = info["pic"]
    if "canary" in info and isinstance(info["canary"], bool):
        checks["stack_canary"] = info["canary"]
    if kind == "elf":
        if "nx" in info and isinstance(info["nx"], bool):
            checks["nx"] = info["nx"]
        relro_val = info.get("relro")
        if isinstance(relro_val, str):
            checks["relro"] = "none" if relro_val == "no" else relro_val
    elif kind == "macho":
        if "crypto" in info and isinstance(info["crypto"], bool):
            checks["encrypted"] = info["crypto"]
    return checks


def check_native_binary_hardening(binary_path: Path, kind: str) -> dict[str, Any]:
    """Inspect ELF or Mach-O hardening flags via lief, rabin2, readelf, or otool."""
    target = Path(binary_path)
    norm_kind = kind.strip().lower().replace("-", "")
    result: dict[str, Any] = {
        "path": str(target),
        "kind": norm_kind,
        "tool_used": None,
        "checks": {},
        "findings": [],
        "gaps": [],
    }
    if norm_kind not in ("elf", "macho"):
        result["gaps"].append(f"Unsupported native binary kind: {kind}")
        return result
    if not target.is_file():
        result["gaps"].append(f"Native binary not found for hardening check: {target.name}")
        return result

    checks = _check_with_lief(target, norm_kind)
    if checks is not None:
        result["tool_used"] = "lief"
        result["checks"] = checks
        result["findings"] = _native_hardening_findings(target, norm_kind, checks)
        return result

    fallback_order = (
        ("rabin2", "readelf") if norm_kind == "elf" else ("otool", "rabin2")
    )
    available_fallbacks = [
        tool
        for tool in fallback_order
        if (tool == "readelf" and _find_readelf_binary() is not None) or shutil.which(tool)
    ]
    for tool in available_fallbacks:
        if tool == "rabin2":
            checks = _check_with_rabin2(target, norm_kind)
        elif tool == "readelf":
            checks = _check_elf_with_readelf(target)
        else:
            checks = _check_macho_with_otool(target)
        if checks is not None:
            result["tool_used"] = tool
            result["checks"] = checks
            result["findings"] = _native_hardening_findings(target, norm_kind, checks)
            return result

    if not available_fallbacks:
        needed = "lief, rabin2, or readelf" if norm_kind == "elf" else "lief, otool, or rabin2"
        result["gaps"].append(
            f"Native {norm_kind.upper()} hardening check skipped for {target.name}: "
            f"none of {needed} is installed."
        )
    else:
        result["gaps"].append(
            f"Native {norm_kind.upper()} hardening check failed to parse {target.name} "
            f"using {', '.join(available_fallbacks)}."
        )
    return result


def _is_symlink_zipinfo(info: zipfile.ZipInfo) -> bool:
    return ((info.external_attr >> 16) & _S_IFMT) == _S_IFLNK


def _normalize_member_parts(member_name: str) -> tuple[str, ...]:
    if not member_name or "\x00" in member_name:
        raise _ArchiveSafetyError(f"Unsafe ZIP member name: {member_name!r}")
    if member_name.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(member_name):
        raise _ArchiveSafetyError(f"Unsafe absolute ZIP member path: {member_name}")
    normalized = member_name.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise _ArchiveSafetyError(f"Zip Slip traversal rejected for member: {member_name}")
    if not parts:
        raise _ArchiveSafetyError(f"Empty ZIP member path: {member_name!r}")
    return tuple(parts)


def _safe_zip_member_path(work_dir: Path, member_name: str) -> Path:
    parts = _normalize_member_parts(member_name)
    work_root = work_dir.resolve()
    candidate = (work_root / Path(*parts)).resolve()
    try:
        candidate.relative_to(work_root)
    except ValueError as exc:
        raise _ArchiveSafetyError(f"Zip Slip escape rejected for member: {member_name}") from exc
    if candidate == work_root:
        raise _ArchiveSafetyError(f"ZIP member resolves to extraction root: {member_name}")
    return candidate


def _safe_read_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    max_entry_bytes: int,
    budget: _ReadBudget,
) -> bytes:
    _normalize_member_parts(info.filename)
    if _is_symlink_zipinfo(info):
        raise _ArchiveSafetyError(f"Unsafe symlink ZIP member skipped: {info.filename}")
    if info.file_size > max_entry_bytes:
        raise _ArchiveSafetyError(
            f"ZIP member exceeds size cap ({info.file_size} > {max_entry_bytes}): {info.filename}"
        )

    limit = min(max_entry_bytes, budget.remaining)
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as stream:
        while True:
            to_read = min(_READ_CHUNK_BYTES, limit - total + 1)
            chunk = stream.read(to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_entry_bytes:
                raise _ArchiveSafetyError(
                    f"ZIP member expanded past size cap ({max_entry_bytes}): {info.filename}"
                )
            if total > budget.remaining:
                raise _ArchiveSafetyError(
                    f"Archive read budget exceeded while reading {info.filename}."
                )
            chunks.append(chunk)
    budget.consume(total)
    return b"".join(chunks)


def _safe_extract_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    dest_dir: Path,
    max_entry_bytes: int,
    budget: _ReadBudget,
) -> Path:
    dest_path = _safe_zip_member_path(dest_dir, info.filename)
    payload = _safe_read_zip_member(zf, info, max_entry_bytes, budget)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_bytes(payload)
    return dest_path


def _looks_like_text_xml(raw: bytes) -> bool:
    stripped = raw.lstrip(b"\xef\xbb\xbf\r\n\t ")
    return stripped.startswith(b"<")


def _attach_artifact(findings: list[dict[str, Any]], artifact_name: str) -> list[dict[str, Any]]:
    for item in findings:
        loc = item.get("location")
        if isinstance(loc, dict):
            loc["artifact"] = artifact_name
    return findings


def _detect_android_frameworks(
    zf: zipfile.ZipFile,
    entries_by_posix: dict[str, zipfile.ZipInfo],
    budget: _ReadBudget,
    gaps: list[str],
) -> tuple[set[str], list[str], bool]:
    platforms: set[str] = {"android"}
    frameworks: list[str] = []
    hermes_bytecode = False

    lowered_keys = [name.lower() for name in entries_by_posix]
    if any(
        k.endswith("/libflutter.so")
        or k.endswith("/libapp.so")
        or k == "libflutter.so"
        or k == "libapp.so"
        or "flutter_assets/" in k
        for k in lowered_keys
    ):
        platforms.add("flutter")
        frameworks.append("flutter")

    if any(
        k.endswith("/libhermes.so")
        or k.endswith("/libreactnativejni.so")
        or k.endswith("/libreactnative.so")
        or k.endswith("assets/index.android.bundle")
        for k in lowered_keys
    ):
        platforms.add("react-native")
        frameworks.append("react-native")

    for posix_name, info in entries_by_posix.items():
        lower = posix_name.lower()
        if lower.endswith("assets/index.android.bundle") or lower.endswith(".hbc"):
            try:
                head = _safe_read_zip_member(zf, info, MAX_BINARY_HEADER_BYTES, budget)
            except _ArchiveSafetyError:
                # Bundles are typically larger than 64 bytes; peek only the header safely.
                try:
                    with zf.open(info, "r") as stream:
                        head = stream.read(len(HERMES_MAGIC))
                except (OSError, zipfile.BadZipFile):
                    head = b""
            if head.startswith(HERMES_MAGIC):
                hermes_bytecode = True
                platforms.add("react-native")
                if "react-native" not in frameworks:
                    frameworks.append("react-native")

    has_capacitor = any(
        "assets/public/" in k or k.endswith("capacitor.config.json")
        for k in lowered_keys
    )
    has_cordova = any(
        k.endswith("assets/www/cordova.js") or k.endswith("www/cordova.js")
        for k in lowered_keys
    )
    if has_capacitor:
        platforms.add("capacitor")
        frameworks.append("capacitor")
    elif has_cordova:
        platforms.add("capacitor")
        frameworks.append("cordova")

    return platforms, _dedupe_preserve(frameworks), hermes_bytecode


def _select_safe_entries(
    zf: zipfile.ZipFile,
    gaps: list[str],
) -> dict[str, zipfile.ZipInfo]:
    entries: dict[str, zipfile.ZipInfo] = {}
    infos = zf.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        gaps.append(
            f"Archive entry count ({len(infos)}) exceeded limit ({MAX_ARCHIVE_ENTRIES}); "
            "remaining entries were skipped."
        )
        infos = infos[:MAX_ARCHIVE_ENTRIES]

    unsafe_count = 0
    for info in infos:
        if info.is_dir():
            continue
        try:
            parts = _normalize_member_parts(info.filename)
        except _ArchiveSafetyError:
            unsafe_count += 1
            continue
        if _is_symlink_zipinfo(info):
            unsafe_count += 1
            continue
        entries["/".join(parts)] = info

    if unsafe_count:
        gaps.append(
            f"Skipped {unsafe_count} unsafe archive member(s) (Zip Slip traversal, absolute path, or symlink)."
        )
    return entries


def _find_nsc_xml_name(manifest_xml: str) -> Optional[str]:
    try:
        root = _parse_xml_safely(manifest_xml)
    except (ET.ParseError, ValueError):
        return None
    app = root.find("application")
    if app is None:
        return None
    raw_ref = (_android_attr(app, "networkSecurityConfig") or "").strip()
    match = _XML_REF_RE.match(raw_ref)
    if match:
        return f"{match.group(1)}.xml"
    return None


def _prioritize_native_libs(
    names: list[str],
    ext: str,
    limit: int = MAX_NATIVE_BINARIES_PER_ARTIFACT,
) -> list[str]:
    if limit <= 0:
        return []

    def _rank(path: str) -> tuple[int, str]:
        lower = path.lower()
        if "libapp.so" in lower or "app.framework/" in lower:
            return (0, path)
        if "libflutter.so" in lower or "flutter.framework/" in lower:
            return (1, path)
        if "libhermes.so" in lower:
            return (2, path)
        if "arm64-v8a" in lower:
            return (3, path)
        return (4, path)

    filtered = [n for n in names if n.lower().endswith(ext)]
    return sorted(filtered, key=_rank)[:limit]


def _inspect_android_archive(
    archive_path: Path,
    work_dir: Path,
    *,
    artifact_label: str,
    prefix: str = "",
    degraded_reason: Optional[str] = None,
    depth: str = "standard",
) -> dict[str, Any]:
    cfg = DEPTH_CONFIG[depth]
    platforms: set[str] = {"android"}
    frameworks: list[str] = []
    findings: list[dict[str, Any]] = []
    gaps: list[str] = []
    hardening_results: list[dict[str, Any]] = []
    hermes_bytecode = False
    package_name: Optional[str] = None
    tools_available = {name: shutil.which(name) is not None for name in OPTIONAL_ANDROID_TOOLS}
    budget = _ReadBudget()

    if degraded_reason:
        gaps.append(degraded_reason)

    with zipfile.ZipFile(archive_path, "r") as zf:
        entries = _select_safe_entries(zf, gaps)
        det_platforms, det_frameworks, hermes_bytecode = _detect_android_frameworks(
            zf, entries, budget, gaps
        )
        platforms.update(det_platforms)
        frameworks.extend(det_frameworks)

        manifest_candidates = [
            f"{prefix}manifest/AndroidManifest.xml" if prefix else "AndroidManifest.xml",
            "AndroidManifest.xml",
            "base/manifest/AndroidManifest.xml",
        ]
        manifest_key = next((k for k in manifest_candidates if k in entries), None)
        manifest_xml_text: Optional[str] = None
        if manifest_key:
            try:
                raw_manifest = _safe_read_zip_member(
                    zf, entries[manifest_key], MAX_TEXT_ENTRY_BYTES, budget
                )
            except _ArchiveSafetyError as exc:
                gaps.append(str(exc))
                raw_manifest = b""

            if raw_manifest and _looks_like_text_xml(raw_manifest):
                manifest_xml_text = raw_manifest.decode("utf-8", errors="replace")
            elif raw_manifest:
                decoded_axml = decode_axml_to_xml(raw_manifest)
                if decoded_axml:
                    manifest_xml_text = decoded_axml
                elif tools_available["apktool"]:
                    apktool_out = work_dir / "apktool"
                    fw_dir = work_dir / "apktool-framework"
                    fw_dir.mkdir(parents=True, exist_ok=True)
                    proc = _run_tool(
                        ["apktool", "d", "-f", "-s", "-p", str(fw_dir), "-o", str(apktool_out), str(archive_path)],
                        timeout=60,
                    )
                    decoded_manifest = apktool_out / "AndroidManifest.xml"
                    if proc is not None and proc.returncode == 0 and decoded_manifest.is_file():
                        manifest_xml_text = decoded_manifest.read_text(encoding="utf-8", errors="replace")
                    else:
                        gaps.append("apktool failed to decode binary AndroidManifest.xml.")
                else:
                    gaps.append(
                        "apktool not installed: binary AndroidManifest.xml could not be decoded locally."
                    )

        if manifest_xml_text:
            try:
                root = _parse_xml_safely(manifest_xml_text)
                pkg = (root.attrib.get("package") or "").strip()
                if pkg:
                    package_name = pkg
            except (ET.ParseError, ValueError):
                pass
            findings.extend(
                analyze_android_manifest_xml(manifest_xml_text, source_path=manifest_key or "AndroidManifest.xml")
            )

        # Inspect network_security_config.xml (explicit reference plus default/res/xml scan).
        nsc_keys: list[str] = []
        ref_name: Optional[str] = None
        if manifest_xml_text:
            ref_name = _find_nsc_xml_name(manifest_xml_text)
            if ref_name:
                ref_xml = ref_name if ref_name.lower().endswith(".xml") else f"{ref_name}.xml"
                for cand in (f"{prefix}res/xml/{ref_xml}", f"res/xml/{ref_xml}", f"base/res/xml/{ref_xml}"):
                    if cand in entries:
                        nsc_keys.append(cand)
        for key in entries:
            lower = key.lower()
            if "/res/xml/" in f"/{lower}" and lower.endswith("network_security_config.xml"):
                nsc_keys.append(key)

        nsc_parsed = False
        binary_nsc_keys: list[str] = []
        for key in _dedupe_preserve(nsc_keys):
            try:
                raw_nsc = _safe_read_zip_member(zf, entries[key], MAX_TEXT_ENTRY_BYTES, budget)
            except _ArchiveSafetyError as exc:
                gaps.append(str(exc))
                continue
            if _looks_like_text_xml(raw_nsc):
                findings.extend(
                    analyze_network_security_config(
                        raw_nsc.decode("utf-8", errors="replace"),
                        source_path=key,
                    )
                )
                nsc_parsed = True
            elif raw_nsc:
                decoded_nsc = decode_axml_to_xml(raw_nsc)
                if decoded_nsc:
                    findings.extend(
                        analyze_network_security_config(decoded_nsc, source_path=key)
                    )
                    nsc_parsed = True
                else:
                    binary_nsc_keys.append(key)

        # Fall back to apktool-decoded NSC XML when archive NSC was absent or binary AXML.
        if not nsc_parsed:
            apktool_xml_dir = work_dir / "apktool" / "res" / "xml"
            decoded_candidates: list[str] = []
            if ref_name:
                ref_xml = ref_name if ref_name.lower().endswith(".xml") else f"{ref_name}.xml"
                decoded_candidates.append(ref_xml)
            decoded_candidates.append("network_security_config.xml")
            resolved_xml_dir = apktool_xml_dir.resolve()
            for cand_name in _dedupe_preserve(decoded_candidates):
                if "/" in cand_name or "\\" in cand_name or cand_name in (".", ".."):
                    continue
                cand_path = apktool_xml_dir / cand_name
                if not cand_path.is_file():
                    continue
                try:
                    cand_path.resolve().relative_to(resolved_xml_dir)
                except ValueError:
                    continue
                findings.extend(
                    analyze_network_security_config(
                        cand_path.read_text(encoding="utf-8", errors="replace"),
                        source_path=f"res/xml/{cand_name}",
                    )
                )
                nsc_parsed = True
                break

        if not nsc_parsed and binary_nsc_keys:
            gaps.append(
                "Binary network security config could not be decoded locally: "
                f"{', '.join(_dedupe_preserve(binary_nsc_keys))}."
            )

        # Inspect FileProvider path definitions inside res/xml/*path*.xml.
        fp_keys = [
            key
            for key in entries
            if "/res/xml/" in f"/{key.lower()}"
            and "path" in PurePosixPath(key.lower()).name
            and key.lower().endswith(".xml")
        ]
        for key in _dedupe_preserve(fp_keys)[:10]:
            try:
                raw_fp = _safe_read_zip_member(zf, entries[key], MAX_TEXT_ENTRY_BYTES, budget)
            except _ArchiveSafetyError as exc:
                gaps.append(str(exc))
                continue
            fp_xml = ""
            if _looks_like_text_xml(raw_fp):
                fp_xml = raw_fp.decode("utf-8", errors="replace")
            elif raw_fp:
                fp_xml = decode_axml_to_xml(raw_fp) or ""
            if fp_xml:
                findings.extend(analyze_file_provider_paths(fp_xml, source_path=key))

        # In deep mode, run apktool when installed even if AXML decoded the manifest,
        # so extra res/xml files are decoded locally.
        apktool_out = work_dir / "apktool"
        if cfg["run_apktool"] and tools_available["apktool"] and not (apktool_out / "AndroidManifest.xml").is_file():
            fw_dir = work_dir / "apktool-framework"
            fw_dir.mkdir(parents=True, exist_ok=True)
            proc = _run_tool(
                ["apktool", "d", "-f", "-s", "-p", str(fw_dir), "-o", str(apktool_out), str(archive_path)],
                timeout=60,
            )
            if proc is None or proc.returncode != 0:
                gaps.append("apktool deep resource decode did not complete cleanly.")

        # Scan bundled Flutter assets for secrets, .env files, source maps, and debug blobs.
        findings.extend(
            _inspect_flutter_assets(
                zf,
                entries,
                platform="android",
                budget=budget,
                gaps=gaps,
                max_scan_bytes=cfg["flutter_asset_scan_bytes"],
                scan_urls=cfg["scan_asset_urls"],
            )
        )

        # Extract and inspect a bounded set of native .so libraries.
        if cfg["native_so_limit"] > 0:
            native_dir = work_dir / "native"
            for so_key in _prioritize_native_libs(list(entries.keys()), ".so", limit=cfg["native_so_limit"]):
                try:
                    extracted = _safe_extract_zip_member(
                        zf, entries[so_key], native_dir, MAX_NATIVE_EXTRACT_BYTES, budget
                    )
                except _ArchiveSafetyError as exc:
                    gaps.append(str(exc))
                    continue
                hardening = check_native_binary_hardening(extracted, "elf")
                hardening_results.append(hardening)
                findings.extend(hardening["findings"])
                gaps.extend(hardening["gaps"])

    if depth == "quick":
        gaps.append(
            "Scan ran at depth=quick: native library hardening, embedded frameworks, and apktool/apksigner checks were skipped."
        )
    else:
        if not tools_available["apktool"]:
            gaps.append("apktool not installed: resource decoding skipped.")
        if not tools_available["jadx"]:
            gaps.append("jadx not installed: Java/Kotlin bytecode decompilation skipped.")
        if not tools_available["apkid"]:
            gaps.append("apkid not installed: packer and obfuscator fingerprinting skipped.")
        if cfg["run_apksigner"]:
            apk_sig_info: dict[str, Any] = {"schemes": []}
            if archive_path.suffix.lower() == ".apk":
                apk_sig_info = _inspect_apk_signing_block(archive_path)
            if not tools_available["apksigner"]:
                gaps.append("apksigner not installed: APK signature verification skipped.")
                if archive_path.suffix.lower() == ".apk" and not apk_sig_info["schemes"]:
                    findings.append(
                        _make_finding(
                            rule_id="android_apk_missing_v2_v3_signature",
                            title="APK missing APK Signature Scheme v2/v3 block",
                            severity="medium",
                            confidence="medium",
                            platform="android",
                            layer="binary",
                            description="No APK Signing Block v2/v3/v3.1 was detected. Legacy JAR v1 signing alone is vulnerable to Janus and ZIP manipulation attacks.",
                            evidence="APK Sig Block 42 not present",
                            file_path=artifact_label,
                            component="signing",
                            remediation="Sign release APKs with APK Signature Scheme v2 and v3 via apksigner or Gradle signingConfigs.",
                        )
                    )
            elif archive_path.suffix.lower() == ".apk":
                sig_proc = _run_tool(["apksigner", "verify", "--verbose", "--print-certs", str(archive_path)])
                if sig_proc is not None and sig_proc.returncode != 0:
                    gaps.append("apksigner verification failed for artifact.")
                elif sig_proc is not None and sig_proc.stdout:
                    v2_ok = "Verified using v2 scheme" in sig_proc.stdout and "true" in sig_proc.stdout
                    v3_ok = "Verified using v3 scheme" in sig_proc.stdout and "true" in sig_proc.stdout
                    if not v2_ok and not v3_ok and not apk_sig_info["schemes"]:
                        findings.append(
                            _make_finding(
                                rule_id="android_apk_missing_v2_v3_signature",
                                title="APK missing APK Signature Scheme v2/v3",
                                severity="medium",
                                confidence="high",
                                platform="android",
                                layer="binary",
                                description="apksigner verified without v2 or v3 scheme protection.",
                                evidence="v2=false; v3=false",
                                file_path=artifact_label,
                                component="signing",
                                remediation="Enable v2 and v3 signing in release signingConfigs.",
                            )
                        )

    _attach_artifact(findings, artifact_label)
    return {
        "platforms": platforms,
        "frameworks": _dedupe_preserve(frameworks),
        "hermes_bytecode": hermes_bytecode,
        "package_name": package_name,
        "findings": findings,
        "gaps": _dedupe_preserve(gaps),
        "native_hardening": hardening_results,
        "tools_available": tools_available,
        "degraded_mode": bool(degraded_reason),
    }


def _inspect_apk_signing_block(apk_path: Path) -> dict[str, Any]:
    """Pure-Python parser detecting APK Signing Block v2/v3/v3.1 schemes."""
    schemes: list[str] = []
    try:
        size = apk_path.stat().st_size
        if size < 64:
            return {"schemes": schemes}
        with apk_path.open("rb") as fh:
            tail_len = min(size, 65558)
            fh.seek(size - tail_len)
            tail = fh.read(tail_len)
            eocd_pos = tail.rfind(b"PK\x05\x06")
            if eocd_pos < 0 or eocd_pos + 20 > len(tail):
                return {"schemes": schemes}
            cd_offset = struct.unpack_from("<I", tail, eocd_pos + 16)[0]
            if cd_offset < 32 or cd_offset > size:
                return {"schemes": schemes}
            fh.seek(cd_offset - 24)
            sig_footer = fh.read(24)
            if len(sig_footer) != 24 or sig_footer[8:] != b"APK Sig Block 42":
                return {"schemes": schemes}
            block_size = struct.unpack_from("<Q", sig_footer, 0)[0]
            block_start = cd_offset - block_size - 8
            if block_start < 0 or block_size > 16 * 1024 * 1024:
                return {"schemes": schemes}
            fh.seek(block_start + 8)
            block = fh.read(block_size - 24)
            pos = 0
            while pos + 12 <= len(block):
                pair_len = struct.unpack_from("<Q", block, pos)[0]
                pos += 8
                if pair_len < 4 or pos + pair_len > len(block):
                    break
                pair_id = struct.unpack_from("<I", block, pos)[0]
                pos += pair_len
                if pair_id == 0x7109871A:
                    schemes.append("v2")
                elif pair_id == 0xF05368C0:
                    schemes.append("v3")
                elif pair_id == 0x1B93AD61:
                    schemes.append("v3.1")
    except OSError:
        return {"schemes": schemes}
    return {"schemes": sorted(set(schemes))}


def _sha256_file(path: Path) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _inspect_bundle_container(
    container_path: Path,
    work_dir: Path,
    *,
    artifact_label: str,
    depth: str = "standard",
) -> dict[str, Any]:
    """Inspect .xapk or .apks archive by safely extracting inner APKs (depth cap 1)."""
    platforms: set[str] = {"android"}
    frameworks: list[str] = []
    findings: list[dict[str, Any]] = []
    gaps: list[str] = []
    hardening_results: list[dict[str, Any]] = []
    hermes_bytecode = False
    package_name: Optional[str] = None
    tools_available: dict[str, bool] = {name: shutil.which(name) is not None for name in OPTIONAL_ANDROID_TOOLS}
    budget = _ReadBudget()
    splits_dir = work_dir / "splits"

    inner_apks: list[Path] = []
    with zipfile.ZipFile(container_path, "r") as zf:
        entries = _select_safe_entries(zf, gaps)
        if "manifest.json" in entries:
            try:
                raw_json = _safe_read_zip_member(
                    zf, entries["manifest.json"], MAX_TEXT_ENTRY_BYTES, budget
                )
                meta = json.loads(raw_json.decode("utf-8", errors="replace"))
                if isinstance(meta, dict) and meta.get("package_name"):
                    package_name = str(meta["package_name"]).strip()
            except (_ArchiveSafetyError, json.JSONDecodeError, ValueError) as exc:
                gaps.append(f"Container manifest.json could not be read: {exc}")

        apk_keys = sorted(
            (k for k in entries if k.lower().endswith(".apk")),
            key=lambda k: (0 if ("base" in k.lower() or "master" in k.lower() or (package_name and package_name.lower() in k.lower())) else 1, k),
        )
        for idx, apk_key in enumerate(apk_keys):
            try:
                extracted = _safe_extract_zip_member(
                    zf, entries[apk_key], splits_dir, MAX_NESTED_APK_BYTES, budget
                )
                inner_apks.append(extracted)
            except _ArchiveSafetyError as exc:
                gaps.append(str(exc))
            if idx >= 4:
                if len(apk_keys) > 5:
                    gaps.append(f"Inspected first 5 of {len(apk_keys)} inner APKs in container.")
                break

    if not inner_apks:
        gaps.append("No inner APK files found inside container archive.")
        return {
            "platforms": platforms,
            "frameworks": frameworks,
            "hermes_bytecode": hermes_bytecode,
            "package_name": package_name,
            "findings": findings,
            "gaps": _dedupe_preserve(gaps),
            "native_hardening": hardening_results,
            "tools_available": tools_available,
            "degraded_mode": True,
        }

    for idx, inner_apk in enumerate(inner_apks):
        try:
            sub = _inspect_android_archive(
                inner_apk,
                work_dir / f"inner_{idx}",
                artifact_label=artifact_label,
                depth=depth,
            )
        except zipfile.BadZipFile:
            gaps.append(f"Inner APK is not a valid ZIP archive: {inner_apk.name}")
            continue
        platforms.update(sub["platforms"])
        frameworks.extend(sub["frameworks"])
        hermes_bytecode = hermes_bytecode or sub["hermes_bytecode"]
        if not package_name and sub["package_name"]:
            package_name = sub["package_name"]
        findings.extend(sub["findings"])
        gaps.extend(sub["gaps"])
        hardening_results.extend(sub["native_hardening"])

    return {
        "platforms": platforms,
        "frameworks": _dedupe_preserve(frameworks),
        "hermes_bytecode": hermes_bytecode,
        "package_name": package_name,
        "findings": findings,
        "gaps": _dedupe_preserve(gaps),
        "native_hardening": hardening_results,
        "tools_available": tools_available,
        "degraded_mode": False,
    }


def _find_ipa_app_prefix(entries: dict[str, zipfile.ZipInfo]) -> Optional[str]:
    for key in sorted(entries):
        parts = key.split("/")
        if len(parts) >= 2 and parts[0].lower() == "payload" and parts[1].lower().endswith(".app"):
            return f"{parts[0]}/{parts[1]}/"
    return None


def _inspect_ipa_archive(
    ipa_path: Path,
    work_dir: Path,
    *,
    artifact_label: str,
    depth: str = "standard",
) -> dict[str, Any]:
    cfg = DEPTH_CONFIG[depth]
    platforms: set[str] = {"ios"}
    frameworks: list[str] = []
    findings: list[dict[str, Any]] = []
    gaps: list[str] = []
    hardening_results: list[dict[str, Any]] = []
    hermes_bytecode = False
    bundle_id: Optional[str] = None
    tools_available = {name: shutil.which(name) is not None for name in OPTIONAL_IOS_TOOLS}
    budget = _ReadBudget()

    with zipfile.ZipFile(ipa_path, "r") as zf:
        entries = _select_safe_entries(zf, gaps)
        bundle_files = sorted(entries.keys())
        app_prefix = _find_ipa_app_prefix(entries)
        if not app_prefix:
            gaps.append("No Payload/*.app directory found inside IPA archive.")
            return {
                "platforms": platforms,
                "frameworks": frameworks,
                "hermes_bytecode": False,
                "bundle_id": None,
                "findings": [],
                "gaps": _dedupe_preserve(gaps),
                "native_hardening": [],
                "tools_available": tools_available,
                "degraded_mode": True,
            }

        lowered_keys = [k.lower() for k in bundle_files]
        if any(
            "flutter.framework" in k or "app.framework" in k or "flutter_assets/" in k
            for k in lowered_keys
        ):
            platforms.add("flutter")
            frameworks.append("flutter")

        if any("hermes.framework" in k or k.endswith("/main.jsbundle") for k in lowered_keys):
            platforms.add("react-native")
            frameworks.append("react-native")

        for key in bundle_files:
            lower = key.lower()
            if lower.endswith("/main.jsbundle") or lower.endswith(".hbc"):
                try:
                    with zf.open(entries[key], "r") as stream:
                        head = stream.read(len(HERMES_MAGIC))
                except (OSError, zipfile.BadZipFile):
                    head = b""
                if head.startswith(HERMES_MAGIC):
                    hermes_bytecode = True
                    platforms.add("react-native")
                    if "react-native" not in frameworks:
                        frameworks.append("react-native")

        if any("public/capacitor.config.json" in k or "/public/index.html" in k for k in lowered_keys):
            platforms.add("capacitor")
            frameworks.append("capacitor")
        elif any("/www/cordova.js" in k for k in lowered_keys):
            platforms.add("capacitor")
            frameworks.append("cordova")

        info_key = f"{app_prefix}Info.plist"
        plist_data: Optional[dict[str, Any]] = None
        executable_name: Optional[str] = None
        if info_key in entries:
            try:
                raw_plist = _safe_read_zip_member(
                    zf, entries[info_key], MAX_PLIST_BYTES, budget
                )
                if _ENTITY_DECL_RE.search(raw_plist):
                    raise ValueError("Info.plist contains disallowed ENTITY declarations.")
                parsed_plist = plistlib.loads(raw_plist)
                if isinstance(parsed_plist, dict):
                    plist_data = parsed_plist
                    raw_bid = parsed_plist.get("CFBundleIdentifier")
                    if raw_bid:
                        bundle_id = str(raw_bid).strip()
                    raw_exec = parsed_plist.get("CFBundleExecutable")
                    if raw_exec:
                        executable_name = str(raw_exec).strip()
                    findings.extend(
                        analyze_ios_info_plist(parsed_plist, bundle_files, source_path=info_key)
                    )
            except (_ArchiveSafetyError, plistlib.InvalidFileException, ValueError, expat.ExpatError) as exc:
                gaps.append(f"Info.plist could not be parsed cleanly: {exc}")
        else:
            gaps.append(f"Missing {info_key} in IPA archive.")

        entitlements: Optional[dict[str, Any]] = None
        ent_source = f"{app_prefix}embedded.mobileprovision"
        if ent_source in entries:
            try:
                mp_bytes = _safe_read_zip_member(
                    zf, entries[ent_source], MAX_PLIST_BYTES, budget
                )
                entitlements = extract_embedded_mobileprovision_entitlements(mp_bytes)
            except _ArchiveSafetyError as exc:
                gaps.append(str(exc))

        # Inspect main Mach-O executable if present.
        app_stem = PurePosixPath(app_prefix.rstrip("/")).stem
        exec_candidates = _dedupe_preserve(
            [
                f"{app_prefix}{executable_name}" if executable_name else "",
                f"{app_prefix}{app_stem}",
            ]
        )
        macho_key = next((k for k in exec_candidates if k in entries), None)
        extracted_macho: Optional[Path] = None
        if macho_key:
            try:
                extracted_macho = _safe_extract_zip_member(
                    zf, entries[macho_key], work_dir / "macho", MAX_NATIVE_EXTRACT_BYTES, budget
                )
            except _ArchiveSafetyError as exc:
                gaps.append(str(exc))

        if tools_available["codesign"] and extracted_macho is not None:
            cs_proc = _run_tool(["codesign", "-d", "--entitlements", ":-", str(extracted_macho)])
            if cs_proc is not None and cs_proc.returncode == 0 and cs_proc.stdout.strip():
                try:
                    cs_bytes = cs_proc.stdout.encode("utf-8", errors="replace")
                    if not _ENTITY_DECL_RE.search(cs_bytes):
                        cs_ent = plistlib.loads(cs_bytes)
                        if isinstance(cs_ent, dict):
                            entitlements = cs_ent
                            ent_source = macho_key or ent_source
                except (plistlib.InvalidFileException, ValueError, expat.ExpatError):
                    pass
        elif not tools_available["codesign"]:
            if entitlements is not None:
                gaps.append(
                    "codesign not installed: entitlements read from embedded.mobileprovision XML instead."
                )
            else:
                gaps.append("codesign not installed: code-signature entitlements could not be extracted.")

        if entitlements is not None:
            findings.extend(analyze_entitlements_plist(entitlements, source_path=ent_source))
        elif f"{app_prefix}embedded.mobileprovision" not in entries:
            gaps.append("No embedded.mobileprovision found in IPA bundle.")

        # Parse PrivacyInfo.xcprivacy content (not only presence).
        privacy_key = next(
            (k for k in bundle_files if k.lower() == f"{app_prefix.lower()}privacyinfo.xcprivacy"),
            None,
        )
        if privacy_key is not None:
            try:
                raw_priv = _safe_read_zip_member(zf, entries[privacy_key], MAX_PLIST_BYTES, budget)
                if not _ENTITY_DECL_RE.search(raw_priv):
                    priv_obj = plistlib.loads(raw_priv)
                    if isinstance(priv_obj, dict):
                        has_api = bool(priv_obj.get("NSPrivacyAccessedAPITypes"))
                        has_data = bool(priv_obj.get("NSPrivacyCollectedDataTypes"))
                        has_tracking = bool(priv_obj.get("NSPrivacyTrackingDomains"))
                        if not (has_api or has_data or has_tracking):
                            findings.append(
                                _make_finding(
                                    rule_id="ios_privacy_manifest_empty",
                                    title="iOS PrivacyInfo.xcprivacy declares no APIs, data types, or tracking domains",
                                    severity="low",
                                    confidence="high",
                                    platform="ios",
                                    layer="config",
                                    description=(
                                        "PrivacyInfo.xcprivacy exists in the app bundle but all three declaration "
                                        "arrays (NSPrivacyAccessedAPITypes, NSPrivacyCollectedDataTypes, "
                                        "NSPrivacyTrackingDomains) are empty or absent."
                                    ),
                                    evidence=f"{privacy_key}: empty declaration arrays",
                                    file_path=privacy_key,
                                    component="PrivacyInfo.xcprivacy",
                                    remediation="Populate required-reason API types, collected data types, and tracking domains in PrivacyInfo.xcprivacy.",
                                )
                            )
            except (_ArchiveSafetyError, plistlib.InvalidFileException, ValueError, expat.ExpatError):
                pass

        # Correlate custom URL schemes with missing Universal Links (applinks:).
        if isinstance(plist_data, dict):
            url_types = plist_data.get("CFBundleURLTypes")
            custom_schemes: list[str] = []
            if isinstance(url_types, list):
                for entry in url_types:
                    if isinstance(entry, dict) and isinstance(entry.get("CFBundleURLSchemes"), list):
                        for s in entry["CFBundleURLSchemes"]:
                            st = str(s).strip()
                            if st:
                                custom_schemes.append(st)
            assoc_domains = (entitlements or {}).get("com.apple.developer.associated-domains") if isinstance(entitlements, dict) else None
            has_applinks = isinstance(assoc_domains, list) and any(
                str(d).strip().lower().startswith("applinks:") for d in assoc_domains
            )
            if custom_schemes and entitlements is not None and not has_applinks:
                findings.append(
                    _make_finding(
                        rule_id="ios_url_scheme_without_universal_links",
                        title="iOS custom URL schemes registered without Universal Links",
                        severity="medium",
                        confidence="high",
                        platform="ios",
                        layer="config",
                        description=(
                            "The app registers custom URL schemes but declares no applinks: entries in "
                            "com.apple.developer.associated-domains. Another app can register the same scheme "
                            "and hijack OAuth callbacks or deep links."
                        ),
                        evidence=f"CFBundleURLSchemes={','.join(sorted(set(custom_schemes))[:6])}; applinks=missing",
                        file_path=info_key,
                        component="CFBundleURLTypes",
                        remediation="Add verified applinks: entries under com.apple.developer.associated-domains and migrate sensitive callbacks to Universal Links.",
                    )
                )

        if extracted_macho is not None:
            hardening = check_native_binary_hardening(extracted_macho, "macho")
            hardening_results.append(hardening)
            findings.extend(hardening["findings"])
            gaps.extend(hardening["gaps"])

        # Inspect up to cfg['embedded_fw_limit'] embedded iOS frameworks.
        if cfg["embedded_fw_limit"] > 0:
            fw_prefix = f"{app_prefix}Frameworks/"
            fw_binaries: list[str] = []
            for k in sorted(entries.keys()):
                if not k.startswith(fw_prefix):
                    continue
                rel = k[len(fw_prefix) :]
                parts = rel.split("/")
                if len(parts) == 2 and parts[0].endswith(".framework"):
                    fw_stem = parts[0][:-10]
                    if parts[1] == fw_stem:
                        fw_binaries.append(k)
            for fw_key in fw_binaries[: cfg["embedded_fw_limit"]]:
                try:
                    fw_path = _safe_extract_zip_member(
                        zf, entries[fw_key], work_dir / "frameworks", MAX_NATIVE_EXTRACT_BYTES, budget
                    )
                except _ArchiveSafetyError as exc:
                    gaps.append(str(exc))
                    continue
                fw_hard = check_native_binary_hardening(fw_path, "macho")
                hardening_results.append(fw_hard)
                findings.extend(fw_hard["findings"])
                gaps.extend(fw_hard["gaps"])
        elif depth == "quick":
            gaps.append(
                "Scan ran at depth=quick: native library hardening, embedded frameworks, and apktool/apksigner checks were skipped."
            )

        # Scan bundled Flutter assets inside iOS App.framework/flutter_assets.
        findings.extend(
            _inspect_flutter_assets(
                zf,
                entries,
                platform="ios",
                budget=budget,
                gaps=gaps,
                max_scan_bytes=cfg["flutter_asset_scan_bytes"],
                scan_urls=cfg["scan_asset_urls"],
            )
        )

    if not tools_available["otool"]:
        gaps.append("otool not installed: Mach-O header inspection fell back to lief/rabin2 if available.")
    if not tools_available["plutil"]:
        # plistlib already parses binary and XML plists cross-platform; mention only as informational gap.
        gaps.append("plutil not installed: parsed plists with Python stdlib plistlib instead.")

    _attach_artifact(findings, artifact_label)
    return {
        "platforms": platforms,
        "frameworks": _dedupe_preserve(frameworks),
        "hermes_bytecode": hermes_bytecode,
        "bundle_id": bundle_id,
        "findings": findings,
        "gaps": _dedupe_preserve(gaps),
        "native_hardening": hardening_results,
        "tools_available": tools_available,
        "degraded_mode": False,
    }


def inspect_binary(
    artifact_path: Path,
    work_dir: Path,
    depth: str = "standard",
) -> dict[str, Any]:
    """Inspect a mobile binary (.apk, .aab, .xapk, .apks, .ipa) without modifying it."""
    if depth not in VALID_DEPTHS:
        raise ValueError(f"Unsupported depth '{depth}'. Expected one of: {', '.join(VALID_DEPTHS)}")
    artifact = Path(artifact_path).expanduser().resolve()
    if not artifact.exists():
        raise FileNotFoundError(f"Binary artifact does not exist: {artifact}")
    if not artifact.is_file():
        raise ValueError(f"Binary artifact path is not a file: {artifact}")

    work = Path(work_dir).expanduser().resolve()
    work.mkdir(parents=True, exist_ok=True)
    ext = artifact.suffix.lower().lstrip(".")
    artifact_label = artifact.name

    if ext == "apk":
        details = _inspect_android_archive(artifact, work, artifact_label=artifact_label, depth=depth)
    elif ext == "aab":
        if shutil.which("bundletool"):
            out_apks = work / f"{artifact.stem}-universal.apks"
            proc = _run_tool(
                [
                    "bundletool",
                    "build-apks",
                    f"--bundle={artifact}",
                    f"--output={out_apks}",
                    "--mode=universal",
                    "--overwrite",
                ],
                timeout=90,
            )
            if proc is not None and proc.returncode == 0 and out_apks.is_file():
                details = _inspect_bundle_container(
                    out_apks, work / "aab_apks", artifact_label=artifact_label, depth=depth
                )
            else:
                details = _inspect_android_archive(
                    artifact,
                    work,
                    artifact_label=artifact_label,
                    prefix="base/",
                    degraded_reason=(
                        "bundletool failed to convert .aab to APK; inspecting archive directly in degraded mode."
                    ),
                    depth=depth,
                )
        else:
            details = _inspect_android_archive(
                artifact,
                work,
                artifact_label=artifact_label,
                prefix="base/",
                degraded_reason=(
                    "bundletool not installed: inspecting .aab archive directly in degraded mode."
                ),
                depth=depth,
            )
    elif ext in ("xapk", "apks"):
        details = _inspect_bundle_container(artifact, work, artifact_label=artifact_label, depth=depth)
    elif ext == "ipa":
        details = _inspect_ipa_archive(artifact, work, artifact_label=artifact_label, depth=depth)
    else:
        raise ValueError(
            f"Unsupported artifact format '.{ext}'. Expected one of: .apk, .aab, .xapk, .apks, .ipa."
        )

    hermes_bytecode = bool(details.get("hermes_bytecode", False))
    artifact_sha256 = _sha256_file(artifact)
    try:
        artifact_size = artifact.stat().st_size
    except OSError:
        artifact_size = None
    pkg_or_bundle = details.get("package_name") or details.get("bundle_id")
    artifact_metadata = {
        "path": str(artifact),
        "name": artifact.name,
        "platform": "ios" if ext == "ipa" else "android",
        "sha256": artifact_sha256,
        "package_id": pkg_or_bundle,
        "version": details.get("version"),
        "min_sdk": details.get("min_sdk"),
        "target_sdk": details.get("target_sdk"),
        "signing_cert_sha256": details.get("signing_cert_sha256"),
        "size_bytes": artifact_size,
    }
    safe_findings = _bsec.redact_recursive(details["findings"])
    safe_gaps = [_bsec.clean_and_redact(g) for g in _dedupe_preserve(details["gaps"])]
    return {
        "tool": "binary_inspect",
        "artifact": str(artifact),
        "artifact_metadata": artifact_metadata,
        "platforms_detected": _ordered_platforms(details["platforms"]),
        "frameworks": details["frameworks"],
        "hermes_bytecode": hermes_bytecode,
        "findings": safe_findings,
        "gaps": safe_gaps,
        "metadata": {
            "format": ext,
            "depth": depth,
            "hermes_bytecode": hermes_bytecode,
            "bundle_id": details.get("bundle_id"),
            "package_name": details.get("package_name"),
            "native_hardening": details.get("native_hardening", []),
            "tools_available": details.get("tools_available", {}),
            "degraded_mode": bool(details.get("degraded_mode", False)),
        },
    }


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Inspect an Android or iOS binary artifact (.apk, .aab, .xapk, .apks, .ipa) "
            "locally and write findings JSON."
        )
    )
    parser.add_argument(
        "--file",
        required=True,
        help="Path to the mobile binary artifact.",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Output JSON path for the binary_inspect report.",
    )
    parser.add_argument(
        "--work",
        default=".bullet/work",
        help="Temporary working directory for safe extraction (default: .bullet/work).",
    )
    parser.add_argument(
        "--depth",
        choices=VALID_DEPTHS,
        default="standard",
        help="Scan depth level: quick, standard (default), or deep.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    try:
        report = inspect_binary(Path(args.file), Path(args.work), depth=args.depth)
    except (FileNotFoundError, ValueError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    out_path = Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
