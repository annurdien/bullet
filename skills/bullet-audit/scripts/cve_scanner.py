#!/usr/bin/env python3
"""Open-source source and binary SBOM/CVE scanner for bullet-audit.

Extracts CycloneDX 1.5 SBOM metadata directly from APK/AAB/XAPK/APKS/IPA
binaries using pure Python stdlib, then orchestrates installed open-source
CVE engines (syft, grype, trivy, osv-scanner, cve-bin-tool).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Optional, Sequence
import zipfile
import zlib

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import _bullet_security as _bsec  # noqa: E402

MAX_ARCHIVE_ENTRIES = 25000
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_NATIVE_FILE_BYTES = 48 * 1024 * 1024
MAX_NATIVE_FILES = 60
MAX_TOTAL_READ_BYTES = 96 * 1024 * 1024
DEFAULT_TIMEOUT = 180

ANDROID_EXTS = {".apk", ".aab", ".xapk", ".apks"}
IOS_EXTS = {".ipa"}
BINARY_EXTS = ANDROID_EXTS | IOS_EXTS
VALID_DEPTHS = ("quick", "standard", "deep")

SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z._+-]{0,63}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,180}$")

# Native C/C++ library version marker patterns embedded in .so and Mach-O binaries.
_NATIVE_VERSION_PATTERNS: tuple[tuple[str, str, re.Pattern[bytes]], ...] = (
    ("openssl", "c", re.compile(rb"OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]?)(?![0-9A-Za-z])")),
    ("boringssl", "c", re.compile(rb"BoringSSL[/\s]+([0-9]+\.[0-9]+\.[0-9]+)")),
    ("sqlite", "c", re.compile(rb"SQLite\s+format\s+3.*?\b(3\.[0-9]{1,2}\.[0-9]{1,3})\b", re.DOTALL)),
    ("libwebp", "c", re.compile(rb"libwebp[-/\s_]([0-9]+\.[0-9]+\.[0-9]+)")),
    ("libpng", "c", re.compile(rb"libpng\s+version\s+([0-9]+\.[0-9]+\.[0-9]+)")),
    ("libxml2", "c", re.compile(rb"libxml2[-/\s_]([0-9]+\.[0-9]+\.[0-9]+)")),
    ("zlib", "c", re.compile(rb"\binflate\s+([12]\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)")),
    ("expat", "c", re.compile(rb"expat_([0-9]+\.[0-9]+\.[0-9]+)")),
    ("curl", "c", re.compile(rb"libcurl/([0-9]+\.[0-9]+\.[0-9]+)")),
    ("ffmpeg", "c", re.compile(rb"FFmpeg\s+version\s+n?([0-9]+\.[0-9]+(?:\.[0-9]+)?)")),
)

_MAVEN_VERSION_FILE_RE = re.compile(
    r"(?:^|/)META-INF/([A-Za-z0-9.-]+(?:_[A-Za-z0-9.-]+)*)_([A-Za-z0-9._-]+)\.version$"
)
_IOS_MAIN_BIN_RE = re.compile(r"^Payload/([^/]+)\.app/\1$")
_NESTED_APK_RE = re.compile(r"\.apk$", re.IGNORECASE)
_MAVEN_POM_PROPS_RE = re.compile(
    r"(?:^|/)META-INF/maven/([^/]+)/([^/]+)/pom\.properties$"
)
_IOS_FRAMEWORK_PLIST_RE = re.compile(
    r"^Payload/[^/]+\.app/Frameworks/([^/]+\.framework)/Info\.plist$"
)
_PUBSPEC_DEP_LINE_RE = re.compile(
    r"^\s{2}([a-zA-Z0-9_]+):\s*['\"]?\^?([0-9]+\.[0-9]+\.[0-9A-Za-z._+-]*)['\"]?\s*$"
)
_PUBSPEC_LOCK_PKG_RE = re.compile(r"^\s{2}([a-zA-Z0-9_]+):\s*$")
_PUBSPEC_LOCK_VER_RE = re.compile(r"^\s{4}version:\s*['\"]?([0-9A-Za-z._+-]+)['\"]?\s*$")
_AAB_DEP_STRING_RE = re.compile(rb"([a-z][a-z0-9_.-]{2,80}):([a-zA-Z0-9_.-]{2,80}):([0-9]+\.[0-9A-Za-z._+-]{1,40})")
_NOTICES_PKG_VER_RE = re.compile(r"(?m)^([a-zA-Z0-9_.-]{2,64})\s+v?([0-9]+\.[0-9]+\.[0-9A-Za-z._+-]{0,32})\s*$")


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalize_severity(raw: Any) -> str:
    val = str(raw or "").strip().lower()
    if val in ("critical", "crit"):
        return "critical"
    if val in ("high", "error"):
        return "high"
    if val in ("medium", "moderate", "med", "warning", "warn"):
        return "medium"
    if val in ("low", "minor"):
        return "low"
    return "info"


def _severity_from_cvss(score: Optional[float]) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _safe_zip_member(name: str) -> Optional[str]:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or "\x00" in norm:
        return None
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def _is_symlink_info(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return (mode & 0o170000) == 0o120000


def _clean_version(raw: str) -> str:
    ver = raw.strip().strip('"').strip("'").lstrip("^~")
    if ver.startswith("v") and len(ver) > 1 and ver[1].isdigit():
        ver = ver[1:]
    return ver if _VERSION_RE.match(ver) else ""


def _add_component(
    store: dict[tuple[str, str, str], dict[str, Any]],
    *,
    name: str,
    version: str,
    group: str = "",
    ecosystem: str = "generic",
    purl: str = "",
    evidence_path: str = "",
) -> None:
    clean_name = name.strip()
    clean_ver = _clean_version(version)
    if not clean_name or not clean_ver:
        return
    if not purl:
        if ecosystem == "maven" and group:
            purl = f"pkg:maven/{group}/{clean_name}@{clean_ver}"
        elif ecosystem == "npm":
            purl = f"pkg:npm/{clean_name}@{clean_ver}"
        elif ecosystem == "pub":
            purl = f"pkg:pub/{clean_name}@{clean_ver}"
        elif ecosystem == "cocoapods":
            purl = f"pkg:cocoapods/{clean_name}@{clean_ver}"
        else:
            purl = f"pkg:generic/{clean_name.lower()}@{clean_ver}"

    key = (ecosystem.lower(), f"{group}:{clean_name}".lower() if group else clean_name.lower(), clean_ver)
    if key in store:
        return
    comp: dict[str, Any] = {
        "type": "library",
        "bom-ref": purl,
        "name": clean_name,
        "version": clean_ver,
        "purl": purl,
    }
    if group:
        comp["group"] = group
    if evidence_path:
        comp["properties"] = [{"name": "bullet:source_path", "value": evidence_path}]
    store[key] = comp


def _parse_pom_properties(text: str) -> tuple[str, str, str]:
    group = ""
    artifact = ""
    version = ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "groupId":
            group = v
        elif k == "artifactId":
            artifact = v
        elif k == "version":
            version = v
    return group, artifact, version


def _parse_package_json_deps(text: str, source_path: str, store: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    name = str(data.get("name") or "").strip()
    ver = str(data.get("version") or "").strip()
    if name and ver:
        _add_component(store, name=name, version=ver, ecosystem="npm", evidence_path=source_path)
    for section in ("dependencies", "peerDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            for dep_name, dep_ver in deps.items():
                if isinstance(dep_ver, str):
                    _add_component(
                        store,
                        name=str(dep_name),
                        version=dep_ver,
                        ecosystem="npm",
                        evidence_path=source_path,
                    )


def _parse_pubspec(text: str, source_path: str, is_lock: bool, store: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    if is_lock:
        current_pkg = ""
        for line in text.splitlines():
            m_pkg = _PUBSPEC_LOCK_PKG_RE.match(line)
            if m_pkg:
                current_pkg = m_pkg.group(1)
                continue
            m_ver = _PUBSPEC_LOCK_VER_RE.match(line)
            if m_ver and current_pkg:
                _add_component(
                    store,
                    name=current_pkg,
                    version=m_ver.group(1),
                    ecosystem="pub",
                    evidence_path=source_path,
                )
                current_pkg = ""
        return

    in_deps = False
    for line in text.splitlines():
        if re.match(r"^dependencies:\s*$", line):
            in_deps = True
            continue
        if re.match(r"^[a-zA-Z_]", line):
            in_deps = False
            continue
        if in_deps:
            m = _PUBSPEC_DEP_LINE_RE.match(line)
            if m:
                _add_component(
                    store,
                    name=m.group(1),
                    version=m.group(2),
                    ecosystem="pub",
                    evidence_path=source_path,
                )


def _parse_maven_version_filename(safe_rel: str) -> Optional[tuple[str, str]]:
    """Split META-INF/<group>_<artifact>.version handling underscores in group/artifact names."""
    m = _MAVEN_VERSION_FILE_RE.search(safe_rel)
    if not m:
        return None
    full = f"{m.group(1)}_{m.group(2)}"
    # Standard Gradle/Maven convention places the separator underscore after the dotted groupId.
    parts = full.split("_")
    if len(parts) < 2:
        return None
    if "." in parts[0]:
        return parts[0], "_".join(parts[1:])
    # Fallback: split at last underscore.
    return "_".join(parts[:-1]), parts[-1]


def _extract_cocoapod_name(plist_obj: dict[str, Any], framework_dir: str) -> str:
    """Derive actual CocoaPods package name rather than CFBundleIdentifier (org.cocoapods.*)."""
    fw_base = framework_dir.removesuffix(".framework").strip()
    bundle_name = str(plist_obj.get("CFBundleName") or "").strip()
    bundle_id = str(plist_obj.get("CFBundleIdentifier") or "").strip()
    if fw_base and not fw_base.lower().startswith("org.cocoapods."):
        return fw_base
    if bundle_name and not bundle_name.lower().startswith("org.cocoapods."):
        return bundle_name
    if bundle_id.lower().startswith("org.cocoapods."):
        stripped = bundle_id[len("org.cocoapods.") :].strip()
        if stripped:
            return stripped
    return bundle_name or fw_base or bundle_id


def _decode_protobuf_strings(raw: bytes, max_strings: int = 20000) -> list[str]:
    """Minimal pure-Python protobuf wire-format scanner extracting printable UTF-8 strings."""
    out: list[str] = []
    pos = 0
    end = len(raw)
    while pos < end and len(out) < max_strings:
        # Read varint tag
        shift = 0
        tag = 0
        while pos < end and shift < 64:
            b = raw[pos]
            pos += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        wire_type = tag & 0x07
        if wire_type == 0:  # varint
            while pos < end and (raw[pos] & 0x80):
                pos += 1
            pos += 1
        elif wire_type == 1:  # 64-bit
            pos += 8
        elif wire_type == 5:  # 32-bit
            pos += 4
        elif wire_type == 2:  # length-delimited
            shift = 0
            length = 0
            while pos < end and shift < 35:
                b = raw[pos]
                pos += 1
                length |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            if length < 0 or pos + length > end:
                break
            chunk = raw[pos : pos + length]
            pos += length
            # Try decoding as ASCII/UTF-8 maven coordinate first, otherwise recurse.
            if 3 <= length <= 256:
                try:
                    txt = chunk.decode("utf-8")
                    if all(32 <= ord(ch) <= 126 for ch in txt):
                        out.append(txt)
                        continue
                except UnicodeDecodeError:
                    pass
            if chunk:
                out.extend(_decode_protobuf_strings(chunk, max_strings=max_strings - len(out)))
        else:
            break
    return out


def _parse_aab_dependencies_pb(raw: bytes, safe_rel: str, store: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    """Extract Maven group/artifact/version coordinates from AAB dependencies.pb."""
    found = 0
    for match in _AAB_DEP_STRING_RE.finditer(raw):
        g_txt = match.group(1).decode("ascii", errors="ignore")
        a_txt = match.group(2).decode("ascii", errors="ignore")
        v_txt = match.group(3).decode("ascii", errors="ignore")
        _add_component(store, name=a_txt, version=v_txt, group=g_txt, ecosystem="maven", evidence_path=safe_rel)
        found += 1
    if found > 0:
        return
    # Protobuf wire-format fallback: consecutive (groupId, artifactId, version) strings.
    strings = _decode_protobuf_strings(raw)
    i = 0
    while i + 2 < len(strings):
        g, a, v = strings[i], strings[i + 1], strings[i + 2]
        if (
            "." in g
            and re.fullmatch(r"[a-z][a-z0-9_.-]{2,80}", g)
            and re.fullmatch(r"[a-zA-Z0-9_.-]{2,80}", a)
            and _clean_version(v)
        ):
            _add_component(store, name=a, version=v, group=g, ecosystem="maven", evidence_path=safe_rel)
            i += 3
        else:
            i += 1


def _scan_native_bytes_for_versions(
    data: bytes,
    source_path: str,
    store: dict[tuple[str, str, str], dict[str, Any]],
) -> None:
    # Scan full binary up to 24 MB so mid-file library banners are not skipped.
    sample = data if len(data) <= 24 * 1024 * 1024 else data[: 12 * 1024 * 1024] + data[-12 * 1024 * 1024 :]
    for lib_name, _lang, pattern in _NATIVE_VERSION_PATTERNS:
        m = pattern.search(sample)
        if m:
            ver = m.group(1).decode("ascii", errors="ignore")
            _add_component(
                store,
                name=lib_name,
                version=ver,
                ecosystem="generic",
                evidence_path=source_path,
            )


def _make_cyclonedx_bom(
    target_name: str,
    components: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": _now_utc_iso(),
            "tools": [{"vendor": "bullet", "name": "bullet-cve-scanner", "version": "1.0.0"}],
            "component": {"type": "application", "name": target_name},
        },
        "components": list(components),
    }


def extract_binary_sbom(
    archive_path: Path,
    work_dir: Path,
    *,
    extract_native: bool = False,
) -> tuple[dict[str, Any], list[Path], list[str]]:
    """Extract a CycloneDX 1.5 SBOM from an APK/AAB/XAPK/APKS/IPA archive.

    Returns (cyclonedx_bom_dict, extracted_native_files, gaps).
    """
    store: dict[tuple[str, str, str], dict[str, Any]] = {}
    native_files: list[Path] = []
    gaps: list[str] = []
    total_read = 0
    native_dir = work_dir / "native_cve"
    if extract_native:
        native_dir.mkdir(parents=True, exist_ok=True)

    if not archive_path.is_file():
        return _make_cyclonedx_bom(archive_path.name, []), [], [f"Binary not found: {archive_path}"]

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                gaps.append(
                    f"Archive {archive_path.name} exceeded {MAX_ARCHIVE_ENTRIES} entries; SBOM extraction capped."
                )
                infos = infos[:MAX_ARCHIVE_ENTRIES]

            # Process small metadata files first; prioritize arm64-v8a among duplicate ABIs.
            meta_infos: list[zipfile.ZipInfo] = []
            native_infos: list[zipfile.ZipInfo] = []
            nested_apks: list[zipfile.ZipInfo] = []
            seen_so_basenames: dict[str, str] = {}
            is_bundle_archive = archive_path.suffix.lower() in (".xapk", ".apks")

            for info in infos:
                if info.is_dir() or _is_symlink_info(info):
                    continue
                safe_rel = _safe_zip_member(info.filename)
                if not safe_rel:
                    continue
                lower = safe_rel.lower()
                if is_bundle_archive and _NESTED_APK_RE.search(lower):
                    nested_apks.append(info)
                    continue
                is_so = lower.endswith(".so") and ("/lib/" in f"/{lower}")
                is_ios_fw_bin = bool(
                    re.match(r"^Payload/[^/]+\.app/Frameworks/([^/]+)\.framework/\1$", safe_rel)
                )
                is_ios_main_bin = bool(_IOS_MAIN_BIN_RE.match(safe_rel))
                if is_so or is_ios_fw_bin or is_ios_main_bin:
                    native_infos.append(info)
                else:
                    meta_infos.append(info)

            # Sort native_infos so arm64-v8a is scanned before secondary ABIs.
            def _abi_priority(zinfo: zipfile.ZipInfo) -> int:
                low = zinfo.filename.lower()
                if "/arm64-v8a/" in low:
                    return 0
                if "/armeabi-v7a/" in low:
                    return 1
                if "/x86_64/" in low:
                    return 2
                return 3

            native_infos.sort(key=_abi_priority)

            # Unpack nested APKs inside .xapk / .apks bundles recursively.
            for ninfo in nested_apks[:8]:
                safe_nested = _safe_zip_member(ninfo.filename)
                if not safe_nested:
                    continue
                try:
                    nested_bytes = _bsec.safe_read_zip_member(zf, ninfo, max_bytes=256 * 1024 * 1024)
                except (RuntimeError, zipfile.BadZipFile, OSError, ValueError) as exc:
                    gaps.append(f"Skipped nested APK {safe_nested}: {exc}")
                    continue
                nested_path = work_dir / f"_nested_{Path(safe_nested).name}"
                nested_path.parent.mkdir(parents=True, exist_ok=True)
                nested_path.write_bytes(nested_bytes)
                try:
                    sub_bom, sub_native, sub_gaps = extract_binary_sbom(
                        nested_path, work_dir, extract_native=extract_native
                    )
                    for comp in sub_bom.get("components") or []:
                        if isinstance(comp, dict):
                            _add_component(
                                store,
                                name=str(comp.get("name") or ""),
                                version=str(comp.get("version") or ""),
                                group=str(comp.get("group") or ""),
                                purl=str(comp.get("purl") or ""),
                                evidence_path=safe_nested,
                            )
                    native_files.extend(sub_native)
                    gaps.extend(sub_gaps)
                finally:
                    try:
                        nested_path.unlink()
                    except OSError:
                        pass

            for info in meta_infos + native_infos:
                safe_rel = _safe_zip_member(info.filename)
                if not safe_rel:
                    continue
                lower = safe_rel.lower()

                maven_ver_pair = _parse_maven_version_filename(safe_rel)
                m_pom = _MAVEN_POM_PROPS_RE.search(safe_rel)
                m_fw_plist = _IOS_FRAMEWORK_PLIST_RE.match(safe_rel)
                is_pkg_json = lower.endswith("/package.json") or lower == "package.json"
                is_pubspec_lock = lower.endswith("pubspec.lock")
                is_pubspec = lower.endswith("pubspec.yaml")
                is_aab_deps = lower.endswith("dependencies.pb")
                is_notices_z = lower.endswith("notices.z")
                is_so = lower.endswith(".so") and ("/lib/" in f"/{lower}")
                is_ios_fw_bin = bool(
                    re.match(r"^Payload/[^/]+\.app/Frameworks/([^/]+)\.framework/\1$", safe_rel)
                )
                is_ios_main_bin = bool(_IOS_MAIN_BIN_RE.match(safe_rel))

                if not any((
                    maven_ver_pair, m_pom, m_fw_plist, is_pkg_json, is_pubspec_lock,
                    is_pubspec, is_aab_deps, is_notices_z, is_so, is_ios_fw_bin, is_ios_main_bin,
                )):
                    continue

                if is_so:
                    so_name = Path(safe_rel).name.lower()
                    if so_name in seen_so_basenames:
                        continue
                    seen_so_basenames[so_name] = safe_rel

                max_sz = MAX_NATIVE_FILE_BYTES if (is_so or is_ios_fw_bin or is_ios_main_bin) else MAX_MEMBER_BYTES
                if total_read >= MAX_TOTAL_READ_BYTES:
                    if not any("read budget" in g for g in gaps):
                        gaps.append(f"SBOM extraction hit total read budget ({MAX_TOTAL_READ_BYTES // (1024 * 1024)} MB).")
                    continue

                remaining = max(1, min(max_sz, MAX_TOTAL_READ_BYTES - total_read))
                try:
                    raw = _bsec.safe_read_zip_member(zf, info, max_bytes=remaining)
                except (RuntimeError, zipfile.BadZipFile, OSError, ValueError) as exc:
                    gaps.append(f"Skipped unreadable archive member {safe_rel}: {exc}")
                    continue
                total_read += len(raw)

                if maven_ver_pair:
                    group, artifact = maven_ver_pair
                    ver_text = raw.decode("utf-8", errors="ignore").strip().splitlines()
                    if ver_text:
                        _add_component(
                            store,
                            name=artifact,
                            version=ver_text[0],
                            group=group,
                            ecosystem="maven",
                            evidence_path=safe_rel,
                        )
                elif m_pom:
                    group, artifact, ver = _parse_pom_properties(raw.decode("utf-8", errors="ignore"))
                    if not group:
                        group = m_pom.group(1)
                    if not artifact:
                        artifact = m_pom.group(2)
                    _add_component(
                        store,
                        name=artifact,
                        version=ver,
                        group=group,
                        ecosystem="maven",
                        evidence_path=safe_rel,
                    )
                elif m_fw_plist:
                    try:
                        plist_obj = plistlib.loads(raw)
                    except (plistlib.InvalidFileException, ValueError, TypeError):
                        plist_obj = None
                    if isinstance(plist_obj, dict):
                        fw_name = _extract_cocoapod_name(plist_obj, m_fw_plist.group(1))
                        fw_ver = (
                            str(plist_obj.get("CFBundleShortVersionString") or "").strip()
                            or str(plist_obj.get("CFBundleVersion") or "").strip()
                        )
                        _add_component(
                            store,
                            name=fw_name,
                            version=fw_ver,
                            ecosystem="cocoapods",
                            evidence_path=safe_rel,
                        )
                elif is_pkg_json:
                    _parse_package_json_deps(raw.decode("utf-8", errors="ignore"), safe_rel, store)
                elif is_pubspec_lock:
                    _parse_pubspec(raw.decode("utf-8", errors="ignore"), safe_rel, True, store)
                elif is_pubspec:
                    _parse_pubspec(raw.decode("utf-8", errors="ignore"), safe_rel, False, store)
                elif is_aab_deps:
                    _parse_aab_dependencies_pb(raw, safe_rel, store)
                elif is_notices_z:
                    decompressed = b""
                    try:
                        decomposer = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        decompressed = decomposer.decompress(raw, 32 * 1024 * 1024 + 1)
                        if len(decompressed) > 32 * 1024 * 1024 or decomposer.unconsumed_tail:
                            raise ValueError("NOTICES.Z exceeded 32 MB decompression cap")
                    except zlib.error:
                        try:
                            decompressed = _bsec.safe_zlib_decompress(raw, max_bytes=32 * 1024 * 1024)
                        except (zlib.error, ValueError) as exc:
                            gaps.append(f"Skipped NOTICES.Z decompression: {exc}")
                            decompressed = b""
                    except ValueError as exc:
                        gaps.append(f"Skipped NOTICES.Z decompression: {exc}")
                        decompressed = b""
                    if decompressed:
                        txt = decompressed.decode("utf-8", errors="ignore")
                        for m_not in _NOTICES_PKG_VER_RE.finditer(txt):
                            _add_component(
                                store,
                                name=m_not.group(1),
                                version=m_not.group(2),
                                ecosystem="pub",
                                evidence_path=safe_rel,
                            )
                elif is_so or is_ios_fw_bin or is_ios_main_bin:
                    _scan_native_bytes_for_versions(raw, safe_rel, store)
                    if extract_native and len(native_files) < MAX_NATIVE_FILES:
                        out_name = re.sub(r"[^A-Za-z0-9._-]", "_", safe_rel)
                        dest = native_dir / out_name
                        dest.write_bytes(raw)
                        native_files.append(dest)
    except (zipfile.BadZipFile, OSError) as exc:
        gaps.append(f"Failed to read archive {archive_path.name}: {exc}")

    components = sorted(store.values(), key=lambda c: (c.get("purl") or "", c.get("name") or ""))
    return _make_cyclonedx_bom(archive_path.name, components), native_files, gaps


def _run_cmd(cmd: Sequence[str], timeout: int = DEFAULT_TIMEOUT) -> Optional[subprocess.CompletedProcess[str]]:
    proc, _timed_out = _run_cmd_status(cmd, timeout=timeout)
    return proc


def _run_cmd_status(
    cmd: Sequence[str],
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[Optional[subprocess.CompletedProcess[str]], bool]:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc, False
    except subprocess.TimeoutExpired:
        return None, True
    except (OSError, subprocess.SubprocessError):
        return None, False


def _make_cve_finding(
    *,
    cve_id: str,
    package_name: str,
    installed_version: str,
    fixed_version: str = "",
    severity: str = "medium",
    cvss: Optional[float] = None,
    cvss_vector: Optional[str] = None,
    epss: Optional[float] = None,
    kev: Optional[bool] = None,
    cwe: str = "CWE-1035",
    purl: Optional[str] = None,
    description: str = "",
    source_tool: str,
    layer: str = "dependency",
    file_path: Optional[str] = None,
    artifact: Optional[str] = None,
) -> dict[str, Any]:
    cid = cve_id.strip().upper()
    pkg = package_name.strip() or "unknown"
    ver = installed_version.strip() or "unknown"
    fix_text = (
        f"Upgrade {pkg} from {ver} to {fixed_version} or newer (fixed in {fixed_version})."
        if fixed_version
        else f"Review {pkg} ({ver}) and upgrade to a patched release or remove the unused dependency."
    )
    cvss_note = f" (CVSS {cvss:.1f})" if isinstance(cvss, (int, float)) else ""
    evidence = f"{cid}{cvss_note}: {pkg}@{ver}"
    if fixed_version:
        evidence += f" (fixed in {fixed_version})"
    if description:
        short_desc = _bsec.clean_and_redact(" ".join(description.split())[:220])
        evidence += f" | {short_desc}"

    return {
        "rule_id": f"cve:{cid}",
        "title": f"{cid} in {pkg} {ver}",
        "severity": _normalize_severity(severity) if severity else _severity_from_cvss(cvss),
        "confidence": "high",
        "platform": "cross-platform",
        "layer": layer,
        "masvs": "MASVS-CODE-3",
        "maswe": "MASWE-0044",
        "cwe": cwe or "CWE-1035",
        "source_tool": source_tool,
        "location": {
            "file": file_path,
            "start_line": None,
            "end_line": None,
            "symbol": f"{pkg}@{ver}",
            "component": pkg,
            "artifact": artifact,
        },
        "evidence": evidence,
        "description": _bsec.clean_and_redact(description[:400]) if description else f"Known vulnerability {cid} affects {pkg} {ver}.",
        "fixability": "tier-3-human",
        "remediation": fix_text,
        "cve": {
            "id": cid,
            "package": pkg,
            "installed_version": ver,
            "fixed_version": fixed_version or None,
            "purl": purl,
            "cvss_score": float(cvss) if isinstance(cvss, (int, float)) else None,
            "cvss_vector": cvss_vector,
            "epss": float(epss) if isinstance(epss, (int, float)) else None,
            "kev": bool(kev) if kev is not None else None,
        },
        "_cve_meta": {
            "cve_id": cid,
            "package": pkg,
            "installed_version": ver,
            "fixed_version": fixed_version,
            "cvss": cvss,
        },
    }


def _extract_cvss(items: Any) -> Optional[float]:
    if not isinstance(items, list):
        return None
    best: Optional[float] = None
    for entry in items:
        if not isinstance(entry, dict):
            continue
        metrics = entry.get("metrics") if isinstance(entry.get("metrics"), dict) else entry
        for key in ("baseScore", "score", "v3_score", "v3Score"):
            val = metrics.get(key)
            if isinstance(val, (int, float)):
                score = float(val)
                if best is None or score > best:
                    best = score
    return best


def parse_grype_json(data: dict[str, Any], artifact: Optional[str] = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return findings
    for match in data.get("matches") or []:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
        art = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
        cve_id = str(vuln.get("id") or "").strip()
        if not cve_id:
            continue
        pkg = str(art.get("name") or "").strip()
        ver = str(art.get("version") or "").strip()
        fix = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
        fix_versions = fix.get("versions") if isinstance(fix.get("versions"), list) else []
        fixed_ver = str(fix_versions[0]).strip() if fix_versions else ""
        locations = art.get("locations") if isinstance(art.get("locations"), list) else []
        loc_path = None
        if locations and isinstance(locations[0], dict):
            loc_path = str(locations[0].get("path") or "").strip() or None
        cvss = _extract_cvss(vuln.get("cvss"))
        epss_val: Optional[float] = None
        epss_list = vuln.get("epss")
        if isinstance(epss_list, list) and epss_list and isinstance(epss_list[0], dict):
            raw_epss = epss_list[0].get("epss")
            if isinstance(raw_epss, (int, float)):
                epss_val = max(0.0, min(1.0, float(raw_epss)))
        kev_list = vuln.get("knownExploited")
        is_kev: Optional[bool] = True if (isinstance(kev_list, list) and len(kev_list) > 0) else None
        sev = str(vuln.get("severity") or "").strip() or _severity_from_cvss(cvss)
        findings.append(
            _make_cve_finding(
                cve_id=cve_id,
                package_name=pkg,
                installed_version=ver,
                fixed_version=fixed_ver,
                severity=sev,
                cvss=cvss,
                epss=epss_val,
                kev=is_kev,
                purl=str(art.get("purl") or "").strip() or None,
                description=str(vuln.get("description") or ""),
                source_tool="grype",
                layer="dependency",
                file_path=loc_path,
                artifact=artifact,
            )
        )
    return findings


def parse_trivy_json(data: dict[str, Any], artifact: Optional[str] = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return findings
    for result in data.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target_path = str(result.get("Target") or "").strip() or None
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            cve_id = str(vuln.get("VulnerabilityID") or "").strip()
            if not cve_id:
                continue
            pkg = str(vuln.get("PkgName") or "").strip()
            ver = str(vuln.get("InstalledVersion") or "").strip()
            fixed_ver = str(vuln.get("FixedVersion") or "").strip()
            cvss_map = vuln.get("CVSS") if isinstance(vuln.get("CVSS"), dict) else {}
            cvss: Optional[float] = None
            cvss_vec: Optional[str] = None
            for src in cvss_map.values():
                if isinstance(src, dict):
                    val = src.get("V4Score") or src.get("V3Score") or src.get("V2Score")
                    if isinstance(val, (int, float)):
                        if cvss is None or float(val) > cvss:
                            cvss = float(val)
                            cvss_vec = str(src.get("V4Vector") or src.get("V3Vector") or src.get("V2Vector") or "").strip() or None
            cwe_ids = vuln.get("CweIDs") if isinstance(vuln.get("CweIDs"), list) else []
            cwe_val = str(cwe_ids[0]).strip() if cwe_ids else "CWE-1035"
            pkg_id = vuln.get("PkgIdentifier") if isinstance(vuln.get("PkgIdentifier"), dict) else {}
            sev = str(vuln.get("Severity") or "").strip() or _severity_from_cvss(cvss)
            findings.append(
                _make_cve_finding(
                    cve_id=cve_id,
                    package_name=pkg,
                    installed_version=ver,
                    fixed_version=fixed_ver,
                    severity=sev,
                    cvss=cvss,
                    cvss_vector=cvss_vec,
                    cwe=cwe_val,
                    purl=str(pkg_id.get("PURL") or "").strip() or None,
                    description=str(vuln.get("Title") or vuln.get("Description") or ""),
                    source_tool="trivy",
                    layer="dependency",
                    file_path=target_path,
                    artifact=artifact,
                )
            )
    return findings


def parse_osv_json(data: dict[str, Any], artifact: Optional[str] = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return findings
    for result in data.get("results") or []:
        if not isinstance(result, dict):
            continue
        src = result.get("source") if isinstance(result.get("source"), dict) else {}
        src_path = str(src.get("path") or "").strip() or None
        for pkg_entry in result.get("packages") or []:
            if not isinstance(pkg_entry, dict):
                continue
            pkg_info = pkg_entry.get("package") if isinstance(pkg_entry.get("package"), dict) else {}
            pkg = str(pkg_info.get("name") or "").strip()
            ver = str(pkg_info.get("version") or "").strip()
            for vuln in pkg_entry.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                aliases = vuln.get("aliases") if isinstance(vuln.get("aliases"), list) else []
                cve_alias = next((str(a) for a in aliases if str(a).upper().startswith("CVE-")), "")
                cve_id = cve_alias or str(vuln.get("id") or "").strip()
                if not cve_id:
                    continue
                fixed_ver = ""
                for aff in vuln.get("affected") or []:
                    if not isinstance(aff, dict):
                        continue
                    for rng in aff.get("ranges") or []:
                        if not isinstance(rng, dict):
                            continue
                        for evt in rng.get("events") or []:
                            if isinstance(evt, dict) and evt.get("fixed"):
                                fixed_ver = str(evt["fixed"]).strip()
                                break
                db_spec = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
                sev = str(db_spec.get("severity") or "medium").strip()
                osv_cvss: Optional[float] = None
                osv_vec: Optional[str] = None
                for sev_entry in vuln.get("severity") or []:
                    if isinstance(sev_entry, dict):
                        raw_s = str(sev_entry.get("score") or "").strip()
                        if raw_s.startswith("CVSS:"):
                            osv_vec = raw_s
                        else:
                            try:
                                osv_cvss = float(raw_s)
                            except ValueError:
                                pass
                findings.append(
                    _make_cve_finding(
                        cve_id=cve_id,
                        package_name=pkg,
                        installed_version=ver,
                        fixed_version=fixed_ver,
                        severity=sev,
                        cvss=osv_cvss,
                        cvss_vector=osv_vec,
                        purl=str(pkg_info.get("purl") or "").strip() or None,
                        description=str(vuln.get("summary") or vuln.get("details") or ""),
                        source_tool="osv-scanner",
                        layer="dependency",
                        file_path=src_path,
                        artifact=artifact,
                    )
                )
    return findings


def parse_cve_bin_tool_json(data: Any, artifact: Optional[str] = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not isinstance(data, list):
        return findings
    for entry in data:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cve_number") or "").strip()
        if not cve_id:
            continue
        pkg = str(entry.get("product") or "").strip()
        ver = str(entry.get("version") or "").strip()
        raw_score = entry.get("score")
        cvss: Optional[float] = None
        try:
            if raw_score not in (None, "", "unknown"):
                cvss = float(raw_score)
        except (TypeError, ValueError):
            cvss = None
        sev = str(entry.get("severity") or "").strip() or _severity_from_cvss(cvss)
        path_val = str(entry.get("paths") or "").strip() or None
        findings.append(
            _make_cve_finding(
                cve_id=cve_id,
                package_name=pkg,
                installed_version=ver,
                fixed_version="",
                severity=sev,
                cvss=cvss,
                description=f"Compiled native library {pkg} {ver} matched {cve_id} via cve-bin-tool.",
                source_tool="cve-bin-tool",
                layer="binary",
                file_path=path_val,
                artifact=artifact,
            )
        )
    return findings


def deduplicate_cve_findings(findings: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate CVEs by (cve_id, package, installed_version) preserving best metadata."""
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in findings:
        rec = dict(item)
        meta = rec.pop("_cve_meta", {}) if isinstance(rec.get("_cve_meta"), dict) else {}
        cve_id = str(meta.get("cve_id") or rec.get("rule_id") or "").upper()
        pkg = str(meta.get("package") or (rec.get("location") or {}).get("component") or "").lower()
        ver = str(meta.get("installed_version") or "").lower()
        key = (cve_id, pkg, ver)
        tool = str(rec.get("source_tool") or "cve_scanner")

        if key not in merged:
            rec["source_tools"] = [tool]
            merged[key] = rec
            continue

        cur = merged[key]
        cur_tools = list(cur.get("source_tools") or [])
        if tool not in cur_tools:
            cur_tools.append(tool)
        cur["source_tools"] = sorted(cur_tools)
        cur["source_tool"] = cur["source_tools"][0]
        if SEVERITY_RANK.get(rec.get("severity", "info"), 99) < SEVERITY_RANK.get(cur.get("severity", "info"), 99):
            cur["severity"] = rec["severity"]
        if len(str(rec.get("evidence") or "")) > len(str(cur.get("evidence") or "")):
            cur["evidence"] = rec["evidence"]
        if cur.get("layer") != "binary" and rec.get("layer") == "binary":
            cur["layer"] = "binary"
        if "fixed in" not in str(cur.get("remediation") or "").lower() and "upgrade" in str(rec.get("remediation") or "").lower():
            cur["remediation"] = rec["remediation"]

    out = list(merged.values())
    out.sort(key=lambda r: (SEVERITY_RANK.get(r.get("severity", "info"), 99), r.get("rule_id") or "", r.get("title") or ""))
    return out


def _merge_cyclonedx_components(base_bom: dict[str, Any], extra_bom: dict[str, Any]) -> None:
    seen = {
        (str(c.get("purl") or "").lower(), str(c.get("name") or "").lower(), str(c.get("version") or "").lower())
        for c in base_bom.get("components") or []
        if isinstance(c, dict)
    }
    for comp in extra_bom.get("components") or []:
        if not isinstance(comp, dict):
            continue
        key = (
            str(comp.get("purl") or "").lower(),
            str(comp.get("name") or "").lower(),
            str(comp.get("version") or "").lower(),
        )
        if key not in seen:
            base_bom.setdefault("components", []).append(comp)
            seen.add(key)


_TOOL_TIMEOUT_HINTS: dict[str, str] = {
    "grype": "Run `grype db update` once to cache the vulnerability database locally.",
    "trivy": "Run `trivy image --download-db-only` once to cache the vulnerability database locally.",
    "osv-scanner": "Check network access to api.osv.dev or pass --offline-vulnerabilities with a cached DB.",
}


def _record_timeout(tool: str, timed_out_tools: set[str], gaps: list[str], context: str) -> None:
    timed_out_tools.add(tool)
    hint = _TOOL_TIMEOUT_HINTS.get(tool, "")
    msg = f"{tool} timed out during {context}; skipping {tool} for the rest of this run."
    if hint:
        msg += f" {hint}"
    if msg not in gaps:
        gaps.append(msg)


def _scan_sbom_with_tools(
    sbom_path: Path,
    artifact_label: str,
    timeout: int,
    tools_run: list[str],
    gaps: list[str],
    timed_out_tools: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    skipped = timed_out_tools if timed_out_tools is not None else set()

    if "grype" in skipped:
        pass
    elif shutil.which("grype"):
        proc, timed_out = _run_cmd_status(["grype", f"sbom:{sbom_path}", "-o", "json", "--quiet"], timeout=timeout)
        if timed_out:
            _record_timeout("grype", skipped, gaps, f"SBOM scan of {artifact_label}")
        elif proc and proc.returncode == 0 and proc.stdout.strip():
            try:
                findings.extend(parse_grype_json(json.loads(proc.stdout), artifact=artifact_label))
                if "grype" not in tools_run:
                    tools_run.append("grype")
            except json.JSONDecodeError:
                gaps.append(f"grype returned non-JSON output for {artifact_label}.")
        else:
            err_tail = ""
            if proc and proc.stderr:
                err_tail = f" ({' '.join(proc.stderr.split())[-160:]})"
            gaps.append(f"grype failed or returned no data for {artifact_label}{err_tail}.")
    else:
        gap_msg = "grype not installed: binary SBOM CVE scan skipped for grype."
        if gap_msg not in gaps:
            gaps.append(gap_msg)

    if "trivy" in skipped:
        pass
    elif shutil.which("trivy"):
        proc, timed_out = _run_cmd_status(["trivy", "sbom", "--format", "json", "--quiet", str(sbom_path)], timeout=timeout)
        if timed_out:
            _record_timeout("trivy", skipped, gaps, f"SBOM scan of {artifact_label}")
        elif proc and proc.returncode == 0 and proc.stdout.strip():
            try:
                findings.extend(parse_trivy_json(json.loads(proc.stdout), artifact=artifact_label))
                if "trivy" not in tools_run:
                    tools_run.append("trivy")
            except json.JSONDecodeError:
                gaps.append(f"trivy returned non-JSON output for {artifact_label}.")
        else:
            err_tail = ""
            if proc and proc.stderr:
                err_tail = f" ({' '.join(proc.stderr.split())[-160:]})"
            gaps.append(f"trivy sbom failed for {artifact_label}{err_tail}.")
    else:
        gap_msg = "trivy not installed: SBOM CVE scan skipped for trivy."
        if gap_msg not in gaps:
            gaps.append(gap_msg)

    if "osv-scanner" in skipped:
        pass
    elif shutil.which("osv-scanner"):
        proc, timed_out = _run_cmd_status(
            ["osv-scanner", "scan", "source", "-S", str(sbom_path), "--format", "json"],
            timeout=timeout,
        )
        if timed_out:
            _record_timeout("osv-scanner", skipped, gaps, f"SBOM scan of {artifact_label}")
        elif proc and proc.returncode in (0, 1) and proc.stdout.strip():
            try:
                findings.extend(parse_osv_json(json.loads(proc.stdout), artifact=artifact_label))
                if "osv-scanner" not in tools_run:
                    tools_run.append("osv-scanner")
            except json.JSONDecodeError:
                gaps.append(f"osv-scanner returned non-JSON output for {artifact_label}.")
        else:
            err_tail = ""
            if proc and proc.stderr:
                err_tail = f" ({' '.join(proc.stderr.split())[-160:]})"
            gaps.append(f"osv-scanner sbom scan failed for {artifact_label}{err_tail}.")
    else:
        gap_msg = "osv-scanner not installed: OSV SBOM scan skipped."
        if gap_msg not in gaps:
            gaps.append(gap_msg)

    return findings


def _scan_source_with_tools(
    target_dir: Path,
    timeout: int,
    tools_run: list[str],
    gaps: list[str],
    timed_out_tools: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    skipped = timed_out_tools if timed_out_tools is not None else set()

    if "grype" in skipped:
        pass
    elif shutil.which("grype"):
        proc, timed_out = _run_cmd_status(["grype", f"dir:{target_dir}", "-o", "json", "--quiet"], timeout=timeout)
        if timed_out:
            _record_timeout("grype", skipped, gaps, "source scan")
        elif proc and proc.returncode == 0 and proc.stdout.strip():
            try:
                findings.extend(parse_grype_json(json.loads(proc.stdout)))
                if "grype" not in tools_run:
                    tools_run.append("grype")
            except json.JSONDecodeError:
                gaps.append("grype returned non-JSON output for source directory.")
    else:
        gap_msg = "grype not installed: source CVE scan skipped for grype."
        if gap_msg not in gaps:
            gaps.append(gap_msg)

    if "trivy" in skipped:
        pass
    elif shutil.which("trivy"):
        proc, timed_out = _run_cmd_status(
            ["trivy", "fs", "--scanners", "vuln", "--format", "json", "--quiet", str(target_dir)],
            timeout=timeout,
        )
        if timed_out:
            _record_timeout("trivy", skipped, gaps, "source scan")
        elif proc and proc.returncode == 0 and proc.stdout.strip():
            try:
                findings.extend(parse_trivy_json(json.loads(proc.stdout)))
                if "trivy" not in tools_run:
                    tools_run.append("trivy")
            except json.JSONDecodeError:
                gaps.append("trivy fs returned non-JSON output.")
    else:
        gap_msg = "trivy not installed: source vulnerability scan skipped for trivy."
        if gap_msg not in gaps:
            gaps.append(gap_msg)

    if "osv-scanner" in skipped:
        pass
    elif shutil.which("osv-scanner"):
        proc, timed_out = _run_cmd_status(
            ["osv-scanner", "scan", "source", "--format", "json", "-r", str(target_dir)],
            timeout=timeout,
        )
        if timed_out:
            _record_timeout("osv-scanner", skipped, gaps, "source scan")
        elif proc and proc.returncode in (0, 1) and proc.stdout.strip():
            try:
                findings.extend(parse_osv_json(json.loads(proc.stdout)))
                if "osv-scanner" not in tools_run:
                    tools_run.append("osv-scanner")
            except json.JSONDecodeError:
                gaps.append("osv-scanner returned non-JSON output for source directory.")
    else:
        gap_msg = "osv-scanner not installed: recursive lockfile CVE scan skipped."
        if gap_msg not in gaps:
            gaps.append(gap_msg)

    return findings


def run_cve_scan(
    *,
    target: Optional[Path] = None,
    binaries: Sequence[Path] = (),
    depth: str = "standard",
    sbom_out: Optional[Path] = None,
    work_dir: Optional[Path] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    if depth not in VALID_DEPTHS:
        raise ValueError(f"Unsupported depth {depth!r}; expected one of {VALID_DEPTHS}")

    tools_run: list[str] = ["bullet-sbom-extractor"]
    gaps: list[str] = []
    all_findings: list[dict[str, Any]] = []
    combined_bom = _make_cyclonedx_bom(
        target.name if target else (binaries[0].name if binaries else "mobile-app"),
        [],
    )

    with tempfile.TemporaryDirectory(prefix="bullet-cve-") as tmp:
        active_work = work_dir if work_dir is not None else Path(tmp)
        active_work.mkdir(parents=True, exist_ok=True)
        resolved_sbom = sbom_out if sbom_out is not None else active_work / "sbom.cdx.json"

        binary_list = [Path(b) for b in binaries]
        if target is not None and target.is_file() and target.suffix.lower() in BINARY_EXTS:
            binary_list.append(target)

        if depth == "quick":
            gaps.append("CVE scanning skipped at depth=quick. Re-run with --depth standard or deep.")
            return {
                "tool": "cve_scanner",
                "depth": depth,
                "sbom_path": None,
                "components_count": 0,
                "tools_run": [],
                "gaps": gaps,
                "findings": [],
            }

        timed_out_tools: set[str] = set()
        for idx, bin_path in enumerate(binary_list):
            bom, native_files, ext_gaps = extract_binary_sbom(
                bin_path,
                active_work / f"bin_{idx}",
                extract_native=(depth == "deep"),
            )
            gaps.extend(ext_gaps)

            if "syft" in timed_out_tools:
                pass
            elif shutil.which("syft"):
                syft_proc, timed_out = _run_cmd_status(
                    ["syft", str(bin_path), "-o", "cyclonedx-json", "--quiet"],
                    timeout=timeout,
                )
                if timed_out:
                    _record_timeout("syft", timed_out_tools, gaps, f"SBOM generation of {bin_path.name}")
                elif syft_proc and syft_proc.returncode == 0 and syft_proc.stdout.strip():
                    try:
                        syft_bom = json.loads(syft_proc.stdout)
                        _merge_cyclonedx_components(bom, syft_bom)
                        if "syft" not in tools_run:
                            tools_run.append("syft")
                    except json.JSONDecodeError:
                        gaps.append(f"syft returned non-JSON output for {bin_path.name}.")
                else:
                    gaps.append(f"syft failed for {bin_path.name}; kept stdlib SBOM components.")
            else:
                gap_msg = "syft not installed: binary SBOM used built-in stdlib extractor only."
                if gap_msg not in gaps:
                    gaps.append(gap_msg)

            _merge_cyclonedx_components(combined_bom, bom)
            bin_sbom_path = active_work / f"sbom_{idx}.cdx.json"
            bin_sbom_path.write_text(json.dumps(bom, indent=2), encoding="utf-8")
            all_findings.extend(
                _scan_sbom_with_tools(
                    bin_sbom_path,
                    bin_path.name,
                    timeout,
                    tools_run,
                    gaps,
                    timed_out_tools=timed_out_tools,
                )
            )

            if depth == "deep" and native_files:
                if "cve-bin-tool" in timed_out_tools:
                    pass
                elif shutil.which("cve-bin-tool"):
                    cbt_out = active_work / f"cbt_{idx}.json"
                    native_dir = native_files[0].parent
                    proc, timed_out = _run_cmd_status(
                        ["cve-bin-tool", str(native_dir), "-f", "json", "-o", str(cbt_out)],
                        timeout=timeout,
                    )
                    if timed_out:
                        _record_timeout("cve-bin-tool", timed_out_tools, gaps, f"native scan of {bin_path.name}")
                    elif cbt_out.is_file():
                        try:
                            cbt_data = json.loads(cbt_out.read_text(encoding="utf-8"))
                            all_findings.extend(parse_cve_bin_tool_json(cbt_data, artifact=bin_path.name))
                            if "cve-bin-tool" not in tools_run:
                                tools_run.append("cve-bin-tool")
                        except (OSError, json.JSONDecodeError):
                            gaps.append(f"cve-bin-tool output could not be parsed for {bin_path.name}.")
                    elif proc is None or proc.returncode != 0:
                        gaps.append(f"cve-bin-tool failed for native binaries in {bin_path.name}.")
                else:
                    gap_msg = "cve-bin-tool not installed: deep native .so/Mach-O CVE scan skipped."
                    if gap_msg not in gaps:
                        gaps.append(gap_msg)

        # Write combined CycloneDX SBOM (each binary SBOM was already scanned once with syft merged).
        resolved_sbom.parent.mkdir(parents=True, exist_ok=True)
        resolved_sbom.write_text(json.dumps(combined_bom, indent=2), encoding="utf-8")

        if target is not None and target.is_dir():
            all_findings.extend(
                _scan_source_with_tools(
                    target,
                    timeout,
                    tools_run,
                    gaps,
                    timed_out_tools=timed_out_tools,
                )
            )

        deduped = deduplicate_cve_findings(all_findings)
        return {
            "tool": "cve_scanner",
            "depth": depth,
            "sbom_path": str(resolved_sbom),
            "components_count": len(combined_bom.get("components") or []),
            "tools_run": sorted(set(tools_run)),
            "gaps": gaps,
            "findings": deduped,
        }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract CycloneDX 1.5 SBOMs from mobile binaries and run open-source CVE scanners."
    )
    parser.add_argument("--target", help="Source directory or mobile binary path to scan.")
    parser.add_argument(
        "--binary",
        action="append",
        default=[],
        help="APK, AAB, XAPK, APKS, or IPA path (repeatable).",
    )
    parser.add_argument(
        "--depth",
        choices=VALID_DEPTHS,
        default="standard",
        help="Scan depth level (quick skips CVE scanning; deep adds cve-bin-tool).",
    )
    parser.add_argument("--sbom-out", help="Output path for combined CycloneDX 1.5 SBOM JSON.")
    parser.add_argument("--work", help="Working directory for temporary extracted native files.")
    parser.add_argument("--out", help="Output path for normalized CVE envelope JSON.")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-tool timeout in seconds.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.target and not args.binary:
        parser.error("Provide --target and/or at least one --binary.")

    result = run_cve_scan(
        target=Path(args.target) if args.target else None,
        binaries=[Path(b) for b in args.binary],
        depth=args.depth,
        sbom_out=Path(args.sbom_out) if args.sbom_out else None,
        work_dir=Path(args.work) if args.work else None,
        timeout=args.timeout,
    )
    payload = json.dumps(result, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
