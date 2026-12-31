#!/usr/bin/env python3
"""Preflight platform, artifact, .gitignore, MobSF, and CLI detector for bullet-audit."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from typing import Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request
import zipfile

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import _bullet_security as _bsec  # noqa: E402

DEFAULT_MOBSF_URL = "http://127.0.0.1:8000"
PLATFORM_ORDER = ("android", "ios", "flutter", "react-native", "capacitor")
CROSS_PLATFORMS = ("flutter", "react-native", "capacitor")

ANDROID_BINARY_EXTS = {".apk", ".aab", ".xapk", ".apks"}
IOS_BINARY_EXTS = {".ipa", ".app"}
BINARY_EXTS = ANDROID_BINARY_EXTS | IOS_BINARY_EXTS

SKIP_DIRS = {
    ".git",
    ".bullet",
    "node_modules",
    ".dart_tool",
    "Pods",
    ".gradle",
    "DerivedData",
    "__pycache__",
    ".venv",
    "venv",
    ".worktrees",
}
ARTIFACT_SUBTREE_DIRS = {"build", "dist"}
MAX_WALK_DEPTH = 4
MAX_VISITED_DIRS = 2000
MAX_ARTIFACT_VISITED_DIRS = 200

CLI_TOOLS = (
    "kiri",
    "docker",
    "jadx",
    "apktool",
    "bundletool",
    "apkid",
    "apksigner",
    "semgrep",
    "mobsfscan",
    "gitleaks",
    "trufflehog",
    "trivy",
    "osv-scanner",
    "otool",
    "codesign",
    "plutil",
    "rabin2",
    "readelf",
    "syft",
    "grype",
    "cve-bin-tool",
    "mariana-trench",
    "quark",
    "oxo",
    "blutter",
    "hermes-dec",
    "adb",
    "xcrun",
    "mitmproxy",
    "flutter",
    "swiftlint",
)

CAPACITOR_CONFIG_NAMES = {
    "capacitor.config.ts",
    "capacitor.config.js",
    "capacitor.config.mjs",
    "capacitor.config.cjs",
    "capacitor.config.json",
}
METRO_CONFIG_NAMES = {
    "metro.config.js",
    "metro.config.cjs",
    "metro.config.mjs",
    "metro.config.ts",
}
CAPACITOR_DEPS = {
    "@capacitor/core",
    "@capacitor/cli",
    "@capacitor/android",
    "@capacitor/ios",
}
RN_DEPS = {"react-native", "expo"}

_FLUTTER_PUBSPEC_RE = re.compile(r"(?m)(?:^\s*flutter\s*:|sdk\s*:\s*flutter)")
_ANDROID_GRADLE_RE = re.compile(r"(?:com\.android\.|^\s*android\s*\{)", re.MULTILINE)
_IOS_SWIFT_PKG_RE = re.compile(r"\.iOS\s*\(")


def _ordered_platforms(platforms: set[str]) -> list[str]:
    ordered = [name for name in PLATFORM_ORDER if name in platforms]
    extras = sorted(name for name in platforms if name not in PLATFORM_ORDER)
    return ordered + extras


def _is_binary_path(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix == ".app":
        return path.is_dir() or path.is_file()
    return suffix in BINARY_EXTS and path.is_file()


def _safe_read_text(path: Path, limit: int = 65536) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _inspect_binary_artifact(path: Path) -> tuple[dict[str, str], set[str]]:
    resolved = path.resolve()
    suffix = resolved.suffix.lower()
    artifact = {
        "path": str(resolved),
        "kind": "binary",
        "format": suffix.lstrip("."),
    }
    platforms: set[str] = set()
    if suffix in ANDROID_BINARY_EXTS:
        platforms.add("android")
    elif suffix in IOS_BINARY_EXTS:
        platforms.add("ios")

    if resolved.is_file() and suffix in (BINARY_EXTS - {".app"}):
        try:
            with zipfile.ZipFile(resolved, "r") as zf:
                names = zf.namelist()
        except (zipfile.BadZipFile, OSError):
            names = []

        lowered = [name.lower() for name in names]
        if any(
            "libflutter.so" in name
            or "flutter.framework" in name
            or "flutter_assets/" in name
            for name in lowered
        ):
            platforms.add("flutter")
        if any(
            "libhermes.so" in name
            or "index.android.bundle" in name
            or "main.jsbundle" in name
            for name in lowered
        ):
            platforms.add("react-native")
        if any(
            "assets/public/" in name
            or name.endswith("capacitor.config.json")
            or "www/capacitor" in name
            for name in lowered
        ):
            platforms.add("capacitor")

    return artifact, platforms


def _inspect_package_json(path: Path) -> set[str]:
    found: set[str] = set()
    raw = _safe_read_text(path)
    if not raw:
        return found
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return found
    if not isinstance(data, dict):
        return found

    dep_names: set[str] = set()
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            dep_names.update(str(key) for key in block.keys())

    if dep_names & RN_DEPS:
        found.add("react-native")
    if dep_names & CAPACITOR_DEPS:
        found.add("capacitor")
    return found


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def detect_target(target_path: Path, binary_path: Optional[Path] = None) -> dict:
    """Detect input mode, platforms, native wrappers, binary artifacts, and markers."""
    target = Path(target_path).expanduser()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    explicit_binary: Optional[Path] = None
    if binary_path is not None:
        explicit_binary = Path(binary_path).expanduser()
        if not explicit_binary.exists():
            raise FileNotFoundError(f"Binary path does not exist: {explicit_binary}")

    platforms: set[str] = set()
    native_wrappers_set: set[str] = set()
    detected_artifacts: list[dict[str, str]] = []
    markers: list[str] = []
    seen_markers: set[str] = set()
    seen_artifact_paths: set[str] = set()

    def add_marker(rel_path: str) -> None:
        if rel_path not in seen_markers:
            seen_markers.add(rel_path)
            markers.append(rel_path)

    def add_artifact(artifact_path: Path) -> None:
        resolved = str(artifact_path.resolve())
        if resolved in seen_artifact_paths:
            return
        seen_artifact_paths.add(resolved)
        artifact, artifact_platforms = _inspect_binary_artifact(artifact_path)
        detected_artifacts.append(artifact)
        platforms.update(artifact_platforms)

    target_is_binary = _is_binary_path(target)
    source_dir_present = target.is_dir() and not target_is_binary
    has_source_markers = False
    walk_truncated = False
    warnings: list[str] = []

    if target_is_binary:
        add_artifact(target)

    if explicit_binary is not None:
        add_artifact(explicit_binary)

    if source_dir_present:
        root = target.resolve()
        has_pubspec = False
        pubspec_rel = ""
        has_package_swift = False
        package_swift_rel = ""
        package_swift_ios = False
        android_marker_under_wrapper = False
        ios_marker_under_wrapper = False
        artifact_roots: list[Path] = []
        visited_dirs = 0
        source_cap_hit = False

        # Phase 1: walk source directories first so large build/dist trees cannot starve them.
        for dirpath, dirnames, filenames in os.walk(root):
            visited_dirs += 1
            if visited_dirs > MAX_VISITED_DIRS:
                source_cap_hit = True
                dirnames[:] = []
                break

            current = Path(dirpath)
            rel_parts = () if current == root else current.relative_to(root).parts
            depth = len(rel_parts)

            # Record .xcodeproj / .xcworkspace / .app bundles before pruning them.
            next_dirnames: list[str] = []
            for dname in sorted(dirnames):
                child = current / dname
                lower_dname = dname.lower()
                if dname in SKIP_DIRS:
                    continue
                if dname in ARTIFACT_SUBTREE_DIRS:
                    artifact_roots.append(child)
                    continue
                if lower_dname.endswith(".xcodeproj") or lower_dname.endswith(".xcworkspace"):
                    rel = _rel_posix(child, root)
                    add_marker(rel)
                    platforms.add("ios")
                    has_source_markers = True
                    if rel_parts and rel_parts[0] == "ios":
                        ios_marker_under_wrapper = True
                    continue
                if lower_dname.endswith(".app"):
                    add_artifact(child)
                    continue
                if depth < MAX_WALK_DEPTH:
                    next_dirnames.append(dname)
            dirnames[:] = next_dirnames

            for fname in sorted(filenames):
                fpath = current / fname
                rel = _rel_posix(fpath, root)
                lower_name = fname.lower()
                top_dir = rel_parts[0] if rel_parts else ""

                if _is_binary_path(fpath):
                    add_artifact(fpath)
                    continue

                if fname == "AndroidManifest.xml":
                    add_marker(rel)
                    platforms.add("android")
                    has_source_markers = True
                    if top_dir == "android":
                        android_marker_under_wrapper = True
                elif fname in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"):
                    is_android_gradle = top_dir in ("app", "android")
                    if not is_android_gradle and fname.startswith("build.gradle"):
                        is_android_gradle = bool(_ANDROID_GRADLE_RE.search(_safe_read_text(fpath)))
                    if is_android_gradle:
                        add_marker(rel)
                        platforms.add("android")
                        has_source_markers = True
                        if top_dir == "android":
                            android_marker_under_wrapper = True
                elif lower_name.endswith(".xcodeproj") or lower_name.endswith(".xcworkspace"):
                    add_marker(rel)
                    platforms.add("ios")
                    has_source_markers = True
                    if top_dir == "ios":
                        ios_marker_under_wrapper = True
                elif fname in ("Info.plist", "Podfile", "PrivacyInfo.xcprivacy") or lower_name.endswith(".entitlements"):
                    add_marker(rel)
                    platforms.add("ios")
                    has_source_markers = True
                    if top_dir == "ios":
                        ios_marker_under_wrapper = True
                elif fname == "Package.swift":
                    has_package_swift = True
                    package_swift_rel = rel
                    if _IOS_SWIFT_PKG_RE.search(_safe_read_text(fpath)):
                        package_swift_ios = True
                elif fname == "pubspec.yaml":
                    has_pubspec = True
                    pubspec_rel = rel
                    if _FLUTTER_PUBSPEC_RE.search(_safe_read_text(fpath)):
                        add_marker(rel)
                        platforms.add("flutter")
                        has_source_markers = True
                elif fname == "package.json" and depth <= 1:
                    pkg_platforms = _inspect_package_json(fpath)
                    if pkg_platforms:
                        add_marker(rel)
                        platforms.update(pkg_platforms)
                        has_source_markers = True
                elif fname in CAPACITOR_CONFIG_NAMES and depth <= 1:
                    add_marker(rel)
                    platforms.add("capacitor")
                    has_source_markers = True
                elif fname in METRO_CONFIG_NAMES and depth <= 1:
                    add_marker(rel)
                    platforms.add("react-native")
                    has_source_markers = True

        # Phase 2: scan build/dist artifact subtrees under a separate budget.
        artifact_visited = 0
        artifact_cap_hit = False
        for art_root in artifact_roots:
            if artifact_cap_hit:
                break
            for dirpath, dirnames, filenames in os.walk(art_root):
                artifact_visited += 1
                if artifact_visited > MAX_ARTIFACT_VISITED_DIRS:
                    artifact_cap_hit = True
                    dirnames[:] = []
                    break

                current = Path(dirpath)
                depth = len(current.relative_to(root).parts)
                next_dirnames = []
                for dname in sorted(dirnames):
                    child = current / dname
                    if dname in SKIP_DIRS:
                        continue
                    if dname.lower().endswith(".app"):
                        add_artifact(child)
                        continue
                    if depth < MAX_WALK_DEPTH:
                        next_dirnames.append(dname)
                dirnames[:] = next_dirnames

                for fname in sorted(filenames):
                    fpath = current / fname
                    if _is_binary_path(fpath):
                        add_artifact(fpath)

        if source_cap_hit:
            walk_truncated = True
            warnings.append(
                f"Source directory scan stopped after {MAX_VISITED_DIRS} directories; "
                "some project markers may be missing."
            )
        if artifact_cap_hit:
            walk_truncated = True
            warnings.append(
                f"Artifact directory scan under build/ or dist/ stopped after "
                f"{MAX_ARTIFACT_VISITED_DIRS} directories; some build outputs may be skipped."
            )

        has_android_dir = (root / "android").is_dir()
        has_ios_dir = (root / "ios").is_dir()

        if has_pubspec and (has_android_dir or has_ios_dir or (root / "lib" / "main.dart").is_file()):
            add_marker(pubspec_rel)
            platforms.add("flutter")
            has_source_markers = True

        if has_package_swift and (package_swift_ios or "ios" in platforms or has_ios_dir):
            add_marker(package_swift_rel)
            platforms.add("ios")
            has_source_markers = True

        if any(cp in platforms for cp in CROSS_PLATFORMS):
            if has_android_dir or android_marker_under_wrapper:
                native_wrappers_set.add("android")
                platforms.add("android")
            if has_ios_dir or ios_marker_under_wrapper:
                native_wrappers_set.add("ios")
                platforms.add("ios")

    has_binary = bool(detected_artifacts)
    if target_is_binary:
        input_mode = "binary"
    elif has_binary and explicit_binary is not None and source_dir_present:
        input_mode = "hybrid"
    elif has_binary and has_source_markers:
        input_mode = "hybrid"
    elif has_binary:
        input_mode = "binary"
    else:
        input_mode = "source"

    return {
        "input_mode": input_mode,
        "platforms_detected": _ordered_platforms(platforms),
        "native_wrappers": _ordered_platforms(native_wrappers_set),
        "detected_artifacts": detected_artifacts,
        "project_markers": sorted(markers),
        "walk_truncated": walk_truncated,
        "warnings": warnings,
    }


def _find_git_root(start_dir: Path) -> Optional[Path]:
    current = start_dir.resolve()
    while True:
        if (current / ".git").exists():
            return current
        parent = current.parent
        if parent == current:
            return None
        current = parent


def _match_gitignore_bullet_rule(raw_line: str, rel_dir: str) -> Optional[bool]:
    """Return True to ignore, False to unignore, or None if rule does not target .bullet/."""
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None

    negated = line.startswith("!")
    pat = line[1:] if negated else line
    if pat.endswith("/**"):
        pat_core = pat[:-3]
    elif pat.endswith("/*"):
        pat_core = pat[:-2]
    else:
        pat_core = pat.rstrip("/")

    leading_slash = pat_core.startswith("/")
    pat_body = pat_core.lstrip("/")
    if not pat_body:
        return None

    expected = ".bullet" if not rel_dir else f"{rel_dir}/.bullet"
    if pat_body == "**/.bullet":
        matched = True
    elif leading_slash or "/" in pat_body:
        matched = pat_body == expected
    else:
        matched = pat_body == ".bullet"

    if not matched:
        return None
    return False if negated else True


def check_gitignore_for_bullet(target_path: Path) -> dict:
    """Check whether .bullet/ is gitignored without modifying any target file."""
    target = Path(target_path).expanduser().resolve()
    base_dir = target.parent if target.is_file() else target
    git_root = _find_git_root(base_dir)
    is_git_repo = git_root is not None

    candidate_files: list[Path] = []
    if git_root is not None:
        current = base_dir
        while True:
            gi = current / ".gitignore"
            if gi.is_file():
                candidate_files.append(gi)
            if current == git_root:
                break
            current = current.parent
    else:
        gi = base_dir / ".gitignore"
        if gi.is_file():
            candidate_files.append(gi)

    gitignore_exists = bool(candidate_files)
    bullet_ignored: Optional[bool] = None

    # Prefer git check-ignore on the target-relative .bullet/ path when authoritative (rc 0 or 1).
    if is_git_repo and git_root is not None:
        bullet_rel = (
            ".bullet/"
            if base_dir == git_root
            else f"{_rel_posix(base_dir, git_root)}/.bullet/"
        )
        try:
            proc = subprocess.run(
                ["git", "-C", str(git_root), "check-ignore", "-q", "--", bullet_rel],
                capture_output=True,
                text=True,
                check=False,
                timeout=3.0,
            )
            if proc.returncode == 0:
                bullet_ignored = True
            elif proc.returncode == 1:
                bullet_ignored = False
        except (OSError, subprocess.SubprocessError):
            pass

    if bullet_ignored is None:
        bullet_ignored = False
        # Evaluate from repo root down so closer .gitignore rules win.
        for gi_path in reversed(candidate_files):
            gi_dir = gi_path.parent
            rel_dir = "" if gi_dir == base_dir else _rel_posix(base_dir, gi_dir)
            content = _safe_read_text(gi_path)
            for raw_line in content.splitlines():
                decision = _match_gitignore_bullet_rule(raw_line, rel_dir)
                if decision is not None:
                    bullet_ignored = decision

    warning: Optional[str] = None
    if (is_git_repo or gitignore_exists) and not bullet_ignored:
        warning = (
            "'.bullet/' is not ignored by .gitignore. Add '.bullet/' to .gitignore "
            "before auditing so scan artifacts are not committed. Preflight does not "
            "modify .gitignore."
        )

    return {
        "is_git_repo": is_git_repo,
        "gitignore_exists": gitignore_exists,
        "bullet_ignored": bullet_ignored,
        "warning": warning,
        "recommended_entry": ".bullet/",
    }


def check_mobsf_health(
    mobsf_url: str,
    api_key: Optional[str] = None,
    timeout: float = 3.0,
) -> dict:
    """Probe MobSF REST API v1 /api/v1/scans without leaking credentials."""
    normalized_url = (mobsf_url or DEFAULT_MOBSF_URL).strip().rstrip("/")
    key_clean = api_key.strip() if api_key else ""
    api_key_configured = bool(key_clean)

    parsed = urllib.parse.urlparse(normalized_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {
            "url": normalized_url,
            "reachable": False,
            "authenticated": False,
            "api_key_configured": api_key_configured,
            "status": "invalid_url",
            "error": f"Invalid MobSF URL scheme or host: {normalized_url}",
        }

    headers = {"Accept": "application/json"}
    if api_key_configured:
        headers["Authorization"] = key_clean
        headers["X-Mobsf-Api-Key"] = key_clean

    request = urllib.request.Request(
        url=f"{normalized_url}/api/v1/scans",
        headers=headers,
        method="GET",
    )

    try:
        opener = _bsec.build_safe_opener(normalized_url, respect_proxy=False)
        with opener.open(request, timeout=timeout) as response:
            raw = _bsec.read_capped_response(response, max_bytes=4 * 1024 * 1024)
            body = raw.decode("utf-8", errors="replace").strip()
            if body:
                try:
                    json.loads(body)
                except (json.JSONDecodeError, ValueError):
                    return {
                        "url": normalized_url,
                        "reachable": True,
                        "authenticated": False,
                        "api_key_configured": api_key_configured,
                        "status": "unexpected_response",
                        "error": "MobSF endpoint returned non-JSON response.",
                    }
            return {
                "url": normalized_url,
                "reachable": True,
                "authenticated": True,
                "api_key_configured": api_key_configured,
                "status": "ok",
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return {
                "url": normalized_url,
                "reachable": True,
                "authenticated": False,
                "api_key_configured": api_key_configured,
                "status": "unauthorized",
                "error": f"MobSF rejected API key (HTTP {exc.code}).",
            }
        return {
            "url": normalized_url,
            "reachable": True,
            "authenticated": False,
            "api_key_configured": api_key_configured,
            "status": "http_error",
            "error": f"MobSF returned HTTP {exc.code}.",
        }
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        return {
            "url": normalized_url,
            "reachable": False,
            "authenticated": False,
            "api_key_configured": api_key_configured,
            "status": "unreachable",
            "error": str(reason),
        }


def detect_cli_tools() -> dict[str, bool]:
    """Return presence map for local security CLI tools and Python module lief."""
    tools = {name: shutil.which(name) is not None for name in CLI_TOOLS}
    if not tools.get("readelf"):
        for cand in (
            "/opt/homebrew/opt/binutils/bin/readelf",
            "/usr/local/opt/binutils/bin/readelf",
        ):
            if Path(cand).is_file():
                tools["readelf"] = True
                break
    tools["lief"] = importlib.util.find_spec("lief") is not None
    return tools


VALID_DEPTHS = ("quick", "standard", "deep")


def _build_depth_profiles(
    input_mode: str,
    cli_tools: dict[str, bool],
    mobsf_info: dict,
) -> dict[str, dict]:
    """Describe quick, standard, and deep scan levels and current tool readiness."""
    mobsf_ok = bool(mobsf_info.get("reachable") and mobsf_info.get("authenticated"))
    has_source = input_mode in ("source", "hybrid")
    has_binary = input_mode in ("binary", "hybrid")

    def _missing(names: Sequence[str], need_mobsf: bool = False) -> list[str]:
        out: list[str] = []
        if need_mobsf and not mobsf_ok:
            out.append("mobsf")
        for n in names:
            if not cli_tools.get(n):
                out.append(n)
        return out

    quick_tools: list[str] = []
    std_tools: list[str] = []
    deep_tools: list[str] = []
    if has_source:
        quick_tools.extend(["semgrep", "gitleaks"])
        std_tools.extend(["semgrep", "gitleaks"])
        deep_tools.extend(["semgrep", "gitleaks", "trufflehog"])
    if has_binary:
        deep_tools.extend(["apktool", "jadx"])

    def _profile(
        label: str,
        summary: str,
        estimated_time: str,
        uses_mobsf: bool,
        needed: Sequence[str],
        extra_note: str,
    ) -> dict:
        missing = _missing(needed, need_mobsf=uses_mobsf)
        hint = (
            "Run bullet-setup to install missing tools or start MobSF."
            if missing
            else "All required tools are ready."
        )
        return {
            "label": label,
            "summary": summary,
            "estimated_time": estimated_time,
            "uses_mobsf": uses_mobsf,
            "tools_ready": len(missing) == 0,
            "tools_missing": missing,
            "note": extra_note,
            "setup_hint": hint,
        }

    return {
        "quick": _profile(
            label="Quick Check",
            summary="Fast local check with no MobSF upload and no dynamic tests.",
            estimated_time="15-30 seconds",
            uses_mobsf=False,
            needed=quick_tools,
            extra_note="Checks manifest/AXML, plist, entitlements, Flutter env/key files, Semgrep, and gitleaks. Skips native libs, embedded frameworks, and dependency CVE scans.",
        ),
        "standard": _profile(
            label="Standard Audit (Recommended)",
            summary="Balanced release check using MobSF static analysis, binary SBOM/CVE checks, and local binary and source scans.",
            estimated_time="1-3 minutes",
            uses_mobsf=True,
            needed=std_tools,
            extra_note="Uses MobSF (max 200 findings), CycloneDX SBOM + Grype/Trivy/OSV CVE scans, Flutter assets, top 5 native .so libs and iOS frameworks, and apksigner.",
        ),
        "deep": _profile(
            label="Deep Audit",
            summary="Full pre-launch audit with decompiled SAST, native binary CVEs, taint/behavior engines, and optional authorized dynamic probes.",
            estimated_time="4-15 minutes",
            uses_mobsf=True,
            needed=deep_tools,
            extra_note="Adds jadx+Semgrep, cve-bin-tool on native .so/Mach-O, Meta Mariana Trench, Quark-Engine, optional Ostorlab OXO, apktool, trufflehog, and optional authorized runtime checks.",
        ),
    }


def _recommend_references(platforms_detected: Sequence[str], mobsf_ready: bool) -> list[str]:
    refs: list[str] = ["scan-levels.md", "owasp-masvs-maswe.md"]
    platform_set = set(platforms_detected)
    if platform_set & set(CROSS_PLATFORMS):
        refs.append("flutter-crossplatform-audit.md")
    if "android" in platform_set:
        refs.append("android-audit.md")
    if "ios" in platform_set:
        refs.append("ios-audit.md")
    if not mobsf_ready:
        refs.append("mobsf-setup.md")
    return refs


def _build_mobsf_recommendation(
    mobsf_info: dict,
    cli_tools: Optional[dict[str, bool]] = None,
) -> tuple[str, str]:
    tools = cli_tools or {}
    if mobsf_info["reachable"] and mobsf_info["authenticated"]:
        return (
            "mobsf",
            (
                f"MobSF is reachable and authenticated at {mobsf_info['url']}. "
                "Use MobSF as the primary engine alongside local CLI checks."
            ),
        )
    if mobsf_info["reachable"] and not mobsf_info["authenticated"]:
        return (
            "local_cli_fallback",
            (
                f"MobSF is reachable at {mobsf_info['url']} but authentication failed "
                f"({mobsf_info['status']}). Set MOBSF_API_KEY to match your container "
                "(see docker-compose.mobsf.yml and references/mobsf-setup.md). "
                "Falling back to local CLI analysis for now."
            ),
        )
    if tools.get("kiri"):
        start_hint = "kiri compose -f docker-compose.mobsf.yml up -d (with MOBSF_API_KEY set)"
    elif tools.get("docker"):
        start_hint = "docker compose -f docker-compose.mobsf.yml up -d (with MOBSF_API_KEY set)"
    else:
        start_hint = (
            "the bullet-setup skill (recommends Kiri on macOS via `brew install --cask kiri`, "
            "or Docker Engine on Linux)"
        )
    return (
        "local_cli_fallback",
        (
            f"MobSF is unreachable at {mobsf_info['url']}. Start it locally with "
            f"{start_hint} and see references/mobsf-setup.md for details. "
            "Falling back to local CLI analysis for now."
        ),
    )


def run_preflight(
    target: Path,
    binary: Optional[Path] = None,
    mobsf_url: Optional[str] = None,
    api_key: Optional[str] = None,
    depth: Optional[str] = None,
) -> dict:
    """Run full preflight detection and return JSON-serializable report."""
    if depth is not None and depth not in VALID_DEPTHS:
        raise ValueError(f"Unsupported depth '{depth}'. Expected one of: {', '.join(VALID_DEPTHS)}")
    target_path = Path(target).expanduser()
    binary_path = Path(binary).expanduser() if binary is not None else None

    detection = detect_target(target_path, binary_path=binary_path)
    gitignore_info = check_gitignore_for_bullet(target_path)

    resolved_url = mobsf_url or os.environ.get("MOBSF_URL") or DEFAULT_MOBSF_URL
    resolved_key = api_key if api_key is not None else os.environ.get("MOBSF_API_KEY")
    mobsf_info = check_mobsf_health(resolved_url, api_key=resolved_key)

    cli_tools = detect_cli_tools()
    if depth == "quick":
        recommended_engine = "local_cli_fallback"
        mobsf_recommendation = (
            "Quick scan mode selected: runs locally without MobSF upload. "
            "Use --depth standard or --depth deep for MobSF static analysis."
        )
    else:
        recommended_engine, mobsf_recommendation = _build_mobsf_recommendation(mobsf_info, cli_tools)
    depth_profiles = _build_depth_profiles(detection["input_mode"], cli_tools, mobsf_info)
    recommended_references = _recommend_references(
        detection["platforms_detected"],
        mobsf_ready=(recommended_engine == "mobsf"),
    )

    return {
        "target": str(target_path.resolve()),
        "binary": str(binary_path.resolve()) if binary_path is not None else None,
        "input_mode": detection["input_mode"],
        "selected_depth": depth,
        "depth_profiles": depth_profiles,
        "platforms_detected": detection["platforms_detected"],
        "native_wrappers": detection["native_wrappers"],
        "detected_artifacts": detection["detected_artifacts"],
        "project_markers": detection["project_markers"],
        "walk_truncated": detection["walk_truncated"],
        "warnings": detection["warnings"],
        "gitignore": gitignore_info,
        "mobsf": mobsf_info,
        "cli_tools": cli_tools,
        "recommended_references": recommended_references,
        "recommended_engine": recommended_engine,
        "mobsf_recommendation": mobsf_recommendation,
    }


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Detect mobile target platform(s), input mode, .gitignore safety for .bullet/, "
            "MobSF reachability, and available local security CLI tools."
        )
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to the target source directory or mobile binary (.apk, .aab, .xapk, .apks, .ipa, .app).",
    )
    parser.add_argument(
        "--binary",
        default=None,
        help="Optional binary artifact path to pair with a source target for hybrid audits.",
    )
    parser.add_argument(
        "--mobsf-url",
        default=None,
        help=f"MobSF base URL (defaults to MOBSF_URL env var or {DEFAULT_MOBSF_URL}).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional output path to write the preflight JSON report instead of stdout.",
    )
    parser.add_argument(
        "--depth",
        choices=VALID_DEPTHS,
        default=None,
        help="Optional scan depth level (quick, standard, or deep). When omitted, selected_depth is null.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    try:
        report = run_preflight(
            target=Path(args.target),
            binary=Path(args.binary) if args.binary else None,
            mobsf_url=args.mobsf_url,
            depth=args.depth,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = json.dumps(report, indent=2) + "\n"
    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
