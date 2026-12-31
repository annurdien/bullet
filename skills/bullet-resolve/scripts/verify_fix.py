#!/usr/bin/env python3
"""Closed-loop fix verifier for bullet-resolve.

Performs git cleanliness prechecks, contained file snapshotting and rollback,
platform build/test execution, multi-verifier security rescans, and schema-safe
updates across bullet-findings.json, bullet-findings.sarif, and bullet-report.md.

Pure Python 3.9+ standard library. Zero dependencies outside skills/bullet-resolve/.
"""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import _bullet_security as _bsec  # noqa: E402

SCHEMA_VERSION = "1.1.0"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
VALID_FIXABILITY = (
    "tier-1-auto",
    "tier-2-guided",
    "tier-3-human",
    "binary-only-advisory",
)
CLOSED_RESOLUTION_STATUSES = frozenset({"verified_fixed", "wont_fix"})
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

BUILD_TIMEOUT_SEC = 300
VERIFIER_TIMEOUT_SEC = 120
MAX_EVIDENCE_CHARS = 1200

_ISO_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-live-key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("github-token", re.compile(r"\b(?:gh[po]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    (
        "private-key-pem",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
        ),
    ),
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:token|password|passwd|secret|api[_-]?key|jwt|session|credential|auth[_-]?token|auth[_-]?key|authorization|bearer|\bauth\b)"
)

_CVE_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b", re.IGNORECASE)
_SEMVER_RE = re.compile(r"\b([A-Za-z0-9_.-]+)[:@= ]+(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?)\b")

_SEMGREP_RULE_ID_RE = re.compile(r"^\s*-\s+id:\s*([A-Za-z0-9._-]+)\s*$")

RULE_ALIASES: dict[str, str] = {
    "app_is_debuggable": "bullet-android-manifest-debuggable",
    "android_debuggable": "bullet-android-manifest-debuggable",
    "manifest_debuggable": "bullet-android-manifest-debuggable",
    "app_allowbackup": "bullet-android-manifest-allow-backup",
    "allow_backup": "bullet-android-manifest-allow-backup",
    "android_allow_backup": "bullet-android-manifest-allow-backup",
    "cleartext_traffic": "bullet-android-manifest-cleartext-traffic",
    "clear_text_traffic": "bullet-android-manifest-cleartext-traffic",
    "uses_cleartext_traffic": "bullet-android-manifest-cleartext-traffic",
    "android_cleartext_traffic": "bullet-android-manifest-cleartext-traffic",
    "pending_intent_mutable": "bullet-android-pending-intent-mutable-or-unflagged",
    "webview_file_access": "bullet-android-webview-file-access",
    "webview_add_javascript_interface": "bullet-android-webview-add-javascript-interface",
    "biometric_prompt_no_crypto_object": "bullet-android-biometric-prompt-no-crypto-object",
    "permissive_trust_manager": "bullet-android-permissive-trust-manager",
    "allow_all_hostname_verifier": "bullet-android-allow-all-hostname-verifier",
    "encrypted_shared_preferences_android": "bullet-android-deprecated-encrypted-shared-preferences",
    "ats_allows_arbitrary_loads": "bullet-ios-ats-allows-arbitrary-loads",
    "nsallowsarbitraryloads": "bullet-ios-ats-allows-arbitrary-loads",
    "ios_ats_allows_arbitrary_loads": "bullet-ios-ats-allows-arbitrary-loads",
    "ats_allows_arbitrary_loads_in_web_content": "bullet-ios-ats-allows-arbitrary-loads-in-webview",
    "nsallowsarbitraryloadsinwebcontent": "bullet-ios-ats-allows-arbitrary-loads-in-webview",
    "keychain_accessible_always": "bullet-ios-keychain-accessible-always",
    "ksecattraccessiblealways": "bullet-ios-keychain-accessible-always",
    "ios_uiwebview": "bullet-ios-deprecated-uiwebview",
    "android_manifest_debuggable": "bullet-android-manifest-debuggable",
    "android_manifest_allow_backup": "bullet-android-manifest-allow-backup",
    "android_manifest_cleartext_traffic": "bullet-android-manifest-cleartext-traffic",
    "android_manifest_task_reparenting": "bullet-android-manifest-task-reparenting",
    "ios_missing_privacy_manifest": "ios_privacy_manifest_empty",
    "ios_ui_file_sharing_enabled": "bullet-ios-plist-ui-file-sharing",
    "android_manifest_strandhogg_task_hijacking": "android_manifest_strandhogg_task_hijacking",
    "android_manifest_unverified_deeplink": "android_manifest_unverified_deeplink",
    "android_fileprovider_broad_path": "bullet-android-fileprovider-broad-path",
    "webview_ssl_error_proceed": "bullet-android-webview-ssl-error-proceed",
    "deprecated_uiwebview": "bullet-ios-deprecated-uiwebview",
    "bad_certificate_callback": "bullet-flutter-bad-certificate-callback-true",
    "encrypted_shared_preferences": "bullet-flutter-deprecated-encrypted-shared-preferences",
    "flutter_encrypted_shared_preferences": "bullet-flutter-deprecated-encrypted-shared-preferences",
    "flutter_reset_on_error": "bullet-flutter-secure-storage-reset-on-error",
}

_DEP_FILENAMES = frozenset(
    {
        "pubspec.yaml",
        "pubspec.lock",
        "build.gradle",
        "build.gradle.kts",
        "libs.versions.toml",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Podfile",
        "Podfile.lock",
        "Package.swift",
        "Package.resolved",
    }
)


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact_secrets(text: str) -> str:
    return _bsec.redact_secrets(text)


def _truncate(text: str, limit: int = MAX_EVIDENCE_CHARS) -> str:
    cleaned = _redact_secrets(text.strip())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_text(path: Path, content: str) -> None:
    _atomic_write_bytes(path, content.encode("utf-8"))


def _resolve_contained_path(
    project_dir: Path,
    raw_path: Path | str,
    *,
    reject_symlinks: bool = True,
) -> tuple[Path, str]:
    """Validate that raw_path stays strictly inside project_dir without escaping via '..' or symlinks."""
    raw_str = str(raw_path)
    if not raw_str or "\x00" in raw_str:
        raise ValueError(f"Invalid path: {raw_path!r}")

    path_obj = Path(raw_str)
    if ".." in path_obj.parts:
        raise ValueError(f"Path traversal rejected: {raw_str!r}")

    project_abs = Path(os.path.abspath(str(project_dir)))
    project_root = project_dir.resolve()

    if path_obj.is_absolute():
        candidate = path_obj
        candidate_abs = Path(os.path.abspath(raw_str))
        rel_parts: Optional[tuple[str, ...]] = None
        if candidate_abs.is_relative_to(project_abs):
            rel_parts = candidate_abs.relative_to(project_abs).parts
        elif candidate_abs.is_relative_to(project_root):
            rel_parts = candidate_abs.relative_to(project_root).parts
        else:
            raise ValueError(f"Path escapes project directory: {raw_str!r}")
    else:
        candidate = project_root / path_obj
        rel_parts = path_obj.parts

    if not rel_parts or rel_parts == (".",):
        raise ValueError(f"Path must reference a file inside project directory: {raw_str!r}")

    if reject_symlinks:
        probe = project_root
        for part in rel_parts:
            if part == ".":
                continue
            probe = probe / part
            if probe.is_symlink():
                raise ValueError(f"Symlink path rejected: {raw_str!r}")

    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(project_root) or resolved == project_root:
        raise ValueError(f"Path escapes project directory: {raw_str!r}")

    rel_posix = resolved.relative_to(project_root).as_posix()
    if not rel_posix or rel_posix == ".":
        raise ValueError(f"Path must reference a file inside project directory: {raw_str!r}")
    return resolved, rel_posix


def _resolve_blob_path(blobs_root: Path, rel_blob: str) -> Path:
    if not rel_blob or "\x00" in rel_blob:
        raise ValueError(f"Invalid snapshot blob path: {rel_blob!r}")
    blob_obj = Path(rel_blob)
    if blob_obj.is_absolute() or ".." in blob_obj.parts:
        raise ValueError(f"Snapshot blob path traversal rejected: {rel_blob!r}")
    if blob_obj.parts[0] != "blobs":
        raise ValueError(f"Snapshot blob must live under blobs/: {rel_blob!r}")
    snapshot_root = blobs_root.parent.resolve()
    blobs_resolved = blobs_root.resolve()
    probe = snapshot_root
    for part in blob_obj.parts:
        probe = probe / part
        if probe.is_symlink():
            raise ValueError(f"Snapshot blob symlink rejected: {rel_blob!r}")
    resolved = probe.resolve(strict=False)
    if not resolved.is_relative_to(blobs_resolved):
        raise ValueError(f"Snapshot blob escapes blobs directory: {rel_blob!r}")
    return resolved


def check_git_cleanliness(project_dir: Path) -> dict[str, Any]:
    """Check whether project_dir is inside a clean git working tree."""
    project_path = Path(project_dir)
    if shutil.which("git") is None or not project_path.is_dir():
        return {
            "is_git_repo": False,
            "clean": False,
            "dirty_files": [],
            "tier1_auto_allowed": False,
        }

    try:
        probe = subprocess.run(
            ["git", "-C", str(project_path), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {
            "is_git_repo": False,
            "clean": False,
            "dirty_files": [],
            "tier1_auto_allowed": False,
        }

    if probe.returncode != 0 or probe.stdout.strip().lower() != "true":
        return {
            "is_git_repo": False,
            "clean": False,
            "dirty_files": [],
            "tier1_auto_allowed": False,
        }

    try:
        status_proc = subprocess.run(
            ["git", "-C", str(project_path), "status", "--porcelain=v1", "-uall", "-z"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {
            "is_git_repo": True,
            "clean": False,
            "dirty_files": [],
            "tier1_auto_allowed": False,
        }

    if status_proc.returncode != 0:
        return {
            "is_git_repo": True,
            "clean": False,
            "dirty_files": [],
            "tier1_auto_allowed": False,
        }

    dirty_files: list[str] = []
    tokens = status_proc.stdout.split("\0")
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry or len(entry) < 4:
            continue
        code = entry[:2]
        path_part = entry[3:]
        if "R" in code or "C" in code:
            if idx < len(tokens) and tokens[idx]:
                idx += 1
        if path_part and path_part not in dirty_files:
            dirty_files.append(path_part)

    clean = len(dirty_files) == 0
    return {
        "is_git_repo": True,
        "clean": clean,
        "dirty_files": dirty_files,
        "tier1_auto_allowed": clean,
    }


def snapshot_files(project_dir: Path, files: list[Path], snapshot_dir: Path) -> dict[str, Any]:
    """Snapshot specified project files into snapshot_dir for safe auto-revert."""
    project_path = Path(project_dir)
    if not project_path.is_dir():
        raise ValueError(f"Project directory does not exist: {project_dir}")

    # Validate every path before creating snapshot directory contents.
    validated: list[tuple[Path, str]] = []
    seen: set[str] = set()
    for raw_file in files:
        resolved, rel_posix = _resolve_contained_path(project_path, raw_file, reject_symlinks=True)
        if resolved.exists() and not resolved.is_file():
            raise ValueError(f"Snapshot target is not a regular file: {rel_posix}")
        if rel_posix not in seen:
            seen.add(rel_posix)
            validated.append((resolved, rel_posix))

    snap_path = Path(snapshot_dir)
    blobs_dir = snap_path / "blobs"
    blobs_dir.mkdir(parents=True, exist_ok=True)

    entries: list[dict[str, Any]] = []
    for idx, (resolved, rel_posix) in enumerate(validated):
        if resolved.exists():
            data = resolved.read_bytes()
            blob_name = f"{idx:04d}.bin"
            blob_rel = f"blobs/{blob_name}"
            _atomic_write_bytes(blobs_dir / blob_name, data)
            mode = resolved.stat().st_mode & 0o777
            entries.append(
                {
                    "rel_path": rel_posix,
                    "existed": True,
                    "blob": blob_rel,
                    "sha256": _sha256_bytes(data),
                    "mode": mode,
                }
            )
        else:
            entries.append(
                {
                    "rel_path": rel_posix,
                    "existed": False,
                    "blob": None,
                    "sha256": None,
                    "mode": None,
                }
            )

    created_at = _now_utc_iso()
    manifest = {
        "version": SCHEMA_VERSION,
        "project_dir": str(project_path.resolve()),
        "created_at": created_at,
        "entries": entries,
    }
    manifest_path = snap_path / "manifest.json"
    _atomic_write_text(manifest_path, json.dumps(manifest, indent=2) + "\n")
    return {
        "snapshot_dir": str(snap_path),
        "project_dir": str(project_path.resolve()),
        "manifest_path": str(manifest_path),
        "created_at": created_at,
        "files": [item["rel_path"] for item in entries],
        "count": len(entries),
    }


def restore_snapshot(project_dir: Path, snapshot_dir: Path) -> list[str]:
    """Restore exact pre-edit file states from snapshot_dir, enforcing strict containment."""
    project_path = Path(project_dir)
    if not project_path.is_dir():
        raise ValueError(f"Project directory does not exist: {project_dir}")

    snap_path = Path(snapshot_dir)
    manifest_path = snap_path / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError(f"Snapshot manifest not found: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Snapshot manifest 'entries' must be a list.")

    recorded_project = manifest.get("project_dir")
    if recorded_project:
        try:
            if Path(str(recorded_project)).resolve() != project_path.resolve():
                raise ValueError(
                    f"Snapshot project_dir mismatch: manifest belongs to '{recorded_project}', "
                    f"refusing to restore into '{project_path.resolve()}'."
                )
        except OSError as exc:
            raise ValueError(f"Unable to verify snapshot project_dir: {exc}") from exc

    blobs_dir = snap_path / "blobs"
    planned: list[tuple[Path, str, bool, Optional[bytes], Optional[int]]] = []
    for entry in entries:
        if not isinstance(entry, dict) or "rel_path" not in entry:
            raise ValueError("Malformed snapshot manifest entry.")
        rel_raw = str(entry["rel_path"])
        if Path(rel_raw).is_absolute():
            raise ValueError(f"Snapshot entry must be relative: {rel_raw!r}")
        target, rel_posix = _resolve_contained_path(project_path, rel_raw, reject_symlinks=True)
        existed = bool(entry.get("existed"))
        if existed:
            blob_rel = entry.get("blob")
            if not isinstance(blob_rel, str):
                raise ValueError(f"Snapshot entry missing blob path for {rel_posix!r}")
            blob_path = _resolve_blob_path(blobs_dir, blob_rel)
            if not blob_path.is_file():
                raise ValueError(f"Snapshot blob missing: {blob_rel!r}")
            payload = blob_path.read_bytes()
            expected_sha = entry.get("sha256")
            if expected_sha and _sha256_bytes(payload) != expected_sha:
                raise ValueError(f"Snapshot blob checksum mismatch for {rel_posix!r}")
            mode = entry.get("mode")
            mode_int = int(mode) & 0o777 if isinstance(mode, int) and not isinstance(mode, bool) else None
            planned.append((target, rel_posix, True, payload, mode_int))
        else:
            planned.append((target, rel_posix, False, None, None))

    restored: list[str] = []
    for target, rel_posix, existed, payload, mode_int in planned:
        if existed and payload is not None:
            if target.is_dir():
                shutil.rmtree(target)
            _atomic_write_bytes(target, payload)
            if mode_int is not None:
                try:
                    os.chmod(target, mode_int)
                except OSError:
                    pass
        else:
            if target.is_dir():
                shutil.rmtree(target)
            elif target.exists():
                target.unlink()
        restored.append(rel_posix)
    return restored


def _check_executable_available(exe: str, project_dir: Path) -> bool:
    if "/" in exe or os.sep in exe:
        cand = Path(exe) if Path(exe).is_absolute() else (project_dir / exe)
        return cand.is_file() and os.access(str(cand), os.X_OK)
    return shutil.which(exe) is not None


def _has_android_sdk(project_dir: Path) -> tuple[bool, str]:
    for env_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env_key)
        if val and Path(val).is_dir():
            return True, f"Android SDK found via {env_key}."

    for prop_rel in ("local.properties", "android/local.properties"):
        prop_file = project_dir / prop_rel
        if not prop_file.is_file():
            continue
        try:
            text = prop_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("sdk.dir="):
                sdk_val = stripped.split("=", 1)[1].strip()
                sdk_val = sdk_val.replace("\\\\", "\\").replace("\\:", ":")
                if sdk_val and Path(sdk_val).is_dir():
                    return True, f"Android SDK found via {prop_rel}."

    return False, "Android SDK not configured (ANDROID_HOME/ANDROID_SDK_ROOT/local.properties missing)."


def _has_java() -> bool:
    if shutil.which("java") is not None:
        return True
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        java_bin = Path(java_home) / "bin" / "java"
        return java_bin.is_file() and os.access(str(java_bin), os.X_OK)
    return False


def _detect_android_build(project_dir: Path) -> dict[str, Any]:
    if (project_dir / "gradlew").is_file():
        cmd = "./gradlew testDebugUnitTest"
        gradlew_ok = os.access(str(project_dir / "gradlew"), os.X_OK)
    elif (project_dir / "android" / "gradlew").is_file():
        cmd = "./android/gradlew -p android testDebugUnitTest"
        gradlew_ok = os.access(str(project_dir / "android" / "gradlew"), os.X_OK)
    else:
        return {
            "command": "./gradlew testDebugUnitTest",
            "available": False,
            "reason": "No Gradle wrapper (gradlew) found in project.",
        }

    if not gradlew_ok:
        return {
            "command": cmd,
            "available": False,
            "reason": "Gradle wrapper is not executable.",
        }
    if not _has_java():
        return {
            "command": cmd,
            "available": False,
            "reason": "Java runtime (java / JAVA_HOME) not found.",
        }
    sdk_ok, sdk_reason = _has_android_sdk(project_dir)
    if not sdk_ok:
        return {
            "command": cmd,
            "available": False,
            "reason": sdk_reason,
        }
    return {
        "command": cmd,
        "available": True,
        "reason": "Gradle wrapper, Java runtime, and Android SDK detected.",
    }


def _find_xcode_container(project_dir: Path, suffix: str) -> Optional[Path]:
    for search_dir in (project_dir, project_dir / "ios"):
        if not search_dir.is_dir():
            continue
        matches = sorted(p for p in search_dir.iterdir() if p.name.endswith(suffix))
        if matches:
            return matches[0]
    return None


def _detect_ios_build(project_dir: Path) -> dict[str, Any]:
    workspace = _find_xcode_container(project_dir, ".xcworkspace")
    xcodeproj = _find_xcode_container(project_dir, ".xcodeproj")
    has_swift_pkg = (project_dir / "Package.swift").is_file()

    if workspace is not None:
        rel_ws = workspace.relative_to(project_dir).as_posix()
        scheme = workspace.stem
        cmd = (
            f"xcodebuild -workspace {shlex.quote(rel_ws)} "
            f"-scheme {shlex.quote(scheme)} "
            "-destination 'generic/platform=iOS Simulator' build"
        )
        available = shutil.which("xcodebuild") is not None
        reason = (
            "xcodebuild is available."
            if available
            else "xcodebuild is unavailable on this host."
        )
        return {"command": cmd, "available": available, "reason": reason}

    if xcodeproj is not None:
        rel_proj = xcodeproj.relative_to(project_dir).as_posix()
        scheme = xcodeproj.stem
        cmd = (
            f"xcodebuild -project {shlex.quote(rel_proj)} "
            f"-scheme {shlex.quote(scheme)} "
            "-destination 'generic/platform=iOS Simulator' build"
        )
        available = shutil.which("xcodebuild") is not None
        reason = (
            "xcodebuild is available."
            if available
            else "xcodebuild is unavailable on this host."
        )
        return {"command": cmd, "available": available, "reason": reason}

    if has_swift_pkg:
        available = shutil.which("swift") is not None
        reason = "swift CLI is available." if available else "swift CLI is unavailable on this host."
        return {"command": "swift test", "available": available, "reason": reason}

    available = shutil.which("xcodebuild") is not None
    return {
        "command": "xcodebuild -destination 'generic/platform=iOS Simulator' build",
        "available": False,
        "reason": (
            "No Xcode project, workspace, or Package.swift found."
            if available
            else "xcodebuild and swift are unavailable on this host."
        ),
    }


def _detect_flutter_build(project_dir: Path) -> dict[str, Any]:
    cmd = "flutter analyze && flutter test"
    if not (project_dir / "pubspec.yaml").is_file():
        return {
            "command": cmd,
            "available": False,
            "reason": "No pubspec.yaml found in project.",
        }
    if shutil.which("flutter") is None:
        return {
            "command": cmd,
            "available": False,
            "reason": "flutter CLI not found in PATH.",
        }
    return {
        "command": cmd,
        "available": True,
        "reason": "Flutter project and CLI detected.",
    }


def _detect_js_build(project_dir: Path) -> dict[str, Any]:
    pkg_json = project_dir / "package.json"
    if not pkg_json.is_file():
        return {
            "command": "npm test",
            "available": False,
            "reason": "No package.json found in project.",
        }
    try:
        pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
        scripts = pkg.get("scripts") if isinstance(pkg, dict) else {}
        scripts = scripts if isinstance(scripts, dict) else {}
    except (OSError, json.JSONDecodeError):
        scripts = {}

    if "test" in scripts:
        cmd = "npm test"
    elif "lint" in scripts:
        cmd = "npm run lint"
    elif "build" in scripts:
        cmd = "npm run build"
    else:
        return {
            "command": "npm test",
            "available": False,
            "reason": "package.json does not define a test, lint, or build script.",
        }

    if shutil.which("npm") is None:
        return {
            "command": cmd,
            "available": False,
            "reason": "npm CLI not found in PATH.",
        }
    return {
        "command": cmd,
        "available": True,
        "reason": f"Detected JS script '{cmd}' and npm CLI.",
    }


def detect_build_command(
    project_dir: Path,
    platform: str,
    custom_cmd: Optional[str] = None,
) -> dict[str, Any]:
    """Detect the appropriate build/test command and whether its toolchain is available."""
    project_path = Path(project_dir)
    if custom_cmd is not None:
        stripped = custom_cmd.strip()
        if not stripped:
            return {
                "command": None,
                "available": False,
                "reason": "Empty custom build command.",
            }
        try:
            tokens = shlex.split(stripped)
        except ValueError as exc:
            return {
                "command": stripped,
                "available": False,
                "reason": f"Invalid custom build command syntax: {exc}",
            }
        if not tokens:
            return {
                "command": None,
                "available": False,
                "reason": "Empty custom build command.",
            }
        segments = _split_and_segments(tokens)
        if not segments:
            return {
                "command": stripped,
                "available": False,
                "reason": "No executable segments in custom build command.",
            }
        for seg in segments:
            if not _check_executable_available(seg[0], project_path):
                return {
                    "command": stripped,
                    "available": False,
                    "reason": f"Executable '{seg[0]}' not found.",
                }
        return {
            "command": stripped,
            "available": True,
            "reason": "Custom build command executable is available.",
        }

    norm_platform = (platform or "").strip().lower()
    if norm_platform == "android":
        return _detect_android_build(project_path)
    if norm_platform == "ios":
        return _detect_ios_build(project_path)
    if norm_platform == "flutter":
        return _detect_flutter_build(project_path)
    if norm_platform in ("react-native", "capacitor"):
        return _detect_js_build(project_path)

    # Cross-platform or unknown fallback detection order.
    if (project_path / "pubspec.yaml").is_file():
        return _detect_flutter_build(project_path)
    if (project_path / "gradlew").is_file() or (project_path / "android" / "gradlew").is_file():
        return _detect_android_build(project_path)
    if (
        (project_path / "Package.swift").is_file()
        or _find_xcode_container(project_path, ".xcworkspace") is not None
        or _find_xcode_container(project_path, ".xcodeproj") is not None
    ):
        return _detect_ios_build(project_path)
    if (project_path / "package.json").is_file():
        return _detect_js_build(project_path)

    return {
        "command": None,
        "available": False,
        "reason": f"No build/test command detected for platform '{platform}'.",
    }


def _split_and_segments(tokens: Sequence[str]) -> list[list[str]]:
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok == "&&":
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


_DANGEROUS_SHELL_RE = re.compile(r"[;|`<>]|\$\(")
_UNSAFE_BUILD_BINS = frozenset({"sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "curl", "wget", "rm", "eval"})


def _validate_build_command_safety(command: str, allow_unsafe: bool = False) -> Optional[str]:
    if allow_unsafe:
        return None
    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        return f"Invalid custom build command syntax: {exc}"
    if not tokens:
        return "Empty custom build command."
    for seg in _split_and_segments(tokens):
        exe = Path(seg[0]).name.lower()
        if exe in _UNSAFE_BUILD_BINS:
            return (
                f"Refusing --build-cmd invoking '{exe}'. "
                "Pass --allow-unsafe-build-cmd only if explicitly intended."
            )
        is_python_c = exe.startswith("python") and "-c" in seg[1:]
        for tok in seg:
            if is_python_c and tok == seg[seg.index("-c") + 1]:
                continue
            if _DANGEROUS_SHELL_RE.search(tok):
                return (
                    "Refusing --build-cmd containing shell metacharacters. "
                    "Pass --allow-unsafe-build-cmd only if explicitly intended."
                )
    return None


def _run_build_command(project_dir: Path, command: str) -> dict[str, Any]:
    tokens = shlex.split(command)
    segments = _split_and_segments(tokens)
    outputs: list[str] = []
    build_env = dict(os.environ)
    build_env["CI"] = "true"
    for seg in segments:
        try:
            proc = subprocess.run(
                seg,
                cwd=str(project_dir),
                shell=False,
                env=build_env,
                capture_output=True,
                text=True,
                timeout=BUILD_TIMEOUT_SEC,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "passed": False,
                "returncode": -1,
                "output": f"Build command timed out after {BUILD_TIMEOUT_SEC}s: {command}",
            }
        except OSError as exc:
            return {
                "passed": False,
                "returncode": -1,
                "output": f"Failed to execute '{seg[0]}': {exc}",
            }

        combined = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
        if combined:
            outputs.append(combined)
        if proc.returncode != 0:
            full_out = "\n".join(outputs) or f"Command exited with status {proc.returncode}."
            # Preserve the tail of build logs where compiler/test errors appear.
            if len(full_out) > 4000:
                full_out = "...\n" + full_out[-3996:]
            return {
                "passed": False,
                "returncode": proc.returncode,
                "output": _truncate(full_out, limit=4000),
            }

    full_ok = "\n".join(outputs)
    if len(full_ok) > 4000:
        full_ok = "...\n" + full_ok[-3996:]
    return {
        "passed": True,
        "returncode": 0,
        "output": _truncate(full_ok, limit=4000),
    }


def _strip_code_comments(text: str) -> str:
    """Strip C-style // and /* */ comments while preserving string literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: Optional[str] = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_balanced_calls(text: str, marker_re: re.Pattern[str]) -> list[str]:
    calls: list[str] = []
    for match in marker_re.finditer(text):
        start = match.end()
        depth = 1
        i = start
        in_quote: Optional[str] = None
        while i < len(text) and depth > 0:
            ch = text[i]
            if in_quote:
                if ch == "\\" and i + 1 < len(text):
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            i += 1
        if depth == 0:
            calls.append(text[start : i - 1])
    return calls


def _split_top_level_args(arg_str: str) -> list[str]:
    args: list[str] = []
    current: list[str] = []
    depth = 0
    in_quote: Optional[str] = None
    i = 0
    while i < len(arg_str):
        ch = arg_str[i]
        if in_quote:
            current.append(ch)
            if ch == "\\" and i + 1 < len(arg_str):
                current.append(arg_str[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
                current.append(ch)
            elif ch in ("(", "[", "{"):
                depth += 1
                current.append(ch)
            elif ch in (")", "]", "}"):
                depth = max(0, depth - 1)
                current.append(ch)
            elif ch == "," and depth == 0:
                piece = "".join(current).strip()
                if piece:
                    args.append(piece)
                current = []
                i += 1
                continue
            else:
                current.append(ch)
        i += 1
    tail = "".join(current).strip()
    if tail:
        args.append(tail)
    return args


def _load_semgrep_rule_index(assets_dir: Path) -> dict[str, Path]:
    index: dict[str, Path] = {}
    semgrep_dir = assets_dir / "semgrep"
    if not semgrep_dir.is_dir():
        return index
    for yaml_path in sorted(semgrep_dir.glob("*.yaml")):
        try:
            text = yaml_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            match = _SEMGREP_RULE_ID_RE.match(line)
            if match:
                index[match.group(1)] = yaml_path
    return index


def _canonical_rule_id(rule_id: str) -> str:
    lowered = (rule_id or "").strip().lower()
    if lowered in RULE_ALIASES:
        return RULE_ALIASES[lowered]
    return (rule_id or "").strip()


def _read_text_safe(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _parse_plist_safe(path: Path) -> Optional[dict[str, Any]]:
    try:
        raw = path.read_bytes()
        data = plistlib.loads(raw)
        return data if isinstance(data, dict) else None
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None


def _check_android_manifest_attr(files: Sequence[Path], attr_name: str, label: str) -> list[str]:
    issues: list[str] = []
    attr_regex = re.compile(rf"android:{re.escape(attr_name)}\s*=\s*\"true\"", re.IGNORECASE)
    checked_any = False
    for path in files:
        if path.name != "AndroidManifest.xml" or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        checked_any = True
        flagged = False
        try:
            root = _bsec.safe_parse_xml(text)
            for app in root.findall(".//application"):
                val = app.attrib.get(f"{ANDROID_NS}{attr_name}")
                if attr_name == "allowBackup" and val is None:
                    # Android defaults allowBackup to true when omitted.
                    flagged = True
                    break
                if str(val or "").lower() == "true":
                    flagged = True
                    break
        except ValueError:
            flagged = bool(attr_regex.search(text))
            if attr_name == "allowBackup" and "android:allowBackup" not in text:
                flagged = True
        if flagged:
            msg = (
                f"{path.name} omits {label} (defaults to \"true\"); set {label}=\"false\" explicitly."
                if attr_name == "allowBackup" and "android:allowBackup" not in text
                else f"{path.name} still sets {label}=\"true\"."
            )
            issues.append(msg)
    if not checked_any:
        issues.append(f"No AndroidManifest.xml file was provided to verify {label}.")
    return issues


def _check_android_nsc(files: Sequence[Path], *, check_pin_expiration: bool = False) -> list[str]:
    issues: list[str] = []
    checked_any = False
    for path in files:
        if path.suffix.lower() != ".xml" or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None or "<network-security-config" not in text:
            continue
        checked_any = True
        try:
            root = _bsec.safe_parse_xml(text)
        except ValueError as exc:
            issues.append(f"{path.name} is invalid XML: {exc}")
            continue
        for base in root.findall(".//base-config"):
            if str(base.attrib.get("cleartextTrafficPermitted", "")).lower() == "true":
                issues.append(f"{path.name} allows cleartext traffic in base-config.")
            for cert in base.findall(".//trust-anchors/certificates"):
                if str(cert.attrib.get("src", "")).lower() == "user":
                    issues.append(f"{path.name} trusts user certificates in base-config.")
        for dom_cfg in root.findall(".//domain-config"):
            if str(dom_cfg.attrib.get("cleartextTrafficPermitted", "")).lower() == "true":
                issues.append(f"{path.name} allows cleartext traffic in domain-config.")
            for cert in dom_cfg.findall(".//trust-anchors/certificates"):
                if str(cert.attrib.get("src", "")).lower() == "user":
                    issues.append(f"{path.name} trusts user certificates in domain-config.")
        if check_pin_expiration:
            for pin_set in root.findall(".//pin-set"):
                if not str(pin_set.attrib.get("expiration") or "").strip():
                    issues.append(f"{path.name} defines <pin-set> without an expiration attribute.")
    if not checked_any:
        issues.append("No network_security_config XML file was provided to verify.")
    return issues


def _check_android_data_extraction_rules(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    checked_any = False
    for path in files:
        if path.suffix.lower() != ".xml" or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        if "<data-extraction-rules" in text or "data_extraction_rules" in path.name.lower():
            checked_any = True
            try:
                root = ET.fromstring(text)
            except ET.ParseError as exc:
                issues.append(f"{path.name} is invalid XML: {exc}")
                continue
            if root.tag != "data-extraction-rules":
                issues.append(f"{path.name} root tag must be <data-extraction-rules>.")
                continue
            cloud = root.find("cloud-backup")
            transfer = root.find("device-transfer")
            if cloud is None or not cloud.findall("exclude"):
                issues.append(f"{path.name} missing <exclude> rule under <cloud-backup>.")
            if transfer is None or not transfer.findall("exclude"):
                issues.append(f"{path.name} missing <exclude> rule under <device-transfer>.")
        elif path.name == "AndroidManifest.xml":
            try:
                root = ET.fromstring(text)
                for app in root.findall(".//application"):
                    allow_backup = str(app.attrib.get(f"{ANDROID_NS}allowBackup", "")).lower()
                    der_ref = app.attrib.get(f"{ANDROID_NS}dataExtractionRules")
                    if allow_backup == "true" and not der_ref:
                        issues.append(
                            f"{path.name} sets android:allowBackup=\"true\" without android:dataExtractionRules."
                        )
            except ET.ParseError:
                pass
    if not checked_any and not issues:
        for path in files:
            if path.name == "AndroidManifest.xml" and path.is_file():
                text = _read_text_safe(path) or ""
                if "allowBackup=\"true\"" in text and "dataExtractionRules" not in text:
                    issues.append(f"{path.name} lacks android:dataExtractionRules.")
    return issues


def _check_android_exported(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    tags = ("activity", "service", "receiver", "provider")
    for path in files:
        if path.name != "AndroidManifest.xml" or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            continue
        for tag in tags:
            for comp in root.findall(f".//application/{tag}"):
                exported = str(comp.attrib.get(f"{ANDROID_NS}exported", "")).lower()
                if exported != "true":
                    continue
                is_launcher = False
                for flt in comp.findall("intent-filter"):
                    actions = {a.attrib.get(f"{ANDROID_NS}name") for a in flt.findall("action")}
                    cats = {c.attrib.get(f"{ANDROID_NS}name") for c in flt.findall("category")}
                    if (
                        "android.intent.action.MAIN" in actions
                        and "android.intent.category.LAUNCHER" in cats
                    ):
                        is_launcher = True
                        break
                has_perm = bool(
                    comp.attrib.get(f"{ANDROID_NS}permission")
                    or comp.attrib.get(f"{ANDROID_NS}readPermission")
                    or comp.attrib.get(f"{ANDROID_NS}writePermission")
                )
                if not is_launcher and not has_perm:
                    name = comp.attrib.get(f"{ANDROID_NS}name", tag)
                    issues.append(f"{path.name} exports {tag} '{name}' without permission protection.")
    return issues


def _check_pending_intent(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    marker = re.compile(
        r"PendingIntent\.(?:getActivity|getBroadcast|getService|getForegroundService)\s*\("
    )
    for path in files:
        if path.suffix.lower() not in (".java", ".kt") or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        cleaned = _strip_code_comments(text)
        for call_args in _extract_balanced_calls(cleaned, marker):
            args = _split_top_level_args(call_args)
            if len(args) < 4:
                continue
            flags = args[3]
            if "FLAG_MUTABLE" in flags or "FLAG_IMMUTABLE" not in flags:
                issues.append(f"{path.name} still creates a mutable or unflagged PendingIntent.")
                break
    return issues


def _check_webview_file_access(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(
        r"(?:\.setAllow(?:FileAccess|FileAccessFromFileURLs|UniversalAccessFromFileURLs)\s*\(\s*true\s*\)"
        r"|\ballow(?:FileAccess|FileAccessFromFileURLs|UniversalAccessFromFileURLs)\s*=\s*true)"
    )
    return _regex_check_source(
        files,
        (".java", ".kt"),
        pattern,
        "still enables WebView file URL access.",
    )


def _check_webview_js_interface(files: Sequence[Path]) -> list[str]:
    return _regex_check_source(
        files,
        (".java", ".kt"),
        re.compile(r"\.addJavascriptInterface\s*\("),
        "still calls WebView.addJavascriptInterface.",
    )


def _check_biometric_no_crypto(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    marker = re.compile(r"\.authenticate\s*\(")
    for path in files:
        if path.suffix.lower() not in (".java", ".kt") or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None or "BiometricPrompt" not in text:
            continue
        cleaned = _strip_code_comments(text)
        for call_args in _extract_balanced_calls(cleaned, marker):
            args = _split_top_level_args(call_args)
            if len(args) == 1:
                issues.append(f"{path.name} still calls BiometricPrompt.authenticate without CryptoObject.")
                break
    return issues


def _check_permissive_trust_manager(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(
        r"(?:void|fun)\s+checkServerTrusted\s*\([^)]*\)\s*(?::\s*Unit\s*)?(?:throws\s+[^{]+)?(?:\{\s*(?:(?:Log\.[a-z]+\([^;]*\)|return)\s*;?\s*)*\}|=\s*Unit\b)"
    )
    return _regex_check_source(
        files,
        (".java", ".kt"),
        pattern,
        "still contains a no-op checkServerTrusted implementation.",
    )


def _check_allow_all_hostname(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(
        r"(?:\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier)\b"
        r"|\bhostnameVerifier\s*\{[^}]*->\s*true\s*\}"
        r"|\bHostnameVerifier\s*\{[^}]*->\s*true\s*\}"
        r"|override\s+fun\s+verify\s*\([^)]*\)\s*(?::\s*Boolean\s*)?=\s*true)"
    )
    return _regex_check_source(
        files,
        (".java", ".kt"),
        pattern,
        "still disables hostname verification.",
    )


def _check_android_encrypted_sp(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(
        r"\b(?:EncryptedSharedPreferences\.create|MasterKeys\.getOrCreate|MasterKey\.Builder)\s*\("
    )
    return _regex_check_source(
        files,
        (".java", ".kt"),
        pattern,
        "still references deprecated EncryptedSharedPreferences/MasterKeys API.",
    )


def _check_ios_ats_key(files: Sequence[Path], key_name: str) -> list[str]:
    issues: list[str] = []
    for path in files:
        if path.suffix.lower() != ".plist" or not path.is_file():
            continue
        data = _parse_plist_safe(path)
        if data is not None:
            ats = data.get("NSAppTransportSecurity")
            if isinstance(ats, dict) and ats.get(key_name) is True:
                issues.append(f"{path.name} still sets {key_name} to true.")
            continue
        text = _read_text_safe(path) or ""
        if re.search(rf"<key>\s*{re.escape(key_name)}\s*</key>\s*<true\s*/>", text):
            issues.append(f"{path.name} still sets {key_name} to true.")
    return issues


def _check_ios_privacy_info(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    checked_any = False
    for path in files:
        if path.name != "PrivacyInfo.xcprivacy" or not path.is_file():
            continue
        checked_any = True
        data = _parse_plist_safe(path)
        if data is None:
            issues.append(f"{path.name} is not a valid plist dictionary.")
            continue
        if not isinstance(data.get("NSPrivacyTracking"), bool):
            issues.append(f"{path.name} must define boolean NSPrivacyTracking.")
        required_any = (
            "NSPrivacyAccessedAPITypes",
            "NSPrivacyCollectedDataTypes",
            "NSPrivacyTrackingDomains",
        )
        present_lists = [data.get(k) for k in required_any if isinstance(data.get(k), list)]
        if not present_lists:
            issues.append(f"{path.name} is missing privacy declaration keys.")
        elif all(len(lst) == 0 for lst in present_lists) and data.get("NSPrivacyTracking") is False:
            issues.append(f"{path.name} appears to be an empty stub with no API, data, or tracking declarations.")
    if not checked_any:
        issues.append("No PrivacyInfo.xcprivacy file was provided to verify.")
    return issues


def _check_ios_keychain_always(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b")
    return _regex_check_source(
        files,
        (".swift", ".m", ".mm"),
        pattern,
        "still uses kSecAttrAccessibleAlways.",
    )


def _check_ios_userdefaults_sensitive(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    pattern = re.compile(r"\.set\s*\([^,]+,\s*forKey:\s*\"([^\"]+)\"", re.DOTALL)
    app_storage_re = re.compile(r"@AppStorage\s*\(\s*\"([^\"]+)\"\s*\)")
    for path in files:
        if path.suffix.lower() not in (".swift", ".m", ".mm") or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        cleaned = _strip_code_comments(text)
        if "UserDefaults" in cleaned:
            for match in pattern.finditer(cleaned):
                if _SENSITIVE_KEY_RE.search(match.group(1)):
                    issues.append(f"{path.name} still writes a sensitive key to UserDefaults.")
                    break
        for match in app_storage_re.finditer(cleaned):
            if _SENSITIVE_KEY_RE.search(match.group(1)):
                issues.append(f"{path.name} still stores a sensitive key in SwiftUI @AppStorage.")
                break
    return issues


def _check_ios_uiwebview(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(r"\bUIWebView\b")
    return _regex_check_source(
        files,
        (".swift", ".m", ".mm"),
        pattern,
        "still references deprecated UIWebView.",
    )


def _check_ios_urlsession_trust_bypass(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    cred_re = re.compile(r"URLCredential\s*\(\s*trust:")
    ignored_eval_re = re.compile(r"\blet\s+_\s*=\s*SecTrustEvaluateWithError\s*\(")
    guard_bypass_re = re.compile(
        r"guard\s+[^{]*SecTrustEvaluateWithError\s*\([^)]*\)\s*else\s*\{[^}]*URLCredential\s*\(\s*trust:",
        re.DOTALL,
    )
    for path in files:
        if path.suffix.lower() not in (".swift", ".m", ".mm") or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        cleaned = _strip_code_comments(text)
        if not cred_re.search(cleaned):
            continue
        if (
            "SecTrustEvaluateWithError" not in cleaned
            or ignored_eval_re.search(cleaned)
            or guard_bypass_re.search(cleaned)
        ):
            issues.append(f"{path.name} still accepts URLCredential(trust:) without valid evaluation.")
    return issues


def _check_ios_lacontext(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(r"\.evaluatePolicy\s*\([^)]*localizedReason\s*:")
    return _regex_check_source(
        files,
        (".swift",),
        pattern,
        "still uses boolean LAContext.evaluatePolicy gating.",
    )


def _check_flutter_bad_cert(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(
        r"badCertificateCallback\s*=\s*\([^)]*\)\s*(?:=>\s*true|\{\s*return\s+true\s*;?\s*\})"
    )
    return _regex_check_source(
        files,
        (".dart",),
        pattern,
        "still unconditionally returns true in badCertificateCallback.",
    )


def _check_flutter_encrypted_sp(files: Sequence[Path]) -> list[str]:
    return _regex_check_source(
        files,
        (".dart",),
        re.compile(r"encryptedSharedPreferences\s*:\s*true"),
        "still sets encryptedSharedPreferences: true.",
    )


def _check_flutter_sp_sensitive_key(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(
        r"(?i)\.setString\(\s*['\"][^'\"]*(?:token|password|passwd|secret|api_?key|jwt|session|bearer|credential)[^'\"]*['\"]"
    )
    return _regex_check_source(
        files,
        (".dart",),
        pattern,
        "still stores a sensitive key in SharedPreferences.",
    )


def _check_flutter_cleartext_http(files: Sequence[Path]) -> list[str]:
    pattern = re.compile(r"['\"]http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2)[^'\"]+['\"]")
    return _regex_check_source(
        files,
        (".dart",),
        pattern,
        "still contains a non-local http:// endpoint.",
    )


def _check_flutter_migrate_with_backup(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    marker = re.compile(r"\bAndroidOptions\s*\(")
    for path in files:
        if path.suffix.lower() != ".dart" or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        cleaned = _strip_code_comments(text)
        for call_args in _extract_balanced_calls(cleaned, marker):
            if not re.search(r"migrateWithBackup\s*:\s*true", call_args):
                issues.append(f"{path.name} configures AndroidOptions without migrateWithBackup: true.")
                break
    return issues


def _check_flutter_reset_on_error(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    marker = re.compile(r"\bAndroidOptions\s*\(")
    for path in files:
        if path.suffix.lower() != ".dart" or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        cleaned = _strip_code_comments(text)
        for call_args in _extract_balanced_calls(cleaned, marker):
            if re.search(r"resetOnError\s*:\s*true", call_args):
                issues.append(f"{path.name} still sets resetOnError: true.")
                break
            # flutter_secure_storage v10/v11 defaults resetOnError to true when omitted.
            if not re.search(r"resetOnError\s*:\s*false", call_args):
                issues.append(
                    f"{path.name} omits resetOnError: false in AndroidOptions (defaults to true in v10/v11)."
                )
                break
    return issues


def _check_flutter_obfuscate(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    build_re = re.compile(r"flutter\s+build\s+(?:apk|appbundle|ipa|ios)")
    for path in files:
        if not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None or not build_re.search(text):
            continue
        if "--obfuscate" not in text or "--split-debug-info" not in text:
            issues.append(
                f"{path.name} runs flutter build without --obfuscate and --split-debug-info."
            )
    return issues


def _regex_check_source(
    files: Sequence[Path],
    suffixes: tuple[str, ...],
    pattern: re.Pattern[str],
    message: str,
) -> list[str]:
    issues: list[str] = []
    for path in files:
        if path.suffix.lower() not in suffixes or not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        cleaned = _strip_code_comments(text)
        if pattern.search(cleaned):
            issues.append(f"{path.name} {message}")
    return issues


def _check_secrets_builtin(files: Sequence[Path]) -> list[str]:
    issues: list[str] = []
    for path in files:
        if not path.is_file():
            continue
        text = _read_text_safe(path)
        if text is None:
            continue
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                issues.append(f"{path.name} still contains a secret matching [REDACTED:{label}].")
    return issues


def _run_gitleaks(files: Sequence[Path]) -> tuple[bool, list[str], list[str]]:
    """Run gitleaks on a temporary copy containing only the modified files."""
    if shutil.which("gitleaks") is None:
        return False, [], ["gitleaks not installed; used built-in secret regex verifier."]

    issues: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "stage"
        stage.mkdir()
        report_path = Path(tmp) / "gitleaks.json"
        for idx, src in enumerate(files):
            if not src.is_file():
                continue
            dst = stage / f"{idx:03d}_{src.name}"
            shutil.copy2(src, dst)
        cmd = [
            "gitleaks",
            "detect",
            "--no-git",
            "--source",
            str(stage),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--no-banner",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=VERIFIER_TIMEOUT_SEC,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, [], [f"gitleaks execution failed: {exc}"]

        if report_path.is_file():
            try:
                data = json.loads(report_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict):
                            rule = str(item.get("RuleID") or "secret")
                            fname = str(item.get("File") or "file")
                            issues.append(f"gitleaks flagged rule '{rule}' in {Path(fname).name}.")
            except (OSError, json.JSONDecodeError):
                if proc.returncode not in (0, 1):
                    return False, [], ["gitleaks returned unreadable output."]
        elif proc.returncode not in (0, 1):
            return False, [], [f"gitleaks exited with status {proc.returncode}."]
    return True, issues, []


def _run_semgrep_rule(
    yaml_path: Path,
    rule_id: str,
    files: Sequence[Path],
) -> tuple[bool, list[str], list[str]]:
    if shutil.which("semgrep") is None:
        return False, [], ["semgrep not installed; used built-in structural verifier."]

    targets = [str(p) for p in files if p.is_file()]
    if not targets:
        return False, [], ["No target files present for semgrep rescan."]

    cmd = [
        "semgrep",
        "--config",
        str(yaml_path),
        "--json",
        "--quiet",
        "--metrics=off",
        "--no-git-ignore",
        "--",
        *targets,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=VERIFIER_TIMEOUT_SEC,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, [], [f"semgrep execution failed: {exc}"]

    if proc.returncode not in (0, 1):
        return False, [], [f"semgrep exited with status {proc.returncode}."]

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return False, [], ["semgrep returned invalid JSON output."]

    parse_errors = payload.get("errors") or []
    if parse_errors:
        return False, [], [f"semgrep reported {len(parse_errors)} parse/runtime error(s); refusing false pass."]

    issues: list[str] = []
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "")
        if check_id == rule_id or check_id.endswith(f".{rule_id}") or check_id.endswith(rule_id):
            hit_path = Path(str(item.get("path") or "file")).name
            extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
            msg = _redact_secrets(str(extra.get("message") or f"matched {rule_id}"))
            issues.append(f"semgrep {rule_id} matched {hit_path}: {_truncate(msg, 180)}")
    return True, issues, []


def _extract_dep_markers(finding: dict[str, Any]) -> tuple[list[str], list[tuple[str, str]]]:
    haystack = " ".join(
        str(finding.get(k) or "")
        for k in ("rule_id", "title", "evidence")
    )
    cves = sorted({m.group(0).upper() for m in _CVE_RE.finditer(haystack)})
    pairs: list[tuple[str, str]] = []
    # Prefer structured finding.cve metadata when present (schema v1.1.0).
    cve_obj = finding.get("cve")
    if isinstance(cve_obj, dict):
        if cve_obj.get("id"):
            cid = str(cve_obj["id"]).upper()
            if cid not in cves:
                cves.append(cid)
        pkg = str(cve_obj.get("package") or "").strip()
        ver = str(cve_obj.get("installed_version") or "").strip()
        if pkg and ver and ver.lower() != "unknown":
            pairs.append((pkg, ver))
    if not pairs:
        # Strip "(CVSS ...)" and "(fixed in ...)" annotations before regex extraction.
        ev_clean = re.sub(r"\(\s*(?:CVSS|fixed\s+in)[^)]*\)", " ", str(finding.get("evidence") or ""), flags=re.IGNORECASE)
        for m in _SEMVER_RE.finditer(ev_clean):
            pkg, ver = m.group(1), m.group(2)
            if pkg.lower() in ("http", "https", "tls", "ssl", "cve", "masvs", "cwe", "api", "v", "cvss", "in", "fixed"):
                continue
            pairs.append((pkg, ver))
    return sorted(set(cves)), pairs


def _run_dependency_verifiers(
    finding: dict[str, Any],
    project_dir: Path,
    files: Sequence[Path],
) -> tuple[list[str], list[str], list[str]]:
    verifiers: list[str] = []
    issues: list[str] = []
    gaps: list[str] = []
    source_tools = {str(t).lower() for t in (finding.get("source_tools") or [])}
    if "cve-bin-tool" in source_tools and finding.get("layer") == "binary":
        gaps.append("Native binary cve-bin-tool finding cannot be verified via trivy fs; rebuild native library and re-run cve-bin-tool.")
        return verifiers, issues, gaps

    cves, pkg_versions = _extract_dep_markers(finding)
    rule_id_upper = str(finding.get("rule_id") or "").upper()

    if shutil.which("trivy") is not None:
        try:
            proc = subprocess.run(
                ["trivy", "fs", "--format", "json", "--quiet", str(project_dir)],
                capture_output=True,
                text=True,
                timeout=VERIFIER_TIMEOUT_SEC,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                if isinstance(data, dict):
                    verifiers.append("trivy")
                    for res in data.get("Results") or []:
                        for vuln in res.get("Vulnerabilities") or []:
                            vid = str(vuln.get("VulnerabilityID") or "").upper()
                            if (cves and vid in cves) or (rule_id_upper and vid == rule_id_upper):
                                pkg = str(vuln.get("PkgName") or "package")
                                issues.append(f"trivy still reports {vid} in {pkg}.")
                else:
                    gaps.append("trivy returned unexpected JSON structure.")
            else:
                gaps.append(f"trivy exited with status {proc.returncode}.")
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            gaps.append(f"trivy rescan failed: {exc}")
    elif shutil.which("osv-scanner") is not None:
        try:
            proc = subprocess.run(
                ["osv-scanner", "scan", "source", "--format", "json", str(project_dir)],
                capture_output=True,
                text=True,
                timeout=VERIFIER_TIMEOUT_SEC,
                check=False,
            )
            if proc.returncode in (0, 1) and proc.stdout.strip():
                data = json.loads(proc.stdout)
                if isinstance(data, dict):
                    verifiers.append("osv-scanner")
                    for res in data.get("results") or []:
                        for pkg_entry in res.get("packages") or []:
                            for vuln in pkg_entry.get("vulnerabilities") or []:
                                vid = str(vuln.get("id") or "").upper()
                                if (cves and vid in cves) or (rule_id_upper and vid == rule_id_upper):
                                    issues.append(f"osv-scanner still reports {vid}.")
                else:
                    gaps.append("osv-scanner returned unexpected JSON structure.")
            else:
                gaps.append(f"osv-scanner exited with status {proc.returncode}.")
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            gaps.append(f"osv-scanner rescan failed: {exc}")
    else:
        gaps.append("trivy and osv-scanner not installed.")

    dep_files = [
        p
        for p in files
        if p.is_file()
        and (p.name in _DEP_FILENAMES or p.suffix in (".gradle", ".kts", ".lock", ".toml", ".resolved"))
    ]
    checked_builtin = False
    if dep_files and pkg_versions:
        for path in dep_files:
            text = _read_text_safe(path)
            if text is None:
                continue
            for pkg, ver in pkg_versions:
                checked_builtin = True
                # Support both single-line specs and multi-line lockfile entries (pubspec.lock, package-lock.json, Package.resolved).
                pattern = re.compile(
                    rf"(?<![A-Za-z0-9_.-]){re.escape(pkg)}(?![A-Za-z0-9_.-])"
                    rf"[\s\S]{{0,180}}?"
                    rf"(?<![0-9A-Za-z.-]){re.escape(ver)}(?![0-9A-Za-z.-])"
                )
                if pattern.search(text):
                    issues.append(f"{path.name} still references vulnerable version {pkg} {ver}.")
    if checked_builtin:
        verifiers.append("builtin-dependency")
    elif not verifiers:
        gaps.append("No dependency scanner succeeded and no package/version marker matched a dependency file.")
    return verifiers, issues, gaps


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return scheme, host, port


class _RejectCrossOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects that change scheme, host, or port so auth headers never leak."""

    def __init__(self, expected_origin: tuple[str, str, int]) -> None:
        super().__init__()
        self._expected_origin = expected_origin

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Optional[urllib.request.Request]:
        target_url = urllib.parse.urljoin(req.full_url, newurl)
        target_origin = _origin_tuple(target_url)
        if target_origin != self._expected_origin:
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"Refusing cross-origin redirect to {target_origin[0]}://{target_origin[1]}:{target_origin[2]}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, target_url)


def _run_mobsf_rescan(mobsf_opts: dict[str, Any], finding: dict[str, Any]) -> tuple[bool, list[str], list[str]]:
    url = str(mobsf_opts.get("url") or "").rstrip("/")
    api_key = str(mobsf_opts.get("api_key") or "")
    scan_hash = str(mobsf_opts.get("hash") or "")
    if not url or not api_key or not scan_hash:
        return False, [], ["MobSF rescan skipped: url, api_key, or scan hash missing."]
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, [], ["MobSF rescan skipped: url must use http or https scheme."]
    if parsed.query or parsed.fragment:
        return False, [], ["MobSF rescan skipped: url must not include query strings or fragments."]

    endpoint = f"{url}/api/v1/report_json"
    body = urllib.parse.urlencode({"hash": scan_hash}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": api_key,
            "X-Mobsf-Api-Key": api_key,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_RejectCrossOriginRedirectHandler(_origin_tuple(endpoint)))
    try:
        with opener.open(req, timeout=VERIFIER_TIMEOUT_SEC) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        return False, [], [f"MobSF rescan request failed: {exc}"]

    if isinstance(payload, dict) and payload.get("error"):
        return False, [], [f"MobSF rescan returned error: {payload.get('error')}"]

    rule_label = str(finding.get("rule_id") or "").strip() or "unknown"
    return (
        False,
        [],
        [f"MobSF rescan lacks native rule mapping for '{rule_label}'."],
    )


_RULE_BUILTIN_CHECKS: dict[str, Callable[[Sequence[Path]], list[str]]] = {
    "bullet-android-manifest-debuggable": lambda f: _check_android_manifest_attr(
        f, "debuggable", "android:debuggable"
    ),
    "bullet-android-manifest-allow-backup": lambda f: _check_android_manifest_attr(
        f, "allowBackup", "android:allowBackup"
    ),
    "bullet-android-manifest-cleartext-traffic": lambda f: _check_android_manifest_attr(
        f, "usesCleartextTraffic", "android:usesCleartextTraffic"
    ),
    "bullet-android-pending-intent-mutable-or-unflagged": _check_pending_intent,
    "bullet-android-webview-file-access": _check_webview_file_access,
    "bullet-android-webview-add-javascript-interface": _check_webview_js_interface,
    "bullet-android-biometric-prompt-no-crypto-object": _check_biometric_no_crypto,
    "bullet-android-permissive-trust-manager": _check_permissive_trust_manager,
    "bullet-android-allow-all-hostname-verifier": _check_allow_all_hostname,
    "bullet-android-deprecated-encrypted-shared-preferences": _check_android_encrypted_sp,
    "bullet-ios-keychain-accessible-always": _check_ios_keychain_always,
    "bullet-ios-userdefaults-sensitive-data": _check_ios_userdefaults_sensitive,
    "bullet-ios-ats-allows-arbitrary-loads": lambda f: _check_ios_ats_key(
        f, "NSAllowsArbitraryLoads"
    ),
    "bullet-ios-ats-allows-arbitrary-loads-in-webview": lambda f: _check_ios_ats_key(
        f, "NSAllowsArbitraryLoadsInWebContent"
    ),
    "bullet-ios-deprecated-uiwebview": _check_ios_uiwebview,
    "bullet-ios-urlsession-trust-bypass": _check_ios_urlsession_trust_bypass,
    "bullet-ios-lacontext-boolean-auth-gate": _check_ios_lacontext,
    "bullet-flutter-bad-certificate-callback-true": _check_flutter_bad_cert,
    "bullet-flutter-deprecated-encrypted-shared-preferences": _check_flutter_encrypted_sp,
    "bullet-flutter-shared-preferences-sensitive-key": _check_flutter_sp_sensitive_key,
    "bullet-flutter-hardcoded-secret": _check_secrets_builtin,
    "bullet-flutter-cleartext-http-endpoint": _check_flutter_cleartext_http,
    "bullet-flutter-secure-storage-missing-migrate-with-backup": _check_flutter_migrate_with_backup,
    "bullet-flutter-secure-storage-reset-on-error": _check_flutter_reset_on_error,
}


def run_security_verifier(
    finding: dict[str, Any],
    project_dir: Path,
    modified_files: list[Path],
    assets_dir: Path,
    mobsf_opts: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Run multi-verifier security rescans for a patched finding."""
    project_path = Path(project_dir)
    target_paths: list[Path] = []
    seen_paths: set[Path] = set()
    for raw in modified_files:
        resolved, _ = _resolve_contained_path(project_path, raw, reject_symlinks=True)
        if resolved not in seen_paths:
            seen_paths.add(resolved)
            target_paths.append(resolved)

    loc_file = (finding.get("location") or {}).get("file")
    if isinstance(loc_file, str) and loc_file.strip():
        try:
            resolved_loc, _ = _resolve_contained_path(project_path, loc_file, reject_symlinks=True)
            if resolved_loc.is_file() and resolved_loc not in seen_paths:
                seen_paths.add(resolved_loc)
                target_paths.append(resolved_loc)
        except ValueError:
            pass

    raw_rule_id = str(finding.get("rule_id") or "")
    canon_rule_id = _canonical_rule_id(raw_rule_id)
    rule_lower = f"{raw_rule_id} {canon_rule_id}".lower()
    layer = str(finding.get("layer") or "").lower()
    source_tools = {str(t).lower() for t in (finding.get("source_tools") or [])}

    verifiers_run: list[str] = []
    findings_remaining: list[str] = []
    tool_gaps: list[str] = []
    requires_dynamic_retest = layer == "dynamic"
    targeted_verifier_ran = False

    # Optional explicit MobSF rescan
    if mobsf_opts and mobsf_opts.get("enabled", True):
        ran, mobsf_issues, mobsf_gaps = _run_mobsf_rescan(mobsf_opts, finding)
        if ran:
            verifiers_run.append("mobsf")
            targeted_verifier_ran = True
            findings_remaining.extend(mobsf_issues)
        tool_gaps.extend(mobsf_gaps)

    # Semgrep dispatch when bundled rule matches
    rule_index = _load_semgrep_rule_index(Path(assets_dir))
    semgrep_yaml = rule_index.get(canon_rule_id)
    if semgrep_yaml is not None:
        ran, sg_issues, sg_gaps = _run_semgrep_rule(semgrep_yaml, canon_rule_id, target_paths)
        if ran:
            verifiers_run.append("semgrep")
            targeted_verifier_ran = True
            findings_remaining.extend(sg_issues)
        tool_gaps.extend(sg_gaps)

    # Built-in exact rule verifier
    if canon_rule_id in _RULE_BUILTIN_CHECKS:
        verifiers_run.append(f"builtin:{canon_rule_id}")
        targeted_verifier_ran = True
        findings_remaining.extend(_RULE_BUILTIN_CHECKS[canon_rule_id](target_paths))

    # Built-in config/structural checks for non-Semgrep rule names
    if "network_security_config" in rule_lower or "network-security-config" in rule_lower or "nsc" in rule_lower:
        verifiers_run.append("builtin:android-nsc")
        targeted_verifier_ran = True
        need_pin_exp = "pin" in rule_lower and "expir" in rule_lower
        findings_remaining.extend(_check_android_nsc(target_paths, check_pin_expiration=need_pin_exp))
    if "data_extraction_rules" in rule_lower or "data-extraction-rules" in rule_lower or "backup_rules" in rule_lower:
        verifiers_run.append("builtin:android-data-extraction-rules")
        targeted_verifier_ran = True
        findings_remaining.extend(_check_android_data_extraction_rules(target_paths))
    if "exported" in rule_lower and ("android" in rule_lower or finding.get("platform") == "android"):
        verifiers_run.append("builtin:android-exported")
        targeted_verifier_ran = True
        findings_remaining.extend(_check_android_exported(target_paths))
    if "privacyinfo" in rule_lower or "privacy_info" in rule_lower or "privacy-manifest" in rule_lower:
        verifiers_run.append("builtin:ios-privacy-info")
        targeted_verifier_ran = True
        findings_remaining.extend(_check_ios_privacy_info(target_paths))
    if "strandhogg" in rule_lower or "task_hijacking" in rule_lower or "task-reparenting" in rule_lower:
        verifiers_run.append("builtin:android-strandhogg")
        targeted_verifier_ran = True
        for path in target_paths:
            txt = _read_text_safe(path)
            if not txt:
                continue
            if re.search(r'android:allowTaskReparenting\s*=\s*"true"', txt):
                findings_remaining.append(f"{path.name}: android:allowTaskReparenting=\"true\" still present.")
            for m in re.finditer(r"<activity\b[^>]*>", txt, re.DOTALL):
                tag = m.group(0)
                if re.search(r'android:launchMode\s*=\s*"(?:singleTask|singleInstance)"', tag) and 'android:taskAffinity=""' not in tag:
                    findings_remaining.append(f"{path.name}: singleTask/singleInstance activity missing android:taskAffinity=\"\".")
    if "unverified_deeplink" in rule_lower or "unverified-deeplink" in rule_lower:
        verifiers_run.append("builtin:android-deeplink")
        targeted_verifier_ran = True
        for path in target_paths:
            txt = _read_text_safe(path)
            if not txt:
                continue
            for m in re.finditer(r"<intent-filter\b[^>]*>.*?</intent-filter>", txt, re.DOTALL):
                block = m.group(0)
                if "android.intent.category.BROWSABLE" in block and "android.intent.action.VIEW" in block:
                    if re.search(r'android:scheme\s*=\s*"https?"', block) and 'android:autoVerify="true"' not in block:
                        findings_remaining.append(f"{path.name}: http/https BROWSABLE intent-filter missing android:autoVerify=\"true\".")
    if "fileprovider" in rule_lower and "broad" in rule_lower:
        verifiers_run.append("builtin:android-fileprovider")
        targeted_verifier_ran = True
        for path in target_paths:
            txt = _read_text_safe(path)
            if txt and re.search(
                r'(?:<root-path\b[^>]*>|<(?:files|cache|external|external-files|external-cache)-path\b[^>]*path\s*=\s*"(?:\.|/|\./|)")',
                txt,
            ):
                findings_remaining.append(f"{path.name}: overly broad FileProvider path remains.")
    if "ssl-error-proceed" in rule_lower or "ssl_error_proceed" in rule_lower:
        verifiers_run.append("builtin:android-webview-ssl-proceed")
        targeted_verifier_ran = True
        for path in target_paths:
            raw_txt = _read_text_safe(path)
            if not raw_txt:
                continue
            txt = _strip_code_comments(raw_txt)
            if (
                ("SslErrorHandler" in txt or "onReceivedSslError" in txt)
                and re.search(r"\bhandler\??\.proceed\s*\(\s*\)|\b[A-Za-z_][A-Za-z0-9_]*\??\.proceed\s*\(\s*\)", txt)
            ):
                findings_remaining.append(f"{path.name}: handler.proceed() still present.")
    if "obfuscate" in rule_lower:
        verifiers_run.append("builtin:flutter-obfuscate")
        targeted_verifier_ran = True
        findings_remaining.extend(_check_flutter_obfuscate(target_paths))

    # Secret scan dispatch
    is_secret = (
        "gitleaks" in source_tools
        or "secret" in rule_lower
        or "api_key" in rule_lower
        or "hardcoded" in rule_lower
        or "credential" in rule_lower
        or "token" in rule_lower
    )
    if is_secret:
        ran_gl, gl_issues, gl_gaps = _run_gitleaks(target_paths)
        if ran_gl:
            verifiers_run.append("gitleaks")
            targeted_verifier_ran = True
            findings_remaining.extend(gl_issues)
        tool_gaps.extend(gl_gaps)
        if "builtin:bullet-flutter-hardcoded-secret" not in verifiers_run:
            verifiers_run.append("builtin:secret-scan")
            targeted_verifier_ran = True
            findings_remaining.extend(_check_secrets_builtin(target_paths))

    # Dependency / SCA dispatch
    if layer == "dependency" or "trivy" in source_tools or "osv-scanner" in source_tools:
        dep_verifiers, dep_issues, dep_gaps = _run_dependency_verifiers(
            finding, project_path, target_paths
        )
        if dep_verifiers:
            verifiers_run.extend(dep_verifiers)
            targeted_verifier_ran = True
        findings_remaining.extend(dep_issues)
        tool_gaps.extend(dep_gaps)

    # Dynamic / semantic review fallback
    if layer == "dynamic":
        verifiers_run.append("dynamic-retest-gate")
        tool_gaps.append("Dynamic finding requires runtime re-test before marking verified_fixed.")
    elif "agent-review" in source_tools and not verifiers_run:
        verifiers_run.append("semantic-regression-gate")

    if not verifiers_run:
        verifiers_run.append("builtin:secret-scan")
        findings_remaining.extend(_check_secrets_builtin(target_paths))

    if not targeted_verifier_ran and not requires_dynamic_retest:
        tool_gaps.append(
            "No targeted verifier matched this rule; manual or MobSF re-verification is required."
        )

    # Deduplicate while preserving order and redact all outputs
    unique_verifiers = list(dict.fromkeys(verifiers_run))
    unique_issues = [_redact_secrets(msg) for msg in dict.fromkeys(findings_remaining)]
    unique_gaps = [_redact_secrets(msg) for msg in dict.fromkeys(tool_gaps)]
    passed = len(unique_issues) == 0

    if passed and not targeted_verifier_ran and not requires_dynamic_retest:
        summary_msg = (
            f"No targeted verifier matched rule ({', '.join(unique_verifiers)}); "
            "manual or MobSF re-verification is required."
        )
    elif passed:
        summary_msg = f"Security rescan passed ({', '.join(unique_verifiers)})."
    else:
        summary_msg = (
            f"Security rescan failed ({', '.join(unique_verifiers)}): "
            + "; ".join(unique_issues)
        )
    if requires_dynamic_retest and passed:
        summary_msg += " Runtime dynamic re-test is still required."

    return {
        "passed": passed,
        "targeted_verifier_ran": targeted_verifier_ran,
        "verifiers_run": unique_verifiers,
        "findings_remaining": unique_issues,
        "requires_dynamic_retest": requires_dynamic_retest,
        "evidence": _truncate(summary_msg),
        "tool_gaps": unique_gaps,
    }


def _compute_summary(findings: Sequence[dict[str, Any]]) -> dict[str, Any]:
    by_severity = {level: 0 for level in SEVERITY_ORDER}
    by_fixability = {tier: 0 for tier in VALID_FIXABILITY}
    false_positives = 0
    verified_fixed = 0
    escalated = 0
    total_open = 0

    for item in findings:
        triage_status = (item.get("triage") or {}).get("status", "untriaged")
        res_status = (item.get("resolution") or {}).get("status", "open")
        if triage_status == "false_positive":
            false_positives += 1
            continue
        if res_status == "verified_fixed":
            verified_fixed += 1
        if res_status == "escalated":
            escalated += 1
        if res_status in CLOSED_RESOLUTION_STATUSES:
            continue
        total_open += 1
        sev = item.get("severity", "info")
        if sev in by_severity:
            by_severity[sev] += 1
        fix = item.get("fixability", "tier-2-guided")
        if fix in by_fixability:
            by_fixability[fix] += 1

    return {
        "total_open": total_open,
        "by_severity": by_severity,
        "by_fixability": by_fixability,
        "false_positives": false_positives,
        "verified_fixed": verified_fixed,
        "escalated": escalated,
    }


def _check_type(value: Any, expected: Any) -> bool:
    types = expected if isinstance(expected, list) else [expected]
    for t in types:
        if t == "null" and value is None:
            return True
        if t == "boolean" and isinstance(value, bool):
            return True
        if t == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
        if t == "string" and isinstance(value, str):
            return True
        if t == "array" and isinstance(value, list):
            return True
        if t == "object" and isinstance(value, dict):
            return True
    return False


def _resolve_ref(schema_root: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported schema $ref: {ref}")
    node: Any = schema_root
    for part in ref[2:].split("/"):
        if not isinstance(node, dict) or part not in node:
            raise ValueError(f"Unresolvable schema $ref: {ref}")
        node = node[part]
    if not isinstance(node, dict):
        raise ValueError(f"Schema $ref does not point to an object: {ref}")
    return node


def _validate_node(
    value: Any,
    schema: dict[str, Any],
    schema_root: dict[str, Any],
    path: str,
    errors: list[str],
) -> None:
    if "$ref" in schema:
        target = _resolve_ref(schema_root, schema["$ref"])
        _validate_node(value, target, schema_root, path, errors)
        return

    if "type" in schema and not _check_type(value, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']}, got {type(value).__name__}")
        return

    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string length {len(value)} < minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: value {value!r} does not match pattern {schema['pattern']}")
        if schema.get("format") == "date-time" and not _ISO_UTC_RE.match(value):
            errors.append(f"{path}: value {value!r} is not a valid ISO-8601 date-time")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: value {value} < minimum {schema['minimum']}")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: array length {len(value)} < minItems {schema['minItems']}")
        if schema.get("uniqueItems"):
            seen: list[Any] = []
            for item in value:
                if item in seen:
                    errors.append(f"{path}: duplicate item {item!r} violates uniqueItems")
                    break
                seen.append(item)
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_node(item, item_schema, schema_root, f"{path}[{idx}]", errors)

    if isinstance(value, dict):
        required = schema.get("required") or []
        for req in required:
            if req not in value:
                errors.append(f"{path}: missing required property '{req}'")
        props = schema.get("properties") or {}
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}: unexpected property '{key}'")
        for key, prop_schema in props.items():
            if key in value and isinstance(prop_schema, dict):
                _validate_node(value[key], prop_schema, schema_root, f"{path}.{key}", errors)


def _validate_document(doc: dict[str, Any], schema_path: Path) -> list[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    _validate_node(doc, schema, schema, "$", errors)
    return errors


def _sync_sarif(
    sarif_path: Path,
    finding_id: str,
    status: str,
    summary: dict[str, Any],
) -> bool:
    if not sarif_path.is_file():
        return False
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    updated = False
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            props = result.get("properties")
            if not isinstance(props, dict):
                props = {}
                result["properties"] = props
            fp = result.get("partialFingerprints")
            fp_id = fp.get("bulletId") if isinstance(fp, dict) else None
            if props.get("bulletId") == finding_id or fp_id == finding_id:
                props["resolutionStatus"] = status
                updated = True
        run_props = run.get("properties")
        if isinstance(run_props, dict) and "summary" in run_props:
            run_props["summary"] = copy.deepcopy(summary)
            updated = True
    if updated:
        _atomic_write_text(sarif_path, json.dumps(data, indent=2) + "\n")
    return updated


def _md_cell(value: Any) -> str:
    text = _redact_secrets(str(value if value is not None else ""))
    text = text.replace("\r\n", " ").replace("\n", " ").replace("|", "\\|")
    return text.strip()


def _build_resolution_section(doc: dict[str, Any]) -> str:
    rows: list[str] = []
    for item in doc.get("findings") or []:
        res = item.get("resolution") or {}
        status = str(res.get("status") or "open")
        if status == "open":
            continue
        files_str = ", ".join(f"`{_md_cell(f)}`" for f in (res.get("files_modified") or [])) or "None"
        verified_at = f"`{_md_cell(res.get('verified_at'))}`" if res.get("verified_at") else "N/A"
        evidence = _md_cell(_truncate(str(res.get("verification_evidence") or ""), 240))
        rows.append(
            f"| `{_md_cell(item['id'])}` | `{_md_cell(status)}` | {files_str} | {verified_at} | {evidence} |"
        )

    lines = [
        "## Resolution Status",
        "",
        "| Finding ID | Status | Files Modified | Verified At (UTC) | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    if rows:
        lines.extend(rows)
    else:
        lines.append("| None | `open` | None | N/A | No resolution actions recorded. |")
    return "\n".join(lines) + "\n"


def _sync_markdown_report(
    report_md_path: Path,
    doc: dict[str, Any],
    finding_id: str,
    status: str,
) -> bool:
    if not report_md_path.is_file():
        return False

    summary = doc["summary"]
    summary_map = {
        "Open Findings": summary["total_open"],
        "Critical": summary["by_severity"]["critical"],
        "High": summary["by_severity"]["high"],
        "Medium": summary["by_severity"]["medium"],
        "Low": summary["by_severity"]["low"],
        "Info": summary["by_severity"]["info"],
        "False Positives": summary["false_positives"],
        "Verified Fixed": summary["verified_fixed"],
        "Escalated": summary["escalated"],
    }

    lines = report_md_path.read_text(encoding="utf-8").splitlines()
    new_lines: list[str] = []
    in_summary = False
    active_finding: Optional[str] = None
    heading_re = re.compile(r"^####\s+\[[^\]]+\]\s+(BLT-[A-Za-z0-9_-]+)\b")
    res_row_re = re.compile(r"^\|\s*Resolution Status\s*\|")
    metric_row_re = re.compile(r"^\|\s*([^|]+?)\s*\|\s*\d+\s*\|$")

    for line in lines:
        if line.startswith("## "):
            in_summary = line.strip() == "## Summary"
            active_finding = None
        elif line.startswith("### "):
            active_finding = None
        else:
            match = heading_re.match(line)
            if match:
                active_finding = match.group(1)

        if in_summary:
            m_row = metric_row_re.match(line)
            if m_row and m_row.group(1).strip() in summary_map:
                label = m_row.group(1).strip()
                new_lines.append(f"| {label} | {summary_map[label]} |")
                continue

        if active_finding == finding_id and res_row_re.match(line):
            new_lines.append(f"| Resolution Status | `{status}` |")
            continue

        new_lines.append(line)

    updated_text = "\n".join(new_lines)
    if not updated_text.endswith("\n"):
        updated_text += "\n"

    section_block = _build_resolution_section(doc)
    section_re = re.compile(r"(?ms)^## Resolution Status\n.*?(?=^## |\Z)")
    if section_re.search(updated_text):
        updated_text = section_re.sub(lambda _m: section_block + "\n", updated_text, count=1)
        updated_text = updated_text.rstrip() + "\n"
    else:
        updated_text = updated_text.rstrip() + "\n\n" + section_block

    _atomic_write_text(report_md_path, updated_text)
    return True


def verify_and_update(
    findings_path: Path,
    finding_id: str,
    project_dir: Path,
    modified_files: list[Path],
    snapshot_dir: Optional[Path] = None,
    build_cmd: Optional[str] = None,
    report_md_path: Optional[Path] = None,
    sarif_path: Optional[Path] = None,
    allow_unsafe_build_cmd: bool = False,
) -> dict[str, Any]:
    """Run build and security verification gates, auto-revert on failure, and sync artifacts."""
    findings_file = Path(findings_path)
    project_path = Path(project_dir)
    assets_dir = Path(__file__).resolve().parent.parent / "assets"
    schema_path = assets_dir / "bullet-findings.schema.json"

    doc = json.loads(findings_file.read_text(encoding="utf-8"))
    target_finding: Optional[dict[str, Any]] = None
    for item in doc.get("findings") or []:
        if item.get("id") == finding_id:
            target_finding = item
            break
    if target_finding is None:
        raise ValueError(f"Finding '{finding_id}' not found in {findings_file}.")

    triage_status = str((target_finding.get("triage") or {}).get("status") or "untriaged")
    if triage_status != "confirmed":
        raise ValueError(
            f"Refusing to verify finding '{finding_id}': triage.status is '{triage_status}' "
            "(must be 'confirmed')."
        )

    fixability = str(target_finding.get("fixability") or "")
    if fixability in ("tier-3-human", "binary-only-advisory"):
        raise ValueError(
            f"Refusing to auto-verify '{finding_id}' with fixability '{fixability}'. "
            "Use `verify_fix.py escalate` instead."
        )

    if build_cmd is not None:
        unsafe_err = _validate_build_command_safety(build_cmd, allow_unsafe=allow_unsafe_build_cmd)
        if unsafe_err:
            raise ValueError(unsafe_err)

    rel_files: list[str] = []
    seen_rel: set[str] = set()
    for raw_file in modified_files:
        _, rel_posix = _resolve_contained_path(project_path, raw_file, reject_symlinks=True)
        if rel_posix not in seen_rel:
            seen_rel.add(rel_posix)
            rel_files.append(rel_posix)

    if snapshot_dir is not None and not (Path(snapshot_dir) / "manifest.json").is_file():
        raise ValueError(f"Snapshot manifest not found in snapshot_dir: {snapshot_dir}")

    # Gate 1: Build / Analyze / Test
    build_info = detect_build_command(
        project_path,
        str(target_finding.get("platform") or ""),
        custom_cmd=build_cmd,
    )
    build_result: dict[str, Any] = {
        "command": build_info["command"],
        "available": build_info["available"],
        "reason": build_info["reason"],
        "passed": None,
        "returncode": None,
        "output": "",
    }
    reverted = False
    restored_files: list[str] = []
    sec_result: dict[str, Any] = {
        "passed": False,
        "verifiers_run": [],
        "findings_remaining": [],
        "requires_dynamic_retest": target_finding.get("layer") == "dynamic",
        "evidence": "Skipped because build/test gate failed.",
        "tool_gaps": [],
    }

    if build_info["available"] and build_info["command"]:
        run_res = _run_build_command(project_path, build_info["command"])
        build_result["passed"] = run_res["passed"]
        build_result["returncode"] = run_res["returncode"]
        build_result["output"] = run_res["output"]

        if not run_res["passed"]:
            if snapshot_dir is not None:
                restored_files = restore_snapshot(project_path, Path(snapshot_dir))
                reverted = True
            status = "verification_failed"
            revert_note = (
                f"Reverted {len(restored_files)} file(s) from snapshot."
                if reverted
                else "No snapshot directory provided; files were not reverted."
            )
            evidence = _truncate(
                f"Build/test failed ({build_info['command']}): {run_res['output']} {revert_note}"
            )
        else:
            sec_result = run_security_verifier(
                target_finding, project_path, modified_files, assets_dir
            )
            if not sec_result["passed"]:
                if snapshot_dir is not None:
                    restored_files = restore_snapshot(project_path, Path(snapshot_dir))
                    reverted = True
                status = "verification_failed"
                revert_note = (
                    f"Reverted {len(restored_files)} file(s) from snapshot."
                    if reverted
                    else "No snapshot directory provided; files were not reverted."
                )
                evidence = _truncate(f"{sec_result['evidence']} {revert_note}")
            elif sec_result["requires_dynamic_retest"]:
                status = "patched_awaiting_dynamic_retest"
                evidence = _truncate(
                    f"Build passed ({build_info['command']}). {sec_result['evidence']}"
                )
            elif not sec_result.get("targeted_verifier_ran", True):
                status = "patched_unverified_toolchain"
                evidence = _truncate(
                    f"Build passed ({build_info['command']}). {sec_result['evidence']}"
                )
            else:
                status = "verified_fixed"
                evidence = _truncate(
                    f"Build passed ({build_info['command']}). {sec_result['evidence']}"
                )
    else:
        # Toolchain unavailable: run security rescan before keeping patch.
        sec_result = run_security_verifier(
            target_finding, project_path, modified_files, assets_dir
        )
        if not sec_result["passed"]:
            if snapshot_dir is not None:
                restored_files = restore_snapshot(project_path, Path(snapshot_dir))
                reverted = True
            status = "verification_failed"
            revert_note = (
                f"Reverted {len(restored_files)} file(s) from snapshot."
                if reverted
                else "No snapshot directory provided; files were not reverted."
            )
            evidence = _truncate(f"{sec_result['evidence']} {revert_note}")
        elif sec_result["requires_dynamic_retest"]:
            status = "patched_awaiting_dynamic_retest"
            local_cmd = build_info["command"] or "manual build/test command"
            evidence = _truncate(
                f"{sec_result['evidence']} Toolchain unavailable ({build_info['reason']}). "
                f"Run locally: {local_cmd}"
            )
        else:
            status = "patched_unverified_toolchain"
            local_cmd = build_info["command"] or "manual build/test command"
            evidence = _truncate(
                f"{sec_result['evidence']} Toolchain unavailable ({build_info['reason']}). "
                f"Run locally to complete verification: {local_cmd}"
            )

    verified_at = _now_utc_iso()
    final_files = [] if reverted else rel_files
    target_finding["resolution"] = {
        "status": status,
        "files_modified": final_files,
        "verified_at": verified_at,
        "verification_evidence": evidence,
    }
    doc["summary"] = _compute_summary(doc.get("findings") or [])

    if schema_path.is_file():
        errors = _validate_document(doc, schema_path)
        if errors:
            raise ValueError("Updated findings document failed schema validation: " + "; ".join(errors))

    _atomic_write_text(findings_file, json.dumps(doc, indent=2) + "\n")
    updated_artifacts = [str(findings_file)]

    resolved_sarif = Path(sarif_path) if sarif_path is not None else (findings_file.parent / "bullet-findings.sarif")
    if _sync_sarif(resolved_sarif, finding_id, status, doc["summary"]):
        updated_artifacts.append(str(resolved_sarif))

    resolved_md = Path(report_md_path) if report_md_path is not None else (findings_file.parent / "bullet-report.md")
    if _sync_markdown_report(resolved_md, doc, finding_id, status):
        updated_artifacts.append(str(resolved_md))

    return {
        "finding_id": finding_id,
        "status": status,
        "reverted": reverted,
        "restored_files": restored_files,
        "files_modified": final_files,
        "build": build_result,
        "security": sec_result,
        "verified_at": verified_at,
        "verification_evidence": evidence,
        "updated_artifacts": updated_artifacts,
        "summary": doc["summary"],
    }


def escalate_finding(
    findings_path: Path,
    finding_id: str,
    reason: str,
    report_md_path: Optional[Path] = None,
    sarif_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Mark a Tier 3 or binary-only finding as escalated and sync Bullet artifacts."""
    findings_file = Path(findings_path)
    assets_dir = Path(__file__).resolve().parent.parent / "assets"
    schema_path = assets_dir / "bullet-findings.schema.json"
    doc = json.loads(findings_file.read_text(encoding="utf-8"))
    target_finding: Optional[dict[str, Any]] = None
    for item in doc.get("findings") or []:
        if item.get("id") == finding_id:
            target_finding = item
            break
    if target_finding is None:
        raise ValueError(f"Finding '{finding_id}' not found in {findings_file}.")

    verified_at = _now_utc_iso()
    target_finding["resolution"] = {
        "status": "escalated",
        "files_modified": [],
        "verified_at": verified_at,
        "verification_evidence": _truncate(reason or "Escalated for human remediation."),
    }
    doc["summary"] = _compute_summary(doc.get("findings") or [])
    if schema_path.is_file():
        errors = _validate_document(doc, schema_path)
        if errors:
            raise ValueError("Updated findings document failed schema validation: " + "; ".join(errors))
    _atomic_write_text(findings_file, json.dumps(doc, indent=2) + "\n")
    updated = [str(findings_file)]
    resolved_sarif = Path(sarif_path) if sarif_path is not None else (findings_file.parent / "bullet-findings.sarif")
    if _sync_sarif(resolved_sarif, finding_id, "escalated", doc["summary"]):
        updated.append(str(resolved_sarif))
    resolved_md = Path(report_md_path) if report_md_path is not None else (findings_file.parent / "bullet-report.md")
    if _sync_markdown_report(resolved_md, doc, finding_id, "escalated"):
        updated.append(str(resolved_md))
    return {"finding_id": finding_id, "status": "escalated", "updated_artifacts": updated, "summary": doc["summary"]}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Bullet closed-loop fix verifier with git precheck, snapshots, and artifact sync."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("precheck", help="Check git working tree cleanliness.")
    p_pre.add_argument("--project", required=True, help="Target project directory.")

    p_snap = sub.add_parser("snapshot", help="Snapshot target files before editing.")
    p_snap.add_argument("--project", required=True, help="Target project directory.")
    p_snap.add_argument("--files", nargs="+", required=True, help="Files to snapshot.")
    p_snap.add_argument("--out", required=True, help="Output snapshot directory (prefer temp dir outside repo).")

    p_ver = sub.add_parser("verify", help="Verify a patched finding and sync Bullet artifacts.")
    p_ver.add_argument("--findings", required=True, help="Path to bullet-findings.json.")
    p_ver.add_argument("--finding-id", required=True, help="Finding ID (e.g. BLT-0001).")
    p_ver.add_argument("--project", required=True, help="Target project directory.")
    p_ver.add_argument("--files", nargs="+", required=True, help="Modified file paths.")
    p_ver.add_argument("--snapshot-dir", default=None, help="Pre-edit snapshot directory for auto-revert.")
    p_ver.add_argument("--build-cmd", default=None, help="Custom build/test command override.")
    p_ver.add_argument("--allow-unsafe-build-cmd", action="store_true", help="Allow shell metacharacters in --build-cmd.")
    p_ver.add_argument("--report-md", default=None, help="Optional bullet-report.md path.")
    p_ver.add_argument("--sarif", default=None, help="Optional bullet-findings.sarif path.")

    p_esc = sub.add_parser("escalate", help="Escalate a tier-3-human or binary-only finding.")
    p_esc.add_argument("--findings", required=True, help="Path to bullet-findings.json.")
    p_esc.add_argument("--finding-id", required=True, help="Finding ID (e.g. BLT-0001).")
    p_esc.add_argument("--reason", required=True, help="Escalation rationale.")
    p_esc.add_argument("--report-md", default=None, help="Optional bullet-report.md path.")
    p_esc.add_argument("--sarif", default=None, help="Optional bullet-findings.sarif path.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "precheck":
            result = check_git_cleanliness(Path(args.project))
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "snapshot":
            result = snapshot_files(
                Path(args.project),
                [Path(f) for f in args.files],
                Path(args.out),
            )
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "verify":
            result = verify_and_update(
                findings_path=Path(args.findings),
                finding_id=args.finding_id,
                project_dir=Path(args.project),
                modified_files=[Path(f) for f in args.files],
                snapshot_dir=Path(args.snapshot_dir) if args.snapshot_dir else None,
                build_cmd=args.build_cmd,
                report_md_path=Path(args.report_md) if args.report_md else None,
                sarif_path=Path(args.sarif) if args.sarif else None,
                allow_unsafe_build_cmd=bool(args.allow_unsafe_build_cmd),
            )
            print(json.dumps(result, indent=2))
            return 1 if result["status"] == "verification_failed" else 0
        if args.command == "escalate":
            result = escalate_finding(
                findings_path=Path(args.findings),
                finding_id=args.finding_id,
                reason=args.reason,
                report_md_path=Path(args.report_md) if args.report_md else None,
                sarif_path=Path(args.sarif) if args.sarif else None,
            )
            print(json.dumps(result, indent=2))
            return 0
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
