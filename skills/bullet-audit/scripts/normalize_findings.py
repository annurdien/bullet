#!/usr/bin/env python3
"""Two-pass findings normalizer, secret redactor, MASVS/MASWE mapper, SARIF, and Markdown writer."""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
from typing import Any, Optional, Sequence

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import mobsf_client  # noqa: E402
import _bullet_security as _bsec  # noqa: E402

SCHEMA_VERSION = "1.1.0"
DEFAULT_SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent / "assets" / "bullet-findings.schema.json"
)
MAX_TITLE_CHARS = 200
MAX_EVIDENCE_CHARS = 600
MAX_TEXT_CHARS = 1000

VALID_PLATFORMS = (
    "android",
    "ios",
    "flutter",
    "react-native",
    "capacitor",
    "cross-platform",
)
VALID_PLATFORM_SET = frozenset(VALID_PLATFORMS)
VALID_INPUT_MODES = frozenset({"source", "binary", "hybrid"})
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
CONFIDENCE_ORDER = ("high", "medium", "low")
CONFIDENCE_RANK = {name: idx for idx, name in enumerate(CONFIDENCE_ORDER)}
VALID_LAYERS = frozenset({"source", "binary", "config", "dependency", "dynamic"})
VALID_FIXABILITY = (
    "tier-1-auto",
    "tier-2-guided",
    "tier-3-human",
    "binary-only-advisory",
)
VALID_FIXABILITY_SET = frozenset(VALID_FIXABILITY)
VALID_TRIAGE_STATUSES = frozenset(
    {"untriaged", "confirmed", "needs_manual_check", "false_positive"}
)
VALID_RESOLUTION_STATUSES = frozenset(
    {
        "open",
        "patched_unverified_toolchain",
        "patched_awaiting_dynamic_retest",
        "verified_fixed",
        "verification_failed",
        "escalated",
        "wont_fix",
    }
)
CLOSED_RESOLUTION_STATUSES = frozenset({"verified_fixed", "wont_fix"})

CLEANUP_TARGETS = ("raw", "work", "bullet-findings.draft.json")

_PEM_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*$",
    re.DOTALL,
)
_ISO_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_WHITESPACE_RE = re.compile(r"\s+")
_NETWORK_WORD_RE = re.compile(r"(?<![a-z0-9])(?:ats|tls)(?![a-z0-9])")
_AUTH_WORD_RE = re.compile(r"(?<![a-z0-9])(?:jwt|oauth)(?![a-z0-9])")
_PLATFORM_WORD_RE = re.compile(r"(?<![a-z0-9])ipc(?![a-z0-9])")
_CODE_INJECTION_WORD_RE = re.compile(r"(?<![a-z0-9])(?:sql|xss|xxe)(?![a-z0-9])")
_CRYPTO_WORD_RE = re.compile(r"(?<![a-z0-9])(?:sha-?1|md5|des|rc4|ecb|prng)(?![a-z0-9])")

_DYNAMIC_TOOLS = frozenset({"dynamic_probe"})
_LOCAL_STATIC_TOOLS = frozenset(
    {"binary_inspect", "semgrep", "mobsfscan", "gitleaks", "trivy", "osv", "sarif"}
)

_MASVS_REF = "references/owasp-masvs-maswe.md"
_ANDROID_REF = "references/android-audit.md"
_IOS_REF = "references/ios-audit.md"
_CROSS_REF = "references/flutter-crossplatform-audit.md"
_DYNAMIC_REF = "references/dynamic-dast-playbook.md"


def _entry(
    masvs: str,
    maswe: str,
    mastg: Sequence[str],
    cwe: str,
    fixability: str,
    reference_doc: str = _MASVS_REF,
) -> dict[str, Any]:
    return {
        "masvs": masvs,
        "maswe": maswe,
        "mastg": list(mastg),
        "cwe": cwe,
        "fixability": fixability,
        "reference_doc": reference_doc,
    }


_EXACT_RULE_MAP: dict[str, dict[str, Any]] = {
    # Bundled Semgrep Android rules
    "bullet-android-deprecated-encrypted-shared-preferences": _entry(
        "MASVS-CODE-3", "MASWE-0046", ["MASTG-TEST-0245"], "CWE-477", "tier-2-guided", _ANDROID_REF
    ),
    "bullet-android-pending-intent-mutable-or-unflagged": _entry(
        "MASVS-PLATFORM-1", "MASWE-0032", ["MASTG-TEST-0228"], "CWE-926", "tier-1-auto", _ANDROID_REF
    ),
    "bullet-android-webview-file-access": _entry(
        "MASVS-PLATFORM-2", "MASWE-0034", ["MASTG-TEST-0230"], "CWE-200", "tier-1-auto", _ANDROID_REF
    ),
    "bullet-android-webview-add-javascript-interface": _entry(
        "MASVS-PLATFORM-2", "MASWE-0033", ["MASTG-TEST-0231"], "CWE-749", "tier-2-guided", _ANDROID_REF
    ),
    "bullet-android-biometric-prompt-no-crypto-object": _entry(
        "MASVS-AUTH-2", "MASWE-0020", ["MASTG-TEST-0210"], "CWE-287", "tier-2-guided", _ANDROID_REF
    ),
    "bullet-android-permissive-trust-manager": _entry(
        "MASVS-NETWORK-1", "MASWE-0027", ["MASTG-TEST-0236"], "CWE-295", "tier-2-guided", _ANDROID_REF
    ),
    "bullet-android-allow-all-hostname-verifier": _entry(
        "MASVS-NETWORK-1", "MASWE-0027", ["MASTG-TEST-0236"], "CWE-297", "tier-2-guided", _ANDROID_REF
    ),
    "bullet-android-manifest-debuggable": _entry(
        "MASVS-RESILIENCE-4", "MASWE-0063", ["MASTG-TEST-0250"], "CWE-489", "tier-1-auto", _ANDROID_REF
    ),
    "bullet-android-manifest-allow-backup": _entry(
        "MASVS-STORAGE-2", "MASWE-0006", ["MASTG-TEST-0203"], "CWE-530", "tier-1-auto", _ANDROID_REF
    ),
    "bullet-android-manifest-cleartext-traffic": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-1-auto", _ANDROID_REF
    ),
    # Bundled Semgrep Flutter rules
    "bullet-flutter-bad-certificate-callback-true": _entry(
        "MASVS-NETWORK-1", "MASWE-0027", ["MASTG-TEST-0236"], "CWE-295", "tier-2-guided", _CROSS_REF
    ),
    "bullet-flutter-deprecated-encrypted-shared-preferences": _entry(
        "MASVS-CODE-3", "MASWE-0046", ["MASTG-TEST-0245"], "CWE-477", "tier-2-guided", _CROSS_REF
    ),
    "bullet-flutter-shared-preferences-sensitive-key": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-312", "tier-2-guided", _CROSS_REF
    ),
    "bullet-flutter-hardcoded-secret": _entry(
        "MASVS-STORAGE-1", "MASWE-0004", ["MASTG-TEST-0209"], "CWE-798", "tier-3-human", _CROSS_REF
    ),
    "bullet-flutter-cleartext-http-endpoint": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-1-auto", _CROSS_REF
    ),
    "bullet-flutter-secure-storage-missing-migrate-with-backup": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-312", "tier-2-guided", _CROSS_REF
    ),
    "bullet-flutter-secure-storage-reset-on-error": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-755", "tier-2-guided", _CROSS_REF
    ),
    # Bundled Semgrep iOS rules
    "bullet-ios-keychain-accessible-always": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-311", "tier-1-auto", _IOS_REF
    ),
    "bullet-ios-userdefaults-sensitive-data": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-312", "tier-2-guided", _IOS_REF
    ),
    "bullet-ios-ats-allows-arbitrary-loads": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-1-auto", _IOS_REF
    ),
    "bullet-ios-ats-allows-arbitrary-loads-in-webview": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-1-auto", _IOS_REF
    ),
    "bullet-ios-deprecated-uiwebview": _entry(
        "MASVS-CODE-3", "MASWE-0046", ["MASTG-TEST-0245"], "CWE-477", "tier-2-guided", _IOS_REF
    ),
    "bullet-ios-urlsession-trust-bypass": _entry(
        "MASVS-NETWORK-1", "MASWE-0027", ["MASTG-TEST-0236"], "CWE-295", "tier-2-guided", _IOS_REF
    ),
    "bullet-ios-lacontext-boolean-auth-gate": _entry(
        "MASVS-AUTH-2", "MASWE-0020", ["MASTG-TEST-0210"], "CWE-287", "tier-2-guided", _IOS_REF
    ),
    # Common MobSF and binary_inspect rules
    "android_debuggable": _entry(
        "MASVS-RESILIENCE-4", "MASWE-0063", ["MASTG-TEST-0250"], "CWE-489", "tier-1-auto", _ANDROID_REF
    ),
    "android_manifest_debuggable": _entry(
        "MASVS-RESILIENCE-4", "MASWE-0063", ["MASTG-TEST-0250"], "CWE-489", "tier-1-auto", _ANDROID_REF
    ),
    "android_allow_backup": _entry(
        "MASVS-STORAGE-2", "MASWE-0006", ["MASTG-TEST-0203"], "CWE-530", "tier-1-auto", _ANDROID_REF
    ),
    "android_manifest_allow_backup": _entry(
        "MASVS-STORAGE-2", "MASWE-0006", ["MASTG-TEST-0203"], "CWE-530", "tier-1-auto", _ANDROID_REF
    ),
    "android_manifest_missing_data_extraction_rules": _entry(
        "MASVS-STORAGE-2", "MASWE-0006", ["MASTG-TEST-0203"], "CWE-530", "tier-1-auto", _ANDROID_REF
    ),
    "android_manifest_cleartext_traffic": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-1-auto", _ANDROID_REF
    ),
    "android_nsc_base_cleartext_permitted": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-1-auto", _ANDROID_REF
    ),
    "android_nsc_domain_cleartext_permitted": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-2-guided", _ANDROID_REF
    ),
    "android_nsc_base_trust_user_certs": _entry(
        "MASVS-NETWORK-1", "MASWE-0027", ["MASTG-TEST-0236"], "CWE-295", "tier-1-auto", _ANDROID_REF
    ),
    "android_nsc_domain_trust_user_certs": _entry(
        "MASVS-NETWORK-1", "MASWE-0027", ["MASTG-TEST-0236"], "CWE-295", "tier-2-guided", _ANDROID_REF
    ),
    "android_nsc_pin_set_no_expiration": _entry(
        "MASVS-NETWORK-2", "MASWE-0028", ["MASTG-TEST-0237"], "CWE-295", "tier-1-auto", _ANDROID_REF
    ),
    "ios_ats_allows_arbitrary_loads": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-1-auto", _IOS_REF
    ),
    "ios_ats_allows_arbitrary_loads_web_content": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-1-auto", _IOS_REF
    ),
    "ios_ats_broad_exception_domain": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-319", "tier-2-guided", _IOS_REF
    ),
    "ios_custom_url_schemes": _entry(
        "MASVS-PLATFORM-1", "MASWE-0032", ["MASTG-TEST-0228"], "CWE-939", "tier-2-guided", _IOS_REF
    ),
    "ios_missing_privacy_manifest": _entry(
        "MASVS-PRIVACY-1", "MASWE-0070", ["MASTG-TEST-0260"], "CWE-359", "tier-2-guided", _IOS_REF
    ),
    "ios_ui_file_sharing_enabled": _entry(
        "MASVS-STORAGE-2", "MASWE-0002", ["MASTG-TEST-0206"], "CWE-276", "tier-1-auto", _IOS_REF
    ),
    "ios_entitlement_get_task_allow": _entry(
        "MASVS-RESILIENCE-4", "MASWE-0063", ["MASTG-TEST-0250"], "CWE-489", "tier-1-auto", _IOS_REF
    ),
    "ios_entitlement_security_get_task_allow": _entry(
        "MASVS-RESILIENCE-4", "MASWE-0063", ["MASTG-TEST-0250"], "CWE-489", "tier-1-auto", _IOS_REF
    ),
    "ios_entitlement_broad_keychain_access": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-276", "tier-2-guided", _IOS_REF
    ),
    "ios_entitlement_wildcard_associated_domains": _entry(
        "MASVS-PLATFORM-1", "MASWE-0032", ["MASTG-TEST-0228"], "CWE-939", "tier-2-guided", _IOS_REF
    ),
    "native_elf_no_pie": _entry(
        "MASVS-CODE-2", "MASWE-0048", ["MASTG-TEST-0246"], "CWE-693", "binary-only-advisory", _ANDROID_REF
    ),
    "native_macho_no_pie": _entry(
        "MASVS-CODE-2", "MASWE-0048", ["MASTG-TEST-0246"], "CWE-693", "binary-only-advisory", _IOS_REF
    ),
    "native_elf_executable_stack": _entry(
        "MASVS-CODE-2", "MASWE-0048", ["MASTG-TEST-0246"], "CWE-693", "binary-only-advisory", _ANDROID_REF
    ),
    "native_elf_no_relro": _entry(
        "MASVS-CODE-2", "MASWE-0048", ["MASTG-TEST-0246"], "CWE-693", "binary-only-advisory", _ANDROID_REF
    ),
    "native_elf_no_stack_canary": _entry(
        "MASVS-CODE-2", "MASWE-0048", ["MASTG-TEST-0246"], "CWE-693", "binary-only-advisory", _ANDROID_REF
    ),
    "native_macho_no_stack_canary": _entry(
        "MASVS-CODE-2", "MASWE-0048", ["MASTG-TEST-0246"], "CWE-693", "binary-only-advisory", _IOS_REF
    ),
    # Dynamic probe rules
    "dyn_android_shared_prefs_secret": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-312", "tier-2-guided", _DYNAMIC_REF
    ),
    "dyn_android_sqlite_secret": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-312", "tier-2-guided", _DYNAMIC_REF
    ),
    "dyn_ios_plist_secret": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-312", "tier-2-guided", _DYNAMIC_REF
    ),
    "dyn_ios_sqlite_secret": _entry(
        "MASVS-STORAGE-1", "MASWE-0001", ["MASTG-TEST-0200"], "CWE-312", "tier-2-guided", _DYNAMIC_REF
    ),
    "dyn_ios_unmasked_snapshot": _entry(
        "MASVS-STORAGE-2", "MASWE-0005", ["MASTG-TEST-0205"], "CWE-200", "tier-2-guided", _DYNAMIC_REF
    ),
    "android_manifest_parse_error": _entry(
        "MASVS-CODE-1", "MASWE-0044", ["MASTG-TEST-0244"], "CWE-710", "tier-2-guided", _ANDROID_REF
    ),
    "android_nsc_parse_error": _entry(
        "MASVS-NETWORK-1", "MASWE-0026", ["MASTG-TEST-0235"], "CWE-710", "tier-2-guided", _ANDROID_REF
    ),
}


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _platform_ref(platform: str) -> str:
    if platform == "android":
        return _ANDROID_REF
    if platform == "ios":
        return _IOS_REF
    if platform in ("flutter", "react-native", "capacitor"):
        return _CROSS_REF
    return _MASVS_REF


def redact_secrets(text: str) -> str:
    """Mask known credentials, JWTs, Bearer tokens, PEM blocks, and secret assignments."""
    if not text:
        return ""
    return _bsec.redact_secrets(str(text))


def _clean_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    if value is None:
        return ""
    text = redact_secrets(_bsec.sanitize_untrusted_text(str(value)))
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if len(text) > limit:
        return text[: max(0, limit - 3)] + "..."
    return text


def _clean_multiline(value: Any, limit: int = MAX_EVIDENCE_CHARS) -> str:
    if value is None:
        return ""
    text = redact_secrets(_bsec.sanitize_untrusted_text(str(value)).replace("\r\n", "\n").strip())
    if len(text) > limit:
        return text[: max(0, limit - 3)] + "..."
    return text


def _clean_nullable_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    cleaned = _clean_text(value, limit=300)
    return cleaned if cleaned else None


def _clean_nullable_line(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 1 else None


def _normalize_severity(raw: Any, default: str = "info") -> str:
    if raw is None:
        return default
    label = str(raw).strip().lower()
    if label == "critical":
        return "critical"
    if label in ("high", "error"):
        return "high"
    if label in ("medium", "moderate", "warning", "warn"):
        return "medium"
    if label in ("low", "note"):
        return "low"
    if label in ("info", "informational", "unknown", "hotspot"):
        return "info"
    return default


def _parse_cvss_score_safe(score: Any) -> Optional[float]:
    if score is None:
        return None
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        return float(score)
    raw = str(score).strip()
    if not raw or raw.startswith("CVSS:"):
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def _severity_from_cvss_entries(entries: Any) -> Optional[str]:
    if not isinstance(entries, list):
        return None
    for item in entries:
        if not isinstance(item, dict):
            continue
        num = _parse_cvss_score_safe(item.get("score"))
        if num is None:
            continue
        if num >= 9.0:
            return "critical"
        if num >= 7.0:
            return "high"
        if num >= 4.0:
            return "medium"
        if num > 0.0:
            return "low"
        return "info"
    return None


def _normalize_confidence(raw: Any, default: str = "medium") -> str:
    if raw is None:
        return default
    label = str(raw).strip().lower()
    if label in CONFIDENCE_RANK:
        return label
    return default


def _normalize_platform(raw: Any, file_path: Optional[str] = None, rule_id: str = "") -> str:
    if isinstance(raw, str):
        label = raw.strip().lower().replace("_", "-")
        if label in VALID_PLATFORM_SET:
            return label
        if label in ("dart", "pub"):
            return "flutter"
        if label in ("rn", "reactnative"):
            return "react-native"
        if label in ("cordova", "ionic"):
            return "capacitor"
        if label in ("maven", "gradle"):
            return "android"
        if label in ("cocoapods", "swifturl", "swiftpm"):
            return "ios"
    hint = f"{rule_id} {file_path or ''}".lower()
    if "flutter" in hint or hint.endswith(".dart") or "pubspec" in hint:
        return "flutter"
    if "react-native" in hint or "react_native" in hint or "hermes" in hint:
        return "react-native"
    if "capacitor" in hint or "cordova" in hint:
        return "capacitor"
    if any(
        tok in hint
        for tok in (
            "android",
            "manifest.xml",
            "network_security_config",
            "build.gradle",
            "shared_prefs",
            ".kt",
            ".java",
            ".apk",
            ".aab",
            ".xapk",
            ".so",
        )
    ):
        return "android"
    if any(
        tok in hint
        for tok in (
            "ios",
            "info.plist",
            "entitlements",
            "keychain",
            "userdefaults",
            "simctl",
            "lacontext",
            "uiwebview",
            "urlsession",
            "podfile",
            ".swift",
            ".ipa",
        )
    ):
        return "ios"
    return "cross-platform"


def _infer_layer_from_path(file_path: Optional[str], default: str = "source") -> str:
    if not file_path:
        return default
    lower = file_path.lower()
    name = PurePosixPath(lower.replace("\\", "/")).name
    if name in (
        "androidmanifest.xml",
        "info.plist",
        "network_security_config.xml",
        "privacyinfo.xcprivacy",
        "capacitor.config.json",
        "capacitor.config.ts",
    ) or lower.endswith((".xml", ".plist", ".entitlements", ".yaml", ".yml", ".gradle")):
        return "config"
    if name in (
        "pubspec.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "podfile.lock",
        "gradle.lockfile",
        "requirements.txt",
    ):
        return "dependency"
    if lower.endswith((".so", ".dylib", ".apk", ".aab", ".xapk", ".apks", ".ipa")):
        return "binary"
    return default


def map_to_masvs_maswe(
    rule_id: str,
    title: str,
    layer: str,
    platform: str,
) -> dict[str, Any]:
    """Map a rule ID, title, layer, and platform to OWASP MASVS v2.1.0 and MASWE v1.0.0."""
    norm_rule = (rule_id or "").strip().lower()
    norm_layer = (layer or "source").strip().lower()
    norm_platform = _normalize_platform(platform, rule_id=rule_id)
    ref = _DYNAMIC_REF if norm_layer == "dynamic" else _platform_ref(norm_platform)

    if norm_rule in _EXACT_RULE_MAP:
        mapped = copy.deepcopy(_EXACT_RULE_MAP[norm_rule])
        if norm_layer == "binary":
            mapped["fixability"] = "binary-only-advisory"
        if norm_layer == "dynamic":
            mapped["reference_doc"] = _DYNAMIC_REF
        return mapped

    if norm_rule.startswith("android_manifest_exported_"):
        return _entry(
            "MASVS-PLATFORM-1",
            "MASWE-0032",
            ["MASTG-TEST-0228"],
            "CWE-926",
            "binary-only-advisory" if norm_layer == "binary" else "tier-2-guided",
            _ANDROID_REF,
        )

    if norm_rule == "android_manifest_strandhogg_task_hijacking":
        return _entry(
            "MASVS-PLATFORM-1",
            "MASWE-0032",
            ["MASTG-TEST-0228"],
            "CWE-1021",
            "binary-only-advisory" if norm_layer == "binary" else "tier-1-auto",
            _ANDROID_REF,
        )
    if norm_rule == "android_manifest_unverified_deeplink":
        return _entry(
            "MASVS-PLATFORM-3",
            "MASWE-0029",
            ["MASTG-TEST-0231"],
            "CWE-939",
            "binary-only-advisory" if norm_layer == "binary" else "tier-2-guided",
            _ANDROID_REF,
        )
    if norm_rule == "android_manifest_weak_custom_permission":
        return _entry(
            "MASVS-PLATFORM-1",
            "MASWE-0032",
            ["MASTG-TEST-0228"],
            "CWE-732",
            "binary-only-advisory" if norm_layer == "binary" else "tier-1-auto",
            _ANDROID_REF,
        )
    if norm_rule == "android_fileprovider_broad_path":
        return _entry(
            "MASVS-STORAGE-1",
            "MASWE-0001",
            ["MASTG-TEST-0200"],
            "CWE-22",
            "binary-only-advisory" if norm_layer == "binary" else "tier-2-guided",
            _ANDROID_REF,
        )
    if norm_rule == "ios_privacy_manifest_empty":
        return _entry(
            "MASVS-PRIVACY-1",
            "MASWE-0070",
            ["MASTG-TEST-0260"],
            "CWE-359",
            "binary-only-advisory" if norm_layer == "binary" else "tier-2-guided",
            _IOS_REF,
        )
    if norm_rule == "ios_url_scheme_without_universal_links":
        return _entry(
            "MASVS-PLATFORM-3",
            "MASWE-0029",
            ["MASTG-TEST-0231"],
            "CWE-939",
            "binary-only-advisory" if norm_layer == "binary" else "tier-2-guided",
            _IOS_REF,
        )
    if norm_rule.startswith("attack_chain_"):
        return _entry(
            "MASVS-PLATFORM-3" if "deeplink" in norm_rule or "url_scheme" in norm_rule else "MASVS-PLATFORM-1",
            "MASWE-0029" if "deeplink" in norm_rule or "url_scheme" in norm_rule else "MASWE-0032",
            ["MASTG-TEST-0228", "MASTG-TEST-0231"],
            "CWE-926",
            "tier-2-guided",
            ref,
        )

    haystack = f"{norm_rule} {(title or '').lower()}"

    if norm_layer == "dependency" or norm_rule.startswith(("cve:", "cve-", "ghsa-", "osv-")):
        mapped = _entry(
            "MASVS-CODE-3",
            "MASWE-0044",
            ["MASTG-TEST-0273"],
            "CWE-1104",
            "tier-3-human",
            ref,
        )
    elif any(k in haystack for k in ("debuggable", "get-task-allow", "get_task_allow", "debug mode")):
        mapped = _entry(
            "MASVS-CODE-2",
            "MASWE-0063",
            ["MASTG-TEST-0250"],
            "CWE-489",
            "tier-1-auto",
            ref,
        )
    elif any(k in haystack for k in ("backup", "dataextractionrules", "fullbackupcontent")):
        mapped = _entry(
            "MASVS-STORAGE-2",
            "MASWE-0006",
            ["MASTG-TEST-0203"],
            "CWE-530",
            "tier-1-auto",
            ref,
        )
    elif any(k in haystack for k in ("snapshot", "screenshot", "flag_secure")):
        mapped = _entry(
            "MASVS-STORAGE-2",
            "MASWE-0038",
            ["MASTG-TEST-0205"],
            "CWE-200",
            "tier-2-guided",
            ref,
        )
    elif any(k in haystack for k in ("clipboard", "pasteboard")):
        mapped = _entry(
            "MASVS-STORAGE-2",
            "MASWE-0030",
            [],
            "CWE-200",
            "tier-2-guided",
            ref,
        )
    elif any(k in haystack for k in ("logcat", "os_log", "nslog", "sensitive data in log", "logged secret", "sensitive_log", "print_log")):
        mapped = _entry(
            "MASVS-STORAGE-2",
            "MASWE-0005",
            ["MASTG-TEST-0202"],
            "CWE-532",
            "tier-2-guided",
            ref,
        )
    elif any(
        k in haystack
        for k in (
            "hardcoded",
            "secret",
            "api-key",
            "api_key",
            "aws-access",
            "stripe-",
            "private-key",
            "private_key",
            "gitleaks",
            "github-pat",
            "ghp_",
        )
    ) and not any(k in haystack for k in ("shared_prefs", "sharedpreferences", "userdefaults", "plist", "sqlite")):
        mapped = _entry(
            "MASVS-STORAGE-1",
            "MASWE-0004",
            ["MASTG-TEST-0209"],
            "CWE-798",
            "tier-3-human",
            ref,
        )
    elif any(
        k in haystack
        for k in (
            "shared_prefs",
            "sharedpreferences",
            "userdefaults",
            "keychain",
            "sqlite",
            "plist",
            "secure_storage",
            "world_readable",
            "external storage",
            "file_sharing",
        )
    ):
        mapped = _entry(
            "MASVS-STORAGE-1",
            "MASWE-0001",
            ["MASTG-TEST-0200"],
            "CWE-312",
            "tier-2-guided",
            ref,
        )
    elif any(k in haystack for k in ("pin_set", "pinning", "certificate pin")):
        mapped = _entry(
            "MASVS-NETWORK-2",
            "MASWE-0028",
            ["MASTG-TEST-0237"],
            "CWE-295",
            "tier-2-guided",
            ref,
        )
    elif any(
        k in haystack
        for k in (
            "trustmanager",
            "hostnameverifier",
            "badcertificate",
            "trust_user_certs",
            "trust bypass",
            "certificate validation",
            "ssl error",
            "tls bypass",
        )
    ):
        mapped = _entry(
            "MASVS-NETWORK-1",
            "MASWE-0027",
            ["MASTG-TEST-0236"],
            "CWE-295",
            "tier-2-guided",
            ref,
        )
    elif _NETWORK_WORD_RE.search(haystack) or any(
        k in haystack
        for k in ("cleartext", "http://", "nsallowsarbitraryloads", "plaintext traffic")
    ):
        mapped = _entry(
            "MASVS-NETWORK-1",
            "MASWE-0026",
            ["MASTG-TEST-0235"],
            "CWE-319",
            "tier-1-auto" if norm_layer == "config" else "tier-2-guided",
            ref,
        )
    elif any(k in haystack for k in ("biometric", "lacontext", "cryptoobject", "faceid", "touchid")):
        mapped = _entry(
            "MASVS-AUTH-2",
            "MASWE-0020",
            ["MASTG-TEST-0210"],
            "CWE-287",
            "tier-2-guided",
            ref,
        )
    elif _AUTH_WORD_RE.search(haystack) or any(
        k in haystack for k in ("session", "auth bypass", "authentication")
    ):
        mapped = _entry(
            "MASVS-AUTH-1",
            "MASWE-0018",
            ["MASTG-TEST-0208"],
            "CWE-287",
            "tier-3-human",
            ref,
        )
    elif any(k in haystack for k in ("webview", "javascriptinterface", "uiwebview")):
        mapped = _entry(
            "MASVS-PLATFORM-2",
            "MASWE-0033",
            ["MASTG-TEST-0231"],
            "CWE-749",
            "tier-2-guided",
            ref,
        )
    elif _PLATFORM_WORD_RE.search(haystack) or any(
        k in haystack
        for k in ("exported", "pendingintent", "deep link", "url_scheme", "associated_domains")
    ):
        mapped = _entry(
            "MASVS-PLATFORM-1",
            "MASWE-0032",
            ["MASTG-TEST-0228"],
            "CWE-926",
            "tier-2-guided",
            ref,
        )
    elif any(k in haystack for k in ("privacy", "tracker", "permission")):
        mapped = _entry(
            "MASVS-PRIVACY-1",
            "MASWE-0070",
            ["MASTG-TEST-0260"],
            "CWE-359",
            "tier-2-guided",
            ref,
        )
    elif any(k in haystack for k in ("no_pie", "execstack", "executable_stack", "relro", "stack_canary", "fortify", "16kb", "rpath", "runpath", "fairplay")):
        mapped = _entry(
            "MASVS-CODE-4",
            "MASWE-0045",
            ["MASTG-TEST-0246"],
            "CWE-693",
            "binary-only-advisory",
            ref,
        )
    elif _CODE_INJECTION_WORD_RE.search(haystack) or any(
        k in haystack for k in ("injection", "traversal", "deserial", "zip-slip", "zip_slip")
    ):
        mapped = _entry(
            "MASVS-CODE-4",
            "MASWE-0050",
            ["MASTG-TEST-0247"],
            "CWE-89",
            "tier-2-guided",
            ref,
        )
    elif any(k in haystack for k in ("weak_hash", "weak-hash", "md5", "sha1", "sha-1")):
        mapped = _entry(
            "MASVS-CRYPTO-1",
            "MASWE-0008",
            ["MASTG-TEST-0211"],
            "CWE-328",
            "tier-2-guided",
            ref,
        )
    elif any(k in haystack for k in ("insecure_random", "insecure-random", "prng", "random()")):
        mapped = _entry(
            "MASVS-CRYPTO-2",
            "MASWE-0012",
            ["MASTG-TEST-0212"],
            "CWE-338",
            "tier-2-guided",
            ref,
        )
    elif _CRYPTO_WORD_RE.search(haystack) or any(
        k in haystack for k in ("weak hash", "weak cipher", "static_iv", "static-iv", "ecb")
    ):
        mapped = _entry(
            "MASVS-CRYPTO-1",
            "MASWE-0007",
            ["MASTG-TEST-0210"],
            "CWE-327",
            "tier-2-guided",
            ref,
        )
    else:
        mapped = _entry(
            "MASVS-CODE-1",
            "MASWE-0061",
            ["MASTG-TEST-0244"],
            "CWE-710",
            "tier-2-guided",
            ref,
        )

    if norm_layer == "binary":
        mapped["fixability"] = "binary-only-advisory"
    return mapped


def _norm_path(path: Optional[str]) -> str:
    if not path:
        return ""
    norm = str(path).replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _layer_group(layer: str) -> str:
    if layer == "dynamic":
        return "dynamic"
    if layer == "binary":
        return "binary"
    return "static"


_VER_FILENAME_RE = re.compile(r"-\d+\.\d+(?:\.\d+)*(?:[-+][A-Za-z0-9._-]+)?(?=\.(?:apk|ipa|aab|xapk|apks)$)", re.IGNORECASE)
_ABI_PATH_RE = re.compile(r"^(?:lib/)?(arm64-v8a|armeabi-v7a|armeabi|x86_64|x86|mips64|mips)/(.+)$", re.IGNORECASE)


def _strip_artifact_version(name: str) -> str:
    return _VER_FILENAME_RE.sub("", name.strip())


def _extract_abi_and_basename(path: Optional[str]) -> tuple[Optional[str], str]:
    norm = _norm_path(path)
    m = _ABI_PATH_RE.match(norm)
    if m:
        return m.group(1), m.group(2)
    return None, norm


def _compute_fingerprint(finding: dict[str, Any]) -> str:
    loc = finding.get("location") or {}
    rule_id = str(finding.get("rule_id") or "")
    _, base_file = _extract_abi_and_basename(loc.get("file"))
    cve_obj = finding.get("cve") if isinstance(finding.get("cve"), dict) else {}
    cve_key = str(cve_obj.get("id") or "")
    # Include sha256 marker when present on secret findings so distinct secrets never collide.
    ev = str(finding.get("evidence") or "")
    sec_hash = ""
    if "secret" in rule_id.lower():
        mh = re.search(r"sha256:([0-9a-f]{12})", ev)
        if mh:
            sec_hash = mh.group(1)
    parts = (
        rule_id,
        str(finding.get("masvs") or ""),
        str(finding.get("platform") or ""),
        _layer_group(str(finding.get("layer") or "source")),
        base_file,
        str(loc.get("component") or ""),
        str(loc.get("symbol") or cve_key),
        _strip_artifact_version(str(loc.get("artifact") or "")),
        sec_hash,
    )
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="replace")).hexdigest()[:16]


def _compute_finding_id(finding: dict[str, Any]) -> str:
    fp = finding.get("fingerprint") or _compute_fingerprint(finding)
    return f"BLT-{fp[:8].upper()}"


def _build_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    confidence: str,
    platform: str,
    layer: str,
    source_tools: Sequence[str],
    location: Optional[dict[str, Any]] = None,
    evidence: str = "",
    description: str = "",
    masvs_override: Optional[str] = None,
    maswe_override: Optional[str] = None,
    mastg_override: Optional[Sequence[str]] = None,
    cwe_override: Optional[str] = None,
    fixability_override: Optional[str] = None,
    triage_override: Optional[dict[str, Any]] = None,
    remediation_override: Optional[dict[str, Any]] = None,
    resolution_override: Optional[dict[str, Any]] = None,
    existing_id: Optional[str] = None,
) -> dict[str, Any]:
    clean_rule = _clean_text(rule_id, limit=180) or "bullet_generic_finding"
    clean_title = _clean_text(title, limit=MAX_TITLE_CHARS) or clean_rule
    norm_layer = layer if layer in VALID_LAYERS else "source"
    raw_loc = location or {}
    norm_loc = {
        "file": _clean_nullable_str(raw_loc.get("file")),
        "start_line": _clean_nullable_line(raw_loc.get("start_line")),
        "end_line": _clean_nullable_line(raw_loc.get("end_line")),
        "symbol": _clean_nullable_str(raw_loc.get("symbol")),
        "component": _clean_nullable_str(raw_loc.get("component")),
        "artifact": _clean_nullable_str(raw_loc.get("artifact")),
    }
    if norm_loc["start_line"] and norm_loc["end_line"] and norm_loc["end_line"] < norm_loc["start_line"]:
        norm_loc["end_line"] = norm_loc["start_line"]

    norm_platform = _normalize_platform(platform, file_path=norm_loc["file"], rule_id=clean_rule)
    mapped = map_to_masvs_maswe(clean_rule, clean_title, norm_layer, norm_platform)

    masvs = _clean_text(masvs_override, limit=64) if masvs_override else mapped["masvs"]
    if not masvs:
        masvs = mapped["masvs"]
    maswe = _clean_text(maswe_override, limit=64) if maswe_override is not None else mapped["maswe"]
    if maswe_override == "":
        maswe = ""
    mastg_src = mastg_override if isinstance(mastg_override, (list, tuple)) else mapped["mastg"]
    mastg = sorted({_clean_text(item, limit=64) for item in mastg_src if item})
    cwe = _clean_text(cwe_override, limit=64) if cwe_override else mapped["cwe"]

    fixability = mapped["fixability"]
    if norm_layer != "binary" and fixability_override in VALID_FIXABILITY_SET:
        fixability = fixability_override
    elif norm_layer == "binary":
        fixability = "binary-only-advisory"

    tools = sorted({_clean_text(t, limit=64) for t in source_tools if t}) or ["unknown"]
    rem_in = remediation_override if isinstance(remediation_override, dict) else {}
    rem_summary = _clean_text(
        rem_in.get("summary")
        or "Review the evidence location and apply the platform control guidance in the linked reference.",
        limit=MAX_TEXT_CHARS,
    )
    rem_ref = _clean_text(rem_in.get("reference_doc") or mapped["reference_doc"], limit=200)
    rem_hint = _clean_text(
        rem_in.get("verification_hint")
        or "Re-run the relevant scanner or build check after applying the fix.",
        limit=400,
    )

    triage_in = triage_override if isinstance(triage_override, dict) else {}
    triage_status = str(triage_in.get("status") or "untriaged").strip().lower()
    if triage_status not in VALID_TRIAGE_STATUSES:
        triage_status = "untriaged"
    triage_rationale = _clean_text(triage_in.get("rationale") or "", limit=MAX_TEXT_CHARS)

    res_in = resolution_override if isinstance(resolution_override, dict) else {}
    res_status = str(res_in.get("status") or "open").strip().lower()
    if res_status not in VALID_RESOLUTION_STATUSES:
        res_status = "open"
    res_files = [_clean_text(f, limit=300) for f in (res_in.get("files_modified") or []) if f]
    res_verified_at = _clean_nullable_str(res_in.get("verified_at"))
    res_evidence = _clean_nullable_str(res_in.get("verification_evidence"))

    finding = {
        "id": "",
        "title": clean_title,
        "severity": _normalize_severity(severity),
        "confidence": _normalize_confidence(confidence),
        "platform": norm_platform,
        "layer": norm_layer,
        "masvs": masvs,
        "maswe": maswe,
        "mastg": mastg,
        "cwe": cwe,
        "rule_id": clean_rule,
        "source_tools": tools,
        "location": norm_loc,
        "evidence": _clean_multiline(evidence, limit=MAX_EVIDENCE_CHARS),
        "triage": {
            "status": triage_status,
            "rationale": triage_rationale,
        },
        "fixability": fixability,
        "remediation": {
            "summary": rem_summary,
            "reference_doc": rem_ref,
            "verification_hint": rem_hint,
        },
        "resolution": {
            "status": res_status,
            "files_modified": res_files,
            "verified_at": res_verified_at,
            "verification_evidence": res_evidence,
        },
    }
    if isinstance(existing_id, str) and re.match(r"^BLT-[A-Za-z0-9_-]{4,32}$", existing_id):
        finding["id"] = existing_id
    else:
        finding["id"] = _compute_finding_id(finding)
    return finding


def _mask_raw_secret(secret: Any, text: str) -> str:
    raw = str(secret or "")
    if raw and len(raw) >= 4 and raw in text:
        return text.replace(raw, mobsf_client._mask_secret(raw))
    return text


def _detect_format(data: Any, tool_hint: Optional[str]) -> str:
    if tool_hint:
        return tool_hint.strip().lower()
    if isinstance(data, list):
        if not data:
            return "gitleaks"
        if isinstance(data[0], dict):
            if "RuleID" in data[0] or "Fingerprint" in data[0] or "Secret" in data[0]:
                return "gitleaks"
            if "cve_number" in data[0] and "product" in data[0]:
                return "cve_bin_tool"
            if "issue" in data[0] and isinstance(data[0].get("issue"), dict):
                return "mariana_trench"
        return "generic_list"
    if not isinstance(data, dict):
        raise ValueError("Unsupported findings file payload: expected JSON object or array.")
    tool = data.get("tool")
    if tool in ("mobsf", "binary_inspect", "dynamic_probe", "cve_scanner", "deep_engines"):
        return str(tool)
    if isinstance(data.get("matches"), list) and "descriptor" in data:
        return "grype"
    if isinstance(data.get("crimes"), list):
        return "quark"
    if isinstance(data.get("vulnerabilities"), list) and any(
        isinstance(v, dict) and ("risk_rating" in v or "technical_detail" in v)
        for v in data["vulnerabilities"]
    ):
        return "oxo"
    if "issue" in data and isinstance(data.get("issue"), dict):
        return "mariana_trench"
    if data.get("schema_version") == SCHEMA_VERSION and isinstance(data.get("findings"), list):
        return "bullet"
    if data.get("version") == "2.1.0" and isinstance(data.get("runs"), list):
        return "sarif"
    if "Results" in data and (data.get("Results") is None or isinstance(data.get("Results"), list)) and (
        "SchemaVersion" in data or "ArtifactName" in data
    ):
        return "trivy"
    if "mobsfscan_version" in data or (
        isinstance(data.get("results"), dict)
        and all(isinstance(v, dict) for v in data["results"].values())
    ):
        return "mobsfscan"
    results = data.get("results")
    if isinstance(results, list):
        if not results:
            if "errors" in data or "version" in data or "paths" in data:
                return "semgrep"
            return "osv"
        first = results[0]
        if isinstance(first, dict):
            if "check_id" in first or "extra" in first:
                return "semgrep"
            if "packages" in first and "source" in first:
                return "osv"
    if "results" in data and results is None and "errors" not in data:
        return "osv"
    if isinstance(data.get("vulns"), list):
        return "osv"
    if isinstance(data.get("findings"), list):
        return "generic_findings"
    raise ValueError("Unable to detect tool format for findings file.")


def _ingest_envelope_findings(data: dict[str, Any], default_tool: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for raw in data.get("findings") or []:
        if not isinstance(raw, dict):
            continue
        loc = raw.get("location") if isinstance(raw.get("location"), dict) else {}
        tool = str(raw.get("source_tool") or default_tool)
        layer = str(raw.get("layer") or ("dynamic" if default_tool == "dynamic_probe" else "source"))
        if layer not in VALID_LAYERS:
            layer = "source"
        raw_rem = raw.get("remediation")
        if isinstance(raw_rem, str) and raw_rem.strip():
            rem_override: Optional[dict[str, Any]] = {"summary": raw_rem.strip()}
        elif isinstance(raw_rem, dict):
            rem_override = raw_rem
        else:
            rem_override = None
        built = _build_finding(
            rule_id=str(raw.get("rule_id") or f"{default_tool}_finding"),
            title=str(raw.get("title") or raw.get("rule_id") or default_tool),
            severity=str(raw.get("severity") or "info"),
            confidence=str(raw.get("confidence") or "medium"),
            platform=str(raw.get("platform") or "cross-platform"),
            layer=layer,
            source_tools=[tool],
            location=loc,
            evidence=str(raw.get("evidence") or ""),
            description=str(raw.get("description") or ""),
            masvs_override=raw.get("masvs"),
            maswe_override=raw.get("maswe"),
            mastg_override=raw.get("mastg"),
            cwe_override=raw.get("cwe"),
            fixability_override=raw.get("fixability"),
            remediation_override=rem_override,
        )
        for opt_key in ("cve", "cvss", "affected_abis"):
            if raw.get(opt_key) is not None:
                built[opt_key] = copy.deepcopy(raw[opt_key])
        items.append(built)
    return items


def _ingest_semgrep(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for res in data.get("results") or []:
        if not isinstance(res, dict):
            continue
        extra = res.get("extra") if isinstance(res.get("extra"), dict) else {}
        meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        start = res.get("start") if isinstance(res.get("start"), dict) else {}
        end = res.get("end") if isinstance(res.get("end"), dict) else {}
        file_path = res.get("path")
        rule_id = str(res.get("check_id") or "semgrep_rule")
        message = str(extra.get("message") or rule_id)
        title = message.split(". ")[0].strip() if ". " in message else message
        sev = meta.get("severity") or extra.get("severity") or "WARNING"
        conf = meta.get("confidence") or "medium"
        layer = _infer_layer_from_path(file_path, default="source")
        platform = _normalize_platform(meta.get("platform"), file_path=file_path, rule_id=rule_id)
        raw_cwe = meta.get("cwe")
        cwe_val: Optional[str] = None
        if isinstance(raw_cwe, list) and raw_cwe:
            cwe_val = str(raw_cwe[0])
        elif isinstance(raw_cwe, str) and raw_cwe.strip():
            cwe_val = raw_cwe.strip()
        raw_masvs = meta.get("masvs")
        masvs_val = str(raw_masvs[0]) if isinstance(raw_masvs, list) and raw_masvs else raw_masvs
        raw_maswe = meta.get("maswe")
        maswe_val = str(raw_maswe[0]) if isinstance(raw_maswe, list) and raw_maswe else raw_maswe
        items.append(
            _build_finding(
                rule_id=rule_id,
                title=title,
                severity=str(sev),
                confidence=str(conf),
                platform=platform,
                layer=layer,
                source_tools=["semgrep"],
                location={
                    "file": file_path,
                    "start_line": start.get("line"),
                    "end_line": end.get("line"),
                },
                evidence=str(extra.get("lines") or message),
                description=message,
                masvs_override=str(masvs_val) if masvs_val else None,
                maswe_override=str(maswe_val) if maswe_val else None,
                cwe_override=cwe_val,
                fixability_override=str(meta.get("fixability")) if meta.get("fixability") else None,
            )
        )
    return items


def _ingest_sarif(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run.get("tool"), dict) else {}
        driver_name = str(driver.get("name") or "sarif").strip().lower() or "sarif"
        tool_name = "semgrep" if "semgrep" in driver_name else driver_name.split()[0]
        rules_by_id: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_by_id[str(rule["id"])] = rule
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "sarif_rule")
            rule = rules_by_id.get(rule_id, {})
            short_desc = ((rule.get("shortDescription") or {}).get("text")) if isinstance(rule.get("shortDescription"), dict) else None
            msg = ((res.get("message") or {}).get("text")) if isinstance(res.get("message"), dict) else ""
            locs = res.get("locations") or []
            phys = (locs[0].get("physicalLocation") or {}) if locs and isinstance(locs[0], dict) else {}
            art_loc = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), dict) else {}
            region = phys.get("region") if isinstance(phys.get("region"), dict) else {}
            snippet = ((region.get("snippet") or {}).get("text")) if isinstance(region.get("snippet"), dict) else ""
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            file_path = art_loc.get("uri")
            layer = str(props.get("layer") or _infer_layer_from_path(file_path, default="source"))
            suppressions = res.get("suppressions") or []
            triage_in: Optional[dict[str, Any]] = None
            if suppressions and isinstance(suppressions[0], dict):
                triage_in = {
                    "status": "false_positive",
                    "rationale": str(suppressions[0].get("justification") or "Suppressed in SARIF input."),
                }
            items.append(
                _build_finding(
                    rule_id=rule_id,
                    title=str(short_desc or msg or rule_id),
                    severity=str(props.get("severity") or res.get("level") or "warning"),
                    confidence=str(props.get("confidence") or "medium"),
                    platform=str(props.get("platform") or "cross-platform"),
                    layer=layer,
                    source_tools=[tool_name],
                    location={
                        "file": file_path,
                        "start_line": region.get("startLine"),
                        "end_line": region.get("endLine"),
                    },
                    evidence=str(snippet or msg),
                    description=str(msg or short_desc or ""),
                    masvs_override=props.get("masvs"),
                    maswe_override=props.get("maswe"),
                    cwe_override=props.get("cwe"),
                    fixability_override=props.get("fixability"),
                    triage_override=triage_in,
                )
            )
    return items


def _ingest_mobsfscan(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    results = data.get("results") or {}
    if not isinstance(results, dict):
        return items
    for rule_id, entry in results.items():
        if not isinstance(entry, dict):
            continue
        meta = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
        desc = str(meta.get("description") or rule_id)
        sev = str(meta.get("severity") or "WARNING")
        masvs = str(meta.get("masvs") or "") or None
        cwe = str(meta.get("cwe") or "") or None
        files = entry.get("files") or []
        if not files:
            items.append(
                _build_finding(
                    rule_id=str(rule_id),
                    title=desc.split(". ")[0],
                    severity=sev,
                    confidence="medium",
                    platform=_normalize_platform(None, rule_id=str(rule_id)),
                    layer="source",
                    source_tools=["mobsfscan"],
                    evidence=desc,
                    description=desc,
                    masvs_override=masvs,
                    cwe_override=cwe,
                )
            )
            continue
        for match in files:
            if not isinstance(match, dict):
                continue
            file_path = match.get("file_path")
            lines = match.get("match_lines") if isinstance(match.get("match_lines"), list) else []
            start_line = lines[0] if len(lines) >= 1 else None
            end_line = lines[1] if len(lines) >= 2 else start_line
            items.append(
                _build_finding(
                    rule_id=str(rule_id),
                    title=desc.split(". ")[0],
                    severity=sev,
                    confidence="medium",
                    platform=_normalize_platform(None, file_path=file_path, rule_id=str(rule_id)),
                    layer=_infer_layer_from_path(file_path, default="source"),
                    source_tools=["mobsfscan"],
                    location={
                        "file": file_path,
                        "start_line": start_line,
                        "end_line": end_line,
                    },
                    evidence=str(match.get("match_string") or desc),
                    description=desc,
                    masvs_override=masvs,
                    cwe_override=cwe,
                )
            )
    return items


def _ingest_gitleaks(data: list[Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for rec in data:
        if not isinstance(rec, dict):
            continue
        rule_id = str(rec.get("RuleID") or "gitleaks_secret")
        raw_secret = str(rec.get("Secret") or "")
        desc = _mask_raw_secret(raw_secret, str(rec.get("Description") or f"Potential hardcoded secret ({rule_id})"))
        match_text = str(rec.get("Match") or rec.get("Line") or "")
        safe_evidence = _mask_raw_secret(raw_secret, match_text) if match_text else ""
        if not safe_evidence and raw_secret:
            safe_evidence = mobsf_client._mask_secret(raw_secret)
        safe_evidence = redact_secrets(safe_evidence)
        lower_rule = rule_id.lower()
        severity = "critical" if any(
            tok in lower_rule for tok in ("private-key", "stripe-live", "aws-access", "github-pat")
        ) else "high"
        confidence = "medium" if "generic" in lower_rule else "high"
        file_path = rec.get("File")
        items.append(
            _build_finding(
                rule_id=rule_id,
                title=desc,
                severity=severity,
                confidence=confidence,
                platform=_normalize_platform(None, file_path=file_path, rule_id=rule_id),
                layer="source",
                source_tools=["gitleaks"],
                location={
                    "file": file_path,
                    "start_line": rec.get("StartLine"),
                    "end_line": rec.get("EndLine"),
                },
                evidence=safe_evidence,
                description="Rotate the exposed credential and load it from a secure backend or runtime secret store.",
                masvs_override="MASVS-STORAGE-1",
                maswe_override="MASWE-0004",
                cwe_override="CWE-798",
                fixability_override="tier-3-human",
            )
        )
    return items


def _ingest_trivy(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for result in data.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target = result.get("Target")
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("VulnerabilityID") or "trivy_vuln")
            pkg = str(vuln.get("PkgName") or "unknown-package")
            installed = str(vuln.get("InstalledVersion") or "unknown")
            fixed = str(vuln.get("FixedVersion") or "no fix listed")
            title = str(vuln.get("Title") or f"{pkg} {installed} ({vid})")
            desc = str(vuln.get("Description") or title)
            cwe_ids = vuln.get("CweIDs") if isinstance(vuln.get("CweIDs"), list) else []
            items.append(
                _build_finding(
                    rule_id=vid,
                    title=title,
                    severity=str(vuln.get("Severity") or "info"),
                    confidence="high",
                    platform=_normalize_platform(None, file_path=target, rule_id=f"{vid} {pkg}"),
                    layer="dependency",
                    source_tools=["trivy"],
                    location={"file": target},
                    evidence=f"{pkg} {installed} -> fixed in {fixed}: {desc}",
                    description=f"Upgrade {pkg} from {installed} to {fixed}.",
                    cwe_override=str(cwe_ids[0]) if cwe_ids else "CWE-1104",
                )
            )
        for mis in result.get("Misconfigurations") or []:
            if not isinstance(mis, dict):
                continue
            cause = mis.get("CauseMetadata") if isinstance(mis.get("CauseMetadata"), dict) else {}
            mid = str(mis.get("ID") or "trivy_misconfig")
            title = str(mis.get("Title") or mid)
            desc = str(mis.get("Description") or title)
            items.append(
                _build_finding(
                    rule_id=mid,
                    title=title,
                    severity=str(mis.get("Severity") or "medium"),
                    confidence="medium",
                    platform=_normalize_platform(None, file_path=target, rule_id=mid),
                    layer="config",
                    source_tools=["trivy"],
                    location={
                        "file": target,
                        "start_line": cause.get("StartLine"),
                        "end_line": cause.get("EndLine"),
                    },
                    evidence=desc,
                    description=str(mis.get("Resolution") or desc),
                )
            )
        for sec in result.get("Secrets") or []:
            if not isinstance(sec, dict):
                continue
            sid = str(sec.get("RuleID") or "trivy_secret")
            raw_secret = str(sec.get("Secret") or "")
            raw_match = str(sec.get("Match") or "")
            title = redact_secrets(
                _mask_raw_secret(raw_secret, str(sec.get("Title") or f"Hardcoded secret ({sid})"))
            )
            safe_ev = _mask_raw_secret(raw_secret, raw_match) if raw_match else ""
            if not safe_ev and raw_secret:
                safe_ev = mobsf_client._mask_secret(raw_secret)
            safe_ev = redact_secrets(safe_ev)
            items.append(
                _build_finding(
                    rule_id=sid,
                    title=title,
                    severity=str(sec.get("Severity") or "high"),
                    confidence="high",
                    platform=_normalize_platform(None, file_path=target, rule_id=sid),
                    layer="source",
                    source_tools=["trivy"],
                    location={
                        "file": target,
                        "start_line": sec.get("StartLine"),
                        "end_line": sec.get("EndLine"),
                    },
                    evidence=safe_ev,
                    description="Rotate the exposed credential and remove it from source control.",
                    masvs_override="MASVS-STORAGE-1",
                    maswe_override="MASWE-0004",
                    cwe_override="CWE-798",
                    fixability_override="tier-3-human",
                )
            )
    return items


def _ingest_osv(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if isinstance(data.get("results"), list):
        for res in data["results"]:
            if not isinstance(res, dict):
                continue
            source = res.get("source") if isinstance(res.get("source"), dict) else {}
            source_path = source.get("path")
            for pkg_entry in res.get("packages") or []:
                if not isinstance(pkg_entry, dict):
                    continue
                pkg = pkg_entry.get("package") if isinstance(pkg_entry.get("package"), dict) else {}
                pkg_name = str(pkg.get("name") or "unknown")
                pkg_ver = str(pkg.get("version") or "unknown")
                ecosystem = str(pkg.get("ecosystem") or "")
                platform = _normalize_platform(ecosystem, file_path=source_path, rule_id=pkg_name)
                for vuln in pkg_entry.get("vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    vid = str(vuln.get("id") or "OSV-UNKNOWN")
                    summary = str(vuln.get("summary") or f"Vulnerability in {pkg_name} {pkg_ver}")
                    details = str(vuln.get("details") or summary)
                    db_spec = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
                    sev = db_spec.get("severity") or _severity_from_cvss_entries(vuln.get("severity")) or "medium"
                    items.append(
                        _build_finding(
                            rule_id=vid,
                            title=summary,
                            severity=str(sev),
                            confidence="high",
                            platform=platform,
                            layer="dependency",
                            source_tools=["osv"],
                            location={"file": source_path},
                            evidence=f"{pkg_name} {pkg_ver} ({ecosystem}): {details}",
                            description=f"Upgrade {pkg_name} ({pkg_ver}) to a patched release addressing {vid}.",
                        )
                    )
    elif isinstance(data.get("vulns"), list):
        for vuln in data["vulns"]:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("id") or "OSV-UNKNOWN")
            summary = str(vuln.get("summary") or vid)
            db_spec = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
            sev = db_spec.get("severity") or _severity_from_cvss_entries(vuln.get("severity")) or "medium"
            items.append(
                _build_finding(
                    rule_id=vid,
                    title=summary,
                    severity=str(sev),
                    confidence="high",
                    platform="cross-platform",
                    layer="dependency",
                    source_tools=["osv"],
                    evidence=str(vuln.get("details") or summary),
                    description=f"Upgrade the affected dependency to address {vid}.",
                )
            )
    return items


def _ingest_bullet(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for raw in data.get("findings") or []:
        if not isinstance(raw, dict):
            continue
        rem = raw.get("remediation") if isinstance(raw.get("remediation"), dict) else {}
        items.append(
            _build_finding(
                rule_id=str(raw.get("rule_id") or "bullet_finding"),
                title=str(raw.get("title") or raw.get("rule_id") or "Finding"),
                severity=str(raw.get("severity") or "info"),
                confidence=str(raw.get("confidence") or "medium"),
                platform=str(raw.get("platform") or "cross-platform"),
                layer=str(raw.get("layer") or "source"),
                source_tools=raw.get("source_tools") or ["bullet"],
                location=raw.get("location") if isinstance(raw.get("location"), dict) else {},
                evidence=str(raw.get("evidence") or ""),
                description=str(rem.get("summary") or ""),
                masvs_override=raw.get("masvs"),
                maswe_override=raw.get("maswe"),
                mastg_override=raw.get("mastg"),
                cwe_override=raw.get("cwe"),
                fixability_override=raw.get("fixability"),
                triage_override=raw.get("triage") if isinstance(raw.get("triage"), dict) else None,
                remediation_override=rem,
                resolution_override=raw.get("resolution") if isinstance(raw.get("resolution"), dict) else None,
                existing_id=raw.get("id"),
            )
        )
    return items


def _ingest_grype(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for match in data.get("matches") or []:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
        art = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
        cve_id = str(vuln.get("id") or "").strip().upper()
        if not cve_id:
            continue
        pkg = str(art.get("name") or "unknown").strip()
        ver = str(art.get("version") or "unknown").strip()
        fix = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
        fix_vers = fix.get("versions") if isinstance(fix.get("versions"), list) else []
        fixed = str(fix_vers[0]).strip() if fix_vers else ""
        locs = art.get("locations") if isinstance(art.get("locations"), list) else []
        loc_path = str(locs[0].get("path") or "").strip() if locs and isinstance(locs[0], dict) else None
        items.append(
            _build_finding(
                rule_id=f"cve:{cve_id}",
                title=f"{cve_id} in {pkg} {ver}",
                severity=_normalize_severity(vuln.get("severity") or "medium"),
                confidence="high",
                platform="cross-platform",
                layer="dependency",
                source_tools=["grype"],
                location={"file": loc_path, "symbol": f"{pkg}@{ver}", "component": pkg},
                evidence=f"{cve_id}: {pkg}@{ver}" + (f" (fixed in {fixed})" if fixed else ""),
                description=str(vuln.get("description") or ""),
                remediation_override={
                    "summary": (
                        f"Upgrade {pkg} from {ver} to {fixed} or newer."
                        if fixed
                        else f"Upgrade {pkg} ({ver}) to a patched release."
                    )
                },
            )
        )
    return items


def _ingest_cve_bin_tool(data: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if not isinstance(data, list):
        return items
    for entry in data:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cve_number") or "").strip().upper()
        if not cve_id:
            continue
        pkg = str(entry.get("product") or "unknown").strip()
        ver = str(entry.get("version") or "unknown").strip()
        path_val = str(entry.get("paths") or "").strip() or None
        items.append(
            _build_finding(
                rule_id=f"cve:{cve_id}",
                title=f"{cve_id} in native library {pkg} {ver}",
                severity=_normalize_severity(entry.get("severity") or "medium"),
                confidence="high",
                platform="cross-platform",
                layer="binary",
                source_tools=["cve-bin-tool"],
                location={"file": path_val, "symbol": f"{pkg}@{ver}", "component": pkg},
                evidence=f"{cve_id}: compiled {pkg}@{ver} matched by cve-bin-tool",
                description=f"Compiled native library {pkg} {ver} matched {cve_id}.",
                remediation_override={"summary": f"Rebuild with a patched {pkg} release beyond {ver}."},
            )
        )
    return items


def _ingest_quark(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for crime in data.get("crimes") or []:
        if not isinstance(crime, dict):
            continue
        raw_conf = str(crime.get("confidence") or "0").strip().rstrip("%")
        try:
            conf_pct = int(float(raw_conf))
        except ValueError:
            conf_pct = 0
        if conf_pct < 60:
            continue
        desc = str(crime.get("crime") or "Suspicious Dalvik behavior").strip()
        rule_name = str(crime.get("rule") or "behavior").strip()
        safe_rule = re.sub(r"[^a-z0-9_]+", "_", rule_name.lower()).strip("_")[:48] or "behavior"
        items.append(
            _build_finding(
                rule_id=f"quark_{safe_rule}",
                title=desc[:140],
                severity="high" if conf_pct >= 80 else "medium",
                confidence="high" if conf_pct >= 80 else "medium",
                platform="android",
                layer="binary",
                source_tools=["quark"],
                location={},
                evidence=f"Quark ({conf_pct}% confidence): {desc}",
                description=desc,
            )
        )
    return items


def _ingest_mariana_trench(data: Any) -> list[dict[str, Any]]:
    records = data if isinstance(data, list) else [data]
    items: list[dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        issue = rec.get("issue") if isinstance(rec.get("issue"), dict) else rec
        code = issue.get("code") or "taint"
        name = str(issue.get("name") or f"Mariana Trench issue {code}").strip()
        callable_name = str(issue.get("callable") or "").strip()
        pos = issue.get("position") if isinstance(issue.get("position"), dict) else {}
        comp = callable_name.split(";->")[0].lstrip("L").replace("/", ".") if ";->" in callable_name else None
        items.append(
            _build_finding(
                rule_id=f"mariana_trench_{code}",
                title=name,
                severity="high",
                confidence="high",
                platform="android",
                layer="binary",
                source_tools=["mariana-trench"],
                location={
                    "file": pos.get("path"),
                    "start_line": pos.get("line") if isinstance(pos.get("line"), int) and pos.get("line") >= 1 else None,
                    "symbol": callable_name or None,
                    "component": comp,
                },
                evidence=f"{callable_name}: {issue.get('message') or name}"[:400],
                description=str(issue.get("message") or name),
            )
        )
    return items


def _ingest_oxo(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for entry in data.get("vulnerabilities") or []:
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("title") or "OXO vulnerability").strip()
        safe_id = re.sub(r"[^a-z0-9_]+", "_", title.lower()).strip("_")[:48] or "finding"
        desc = str(entry.get("technical_detail") or entry.get("description") or title).strip()
        items.append(
            _build_finding(
                rule_id=f"oxo_{safe_id}",
                title=title[:160],
                severity=_normalize_severity(entry.get("risk_rating") or "medium"),
                confidence="medium",
                platform="cross-platform",
                layer="binary",
                source_tools=["oxo"],
                location={},
                evidence=desc[:400],
                description=desc[:400],
                remediation_override=(
                    {"summary": str(entry["recommendation"])}
                    if entry.get("recommendation")
                    else None
                ),
            )
        )
    return items


_TEST_OR_DEBUG_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:test|tests|androidTest|__tests__|spec|fixtures|mock|debug)(?:/|$)|"
    r"_test\.dart$|\.(?:spec|test)\.[jt]sx?$"
)


def annotate_test_and_debug_context(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Lower confidence on findings inside test or debug-only paths."""
    for item in findings:
        file_path = str((item.get("location") or {}).get("file") or "")
        if file_path and _TEST_OR_DEBUG_PATH_RE.search(file_path.replace("\\", "/")):
            item["confidence"] = "low"
            triage = item.get("triage")
            if isinstance(triage, dict) and not str(triage.get("rationale") or "").strip():
                triage["rationale"] = "Test or debug path; confirm production impact before prioritizing."
    return findings


def _component_tokens(finding: dict[str, Any]) -> set[str]:
    loc = finding.get("location") or {}
    tokens: set[str] = set()
    for val in (loc.get("component"), loc.get("symbol")):
        if val:
            raw = str(val).strip()
            short = raw.rsplit(".", 1)[-1].rsplit("/", 1)[-1]
            if len(short) >= 4:
                tokens.add(short.lower())
    f_path = loc.get("file")
    if f_path:
        stem = Path(str(f_path)).stem
        if len(stem) >= 4 and stem.lower() not in ("androidmanifest", "info", "file_paths"):
            tokens.add(stem.lower())
    return tokens


def _build_attack_chains_summary(findings: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build structured attack_chains[] entries post-triage (ignoring false positives)."""
    active = [f for f in findings if (f.get("triage") or {}).get("status") != "false_positive"]
    if not active:
        return []

    def _same_scope(a: dict[str, Any], b: dict[str, Any]) -> bool:
        art_a = str((a.get("location") or {}).get("artifact") or "")
        art_b = str((b.get("location") or {}).get("artifact") or "")
        if art_a and art_b and art_a != art_b:
            return False
        return True

    def _has_rule(item: dict[str, Any], *needles: str) -> bool:
        rid = str(item.get("rule_id") or "").lower()
        return any(n in rid for n in needles)

    def _find_pair(
        left_pred: Any,
        right_pred: Any,
        *,
        prefer_component: bool = False,
    ) -> Optional[tuple[dict[str, Any], dict[str, Any]]]:
        lefts = [f for f in active if left_pred(f)]
        rights = [f for f in active if right_pred(f)]
        if not lefts or not rights:
            return None
        for l_item in lefts:
            for r_item in rights:
                if l_item.get("id") == r_item.get("id") or not _same_scope(l_item, r_item):
                    continue
                if prefer_component and (_component_tokens(l_item) & _component_tokens(r_item)):
                    return (l_item, r_item)
        for l_item in lefts:
            for r_item in rights:
                if l_item.get("id") != r_item.get("id") and _same_scope(l_item, r_item):
                    return (l_item, r_item)
        return None

    specs: list[tuple[str, str, str, list[str], str, Optional[tuple[dict[str, Any], dict[str, Any]]]]] = [
        (
            "CHAIN-INTENT-HIJACK",
            "Exported component enables Intent redirection",
            "critical",
            ["External app invokes exported component", "Unvalidated nested Intent extra is launched"],
            "An exported Android component without permission protection coexists with Intent redirection taint.",
            _find_pair(
                lambda f: _has_rule(f, "android_manifest_exported_", "mobsf_manifest_exported"),
                lambda f: _has_rule(f, "intent-redirection", "mariana_trench_1001"),
                prefer_component=True,
            ),
        ),
        (
            "CHAIN-DEEPLINK-WEBVIEW",
            "Unverified deep link reaches risky WebView",
            "high",
            ["Attacker hijacks unverified URL scheme or deep link", "URL or data flows into WebView JS bridge or file access"],
            "An unverified deep link or custom scheme pairs with a risky WebView load, JS bridge, or SSL bypass.",
            _find_pair(
                lambda f: _has_rule(f, "unverified_deeplink", "browsable_custom_scheme", "ios_url_scheme_without_universal"),
                lambda f: _has_rule(f, "deeplink-to-webview", "url-scheme-to-webview", "webview-file-access", "webview-add-javascript-interface", "webview-ssl-error-proceed", "wkwebview-js-bridge", "mariana_trench_1002"),
                prefer_component=True,
            ),
        ),
        (
            "CHAIN-TLS-AUTH-LEAK",
            "Transport bypass exposes auth tokens",
            "high",
            ["Cleartext traffic or TLS validation bypass enables MITM", "Session tokens or credentials travel over the bypassed channel"],
            "Cleartext HTTP or disabled TLS validation pairs with auth token handling, logging, or dynamic capture.",
            _find_pair(
                lambda f: _has_rule(f, "cleartext", "nsallowsarbitraryloads", "trustmanager", "hostnameverifier", "badcertificate", "trust_bypass", "ssl_error_proceed", "trust_user_certs"),
                lambda f: _has_rule(f, "bearer", "token", "jwt", "auth", "shared_prefs", "userdefaults", "logcat", "sensitive_log", "dyn_"),
            ),
        ),
        (
            "CHAIN-SECRET-BACKEND",
            "Hardcoded secret paired with exposed backend or storage",
            "high",
            ["Attacker extracts hardcoded key or token from app package", "Key grants access to exposed endpoint or unencrypted storage"],
            "A hardcoded credential coexists with an open Firebase DB, cleartext API, or insecure storage control.",
            _find_pair(
                lambda f: _has_rule(f, "hardcoded", "gitleaks", "mobsf_secret", "bundled_secret_file"),
                lambda f: _has_rule(f, "firebase_open_db", "cleartext", "shared_prefs", "userdefaults", "allow_backup"),
            ),
        ),
        (
            "CHAIN-DEBUG-BACKUP-EXFIL",
            "Debuggable build and backups enable sandbox extraction",
            "high",
            ["Debuggable flag or backup flag exposes app sandbox", "Local attacker extracts tokens and databases without root"],
            "Debuggable configuration combined with enabled backup allows direct extraction of app private data.",
            _find_pair(
                lambda f: _has_rule(f, "debuggable", "get-task-allow", "get_task_allow"),
                lambda f: _has_rule(f, "allow_backup", "backup", "ui_file_sharing"),
            ),
        ),
        (
            "CHAIN-FILEPROVIDER-TRAVERSAL",
            "Broad FileProvider enables path traversal or data leak",
            "high",
            ["Exported provider or broad FileProvider path exposed", "Attacker reads arbitrary private app files via URI"],
            "An exported provider or broad FileProvider path is paired with SQLi or path traversal exposure.",
            _find_pair(
                lambda f: _has_rule(f, "fileprovider_broad_path", "exported_provider"),
                lambda f: _has_rule(f, "content-provider-sqli", "path-traversal", "zip-slip", "mariana_trench_1003", "exported_provider"),
            ),
        ),
        (
            "CHAIN-STORAGE-LOG-THEFT",
            "Unencrypted storage paired with backup or sensitive logs",
            "medium",
            ["Sensitive token saved to plaintext storage", "Backup or device logs expose stored credentials"],
            "Plaintext credential storage coexists with enabled backups or sensitive logging.",
            _find_pair(
                lambda f: _has_rule(f, "sharedpreferences", "shared_prefs", "userdefaults", "async-storage", "hive"),
                lambda f: _has_rule(f, "allow_backup", "logcat", "sensitive_log", "print_log", "console_log"),
            ),
        ),
        (
            "CHAIN-BIOMETRIC-BYPASS",
            "Weak biometric check paired with plaintext token storage",
            "medium",
            ["Biometric prompt omits hardware CryptoObject binding", "Runtime hook flips boolean result to read stored token"],
            "Boolean-only biometric auth paired with unencrypted local storage permits straightforward local bypass.",
            _find_pair(
                lambda f: _has_rule(f, "biometric", "lacontext", "local_auth"),
                lambda f: _has_rule(f, "sharedpreferences", "shared_prefs", "userdefaults", "async-storage", "keychain_accessible_always"),
            ),
        ),
    ]

    chains_out: list[dict[str, Any]] = []
    for cid, title, sev, steps, summary, pair in specs:
        if pair is None:
            continue
        left, right = pair
        chains_out.append(
            {
                "id": cid,
                "title": title,
                "severity": sev,
                "steps": steps,
                "finding_ids": [str(left.get("id") or ""), str(right.get("id") or "")],
                "artifact": (right.get("location") or {}).get("artifact") or (left.get("location") or {}).get("artifact"),
                "component": (right.get("location") or {}).get("component") or (left.get("location") or {}).get("component"),
                "summary": summary,
            }
        )
    return chains_out


def correlate_attack_chains(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Synthesize high-confidence attack-chain findings from related active config and code hits."""
    if not findings:
        return []
    active = [f for f in findings if (f.get("triage") or {}).get("status") != "false_positive"]
    if not active:
        return []
    chains: list[dict[str, Any]] = []
    existing_rules = {str(f.get("rule_id") or "") for f in active}

    exported_android = [
        f for f in active if str(f.get("rule_id") or "").startswith(("android_manifest_exported_", "mobsf_manifest_exported"))
    ]
    unverified_dl = [
        f for f in active if str(f.get("rule_id") or "") in ("android_manifest_unverified_deeplink", "mobsf_browsable_custom_scheme")
    ]
    intent_taint = [
        f for f in active
        if any(k in str(f.get("rule_id") or "").lower() for k in ("intent-redirection", "mariana_trench_1001"))
    ]
    webview_issues = [
        f for f in active
        if any(
            k in str(f.get("rule_id") or "").lower()
            for k in (
                "deeplink-to-webview",
                "webview-file-access",
                "webview-add-javascript-interface",
                "webview-ssl-error-proceed",
                "mariana_trench_1002",
            )
        )
    ]
    file_provider_broad = [
        f for f in active if str(f.get("rule_id") or "") == "android_fileprovider_broad_path"
    ]
    sqli_issues = [
        f for f in active
        if any(k in str(f.get("rule_id") or "").lower() for k in ("content-provider-sqli", "mariana_trench_1003"))
    ]
    ios_custom_no_ul = [
        f for f in active if str(f.get("rule_id") or "") == "ios_url_scheme_without_universal_links"
    ]
    ios_url_webview = [
        f for f in active if "url-scheme-to-webview" in str(f.get("rule_id") or "").lower()
    ]

    def _add_chain(
        *,
        rule_id: str,
        title: str,
        severity: str,
        platform: str,
        left: dict[str, Any],
        right: dict[str, Any],
        evidence_note: str,
        remediation: str,
    ) -> None:
        if rule_id in existing_rules:
            return
        existing_rules.add(rule_id)
        tools = sorted(set(["bullet_correlator"] + list(left.get("source_tools") or []) + list(right.get("source_tools") or [])))
        chains.append(
            _build_finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                confidence="high",
                platform=platform,
                layer="source" if right.get("layer") == "source" else "binary",
                source_tools=tools,
                location=right.get("location") or left.get("location") or {},
                evidence=f"Correlated {left.get('id')} ({left.get('rule_id')}) + {right.get('id')} ({right.get('rule_id')}): {evidence_note}",
                description=evidence_note,
                fixability_override="tier-2-guided",
                remediation_override={"summary": remediation},
            )
        )

    # Chain 1: Exported Android component + Intent redirection taint on same component (or global high-risk pair).
    for exp in exported_android:
        exp_toks = _component_tokens(exp)
        match = next((t for t in intent_taint if exp_toks & _component_tokens(t)), None)
        if match:
            _add_chain(
                rule_id="attack_chain_exported_intent_hijack",
                title="Attack chain: Exported component enables Intent redirection",
                severity="critical",
                platform="android",
                left=exp,
                right=match,
                evidence_note="An exported Android component without a protecting permission also passes incoming Intent extras into an outgoing component launch.",
                remediation='Restrict android:exported="false" (or add a signature permission) and allowlist target component classes before launching nested Intents.',
            )
            break

    # Chain 2: Unverified browsable deep link + WebView load/bridge/SSL issue.
    if unverified_dl and webview_issues:
        dl_match = next(
            (
                (dl, wv)
                for dl in unverified_dl
                for wv in webview_issues
                if _component_tokens(dl) & _component_tokens(wv)
            ),
            (unverified_dl[0], webview_issues[0]),
        )
        _add_chain(
            rule_id="attack_chain_deeplink_webview_takeover",
            title="Attack chain: Unverified deep link reaches risky WebView",
            severity="high",
            platform="android",
            left=dl_match[0],
            right=dl_match[1],
            evidence_note="A browsable deep link without verified App Links coexists with a risky WebView URL load, JS bridge, file access, or SSL error bypass.",
            remediation='Enable HTTPS App Links (android:autoVerify="true"), allowlist navigation hosts, disable file access, and call handler.cancel() on SSL errors.',
        )

    # Chain 3: Exported ContentProvider + broad FileProvider or SQLi taint.
    exported_providers = [
        f for f in exported_android if str(f.get("rule_id") or "") == "android_manifest_exported_provider"
    ]
    if exported_providers and (file_provider_broad or sqli_issues):
        partner = sqli_issues[0] if sqli_issues else file_provider_broad[0]
        _add_chain(
            rule_id="attack_chain_provider_data_exposure",
            title="Attack chain: Exported provider paired with broad file or SQL exposure",
            severity="high",
            platform="android",
            left=exported_providers[0],
            right=partner,
            evidence_note="An exported ContentProvider without permission guards is paired with overly broad FileProvider paths or unsafe SQL query handling.",
            remediation='Restrict provider exports with signature permissions, narrow FileProvider paths, and use parameterized SQL selectionArgs.',
        )

    # Chain 4: iOS custom URL scheme without Universal Links + WKWebView URL taint.
    if ios_custom_no_ul and ios_url_webview:
        _add_chain(
            rule_id="attack_chain_ios_url_scheme_hijack",
            title="Attack chain: iOS custom URL scheme reaches WKWebView load",
            severity="high",
            platform="ios",
            left=ios_custom_no_ul[0],
            right=ios_url_webview[0],
            evidence_note="Custom URL schemes lack Universal Links domain verification and flow into WKWebView loading or JavaScript execution.",
            remediation="Migrate sensitive callbacks to Universal Links (applinks:) and validate URL scheme and host before passing values to WKWebView.",
        )

    return chains


def _ingest_with_metadata(path: Path, tool_hint: Optional[str] = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_text = path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    fmt = _detect_format(data, tool_hint)
    meta: dict[str, Any] = {
        "format": fmt,
        "gaps": [],
        "platforms_detected": [],
        "mobsf_static": None,
        "mobsf_dynamic": None,
        "local_static_tools": [],
        "local_dynamic_tools": [],
    }

    if fmt == "mobsf":
        mode = str(data.get("mode") or "static").lower()
        if mode == "dynamic":
            meta["mobsf_dynamic"] = True
        else:
            meta["mobsf_static"] = True
        meta["gaps"] = [_clean_text(g, limit=400) for g in (data.get("gaps") or []) if g]
        findings = _ingest_envelope_findings(data, "mobsf")
    elif fmt == "binary_inspect":
        meta["local_static_tools"].append("binary_inspect")
        meta["platforms_detected"] = [
            p for p in (data.get("platforms_detected") or []) if p in VALID_PLATFORM_SET
        ]
        meta["gaps"] = [_clean_text(g, limit=400) for g in (data.get("gaps") or []) if g]
        if isinstance(data.get("artifact_metadata"), dict):
            meta["artifacts"] = [data["artifact_metadata"]]
        findings = _ingest_envelope_findings(data, "binary_inspect")
    elif fmt == "dynamic_probe":
        meta["local_dynamic_tools"].append("dynamic_probe")
        if str(data.get("mode") or "").lower() == "mobsf":
            meta["mobsf_dynamic"] = True
        meta["gaps"] = [_clean_text(g, limit=400) for g in (data.get("gaps") or []) if g]
        findings = _ingest_envelope_findings(data, "dynamic_probe")
    elif fmt == "semgrep":
        meta["local_static_tools"].append("semgrep")
        findings = _ingest_semgrep(data)
    elif fmt == "sarif":
        findings = _ingest_sarif(data)
        detected_tools = {t for f in findings for t in f["source_tools"]} or {"sarif"}
        meta["local_static_tools"].extend(sorted(detected_tools))
    elif fmt == "mobsfscan":
        meta["local_static_tools"].append("mobsfscan")
        findings = _ingest_mobsfscan(data)
    elif fmt == "gitleaks":
        meta["local_static_tools"].append("gitleaks")
        findings = _ingest_gitleaks(data)
    elif fmt == "cve_scanner":
        for used_tool in data.get("tools_run") or ["cve_scanner"]:
            meta["local_static_tools"].append(str(used_tool))
        meta["gaps"] = [_clean_text(g, limit=400) for g in (data.get("gaps") or []) if g]
        findings = _ingest_envelope_findings(data, "cve_scanner")
    elif fmt == "deep_engines":
        for used_tool in data.get("engines_run") or ["deep_engines"]:
            meta["local_static_tools"].append(str(used_tool))
        meta["gaps"] = [_clean_text(g, limit=400) for g in (data.get("gaps") or []) if g]
        findings = _ingest_envelope_findings(data, "deep_engines")
    elif fmt == "grype":
        meta["local_static_tools"].append("grype")
        findings = _ingest_grype(data)
    elif fmt == "cve_bin_tool":
        meta["local_static_tools"].append("cve-bin-tool")
        findings = _ingest_cve_bin_tool(data)
    elif fmt == "quark":
        meta["local_static_tools"].append("quark")
        findings = _ingest_quark(data)
    elif fmt == "mariana_trench":
        meta["local_static_tools"].append("mariana-trench")
        findings = _ingest_mariana_trench(data)
    elif fmt == "oxo":
        meta["local_static_tools"].append("oxo")
        findings = _ingest_oxo(data)
    elif fmt == "trivy":
        meta["local_static_tools"].append("trivy")
        findings = _ingest_trivy(data)
    elif fmt == "osv":
        meta["local_static_tools"].append("osv")
        findings = _ingest_osv(data)
    elif fmt == "bullet":
        findings = _ingest_bullet(data)
        meta["platforms_detected"] = [
            p for p in (data.get("platforms_detected") or []) if p in VALID_PLATFORM_SET
        ]
        cov = data.get("coverage") if isinstance(data.get("coverage"), dict) else {}
        meta["gaps"] = [_clean_text(g, limit=400) for g in (cov.get("gaps") or []) if g]
    elif fmt == "generic_findings":
        findings = _ingest_envelope_findings(data, tool_hint or "unknown")
    else:
        raise ValueError(f"Unsupported format '{fmt}' for {path}.")

    return findings, meta


def ingest_source_file(path: Path, tool_hint: Optional[str] = None) -> list[dict[str, Any]]:
    """Ingest a scanner JSON or SARIF file into canonical Bullet finding dicts."""
    findings, _ = _ingest_with_metadata(Path(path), tool_hint=tool_hint)
    return findings


def _compatible_opt(a: Optional[str], b: Optional[str]) -> bool:
    if not a or not b:
        return True
    return a == b


def _merge_two_findings(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    if SEVERITY_RANK.get(incoming["severity"], 99) < SEVERITY_RANK.get(merged["severity"], 99):
        merged["severity"] = incoming["severity"]
    if CONFIDENCE_RANK.get(incoming["confidence"], 99) < CONFIDENCE_RANK.get(merged["confidence"], 99):
        merged["confidence"] = incoming["confidence"]

    merged["source_tools"] = sorted(set(merged["source_tools"]) | set(incoming["source_tools"]))
    merged["mastg"] = sorted(set(merged["mastg"]) | set(incoming["mastg"]))

    if not merged.get("maswe") and incoming.get("maswe"):
        merged["maswe"] = incoming["maswe"]
    if not merged.get("cwe") and incoming.get("cwe"):
        merged["cwe"] = incoming["cwe"]
    if merged["platform"] == "cross-platform" and incoming["platform"] != "cross-platform":
        merged["platform"] = incoming["platform"]

    if merged["title"] == merged["rule_id"] and incoming["title"] != incoming["rule_id"]:
        merged["title"] = incoming["title"]

    mloc = merged["location"]
    iloc = incoming["location"]
    if iloc.get("file") and (
        not mloc.get("file") or len(iloc["file"]) > len(mloc["file"])
    ):
        mloc["file"] = iloc["file"]
    for key in ("start_line", "end_line", "symbol", "component", "artifact"):
        if not mloc.get(key) and iloc.get(key):
            mloc[key] = iloc[key]

    ev_a = merged.get("evidence") or ""
    ev_b = incoming.get("evidence") or ""
    if ev_b and ev_b not in ev_a:
        combined = f"{ev_a} | {ev_b}" if ev_a else ev_b
        merged["evidence"] = _clean_multiline(combined, limit=MAX_EVIDENCE_CHARS)

    if merged["triage"]["status"] == "untriaged" and incoming["triage"]["status"] != "untriaged":
        merged["triage"] = copy.deepcopy(incoming["triage"])
    if merged["resolution"]["status"] == "open" and incoming["resolution"]["status"] != "open":
        merged["resolution"] = copy.deepcopy(incoming["resolution"])

    # Preserve specific remediation (e.g. "Fixed in x.y.z") over generic text.
    rem_a = (merged.get("remediation") or {}).get("summary") or ""
    rem_b = (incoming.get("remediation") or {}).get("summary") or ""
    if rem_b and (
        ("fixed in" in rem_b.lower() and "fixed in" not in rem_a.lower())
        or ("upgrade" in rem_b.lower() and "upgrade" not in rem_a.lower())
        or len(rem_b) > len(rem_a) + 20
    ):
        merged["remediation"]["summary"] = rem_b

    # Merge affected_abis lists for cross-ABI collapsed native ELF findings.
    abis_a = list(merged.get("affected_abis") or [])
    abis_b = list(incoming.get("affected_abis") or [])
    abi_from_a, _ = _extract_abi_and_basename((base.get("location") or {}).get("file"))
    abi_from_b, _ = _extract_abi_and_basename((incoming.get("location") or {}).get("file"))
    if abi_from_a and abi_from_a not in abis_a:
        abis_a.append(abi_from_a)
    if abi_from_b and abi_from_b not in abis_b:
        abis_b.append(abi_from_b)
    all_abis = sorted(set(abis_a) | set(abis_b))
    if all_abis:
        merged["affected_abis"] = all_abis

    # Merge structured CVE metadata if present.
    if isinstance(incoming.get("cve"), dict):
        cur_cve = dict(merged.get("cve") or {})
        for k, v in incoming["cve"].items():
            if v is not None and not cur_cve.get(k):
                cur_cve[k] = v
        if cur_cve:
            merged["cve"] = cur_cve

    if merged["layer"] == "binary" or incoming["layer"] == "binary":
        merged["fixability"] = "binary-only-advisory"
    merged["id"] = ""
    return merged


def _sort_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    loc = finding.get("location") or {}
    return (
        SEVERITY_RANK.get(finding.get("severity", "info"), 99),
        finding.get("masvs") or "",
        _norm_path(loc.get("file")),
        loc.get("start_line") or 0,
        finding.get("rule_id") or "",
        finding.get("id") or "",
    )


def _dedup_topic_for_finding(rec: dict[str, Any]) -> str:
    """Compute a safe dedup topic key preventing CVE, secret, and distinct-rule collapse."""
    rid = str(rec.get("rule_id") or "")
    rid_low = rid.lower()
    loc = rec.get("location") or {}
    # Never collapse distinct CVEs or distinct pkg@ver entries sharing MASWE-0044.
    cve_obj = rec.get("cve") if isinstance(rec.get("cve"), dict) else {}
    if rid_low.startswith(("cve:", "cve-", "ghsa-", "osv-")) or cve_obj.get("id"):
        cid = str(cve_obj.get("id") or rid).upper()
        pkg = str(cve_obj.get("package") or loc.get("component") or "").lower()
        ver = str(cve_obj.get("installed_version") or "").lower()
        return f"cve:{cid}:{pkg}@{ver}"
    # Never collapse distinct unlined secrets sharing MASWE-0004 (keep each secret hash separate).
    # Lined secrets (e.g. Semgrep + Gitleaks on the same file:line) keep MASWE-0004 so they merge cleanly.
    if (
        loc.get("start_line") is None
        and ("secret" in rid_low or rid_low in ("mobsf_secret", "gitleaks", "trufflehog"))
    ):
        ev = str(rec.get("evidence") or "")
        mh = re.search(r"sha256:([0-9a-f]{12})", ev)
        if mh:
            return f"secret:{mh.group(1)}"
    # Keep distinct native ELF/Mach-O checks separate (e.g. no_relro vs no_stack_canary vs no_fortify).
    if rid_low.startswith(("native_elf_", "native_macho_", "mobsf_binary_", "mobsf_dylib_")):
        return f"bin:{rid_low}"
    # Keep distinct MobSF manifest/browsable rules separate so unrelated rules never collapse.
    if rid_low.startswith(("mobsf_browsable_", "mobsf_manifest_")):
        return f"mobsf:{rid_low}"
    return str(rec.get("maswe") or rid)


def _compatible_locations(eloc: dict[str, Any], loc: dict[str, Any], *, strict_component: bool = False) -> bool:
    if strict_component:
        if (eloc.get("component") or "") != (loc.get("component") or ""):
            return False
    else:
        if not _compatible_opt(eloc.get("component"), loc.get("component")):
            return False
    return (
        _compatible_opt(eloc.get("symbol"), loc.get("symbol"))
        and _compatible_opt(eloc.get("artifact"), loc.get("artifact"))
    )


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge duplicate findings across tools while preserving distinct locations, CVEs, secrets, and rules."""
    if not findings:
        return []

    lined_clusters: dict[tuple[str, str, int, str, str], list[dict[str, Any]]] = {}
    unlined_clusters: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}

    for item in findings:
        rec = copy.deepcopy(item)
        loc = rec.get("location") or {}
        group = _layer_group(str(rec.get("layer") or "source"))
        abi, base_file = _extract_abi_and_basename(loc.get("file"))
        if abi and group == "binary":
            rec_abis = list(rec.get("affected_abis") or [])
            if abi not in rec_abis:
                rec_abis.append(abi)
            rec["affected_abis"] = sorted(set(rec_abis))
        norm_file = base_file if (abi and group == "binary") else _norm_path(loc.get("file"))
        topic = _dedup_topic_for_finding(rec)
        masvs = str(rec.get("masvs") or "")
        start_line = loc.get("start_line")
        strict_comp = topic.startswith(("mobsf:", "bin:"))

        if start_line is not None:
            key = (group, norm_file, int(start_line), masvs, topic)
            bucket = lined_clusters.setdefault(key, [])
            merged = False
            for idx, existing in enumerate(bucket):
                if _compatible_locations(existing["location"], loc, strict_component=strict_comp):
                    bucket[idx] = _merge_two_findings(existing, rec)
                    merged = True
                    break
            if not merged:
                bucket.append(rec)
        else:
            key_u = (group, norm_file, masvs, topic)
            bucket_u = unlined_clusters.setdefault(key_u, [])
            merged = False
            for idx, existing in enumerate(bucket_u):
                if _compatible_locations(existing["location"], loc, strict_component=strict_comp):
                    bucket_u[idx] = _merge_two_findings(existing, rec)
                    merged = True
                    break
            if not merged:
                bucket_u.append(rec)

    # Fold unlined findings into a unique matching lined finding on the same file and topic.
    leftover_unlined: list[dict[str, Any]] = []
    for (group, norm_file, masvs, topic), items_u in unlined_clusters.items():
        for rec in items_u:
            loc = rec["location"]
            candidates: list[tuple[tuple[str, str, int, str, str], int]] = []
            if topic and rec.get("maswe") and not topic.startswith(("cve:", "bin:", "mobsf:")):
                for lkey, lbucket in lined_clusters.items():
                    if lkey[0] == group and lkey[1] == norm_file and lkey[3] == masvs and lkey[4] == topic:
                        for idx, existing in enumerate(lbucket):
                            if _compatible_locations(existing["location"], loc):
                                candidates.append((lkey, idx))
            if len(candidates) == 1:
                ckey, cidx = candidates[0]
                lined_clusters[ckey][cidx] = _merge_two_findings(lined_clusters[ckey][cidx], rec)
            else:
                leftover_unlined.append(rec)

    combined: list[dict[str, Any]] = []
    for bucket in lined_clusters.values():
        combined.extend(bucket)
    combined.extend(leftover_unlined)
    combined.sort(key=_sort_key)

    used_ids: set[str] = set()
    for rec in combined:
        rec["fingerprint"] = _compute_fingerprint(rec)
        fid = rec.get("id") or _compute_finding_id(rec)
        if not re.match(r"^BLT-[A-Za-z0-9_-]{4,32}$", fid) or fid in used_ids:
            base_fid = _compute_finding_id(rec)
            fid = base_fid
            suffix = 2
            while fid in used_ids:
                fid = f"{base_fid}_{suffix}"
                suffix += 1
        used_ids.add(fid)
        rec["id"] = fid
    return combined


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


def _redact_finding(finding: dict[str, Any]) -> dict[str, Any]:
    rec = copy.deepcopy(finding)
    rec["title"] = _clean_text(rec.get("title"), limit=MAX_TITLE_CHARS) or "Untitled finding"
    rec["rule_id"] = _clean_text(rec.get("rule_id"), limit=180) or "bullet_rule"
    rec["evidence"] = _clean_multiline(rec.get("evidence"), limit=MAX_EVIDENCE_CHARS)
    loc = rec.get("location") or {}
    for key in ("file", "symbol", "component", "artifact"):
        if loc.get(key) is not None:
            loc[key] = _clean_nullable_str(loc[key])
    rec["location"] = loc
    triage = rec.get("triage") or {}
    triage["rationale"] = _clean_text(triage.get("rationale") or "", limit=MAX_TEXT_CHARS)
    rec["triage"] = triage
    rem = rec.get("remediation") or {}
    rem["summary"] = _clean_text(rem.get("summary") or "", limit=MAX_TEXT_CHARS)
    rem["reference_doc"] = _clean_text(rem.get("reference_doc") or _MASVS_REF, limit=200)
    rem["verification_hint"] = _clean_text(rem.get("verification_hint") or "", limit=400)
    rec["remediation"] = rem
    res = rec.get("resolution") or {}
    res["files_modified"] = [_clean_text(p, limit=300) for p in (res.get("files_modified") or [])]
    if res.get("verification_evidence") is not None:
        res["verification_evidence"] = _clean_nullable_str(res["verification_evidence"])
    rec["resolution"] = res
    return rec


def _redact_document(document: dict[str, Any]) -> dict[str, Any]:
    doc = copy.deepcopy(document)
    doc["target"] = _clean_text(doc.get("target") or "unknown", limit=400) or "unknown"
    cov = doc.get("coverage") or {}
    for flag_key in ("mobsf_static", "mobsf_dynamic"):
        if isinstance(cov.get(flag_key), str):
            cov[flag_key] = _clean_text(cov[flag_key], limit=400)
    cov["gaps"] = [_clean_text(g, limit=500) for g in (cov.get("gaps") or [])]
    cov["local_static_tools"] = [_clean_text(t, limit=80) for t in (cov.get("local_static_tools") or [])]
    cov["local_dynamic_tools"] = [_clean_text(t, limit=80) for t in (cov.get("local_dynamic_tools") or [])]
    doc["coverage"] = cov
    doc["findings"] = [_redact_finding(f) for f in (doc.get("findings") or [])]
    doc["summary"] = _compute_summary(doc["findings"])
    return doc


def _extract_triage_map(triage_overlay: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(triage_overlay, dict):
        raise ValueError("Triage overlay must be a JSON object.")
    if isinstance(triage_overlay.get("findings"), dict):
        return triage_overlay["findings"]
    if isinstance(triage_overlay.get("triage"), dict):
        return triage_overlay["triage"]
    if isinstance(triage_overlay.get("decisions"), list):
        mapped: dict[str, dict[str, Any]] = {}
        for item in triage_overlay["decisions"]:
            if isinstance(item, dict) and item.get("id"):
                mapped[str(item["id"])] = item
        return mapped
    return {
        k: v
        for k, v in triage_overlay.items()
        if isinstance(v, dict) and re.match(r"^BLT-[A-Za-z0-9_-]{4,32}$", str(k))
    }


def apply_triage_overlay(draft: dict[str, Any], triage_overlay: dict[str, Any]) -> dict[str, Any]:
    """Apply triage decisions to a draft document, redact secrets, and recompute summary."""
    doc = copy.deepcopy(draft)
    triage_map = _extract_triage_map(triage_overlay)

    for finding in doc.get("findings") or []:
        fid = finding.get("id")
        if fid not in triage_map:
            continue
        decision = triage_map[fid]
        if not isinstance(decision, dict):
            raise ValueError(f"Triage entry for {fid} must be an object.")
        status = str(decision.get("status") or "").strip().lower()
        if status not in VALID_TRIAGE_STATUSES:
            raise ValueError(
                f"Invalid triage status '{status}' for {fid}. "
                f"Expected one of: {', '.join(sorted(VALID_TRIAGE_STATUSES))}."
            )
        rationale = decision.get("rationale")
        if rationale is None:
            rationale = (finding.get("triage") or {}).get("rationale") or ""
        finding["triage"] = {
            "status": status,
            "rationale": _clean_text(rationale, limit=MAX_TEXT_CHARS),
        }

    return _redact_document(doc)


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
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: value {value} > maximum {schema['maximum']}")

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


def validate_document(document: dict[str, Any], schema_path: Path) -> list[str]:
    """Validate a Bullet findings document against bullet-findings.schema.json using stdlib."""
    schema_root = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    errors: list[str] = []
    _validate_node(document, schema_root, schema_root, "$", errors)
    return errors


def _severity_to_sec_score(sev: str, finding: dict[str, Any]) -> str:
    cve_obj = finding.get("cve") if isinstance(finding.get("cve"), dict) else {}
    if isinstance(cve_obj.get("cvss_score"), (int, float)):
        return f"{float(cve_obj['cvss_score']):.1f}"
    cvss_obj = finding.get("cvss") if isinstance(finding.get("cvss"), dict) else {}
    if isinstance(cvss_obj.get("score"), (int, float)):
        return f"{float(cvss_obj['score']):.1f}"
    return {"critical": "9.5", "high": "7.5", "medium": "5.3", "low": "3.1", "info": "0.0"}.get(sev, "5.0")


def to_sarif(document: dict[str, Any]) -> dict[str, Any]:
    """Convert a redacted Bullet findings document to GitHub Code Scanning SARIF 2.1.0."""
    doc = _redact_document(document)
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in doc.get("findings") or []:
        rule_id = finding["rule_id"]
        sev = finding["severity"]
        conf = finding["confidence"]
        precision = "very-high" if conf == "high" else ("medium" if conf == "medium" else "low")
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": redact_secrets(finding["title"])},
                "help": {"text": redact_secrets(finding["remediation"]["summary"])},
                "properties": {
                    "masvs": finding["masvs"],
                    "maswe": finding["maswe"],
                    "mastg": finding["mastg"],
                    "cwe": finding["cwe"],
                    "fixability": finding["fixability"],
                    "security-severity": _severity_to_sec_score(sev, finding),
                    "precision": precision,
                    "tags": ["security", finding["masvs"], finding["platform"], finding["layer"]],
                },
            }

        level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
        evidence = finding.get("evidence") or ""
        msg_text = (
            f"{finding['title']} ({finding['id']}): {evidence}"
            if evidence
            else f"{finding['title']} ({finding['id']})"
        )

        fp = str(finding.get("fingerprint") or _compute_fingerprint(finding))
        result_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": redact_secrets(msg_text)},
            "partialFingerprints": {
                "bulletId": finding["id"],
                "primaryLocationLineHash": fp,
            },
            "properties": {
                "bulletId": finding["id"],
                "severity": sev,
                "confidence": conf,
                "platform": finding["platform"],
                "layer": finding["layer"],
                "masvs": finding["masvs"],
                "maswe": finding["maswe"],
                "mastg": finding["mastg"],
                "cwe": finding["cwe"],
                "sourceTools": finding["source_tools"],
                "fixability": finding["fixability"],
                "triageStatus": finding["triage"]["status"],
                "triageRationale": redact_secrets(finding["triage"]["rationale"]),
                "resolutionStatus": finding["resolution"]["status"],
            },
        }

        loc = finding.get("location") or {}
        location_entry: dict[str, Any] = {}
        uri = loc.get("file") or loc.get("artifact")
        if uri:
            norm_uri = _norm_path(redact_secrets(str(uri))).lstrip("/")
            phys: dict[str, Any] = {
                "artifactLocation": {
                    "uri": norm_uri,
                    "uriBaseId": "%SRCROOT%",
                }
            }
            if loc.get("start_line") or evidence:
                region: dict[str, Any] = {}
                if loc.get("start_line"):
                    region["startLine"] = int(loc["start_line"])
                if loc.get("end_line"):
                    region["endLine"] = int(loc["end_line"])
                if evidence:
                    region["snippet"] = {"text": redact_secrets(evidence)}
                phys["region"] = region
            location_entry["physicalLocation"] = phys

        logical: list[dict[str, str]] = []
        if loc.get("symbol"):
            logical.append({"name": redact_secrets(str(loc["symbol"])), "kind": "function"})
        if loc.get("component"):
            logical.append({"name": redact_secrets(str(loc["component"])), "kind": "component"})
        if logical:
            location_entry["logicalLocations"] = logical
        if location_entry:
            result_obj["locations"] = [location_entry]

        if finding["triage"]["status"] == "false_positive":
            rationale = finding["triage"]["rationale"] or "Dismissed as false positive during triage."
            result_obj["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": redact_secrets(rationale),
                }
            ]
        elif (finding.get("waiver") or {}).get("active") is True:
            result_obj["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": redact_secrets(str(finding["waiver"].get("reason") or "Waived via .bulletignore.")),
                }
            ]
        results.append(result_obj)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Bullet",
                        "semanticVersion": SCHEMA_VERSION,
                        "informationUri": "https://owasp.org/www-project-mobile-app-security/",
                        "rules": [rules_map[k] for k in sorted(rules_map)],
                    }
                },
                "results": results,
                "properties": {
                    "target": doc["target"],
                    "platformsDetected": doc["platforms_detected"],
                    "inputMode": doc["input_mode"],
                    "coverage": doc["coverage"],
                    "summary": doc["summary"],
                },
            }
        ],
    }


def _md_cell(value: Any) -> str:
    text = redact_secrets(str(value if value is not None else ""))
    text = text.replace("\r\n", " ").replace("\n", " ").replace("|", "\\|")
    return text.strip()


def _format_location(loc: dict[str, Any]) -> str:
    parts: list[str] = []
    if loc.get("file"):
        path_str = redact_secrets(str(loc["file"]))
        if loc.get("start_line"):
            path_str = f"{path_str}:{loc['start_line']}"
        parts.append(path_str)
    if loc.get("artifact"):
        parts.append(f"artifact={redact_secrets(str(loc['artifact']))}")
    if loc.get("component"):
        parts.append(f"component={redact_secrets(str(loc['component']))}")
    if loc.get("symbol"):
        parts.append(f"symbol={redact_secrets(str(loc['symbol']))}")
    return ", ".join(parts) if parts else "Not specified"


def _code_fence(text: str) -> str:
    safe = redact_secrets(text)
    fence = "```"
    while fence in safe:
        fence += "`"
    return f"{fence}text\n{safe}\n{fence}"


def to_markdown_report(document: dict[str, Any]) -> str:
    """Render a plain-spoken engineering Markdown report with a collapsed false-positive appendix."""
    doc = _redact_document(document)
    cov = doc["coverage"]
    summary = doc["summary"]
    findings = doc["findings"]

    open_findings = [f for f in findings if f["triage"]["status"] != "false_positive"]
    dismissed = [f for f in findings if f["triage"]["status"] == "false_positive"]

    lines: list[str] = [
        "# Bullet Mobile Security Audit Report",
        "",
        f"- **Target:** `{_md_cell(doc['target'])}`",
        f"- **Generated (UTC):** `{doc['generated_at']}`",
        f"- **Input Mode:** `{doc['input_mode']}`",
        f"- **Platforms Detected:** {', '.join(doc['platforms_detected']) or 'none'}",
        f"- **Schema Version:** `{doc['schema_version']}`",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Open Findings | {summary['total_open']} |",
        f"| Critical | {summary['by_severity']['critical']} |",
        f"| High | {summary['by_severity']['high']} |",
        f"| Medium | {summary['by_severity']['medium']} |",
        f"| Low | {summary['by_severity']['low']} |",
        f"| Info | {summary['by_severity']['info']} |",
        f"| False Positives | {summary['false_positives']} |",
        f"| Verified Fixed | {summary['verified_fixed']} |",
        f"| Escalated | {summary['escalated']} |",
        "",
        "### Fixability Breakdown (Open Findings)",
        "",
        "| Tier | Count |",
        "| --- | ---: |",
    ]
    for tier in VALID_FIXABILITY:
        lines.append(f"| `{tier}` | {summary['by_fixability'][tier]} |")

    lines.extend(
        [
            "",
            "## Coverage and Gaps",
            "",
            "| Check | Status |",
            "| --- | --- |",
            f"| MobSF Static | {_md_cell(cov['mobsf_static'])} |",
            f"| MobSF Dynamic | {_md_cell(cov['mobsf_dynamic'])} |",
            f"| Local Static Tools | {_md_cell(', '.join(cov['local_static_tools']) or 'None')} |",
            f"| Local Dynamic Tools | {_md_cell(', '.join(cov['local_dynamic_tools']) or 'None')} |",
            "",
            "### Known Gaps",
            "",
        ]
    )
    if cov["gaps"]:
        for gap in cov["gaps"]:
            lines.append(f"- {redact_secrets(gap)}")
    else:
        lines.append("- None reported.")

    lines.extend(["", "## Findings", ""])
    if not open_findings:
        lines.append("No open findings remain after triage.")
        lines.append("")
    else:
        for sev in SEVERITY_ORDER:
            group = [f for f in open_findings if f["severity"] == sev]
            if not group:
                continue
            lines.append(f"### {sev.capitalize()} ({len(group)})")
            lines.append("")
            for item in group:
                mastg_str = ", ".join(item["mastg"]) if item["mastg"] else "None"
                tools_str = ", ".join(item["source_tools"])
                lines.extend(
                    [
                        f"#### [{sev.upper()}] {item['id']}: {redact_secrets(item['title'])}",
                        "",
                        "| Field | Value |",
                        "| --- | --- |",
                        f"| Rule ID | `{_md_cell(item['rule_id'])}` |",
                        f"| Confidence | `{item['confidence']}` |",
                        f"| Platform / Layer | `{item['platform']}` / `{item['layer']}` |",
                        f"| MASVS / MASWE | `{_md_cell(item['masvs'])}` / `{_md_cell(item['maswe'] or 'N/A')}` |",
                        f"| MASTG / CWE | `{_md_cell(mastg_str)}` / `{_md_cell(item['cwe'] or 'N/A')}` |",
                        f"| Fixability | `{item['fixability']}` |",
                        f"| Source Tools | {_md_cell(tools_str)} |",
                        f"| Triage Status | `{item['triage']['status']}` |",
                        f"| Resolution Status | `{item['resolution']['status']}` |",
                        f"| Location | {_md_cell(_format_location(item['location']))} |",
                        "",
                    ]
                )
                if item["evidence"]:
                    lines.extend(["**Evidence (redacted):**", "", _code_fence(item["evidence"]), ""])
                if item["triage"]["rationale"]:
                    lines.append(f"**Triage Rationale:** {redact_secrets(item['triage']['rationale'])}")
                    lines.append("")
                rem = item["remediation"]
                lines.append(f"**Remediation:** {redact_secrets(rem['summary'])}")
                lines.append(f"- **Reference:** `{redact_secrets(rem['reference_doc'])}`")
                lines.append(f"- **Verification:** {redact_secrets(rem['verification_hint'])}")
                lines.append("")

    lines.extend(["## Dismissed / False Positives", ""])
    if dismissed:
        lines.append("<details>")
        lines.append(f"<summary>Dismissed / False Positives ({len(dismissed)})</summary>")
        lines.append("")
        lines.append("| ID | Title | Severity | MASVS | Location | Source Tools | Rationale |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for item in dismissed:
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{item['id']}`",
                        _md_cell(item["title"]),
                        f"`{item['severity']}`",
                        f"`{_md_cell(item['masvs'])}`",
                        _md_cell(_format_location(item["location"])),
                        _md_cell(", ".join(item["source_tools"])),
                        _md_cell(item["triage"]["rationale"] or "No rationale provided."),
                    ]
                )
                + " |"
            )
        lines.extend(["", "</details>", ""])
    else:
        lines.append("<details>")
        lines.append("<summary>Dismissed / False Positives (0)</summary>")
        lines.append("")
        lines.append("No findings were dismissed as false positives.")
        lines.extend(["", "</details>", ""])

    return "\n".join(lines).rstrip() + "\n"


def _infer_input_mode(findings: Sequence[dict[str, Any]], tool_metas: Sequence[dict[str, Any]]) -> str:
    binary_formats = {"binary_inspect", "mobsf", "cve_scanner", "deep_engines"}
    source_formats = {"semgrep", "mobsfscan", "gitleaks", "trivy", "osv", "sarif"}
    has_binary = any(m["format"] in binary_formats for m in tool_metas) or any(
        f["layer"] == "binary" for f in findings
    )
    has_explicit_source_tool = any(m["format"] in source_formats for m in tool_metas)
    has_source_findings = any(
        f["layer"] == "source" and not set(f.get("source_tools") or []).issubset({"mobsf", "binary_inspect", "deep_engines", "jadx-semgrep", "quark", "mariana-trench", "oxo"})
        for f in findings
    )
    has_source = has_explicit_source_tool or has_source_findings
    if has_binary and has_source:
        return "hybrid"
    if has_binary:
        return "binary"
    return "source"


def _merge_coverage(
    tool_metas: Sequence[dict[str, Any]],
    override: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    mobsf_static: Any = False
    mobsf_dynamic: Any = False
    local_static: list[str] = []
    local_dynamic: list[str] = []
    gaps: list[str] = []

    for meta in tool_metas:
        if meta.get("mobsf_static") is True:
            mobsf_static = True
        if meta.get("mobsf_dynamic") is True:
            mobsf_dynamic = True
        for tool in meta.get("local_static_tools") or []:
            if tool not in local_static:
                local_static.append(tool)
        for tool in meta.get("local_dynamic_tools") or []:
            if tool not in local_dynamic:
                local_dynamic.append(tool)
        for gap in meta.get("gaps") or []:
            if gap and gap not in gaps:
                gaps.append(gap)

    if isinstance(override, dict):
        if "mobsf_static" in override:
            mobsf_static = override["mobsf_static"]
        if "mobsf_dynamic" in override:
            mobsf_dynamic = override["mobsf_dynamic"]
        if isinstance(override.get("local_static_tools"), list):
            for tool in override["local_static_tools"]:
                if tool and str(tool) not in local_static:
                    local_static.append(str(tool))
        if isinstance(override.get("local_dynamic_tools"), list):
            for tool in override["local_dynamic_tools"]:
                if tool and str(tool) not in local_dynamic:
                    local_dynamic.append(str(tool))
        if isinstance(override.get("gaps"), list):
            for gap in override["gaps"]:
                clean_gap = _clean_text(gap, limit=500)
                if clean_gap and clean_gap not in gaps:
                    gaps.append(clean_gap)

    return {
        "mobsf_static": mobsf_static,
        "mobsf_dynamic": mobsf_dynamic,
        "local_static_tools": sorted(local_static),
        "local_dynamic_tools": sorted(local_dynamic),
        "gaps": gaps,
    }


def build_draft(
    target: Path,
    input_paths: Sequence[Path],
    out_path: Path,
    coverage_override: Optional[dict[str, Any]] = None,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
    depth: Optional[str] = None,
) -> dict[str, Any]:
    """Ingest, deduplicate, redact, map, validate, and write the Pass 1 draft findings JSON."""
    all_findings: list[dict[str, Any]] = []
    tool_metas: list[dict[str, Any]] = []
    platforms_set: set[str] = set()

    for input_path in input_paths:
        items, meta = _ingest_with_metadata(Path(input_path))
        all_findings.extend(items)
        tool_metas.append(meta)
        for p in meta.get("platforms_detected") or []:
            if p in VALID_PLATFORM_SET:
                platforms_set.add(p)

    deduped = deduplicate_findings(all_findings)
    deduped = annotate_test_and_debug_context(deduped)
    chain_findings = correlate_attack_chains(deduped)
    if chain_findings:
        deduped = deduplicate_findings(deduped + chain_findings)
    artifacts: list[dict[str, Any]] = []
    seen_arts: set[str] = set()
    for meta in tool_metas:
        for art in meta.get("artifacts") or []:
            if isinstance(art, dict) and art.get("name"):
                akey = str(art.get("sha256") or art.get("path") or art["name"])
                if akey not in seen_arts:
                    seen_arts.add(akey)
                    artifacts.append(art)

    for item in deduped:
        if item["platform"] in VALID_PLATFORM_SET:
            platforms_set.add(item["platform"])
    if len(platforms_set) > 1 and "cross-platform" in platforms_set:
        platforms_set.discard("cross-platform")
    ordered_platforms = [p for p in VALID_PLATFORMS if p in platforms_set]

    merged_coverage = _merge_coverage(tool_metas, override=coverage_override)
    if depth == "quick":
        quick_gap = (
            "Scan ran at depth=quick: MobSF static, native binary hardening, "
            "dependency SCA, and dynamic checks were skipped."
        )
        if quick_gap not in merged_coverage["gaps"]:
            merged_coverage["gaps"].append(quick_gap)

    inferred_mode = _infer_input_mode(deduped, tool_metas)
    if inferred_mode == "binary":
        for item in deduped:
            if item.get("fixability") in ("tier-1-auto", "tier-2-guided"):
                item["fixability"] = "binary-only-advisory"

    doc_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _now_utc_iso(),
        "target": str(target),
        "platforms_detected": ordered_platforms,
        "input_mode": inferred_mode,
        "coverage": merged_coverage,
        "summary": _compute_summary(deduped),
        "findings": deduped,
    }
    if artifacts:
        doc_payload["artifacts"] = artifacts
    attack_chains = _build_attack_chains_summary(deduped)
    if attack_chains:
        doc_payload["attack_chains"] = attack_chains
    doc = _redact_document(doc_payload)

    errors = validate_document(doc, schema_path)
    if errors:
        raise ValueError(f"Draft schema validation failed: {'; '.join(errors)}")

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def _validate_cleanup_targets(out_dir: Path) -> list[Path]:
    """Return existing raw cleanup paths inside out_dir, rejecting symlink escapes."""
    out_resolved = out_dir.resolve()
    targets: list[Path] = []
    for name in CLEANUP_TARGETS:
        candidate = out_dir / name
        if candidate.is_symlink():
            raise ValueError(f"Refusing to remove symlink during cleanup: {candidate}")
        if not candidate.exists():
            continue
        resolved = candidate.resolve()
        try:
            resolved.relative_to(out_resolved)
        except ValueError as exc:
            raise ValueError(f"Refusing to remove path outside out_dir: {candidate}") from exc
        if resolved == out_resolved:
            raise ValueError(f"Refusing to remove out_dir itself: {candidate}")
        targets.append(candidate)
    return targets


def _cleanup_raw_artifacts(targets: Sequence[Path]) -> list[str]:
    removed: list[str] = []
    for candidate in targets:
        if candidate.is_dir():
            shutil.rmtree(candidate)
        else:
            candidate.unlink()
        removed.append(str(candidate))
    return removed


def _apply_waivers(doc: dict[str, Any], ignore_path: Optional[Path]) -> int:
    if ignore_path is None or not ignore_path.is_file():
        return 0
    try:
        raw = json.loads(ignore_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        doc.setdefault("coverage", {}).setdefault("gaps", []).append(
            f"Failed to parse waiver file {ignore_path.name}: {exc}"
        )
        return 0
    waivers = raw if isinstance(raw, list) else raw.get("waivers", [])
    if not isinstance(waivers, list):
        return 0
    today = datetime.now(timezone.utc).date().isoformat()
    applied = 0
    for item in doc.get("findings") or []:
        fid = str(item.get("id") or "")
        rid = str(item.get("rule_id") or "")
        fp = str(item.get("fingerprint") or "")
        for w in waivers:
            if not isinstance(w, dict):
                continue
            matched = (
                (w.get("id") and str(w["id"]) == fid)
                or (w.get("rule_id") and str(w["rule_id"]) == rid)
                or (w.get("fingerprint") and str(w["fingerprint"]) == fp)
            )
            if not matched:
                continue
            expires = str(w.get("expires_on") or "").strip()
            is_expired = bool(expires and expires < today)
            item["waiver"] = {
                "reason": _clean_text(w.get("reason") or "Accepted risk", limit=400),
                "approved_by": _clean_text(w.get("approved_by") or "unspecified", limit=120),
                "expires_on": expires or "9999-12-31",
                "active": not is_expired,
            }
            if is_expired:
                gap_msg = f"Waiver expired ({expires}) for {fid} ({rid}); finding remains active."
                gaps = doc.setdefault("coverage", {}).setdefault("gaps", [])
                if gap_msg not in gaps:
                    gaps.append(gap_msg)
            else:
                item["resolution"]["status"] = "wont_fix"
                applied += 1
            break
    doc["waivers_applied"] = applied
    return applied


def _apply_baseline_diff(doc: dict[str, Any], baseline_path: Optional[Path]) -> None:
    if baseline_path is None or not baseline_path.is_file():
        return
    try:
        base_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    base_fps = {
        str(f.get("fingerprint") or _compute_fingerprint(f))
        for f in (base_doc.get("findings") or [])
        if isinstance(f, dict)
    }
    base_ids = {str(f.get("id") or "") for f in (base_doc.get("findings") or []) if isinstance(f, dict)}
    for item in doc.get("findings") or []:
        fp = str(item.get("fingerprint") or _compute_fingerprint(item))
        item["baseline_status"] = "existing" if (fp in base_fps or str(item.get("id") or "") in base_ids) else "new"


def _check_fail_on(doc: dict[str, Any], threshold: Optional[str]) -> bool:
    if not threshold:
        return False
    t_rank = SEVERITY_RANK.get(threshold.lower(), 99)
    for item in doc.get("findings") or []:
        if (item.get("triage") or {}).get("status") != "confirmed":
            continue
        if (item.get("resolution") or {}).get("status") in ("verified_fixed", "wont_fix"):
            continue
        if (item.get("waiver") or {}).get("active") is True:
            continue
        if SEVERITY_RANK.get(str(item.get("severity") or "info"), 99) <= t_rank:
            return True
    return False


def finalize_audit(
    draft_path: Path,
    out_dir: Path,
    triage_path: Optional[Path] = None,
    keep_raw: bool = False,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
    ignore_path: Optional[Path] = None,
    baseline_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Run Pass 2: overlay triage, correlate attack chains post-triage, apply waivers/baseline, validate, write JSON/SARIF/MD, and clean raw files."""
    draft = json.loads(Path(draft_path).read_text(encoding="utf-8"))
    triage_overlay: dict[str, Any] = {}
    if triage_path is not None:
        triage_overlay = json.loads(Path(triage_path).read_text(encoding="utf-8"))

    final_doc = apply_triage_overlay(draft, triage_overlay)
    final_doc["generated_at"] = _now_utc_iso()
    final_doc["schema_version"] = SCHEMA_VERSION

    # Post-triage attack-chain correlation: strip stale Pass 1 chains and rebuild
    # strictly from non-false_positive findings so zombie chains never persist.
    base_findings = [
        f
        for f in (final_doc.get("findings") or [])
        if not str(f.get("rule_id") or "").startswith("attack_chain_")
    ]
    rebuilt_chains = correlate_attack_chains(base_findings)
    if rebuilt_chains:
        final_doc["findings"] = deduplicate_findings(base_findings + rebuilt_chains)
    else:
        final_doc["findings"] = base_findings

    chains_summary = _build_attack_chains_summary(final_doc.get("findings") or [])
    if chains_summary:
        final_doc["attack_chains"] = chains_summary
    elif "attack_chains" in final_doc:
        final_doc.pop("attack_chains", None)

    auto_ignore = ignore_path
    if auto_ignore is None:
        tgt = Path(str(final_doc.get("target") or ""))
        if tgt.is_dir() and (tgt / ".bulletignore").is_file():
            auto_ignore = tgt / ".bulletignore"
    waivers_applied = _apply_waivers(final_doc, auto_ignore)
    _apply_baseline_diff(final_doc, baseline_path)
    final_doc["summary"] = _compute_summary(final_doc.get("findings") or [])

    errors = validate_document(final_doc, schema_path)
    if errors:
        raise ValueError(f"Final schema validation failed: {'; '.join(errors)}")

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cleanup_targets = [] if keep_raw else _validate_cleanup_targets(out_dir)

    findings_path = out_dir / "bullet-findings.json"
    sarif_path = out_dir / "bullet-findings.sarif"
    report_path = out_dir / "bullet-report.md"

    sarif_doc = to_sarif(final_doc)
    report_md = to_markdown_report(final_doc)

    findings_path.write_text(json.dumps(final_doc, indent=2) + "\n", encoding="utf-8")
    sarif_path.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
    report_path.write_text(report_md, encoding="utf-8")

    cleaned_paths = _cleanup_raw_artifacts(cleanup_targets) if not keep_raw else []
    return {
        "findings_path": str(findings_path),
        "sarif_path": str(sarif_path),
        "report_path": str(report_path),
        "cleaned_paths": cleaned_paths,
        "kept_raw": keep_raw,
        "total_findings": len(final_doc["findings"]),
        "waivers_applied": waivers_applied,
        "summary": final_doc["summary"],
        "_doc": final_doc,
    }


def _load_coverage_arg(raw_arg: Optional[str]) -> Optional[dict[str, Any]]:
    if not raw_arg:
        return None
    stripped = raw_arg.strip()
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
    else:
        parsed = json.loads(Path(stripped).read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("--coverage must resolve to a JSON object.")
    return parsed


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Two-pass Bullet findings normalizer, secret redactor, OWASP MASVS/MASWE mapper, "
            "SARIF 2.1.0 exporter, and Markdown report writer."
        )
    )
    parser.add_argument(
        "--phase",
        choices=("draft", "finalize"),
        required=True,
        help="Normalization phase: 'draft' (Pass 1) or 'finalize' (Pass 2).",
    )
    parser.add_argument("--target", help="Target project directory or mobile artifact path (draft phase).")
    parser.add_argument("--inputs", nargs="+", help="Input scanner JSON or SARIF files (draft phase).")
    parser.add_argument("--out", help="Output path for bullet-findings.draft.json (draft phase).")
    parser.add_argument("--coverage", help="Optional coverage JSON file or inline JSON object (draft phase).")
    parser.add_argument(
        "--depth",
        choices=("quick", "standard", "deep"),
        default=None,
        help="Optional scan depth level (adds a coverage gap note when set to quick).",
    )
    parser.add_argument("--draft", help="Path to bullet-findings.draft.json (finalize phase).")
    parser.add_argument("--triage", help="Optional triage overlay JSON path (finalize phase).")
    parser.add_argument("--out-dir", help="Output directory such as <target>/.bullet (finalize phase).")
    parser.add_argument(
        "--keep-raw",
        action="store_true",
        help="Preserve raw/, work/, and bullet-findings.draft.json after finalize.",
    )
    parser.add_argument(
        "--schema",
        default=str(DEFAULT_SCHEMA_PATH),
        help="Path to bullet-findings.schema.json.",
    )
    parser.add_argument(
        "--ignore-file",
        default=None,
        help="Optional .bulletignore JSON waiver file (finalize phase).",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Optional previous bullet-findings.json for new/existing tagging (finalize phase).",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITY_ORDER,
        default=None,
        help="Exit with code 2 if any open confirmed non-waived finding meets or exceeds this severity.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    schema_path = Path(args.schema)

    try:
        if args.phase == "draft":
            if not args.target or not args.inputs or not args.out:
                print(
                    "Error: --phase draft requires --target, --inputs, and --out.",
                    file=sys.stderr,
                )
                return 2
            coverage = _load_coverage_arg(args.coverage)
            doc = build_draft(
                target=Path(args.target),
                input_paths=[Path(p) for p in args.inputs],
                out_path=Path(args.out),
                coverage_override=coverage,
                schema_path=schema_path,
                depth=args.depth,
            )
            print(
                json.dumps(
                    {
                        "phase": "draft",
                        "out": str(args.out),
                        "total_findings": len(doc["findings"]),
                        "summary": doc["summary"],
                    },
                    indent=2,
                )
            )
            return 0

        if not args.draft or not args.out_dir:
            print(
                "Error: --phase finalize requires --draft and --out-dir.",
                file=sys.stderr,
            )
            return 2
        result = finalize_audit(
            draft_path=Path(args.draft),
            out_dir=Path(args.out_dir),
            triage_path=Path(args.triage) if args.triage else None,
            keep_raw=bool(args.keep_raw),
            schema_path=schema_path,
            ignore_path=Path(args.ignore_file) if args.ignore_file else None,
            baseline_path=Path(args.baseline) if args.baseline else None,
        )
        final_doc = result.pop("_doc", {})
        print(json.dumps({"phase": "finalize", **result}, indent=2))
        if _check_fail_on(final_doc, args.fail_on):
            return 2
        return 0
    except Exception as exc:  # pragma: no cover - surfaced clearly on CLI
        print(f"Error: {redact_secrets(str(exc))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
