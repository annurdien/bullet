#!/usr/bin/env python3
"""Defensive dynamic telemetry probe for MobSF, adb, simctl, and offline HAR."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any, Optional, Sequence
import urllib.parse
import xml.etree.ElementTree as ET

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import mobsf_client  # noqa: E402
import _bullet_security as _bsec  # noqa: E402

VALID_MODES = ("mobsf", "android-adb", "ios-simctl", "proxy-check")
IGNORED_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "10.0.2.2"})

MAX_DESCRIPTION_CHARS = 500
MAX_EVIDENCE_CHARS = 400
MAX_LOG_LINES = 5000
DEFAULT_LOG_LINES = 2000
MAX_SANDBOX_FILES = 500
MAX_SANDBOX_FILE_BYTES = 2 * 1024 * 1024
MAX_SANDBOX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_DB_TABLES = 50
MAX_DB_ROWS_PER_TABLE = 500
MAX_DB_CELL_CHARS = 4096
MAX_HAR_BYTES = 32 * 1024 * 1024
MAX_HAR_BODY_CHARS = 65_536
MAX_SUBPROCESS_OUTPUT_BYTES = 4 * 1024 * 1024
DEFAULT_SUBPROCESS_TIMEOUT = 20.0
MAX_SUBPROCESS_TIMEOUT = 60.0
MAX_ADB_PREFS_PULL = 25
MAX_NESTED_DEPTH = 20

SQLITE_MAGIC = b"SQLite format 3\x00"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JPEG_MAGIC = b"\xff\xd8\xff"
KTX_MAGIC = b"\xabKTX "
SNAPSHOT_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".ktx"})
TEXT_EXTENSIONS = frozenset(
    {
        ".json",
        ".xml",
        ".txt",
        ".log",
        ".cfg",
        ".ini",
        ".conf",
        ".yaml",
        ".yml",
        ".sql",
        ".csv",
        ".html",
        ".js",
        ".properties",
        ".env",
    }
)

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_ENV_PLACEHOLDER_RE_SAFE = _bsec._ENV_PLACEHOLDER_RE.fullmatch
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]*$")
_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_XML_FILENAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.xml$")
_ENTITY_DECL_RE = re.compile(rb"<!\s*ENTITY\b", re.IGNORECASE)
_SHA256_MARKER_RE = re.compile(r"\(sha256:[0-9a-f]{12}\)")
_REDACTED_TAIL_RE = re.compile(r"^\s*\(sha256:[0-9a-f]{12}\)")
_PRINTABLE_ASCII_RE = re.compile(rb"[ -~]{8,}")
_WHITESPACE_RE = re.compile(r"\s+")

_PEM_FULL_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL,
)
_PEM_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:\s+[A-Za-z0-9+/=_-]{8,})?"
)
_API_KEY_PREFIX_RES = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bgh[po]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
_BEARER_RE = re.compile(r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_KV_SECRET_RE = re.compile(
    r"""(?i)\b(password|passwd|pwd|client[_-]?secret|secret[_-]?key|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|session[_-]?id|sessionid|auth[_-]?key|access[_-]?key|private[_-]?key|x-api-key|token)\b(["']?\s*[:=]\s*)(?:"([^"\r\n]{4,})("?)|'([^'\r\n]{4,})('?)|([^\s"',;}\]\)<>&]{4,}))"""
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.([A-Za-z]{2,24})\b")
_CC_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])")

_IGNORED_SECRET_VALUES = frozenset(
    {"true", "false", "null", "none", "undefined", "redacted", "yes", "no", "placeholder", "changeme"}
)
_IGNORED_EMAIL_TLDS = frozenset(
    {"png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "pdf", "xml", "json", "plist", "db", "so", "apk", "ipa", "dex"}
)

_SECRET_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "client_secret",
    "secret_key",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "refresh_token",
    "id_token",
    "session_token",
    "session_id",
    "sessionid",
    "private_key",
    "credential",
    "bearer",
    "secret",
    "token",
    "jwt",
)
_BENIGN_KEY_PARTS = (
    "has_",
    "is_",
    "_enabled",
    "_disabled",
    "_count",
    "_length",
    "_min_",
    "_max_",
    "_expiry",
    "_expires",
    "_ttl",
    "_type",
    "_shown",
    "_seen",
    "_consent",
    "_banner",
    "_updated",
    "_created",
    "_time",
    "_timestamp",
    "_at",
    "_flag",
    "_visible",
)
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "key",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "id_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "session",
        "session_id",
        "sessionid",
        "auth",
        "authorization",
        "signature",
        "sig",
        "bearer",
        "private_key",
    }
)
_SENSITIVE_HTTP_HEADERS = frozenset(
    {"authorization", "x-api-key", "x-auth-token", "proxy-authorization", "cookie"}
)
_SENSITIVE_COOKIE_NAME_PARTS = ("session", "sess", "auth", "token", "jwt", "sid", "csrf", "sso")


def require_authorization(authorized: bool) -> None:
    """Enforce explicit user authorization before running any dynamic probe."""
    if authorized is not True:
        raise PermissionError(
            "Authorization required: dynamic probing is strictly restricted to apps, devices, "
            "and traffic captures you own or have written permission to test. "
            "Pass --authorized (or authorized=True) only after confirming consent."
        )


def _mask_value(raw: str) -> str:
    return mobsf_client._mask_secret(raw)


def _is_already_masked(text: str, end_pos: int) -> bool:
    return bool(_REDACTED_TAIL_RE.match(text[end_pos:]))


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = ord(ch) - ord("0")
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _looks_like_card_iin(digits: str) -> bool:
    if digits.startswith("4"):
        return len(digits) in (13, 16, 19)
    if len(digits) == 16 and (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720):
        return True
    if digits.startswith(("34", "37")) and len(digits) == 15:
        return True
    if digits.startswith(("6011", "65")) or (644 <= int(digits[:3]) <= 649):
        return len(digits) in (16, 19)
    if digits.startswith(("36", "38")) or (300 <= int(digits[:3]) <= 305):
        return len(digits) in (14, 16)
    if 3528 <= int(digits[:4]) <= 3589:
        return len(digits) in (16, 19)
    return False


def _is_ignorable_secret_value(val: str) -> bool:
    stripped = val.strip()
    if len(stripped) < 4:
        return True
    if stripped.lower() in _IGNORED_SECRET_VALUES:
        return True
    if _ENV_PLACEHOLDER_RE_SAFE(stripped):
        return True
    if mobsf_client._EXACT_REDACTED_RE.match(stripped):
        return True
    return False


def _is_secret_key(key: str) -> bool:
    norm = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")
    if not norm:
        return False
    if norm.startswith(("has_", "is_")):
        return False
    if any(norm.endswith(suffix) for suffix in _BENIGN_KEY_PARTS if suffix.startswith("_")):
        return False
    if any(part in norm for part in ("_min_", "_max_", "_expires_")):
        return False
    return any(sub in norm for sub in _SECRET_KEY_SUBSTRINGS)


def _redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Apply MobSF redaction plus extended KV, single-line PEM, email, and card masking."""
    if not text:
        return ""

    result = _bsec.redact_secrets(text)

    def _replace_pem_header(match: re.Match[str]) -> str:
        val = match.group(0)
        if _is_already_masked(match.string, match.end()):
            return val
        return _mask_value(val)

    result = _PEM_HEADER_RE.sub(_replace_pem_header, result)

    def _replace_ext_kv(match: re.Match[str]) -> str:
        key, sep, dq_val, dq_close, sq_val, sq_close, uq_val = match.groups()
        if dq_val is not None:
            quote, val, close_quote = '"', dq_val, dq_close
        elif sq_val is not None:
            quote, val, close_quote = "'", sq_val, sq_close
        else:
            quote, val, close_quote = "", uq_val, ""
        stripped = val.strip()
        if not stripped or _is_ignorable_secret_value(stripped):
            return match.group(0)
        if (not quote or close_quote) and _is_already_masked(match.string, match.end()):
            return match.group(0)
        return f"{key}{sep}{quote}{_mask_value(val)}{close_quote}"

    result = _KV_SECRET_RE.sub(_replace_ext_kv, result)

    def _replace_email(match: re.Match[str]) -> str:
        tld = match.group(1).lower()
        if tld in _IGNORED_EMAIL_TLDS:
            return match.group(0)
        return _mask_value(match.group(0))

    result = _EMAIL_RE.sub(_replace_email, result)

    def _replace_cc(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = "".join(ch for ch in raw if ch.isdigit())
        if _looks_like_card_iin(digits) and _luhn_valid(digits):
            return _mask_value(raw)
        return raw

    result = _CC_CANDIDATE_RE.sub(_replace_cc, result)

    for raw in sorted((s for s in extra_secrets if s and len(s) >= 6), key=len, reverse=True):
        if raw in result:
            result = result.replace(raw, _mask_value(raw))
    return result


def _clean_text(
    text: str,
    limit: int = MAX_DESCRIPTION_CHARS,
    extra_secrets: Sequence[str] = (),
    center_on_redaction: bool = False,
) -> str:
    collapsed = _WHITESPACE_RE.sub(" ", str(text or "")).strip()
    redacted = _redact_text(collapsed, extra_secrets=extra_secrets)
    if len(redacted) <= limit:
        return redacted
    if center_on_redaction:
        match = _SHA256_MARKER_RE.search(redacted)
        if match:
            target_start = max(0, match.start() - 24)
            target_end = match.end()
            avail = max(0, limit - 6)
            span = target_end - target_start
            if span >= avail:
                start = max(0, target_end - avail)
                end = min(len(redacted), target_end)
            else:
                pad = (avail - span) // 2
                start = max(0, target_start - pad)
                end = min(len(redacted), start + avail)
                start = max(0, end - avail)
            prefix = "..." if start > 0 else ""
            suffix = "..." if end < len(redacted) else ""
            return f"{prefix}{redacted[start:end]}{suffix}"
    return redacted[: max(0, limit - 3)] + "..."


def _make_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    confidence: str,
    platform: str,
    description: str,
    evidence: str,
    file_path: Optional[str] = None,
    symbol: Optional[str] = None,
    component: Optional[str] = None,
    artifact: Optional[str] = None,
    extra_secrets: Sequence[str] = (),
    center_on_redaction: bool = False,
) -> dict[str, Any]:
    def _clean_loc(val: Optional[str]) -> Optional[str]:
        if not val:
            return None
        return _clean_text(val, limit=240, extra_secrets=extra_secrets)

    return {
        "rule_id": str(rule_id),
        "title": _clean_text(title, limit=200, extra_secrets=extra_secrets),
        "severity": severity,
        "confidence": confidence if confidence in ("high", "medium", "low") else "medium",
        "platform": platform,
        "layer": "dynamic",
        "description": _clean_text(description, limit=MAX_DESCRIPTION_CHARS, extra_secrets=extra_secrets),
        "evidence": _clean_text(
            evidence,
            limit=MAX_EVIDENCE_CHARS,
            extra_secrets=extra_secrets,
            center_on_redaction=center_on_redaction,
        ),
        "location": {
            "file": _clean_loc(file_path),
            "symbol": _clean_loc(symbol),
            "component": _clean_loc(component),
            "artifact": _clean_loc(artifact),
        },
        "source_tool": "dynamic_probe",
    }


def _detect_text_categories(text: str) -> list[tuple[str, str, str, list[str]]]:
    """Return list of (category, severity, confidence, matched_raw_values) found in text."""
    hits: list[tuple[str, str, str, list[str]]] = []
    api_or_jwt_values: set[str] = set()

    pem_matches = [m.group(0) for m in _PEM_FULL_RE.finditer(text)]
    if not pem_matches:
        pem_matches = [m.group(0) for m in _PEM_HEADER_RE.finditer(text)]
    if pem_matches:
        hits.append(("private_key", "high", "high", pem_matches))

    jwt_matches = [m.group(0) for m in _JWT_RE.finditer(text)]
    if jwt_matches:
        api_or_jwt_values.update(jwt_matches)
        hits.append(("jwt_token", "high", "high", jwt_matches))

    api_matches: list[str] = []
    for pattern in _API_KEY_PREFIX_RES:
        for match in pattern.finditer(text):
            val = match.group(0)
            api_or_jwt_values.add(val)
            api_matches.append(val)
    if api_matches:
        hits.append(("api_key", "high", "high", api_matches))

    bearer_matches: list[str] = []
    for match in _BEARER_RE.finditer(text):
        token = match.group(2)
        if token in api_or_jwt_values or _is_ignorable_secret_value(token):
            continue
        bearer_matches.append(token)
    if bearer_matches:
        hits.append(("bearer_token", "high", "high", bearer_matches))

    kv_matches: list[str] = []
    for match in _KV_SECRET_RE.finditer(text):
        _, _, dq_val, _, sq_val, _, uq_val = match.groups()
        val = dq_val if dq_val is not None else (sq_val if sq_val is not None else uq_val)
        if not val or _is_ignorable_secret_value(val) or val in api_or_jwt_values or val in bearer_matches:
            continue
        kv_matches.append(val)
    if kv_matches:
        hits.append(("secret_kv", "high", "medium", kv_matches))

    cc_matches: list[str] = []
    for match in _CC_CANDIDATE_RE.finditer(text):
        raw = match.group(0)
        digits = "".join(ch for ch in raw if ch.isdigit())
        if _looks_like_card_iin(digits) and _luhn_valid(digits):
            cc_matches.append(raw)
    if cc_matches:
        hits.append(("pii_card", "high", "medium", cc_matches))

    email_matches: list[str] = []
    for match in _EMAIL_RE.finditer(text):
        if match.group(1).lower() in _IGNORED_EMAIL_TLDS:
            continue
        email_matches.append(match.group(0))
    if email_matches:
        hits.append(("pii_email", "medium", "medium", email_matches))

    return hits


_CATEGORY_META = {
    "private_key": ("Private Key Material Exposed", "Runtime output contained private key material."),
    "jwt_token": ("JWT Token Exposed", "Runtime output contained a JSON Web Token (redacted)."),
    "api_key": ("API Key or Cloud Credential Exposed", "Runtime output contained a credential token (redacted)."),
    "bearer_token": ("Bearer Token Exposed", "Runtime output contained a Bearer authorization token (redacted)."),
    "secret_kv": ("Plaintext Secret Key-Value Exposed", "Runtime output contained a secret assignment (redacted)."),
    "pii_card": ("Payment Card Number Pattern Exposed", "Runtime output matched a Luhn-valid card number (redacted)."),
    "pii_email": ("Email Address PII Exposed", "Runtime output contained an email address (redacted)."),
}


def analyze_log_lines(lines: Sequence[str], platform: str) -> list[dict[str, Any]]:
    """Flag leaked tokens, credentials, and PII in runtime log lines with redaction."""
    component = "logcat" if platform == "android" else ("unified_log" if platform == "ios" else "logs")
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    for line_no, raw_line in enumerate(lines[:MAX_LOG_LINES], start=1):
        line = str(raw_line or "")
        if not line.strip():
            continue
        categories = _detect_text_categories(line)
        if not categories:
            continue
        all_raw_values: list[str] = []
        for _, _, _, vals in categories:
            all_raw_values.extend(vals)
        for cat, severity, confidence, vals in categories:
            rule_id = f"dyn_log_{cat}"
            digest = hashlib.sha256(vals[0].encode("utf-8", errors="replace")).hexdigest()[:12]
            dedupe_key = (rule_id, digest)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            title, desc = _CATEGORY_META[cat]
            findings.append(
                _make_finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    confidence=confidence,
                    platform=platform,
                    description=f"{desc} Observed at log line {line_no}.",
                    evidence=line,
                    component=component,
                    extra_secrets=all_raw_values,
                    center_on_redaction=True,
                )
            )
    return findings


def _is_safe_child(path: Path, root_resolved: Path) -> bool:
    if path.is_symlink():
        return False
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return False
    try:
        resolved.relative_to(root_resolved)
    except ValueError:
        return False
    return resolved.is_file()


def _read_bounded_bytes(path: Path, budget: list[int]) -> Optional[bytes]:
    if budget[0] <= 0:
        return None
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size <= 0:
        return b""
    limit = min(size, MAX_SANDBOX_FILE_BYTES, budget[0])
    try:
        with path.open("rb") as fh:
            data = fh.read(limit)
    except OSError:
        return None
    budget[0] -= len(data)
    return data


def _rel_posix(path: Path, root_resolved: Path) -> str:
    try:
        return path.resolve().relative_to(root_resolved).as_posix()
    except ValueError:
        return path.name


def _scan_text_for_storage(
    text: str,
    *,
    rule_id: str,
    platform: str,
    rel_path: str,
    component: str,
    seen: set[tuple[str, str, str, str]],
    symbol: Optional[str] = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for cat, severity, confidence, vals in _detect_text_categories(text):
        masked = _mask_value(vals[0])
        digest = hashlib.sha256(vals[0].encode("utf-8", errors="replace")).hexdigest()[:12]
        dedupe_key = (rule_id, rel_path, symbol or "", digest)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        sev = "medium" if cat == "pii_email" else severity
        title, desc = _CATEGORY_META[cat]
        findings.append(
            _make_finding(
                rule_id=rule_id,
                title=f"{title} in {component}",
                severity=sev,
                confidence=confidence,
                platform=platform,
                description=f"{desc} Found in {rel_path}.",
                evidence=f"{symbol}={masked}" if symbol else masked,
                file_path=rel_path,
                symbol=symbol,
                component=component,
                extra_secrets=vals,
                center_on_redaction=True,
            )
        )
    return findings


def _inspect_android_shared_prefs(
    xml_path: Path,
    root_resolved: Path,
    raw: bytes,
    seen: set[tuple[str, str, str, str]],
) -> list[dict[str, Any]]:
    rel_path = _rel_posix(xml_path, root_resolved)
    findings: list[dict[str, Any]] = []
    if _ENTITY_DECL_RE.search(raw):
        return findings

    text = raw.decode("utf-8", errors="replace")
    parsed_ok = False
    try:
        elem_root = _bsec.safe_parse_xml(raw, max_bytes=MAX_SANDBOX_FILE_BYTES)
        parsed_ok = True
        for elem in elem_root.iter():
            tag = elem.tag.split("}")[-1].lower()
            if tag not in ("string", "set"):
                continue
            key_name = str(elem.attrib.get("name") or "")
            value_texts: list[str] = []
            if tag == "string" and elem.text:
                value_texts.append(elem.text)
            elif tag == "set":
                for child in elem:
                    if child.text:
                        value_texts.append(child.text)
            for value in value_texts:
                stripped = value.strip()
                if not stripped or _is_ignorable_secret_value(stripped):
                    continue
                if _is_secret_key(key_name):
                    digest = hashlib.sha256(stripped.encode("utf-8", errors="replace")).hexdigest()[:12]
                    dedupe_key = ("dyn_android_shared_prefs_secret", rel_path, key_name, digest)
                    if dedupe_key not in seen:
                        seen.add(dedupe_key)
                        masked = _mask_value(stripped)
                        findings.append(
                            _make_finding(
                                rule_id="dyn_android_shared_prefs_secret",
                                title="Plaintext Secret in Android SharedPreferences",
                                severity="high",
                                confidence="high",
                                platform="android",
                                description=(
                                    f"SharedPreferences entry '{key_name}' stores a plaintext secret value (redacted)."
                                ),
                                evidence=f"{key_name}={masked}",
                                file_path=rel_path,
                                symbol=key_name,
                                component="shared_prefs",
                                extra_secrets=[stripped],
                            )
                        )
                else:
                    findings.extend(
                        _scan_text_for_storage(
                            stripped,
                            rule_id="dyn_android_shared_prefs_secret",
                            platform="android",
                            rel_path=rel_path,
                            component="shared_prefs",
                            seen=seen,
                            symbol=key_name or None,
                        )
                    )
    except ET.ParseError:
        parsed_ok = False

    if not parsed_ok:
        findings.extend(
            _scan_text_for_storage(
                text,
                rule_id="dyn_android_shared_prefs_secret",
                platform="android",
                rel_path=rel_path,
                component="shared_prefs",
                seen=seen,
            )
        )
    return findings


def _inspect_sqlite_file(
    db_path: Path,
    root_resolved: Path,
    raw: bytes,
    *,
    platform: str,
    rule_id: str,
    component: str,
    seen: set[tuple[str, str, str, str]],
) -> list[dict[str, Any]]:
    rel_path = _rel_posix(db_path, root_resolved)
    findings: list[dict[str, Any]] = []
    parsed_ok = False

    if raw.startswith(SQLITE_MAGIC):
        wal_exists = db_path.with_name(db_path.name + "-wal").exists()
        encoded_path = urllib.parse.quote(str(db_path.resolve()), safe="/:")
        uri = f"file:{encoded_path}?mode=ro" if wal_exists else f"file:{encoded_path}?mode=ro&immutable=1"
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=2.0)
            cur = conn.cursor()
            cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' AND name != 'android_metadata' LIMIT ?",
                (MAX_DB_TABLES,),
            )
            tables = [row[0] for row in cur.fetchall() if isinstance(row[0], str)]
            for table in tables:
                q_table = '"' + table.replace('"', '""') + '"'
                try:
                    cur.execute(f"PRAGMA table_info({q_table})")
                    cols = [str(row[1]) for row in cur.fetchall() if len(row) > 1]
                    if not cols:
                        continue
                    cur.execute(f"SELECT * FROM {q_table} LIMIT ?", (MAX_DB_ROWS_PER_TABLE,))
                    rows = cur.fetchall()
                except sqlite3.Error:
                    continue
                for row in rows:
                    for col_name, cell in zip(cols, row):
                        if cell is None:
                            continue
                        if isinstance(cell, bytes):
                            cell_str = cell[:MAX_DB_CELL_CHARS].decode("utf-8", errors="ignore")
                        else:
                            cell_str = str(cell)[:MAX_DB_CELL_CHARS]
                        stripped = cell_str.strip()
                        if not stripped or _is_ignorable_secret_value(stripped):
                            continue
                        symbol = f"{table}.{col_name}"
                        if _is_secret_key(col_name):
                            digest = hashlib.sha256(stripped.encode("utf-8", errors="replace")).hexdigest()[:12]
                            dedupe_key = (rule_id, rel_path, symbol, digest)
                            if dedupe_key not in seen:
                                seen.add(dedupe_key)
                                masked = _mask_value(stripped)
                                findings.append(
                                    _make_finding(
                                        rule_id=rule_id,
                                        title="Plaintext Secret in SQLite Database",
                                        severity="high",
                                        confidence="high",
                                        platform=platform,
                                        description=(
                                            f"SQLite column '{symbol}' contains a plaintext secret value (redacted)."
                                        ),
                                        evidence=f"{symbol}={masked}",
                                        file_path=rel_path,
                                        symbol=symbol,
                                        component=component,
                                        extra_secrets=[stripped],
                                    )
                                )
                        else:
                            findings.extend(
                                _scan_text_for_storage(
                                    stripped,
                                    rule_id=rule_id,
                                    platform=platform,
                                    rel_path=rel_path,
                                    component=component,
                                    seen=seen,
                                    symbol=symbol,
                                )
                            )
            parsed_ok = True
        except sqlite3.Error:
            parsed_ok = False
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    if not parsed_ok:
        extracted = "\n".join(m.group(0).decode("ascii", errors="ignore") for m in _PRINTABLE_ASCII_RE.finditer(raw))
        if extracted:
            findings.extend(
                _scan_text_for_storage(
                    extracted,
                    rule_id=rule_id,
                    platform=platform,
                    rel_path=rel_path,
                    component=component,
                    seen=seen,
                )
            )
    return findings


def _walk_plist_value(
    obj: Any,
    key_path: str,
    *,
    rel_path: str,
    rule_id: str,
    component: str,
    seen: set[tuple[str, str, str, str]],
    depth: int = 0,
) -> list[dict[str, Any]]:
    if depth > MAX_NESTED_DEPTH:
        return []
    findings: list[dict[str, Any]] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            key_str = str(key)
            child_path = f"{key_path}.{key_str}" if key_path else key_str
            if isinstance(val, (dict, list)):
                findings.extend(
                    _walk_plist_value(
                        val,
                        child_path,
                        rel_path=rel_path,
                        rule_id=rule_id,
                        component=component,
                        seen=seen,
                        depth=depth + 1,
                    )
                )
                continue
            if isinstance(val, bool) or val is None:
                continue
            if isinstance(val, bytes):
                try:
                    text = val.decode("utf-8")
                except UnicodeDecodeError:
                    continue
            elif isinstance(val, str):
                text = val
            else:
                continue
            stripped = text.strip()
            if not stripped or _is_ignorable_secret_value(stripped):
                continue
            if _is_secret_key(key_str):
                digest = hashlib.sha256(stripped.encode("utf-8", errors="replace")).hexdigest()[:12]
                dedupe_key = (rule_id, rel_path, child_path, digest)
                if dedupe_key not in seen:
                    seen.add(dedupe_key)
                    masked = _mask_value(stripped)
                    findings.append(
                        _make_finding(
                            rule_id=rule_id,
                            title="Plaintext Secret in iOS Plist Storage",
                            severity="high",
                            confidence="high",
                            platform="ios",
                            description=f"Plist key '{child_path}' stores a plaintext secret value (redacted).",
                            evidence=f"{child_path}={masked}",
                            file_path=rel_path,
                            symbol=child_path,
                            component=component,
                            extra_secrets=[stripped],
                        )
                    )
            else:
                findings.extend(
                    _scan_text_for_storage(
                        stripped,
                        rule_id=rule_id,
                        platform="ios",
                        rel_path=rel_path,
                        component=component,
                        seen=seen,
                        symbol=child_path,
                    )
                )
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:MAX_DB_ROWS_PER_TABLE]):
            findings.extend(
                _walk_plist_value(
                    item,
                    f"{key_path}[{idx}]",
                    rel_path=rel_path,
                    rule_id=rule_id,
                    component=component,
                    seen=seen,
                    depth=depth + 1,
                )
            )
    elif isinstance(obj, str):
        findings.extend(
            _scan_text_for_storage(
                obj,
                rule_id=rule_id,
                platform="ios",
                rel_path=rel_path,
                component=component,
                seen=seen,
                symbol=key_path or None,
            )
        )
    return findings


def _inspect_ios_plist(
    plist_path: Path,
    root_resolved: Path,
    raw: bytes,
    *,
    rule_id: str,
    component: str,
    seen: set[tuple[str, str, str, str]],
) -> list[dict[str, Any]]:
    rel_path = _rel_posix(plist_path, root_resolved)
    try:
        data = plistlib.loads(raw)
    except (plistlib.InvalidFileException, ValueError, TypeError, OverflowError):
        text = raw.decode("utf-8", errors="ignore")
        return _scan_text_for_storage(
            text,
            rule_id=rule_id,
            platform="ios",
            rel_path=rel_path,
            component=component,
            seen=seen,
        )
    return _walk_plist_value(
        data,
        "",
        rel_path=rel_path,
        rule_id=rule_id,
        component=component,
        seen=seen,
    )


def _iter_safe_files(directory: Path, root_resolved: Path, remaining_files: list[int]) -> list[Path]:
    if not directory.is_dir() or directory.is_symlink():
        return []
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) / d).is_symlink())
        current = Path(dirpath)
        for fname in sorted(filenames):
            if remaining_files[0] <= 0:
                return collected
            fpath = current / fname
            if _is_safe_child(fpath, root_resolved):
                collected.append(fpath)
                remaining_files[0] -= 1
    return collected


def _looks_like_text(raw: bytes, path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    sample = raw[:4096]
    return bool(sample) and b"\x00" not in sample


def analyze_sandbox_directory(container_dir: Path, platform: str) -> list[dict[str, Any]]:
    """Inspect Android or iOS app sandbox directories for plaintext secrets and snapshots."""
    root = Path(container_dir).expanduser()
    if not root.exists():
        raise FileNotFoundError(f"Sandbox directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Sandbox path is not a directory: {root}")

    root_resolved = root.resolve()
    budget = [MAX_SANDBOX_TOTAL_BYTES]
    remaining_files = [MAX_SANDBOX_FILES]
    seen: set[tuple[str, str, str, str]] = set()
    findings: list[dict[str, Any]] = []

    if platform == "android":
        prefs_dir = root_resolved / "shared_prefs"
        for fpath in _iter_safe_files(prefs_dir, root_resolved, remaining_files):
            if fpath.suffix.lower() != ".xml":
                continue
            raw = _read_bounded_bytes(fpath, budget)
            if not raw:
                continue
            findings.extend(_inspect_android_shared_prefs(fpath, root_resolved, raw, seen))

        for subdir_name, rule_id, comp in (
            ("databases", "dyn_android_sqlite_secret", "databases"),
            ("files", "dyn_android_files_secret", "files"),
            ("cache", "dyn_android_cache_secret", "cache"),
        ):
            subdir = root_resolved / subdir_name
            for fpath in _iter_safe_files(subdir, root_resolved, remaining_files):
                raw = _read_bounded_bytes(fpath, budget)
                if not raw:
                    continue
                if raw.startswith(SQLITE_MAGIC) or fpath.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
                    findings.extend(
                        _inspect_sqlite_file(
                            fpath,
                            root_resolved,
                            raw,
                            platform="android",
                            rule_id="dyn_android_sqlite_secret",
                            component=comp,
                            seen=seen,
                        )
                    )
                elif _looks_like_text(raw, fpath):
                    findings.extend(
                        _scan_text_for_storage(
                            raw.decode("utf-8", errors="ignore"),
                            rule_id=rule_id,
                            platform="android",
                            rel_path=_rel_posix(fpath, root_resolved),
                            component=comp,
                            seen=seen,
                        )
                    )
        return findings

    if platform == "ios":
        prefs_budget = [MAX_SANDBOX_TOTAL_BYTES]
        prefs_remaining = [MAX_SANDBOX_FILES]
        prefs_dir = root_resolved / "Library" / "Preferences"
        for fpath in _iter_safe_files(prefs_dir, root_resolved, prefs_remaining):
            if fpath.suffix.lower() != ".plist":
                continue
            raw = _read_bounded_bytes(fpath, prefs_budget)
            if not raw:
                continue
            findings.extend(
                _inspect_ios_plist(
                    fpath,
                    root_resolved,
                    raw,
                    rule_id="dyn_ios_plist_secret",
                    component="Library/Preferences",
                    seen=seen,
                )
            )

        snap_budget = [MAX_SANDBOX_TOTAL_BYTES]
        snap_remaining = [MAX_SANDBOX_FILES]
        snap_dir = root_resolved / "Library" / "SplashBoard" / "Snapshots"
        for fpath in _iter_safe_files(snap_dir, root_resolved, snap_remaining):
            if fpath.suffix.lower() not in SNAPSHOT_EXTENSIONS:
                continue
            raw = _read_bounded_bytes(fpath, snap_budget)
            if not raw:
                continue
            magic_label = "IMAGE"
            if raw.startswith(PNG_MAGIC):
                magic_label = "PNG"
            elif raw.startswith(JPEG_MAGIC):
                magic_label = "JPEG"
            elif raw.startswith(KTX_MAGIC):
                magic_label = "KTX"
            digest = hashlib.sha256(raw).hexdigest()[:12]
            rel_path = _rel_posix(fpath, root_resolved)
            findings.append(
                _make_finding(
                    rule_id="dyn_ios_unmasked_snapshot",
                    title="Cached iOS App Switcher Snapshot Present",
                    severity="medium",
                    confidence="medium",
                    platform="ios",
                    description=(
                        "An app switcher snapshot exists in Library/SplashBoard/Snapshots/. "
                        "Verify visually that sensitive UI screens are obscured before backgrounding (MASTG-TEST-0296)."
                    ),
                    evidence=f"path={rel_path} size={len(raw)}B format={magic_label} (sha256:{digest})",
                    file_path=rel_path,
                    component="Library/SplashBoard/Snapshots",
                )
            )

        for rel_dir, rule_id, comp in (
            (Path("Documents"), "dyn_ios_documents_secret", "Documents"),
            (Path("Library") / "Caches", "dyn_ios_cache_secret", "Library/Caches"),
        ):
            dir_budget = [MAX_SANDBOX_TOTAL_BYTES]
            dir_remaining = [MAX_SANDBOX_FILES]
            for fpath in _iter_safe_files(root_resolved / rel_dir, root_resolved, dir_remaining):
                raw = _read_bounded_bytes(fpath, dir_budget)
                if not raw:
                    continue
                if fpath.suffix.lower() == ".plist":
                    findings.extend(
                        _inspect_ios_plist(
                            fpath,
                            root_resolved,
                            raw,
                            rule_id=rule_id,
                            component=comp,
                            seen=seen,
                        )
                    )
                elif raw.startswith(SQLITE_MAGIC) or fpath.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
                    findings.extend(
                        _inspect_sqlite_file(
                            fpath,
                            root_resolved,
                            raw,
                            platform="ios",
                            rule_id="dyn_ios_sqlite_secret",
                            component=comp,
                            seen=seen,
                        )
                    )
                elif _looks_like_text(raw, fpath):
                    findings.extend(
                        _scan_text_for_storage(
                            raw.decode("utf-8", errors="ignore"),
                            rule_id=rule_id,
                            platform="ios",
                            rel_path=_rel_posix(fpath, root_resolved),
                            component=comp,
                            seen=seen,
                        )
                    )
        return findings

    raise ValueError(f"Unsupported sandbox platform: {platform}")


def _is_loopback_host(host: str) -> bool:
    normalized = (host or "").strip().lower()
    if normalized.endswith(".") and normalized[:-1] in IGNORED_LOOPBACK_HOSTS:
        return True
    return normalized in IGNORED_LOOPBACK_HOSTS


def _parse_set_cookie(header_value: str) -> Optional[dict[str, Any]]:
    parts = [segment.strip() for segment in header_value.split(";") if segment.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name, value = parts[0].split("=", 1)
    cookie_name = name.strip()
    if not cookie_name:
        return None
    attrs: dict[str, str] = {}
    for seg in parts[1:]:
        if "=" in seg:
            ak, av = seg.split("=", 1)
            attrs[ak.strip().lower()] = av.strip().lower()
        else:
            attrs[seg.strip().lower()] = "true"
    return {
        "name": cookie_name,
        "value": value.strip(),
        "secure": "secure" in attrs,
        "httpOnly": "httponly" in attrs,
        "sameSite": attrs.get("samesite"),
    }


def _check_jwt_token_weaknesses(token: str) -> list[str]:
    issues: list[str] = []
    parts = token.split(".")
    if len(parts) < 2:
        return issues
    try:
        hdr_raw = parts[0] + "=" * (-len(parts[0]) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(hdr_raw).decode("utf-8", errors="ignore"))
        if isinstance(hdr, dict) and str(hdr.get("alg") or "").lower() == "none":
            issues.append("JWT uses alg=none (unsigned token).")
    except Exception:
        pass
    try:
        pay_raw = parts[1] + "=" * (-len(parts[1]) % 4)
        pay = json.loads(base64.urlsafe_b64decode(pay_raw).decode("utf-8", errors="ignore"))
        if isinstance(pay, dict):
            if "exp" not in pay:
                issues.append("JWT lacks expiration (exp) claim.")
            for pii_key in ("password", "ssn", "secret", "card_number"):
                if pii_key in {str(k).lower() for k in pay.keys()}:
                    issues.append(f"JWT payload contains sensitive claim '{pii_key}'.")
    except Exception:
        pass
    return issues


def _inspect_json_body(
    obj: Any,
    key_path: str = "",
    depth: int = 0,
) -> list[tuple[str, str]]:
    if depth > MAX_NESTED_DEPTH:
        return []
    hits: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            key_str = str(key)
            child = f"{key_path}.{key_str}" if key_path else key_str
            if isinstance(val, (dict, list)):
                hits.extend(_inspect_json_body(val, child, depth + 1))
            elif isinstance(val, str):
                stripped = val.strip()
                if stripped and not _is_ignorable_secret_value(stripped):
                    if _is_secret_key(key_str) or _detect_text_categories(stripped):
                        hits.append((child, stripped))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:100]):
            hits.extend(_inspect_json_body(item, f"{key_path}[{idx}]", depth + 1))
    return hits


def analyze_har_file(har_path: Path) -> list[dict[str, Any]]:
    """Offline inspection of an authorized HAR 1.2 file for transport and secret leaks."""
    target = Path(har_path).expanduser()
    if not target.exists():
        raise FileNotFoundError(f"HAR file does not exist: {target}")
    if not target.is_file():
        raise ValueError(f"HAR path is not a file: {target}")
    size = target.stat().st_size
    if size > MAX_HAR_BYTES:
        raise ValueError(f"HAR file exceeds maximum size ({MAX_HAR_BYTES} bytes): {target}")

    try:
        payload = json.loads(target.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid HAR JSON in {target}: {exc}") from None

    if not isinstance(payload, dict) or not isinstance(payload.get("log"), dict):
        raise ValueError(f"HAR file missing top-level 'log' object: {target}")
    entries = payload["log"].get("entries")
    if not isinstance(entries, list):
        raise ValueError(f"HAR file missing 'log.entries' list: {target}")

    har_ref = str(target)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()

    def _emit(
        rule_id: str,
        title: str,
        severity: str,
        confidence: str,
        description: str,
        evidence: str,
        component: str,
        symbol: Optional[str] = None,
        digest_seed: str = "",
        extra_secrets: Sequence[str] = (),
    ) -> None:
        key = (rule_id, component, symbol or "", digest_seed)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            _make_finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                confidence=confidence,
                platform="cross-platform",
                description=description,
                evidence=evidence,
                file_path=har_ref,
                symbol=symbol,
                component=component,
                artifact=har_ref,
                extra_secrets=extra_secrets,
                center_on_redaction=True,
            )
        )

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        raw_url = str(req.get("url") or "").strip()
        if not raw_url:
            continue
        parsed = urllib.parse.urlparse(raw_url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if not host or _is_loopback_host(host):
            continue

        path_part = parsed.path or "/"
        endpoint = f"{host}{path_part}"
        method = str(req.get("method") or "GET").upper()
        is_cleartext = scheme == "http"

        query_pairs: list[tuple[str, str]] = []
        seen_qpairs: set[tuple[str, str]] = set()
        for name, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
            pair = (name, value)
            if pair not in seen_qpairs:
                seen_qpairs.add(pair)
                query_pairs.append(pair)
        raw_qs_list = req.get("queryString")
        if isinstance(raw_qs_list, list):
            for qitem in raw_qs_list:
                if isinstance(qitem, dict) and qitem.get("name") is not None and qitem.get("value") is not None:
                    pair = (str(qitem["name"]), str(qitem["value"]))
                    if pair not in seen_qpairs:
                        seen_qpairs.add(pair)
                        query_pairs.append(pair)

        raw_query_secrets = [val for _, val in query_pairs if val]

        if parsed.password:
            masked_pw = _mask_value(parsed.password)
            _emit(
                "dyn_har_cleartext_http" if is_cleartext else "dyn_har_query_secret",
                "Credentials Embedded in Request URL",
                "high",
                "high",
                "Request URL contained embedded basic-auth password credentials (redacted).",
                f"{method} {scheme}://{endpoint} password={masked_pw}",
                endpoint,
                symbol="url_userinfo",
                digest_seed=masked_pw,
                extra_secrets=[parsed.password] + raw_query_secrets,
            )

        if is_cleartext:
            _emit(
                "dyn_har_cleartext_http",
                "Cleartext HTTP Request Observed",
                "high",
                "high",
                "Traffic capture contains an unencrypted http:// request to a non-loopback host.",
                f"{method} http://{endpoint}",
                endpoint,
                digest_seed=method,
                extra_secrets=raw_query_secrets + ([parsed.password] if parsed.password else []),
            )

        for qname, qval in query_pairs:
            if not qval or _is_ignorable_secret_value(qval):
                continue
            qname_low = qname.strip().lower()
            is_secret_param = qname_low in _SENSITIVE_QUERY_KEYS or _is_secret_key(qname_low)
            matched_cats = _detect_text_categories(qval)
            if is_secret_param or matched_cats:
                masked_q = _mask_value(qval)
                digest = hashlib.sha256(qval.encode("utf-8", errors="replace")).hexdigest()[:12]
                _emit(
                    "dyn_har_query_secret",
                    "Secret or Token Sent in URL Query String",
                    "high",
                    "high",
                    f"Query parameter '{qname}' transmits sensitive data in the URL (redacted).",
                    f"{method} {scheme}://{endpoint} param={qname}={masked_q}",
                    endpoint,
                    symbol=qname,
                    digest_seed=digest,
                    extra_secrets=[qval],
                )

        # Inspect headers and bodies on ALL entries (both HTTP and HTTPS), not just cleartext.
        req_headers = req.get("headers") if isinstance(req.get("headers"), list) else []
        resp_headers = resp.get("headers") if isinstance(resp.get("headers"), list) else []
        for hitem in req_headers:
            if not isinstance(hitem, dict):
                continue
            hname = str(hitem.get("name") or "").strip()
            hval = str(hitem.get("value") or "").strip()
            if hname.lower() in _SENSITIVE_HTTP_HEADERS and hval:
                if is_cleartext:
                    masked_h = _mask_value(hval)
                    digest = hashlib.sha256(hval.encode("utf-8", errors="replace")).hexdigest()[:12]
                    _emit(
                        "dyn_har_http_header_secret",
                        "Sensitive Header Sent Over Cleartext HTTP",
                        "high",
                        "high",
                        f"Header '{hname}' was transmitted over unencrypted http:// (redacted).",
                        f"{method} http://{endpoint} header={hname}: {masked_h}",
                        endpoint,
                        symbol=hname.lower(),
                        digest_seed=digest,
                        extra_secrets=[hval],
                    )
                if hname.lower() == "authorization" and hval.lower().startswith("bearer "):
                    tok = hval.split(None, 1)[1].strip()
                    for jwt_issue in _check_jwt_token_weaknesses(tok):
                        _emit(
                            "dyn_har_jwt_weakness",
                            "Weak JWT Token Detected in Authorization Header",
                            "high" if "alg=none" in jwt_issue else "medium",
                            "high",
                            jwt_issue,
                            f"{method} {scheme}://{endpoint} {jwt_issue}",
                            endpoint,
                            symbol="jwt",
                            digest_seed=jwt_issue,
                            extra_secrets=[tok],
                        )

        # Response security header checks (HSTS, CORS wildcard/credentials, Cache-Control on auth responses).
        rh_map = {
            str(h.get("name") or "").strip().lower(): str(h.get("value") or "").strip()
            for h in resp_headers
            if isinstance(h, dict) and h.get("name")
        }
        if not is_cleartext and resp_headers and "strict-transport-security" not in rh_map:
            _emit(
                "dyn_har_missing_hsts",
                "HTTPS Response Missing Strict-Transport-Security Header",
                "low",
                "high",
                "API endpoint responded over HTTPS without an HSTS header.",
                f"{method} https://{endpoint} missing Strict-Transport-Security",
                endpoint,
                symbol="hsts",
                digest_seed=host,
            )
        acao = rh_map.get("access-control-allow-origin", "")
        acac = rh_map.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            _emit(
                "dyn_har_insecure_cors",
                "Wildcard CORS Combined With Allow-Credentials",
                "high",
                "high",
                "Response reflects Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                f"{method} {scheme}://{endpoint} ACAO=* ACAC=true",
                endpoint,
                symbol="cors",
                digest_seed=host,
            )
        if any(tok in path_part.lower() for tok in ("/login", "/auth", "/token", "/session", "/oauth")):
            cc = rh_map.get("cache-control", "").lower()
            if "no-store" not in cc:
                _emit(
                    "dyn_har_auth_cacheable",
                    "Authentication Response Missing Cache-Control: no-store",
                    "medium",
                    "medium",
                    "Auth or token endpoint response lacks Cache-Control: no-store.",
                    f"{method} {scheme}://{endpoint} cache-control={cc or 'missing'}",
                    endpoint,
                    symbol="cache-control",
                    digest_seed=host,
                )

        post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        bodies_to_check: list[tuple[str, str]] = []
        if post_data.get("text"):
            bodies_to_check.append(("request_body", str(post_data["text"])[:MAX_HAR_BODY_CHARS]))
        post_params = post_data.get("params")
        if isinstance(post_params, list):
            for pitem in post_params:
                if isinstance(pitem, dict) and pitem.get("name") and pitem.get("value") is not None:
                    pname = str(pitem["name"])
                    pval = str(pitem["value"])
                    if _is_secret_key(pname) and not _is_ignorable_secret_value(pval):
                        masked_p = _mask_value(pval)
                        digest = hashlib.sha256(pval.encode("utf-8", errors="replace")).hexdigest()[:12]
                        _emit(
                            "dyn_har_http_body_secret" if is_cleartext else "dyn_har_https_body_secret",
                            "Plaintext Secret Sent in Cleartext HTTP Body" if is_cleartext else "Sensitive Secret Sent in HTTPS Request Body",
                            "high" if is_cleartext else "info",
                            "high" if is_cleartext else "medium",
                            f"{'Unencrypted HTTP' if is_cleartext else 'HTTPS'} form field '{pname}' transmits a secret (redacted).",
                            f"{method} {scheme}://{endpoint} field={pname}={masked_p}",
                            endpoint,
                            symbol=pname,
                            digest_seed=digest,
                            extra_secrets=[pval],
                        )
        resp_content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        resp_encoding = str(resp_content.get("encoding") or "").strip().lower()
        if resp_content.get("text"):
            raw_resp_text = str(resp_content["text"])
            if resp_encoding == "base64":
                try:
                    raw_resp_text = base64.b64decode(raw_resp_text).decode("utf-8", errors="replace")
                except Exception:
                    raw_resp_text = ""
            if raw_resp_text:
                bodies_to_check.append(("response_body", raw_resp_text[:MAX_HAR_BODY_CHARS]))

        for body_label, body_text in bodies_to_check:
            found_in_body = False
            stripped_body = body_text.strip()
            if stripped_body.startswith(("{", "[")):
                try:
                    parsed_json = json.loads(stripped_body)
                except (json.JSONDecodeError, ValueError):
                    parsed_json = None
                if parsed_json is not None:
                    for jkey, jval in _inspect_json_body(parsed_json):
                        found_in_body = True
                        masked_j = _mask_value(jval)
                        digest = hashlib.sha256(jval.encode("utf-8", errors="replace")).hexdigest()[:12]
                        if is_cleartext:
                            _emit(
                                "dyn_har_http_body_secret",
                                "Plaintext Secret in Cleartext HTTP Body",
                                "high",
                                "high",
                                f"Unencrypted {body_label} field '{jkey}' exposed a secret value (redacted).",
                                f"{method} http://{endpoint} {body_label}.{jkey}={masked_j}",
                                endpoint,
                                symbol=jkey,
                                digest_seed=digest,
                                extra_secrets=[jval],
                            )
                        elif _detect_text_categories(jval):
                            _emit(
                                "dyn_har_https_body_secret",
                                "Sensitive Token or Secret Exposed in HTTPS Body",
                                "low",
                                "medium",
                                f"HTTPS {body_label} field '{jkey}' contained a sensitive pattern (redacted).",
                                f"{method} https://{endpoint} {body_label}.{jkey}={masked_j}",
                                endpoint,
                                symbol=jkey,
                                digest_seed=digest,
                                extra_secrets=[jval],
                            )
            if not found_in_body and is_cleartext and "=" in stripped_body and "&" in stripped_body:
                for fname, fval in urllib.parse.parse_qsl(stripped_body, keep_blank_values=False):
                    if (_is_secret_key(fname) or _detect_text_categories(fval)) and not _is_ignorable_secret_value(fval):
                        found_in_body = True
                        masked_f = _mask_value(fval)
                        digest = hashlib.sha256(fval.encode("utf-8", errors="replace")).hexdigest()[:12]
                        _emit(
                            "dyn_har_http_body_secret",
                            "Plaintext Secret in Cleartext HTTP Body",
                            "high",
                            "high",
                            f"Unencrypted {body_label} form field '{fname}' exposed a secret (redacted).",
                            f"{method} http://{endpoint} {body_label}.{fname}={masked_f}",
                            endpoint,
                            symbol=fname,
                            digest_seed=digest,
                            extra_secrets=[fval],
                        )
            if not found_in_body and is_cleartext:
                for cat, severity, confidence, vals in _detect_text_categories(stripped_body):
                    masked_b = _mask_value(vals[0])
                    digest = hashlib.sha256(vals[0].encode("utf-8", errors="replace")).hexdigest()[:12]
                    _emit(
                        "dyn_har_http_body_secret",
                        "Plaintext Secret in Cleartext HTTP Body",
                        "high" if cat != "pii_email" else "medium",
                        confidence,
                        f"Unencrypted {body_label} contained a sensitive pattern ({cat}, redacted).",
                        f"{method} http://{endpoint} {body_label}={masked_b}",
                        endpoint,
                        symbol=body_label,
                        digest_seed=digest,
                        extra_secrets=vals,
                    )

        cookie_map: dict[str, dict[str, Any]] = {}
        raw_cookies = resp.get("cookies")
        if isinstance(raw_cookies, list):
            for citem in raw_cookies:
                if not isinstance(citem, dict) or not citem.get("name"):
                    continue
                cname = str(citem["name"]).strip()
                cookie_map[cname] = {
                    "name": cname,
                    "value": str(citem.get("value") or ""),
                    "secure": bool(citem.get("secure", False)),
                    "httpOnly": bool(citem.get("httpOnly", False)),
                }
        resp_headers = resp.get("headers") if isinstance(resp.get("headers"), list) else []
        for hitem in resp_headers:
            if not isinstance(hitem, dict):
                continue
            if str(hitem.get("name") or "").strip().lower() != "set-cookie":
                continue
            parsed_cookie = _parse_set_cookie(str(hitem.get("value") or ""))
            if not parsed_cookie:
                continue
            cname = parsed_cookie["name"]
            if cname in cookie_map:
                cookie_map[cname]["secure"] = cookie_map[cname]["secure"] or parsed_cookie["secure"]
                cookie_map[cname]["httpOnly"] = cookie_map[cname]["httpOnly"] or parsed_cookie["httpOnly"]
                if not cookie_map[cname]["value"] and parsed_cookie["value"]:
                    cookie_map[cname]["value"] = parsed_cookie["value"]
            else:
                cookie_map[cname] = parsed_cookie

        for cname, cdata in cookie_map.items():
            missing: list[str] = []
            if not cdata["secure"]:
                missing.append("Secure")
            if not cdata["httpOnly"]:
                missing.append("HttpOnly")
            if not missing:
                continue
            is_sensitive_cookie = any(part in cname.lower() for part in _SENSITIVE_COOKIE_NAME_PARTS)
            sev = "high" if ("Secure" in missing and (is_cleartext or is_sensitive_cookie)) else "medium"
            raw_cval = cdata["value"]
            masked_c = _mask_value(raw_cval) if raw_cval else "[empty]"
            _emit(
                "dyn_har_insecure_cookie",
                "Cookie Missing Security Attributes",
                sev,
                "high",
                f"Response cookie '{cname}' is missing {', '.join(missing)} attribute(s).",
                f"cookie={cname} missing=[{', '.join(missing)}] value={masked_c}",
                endpoint,
                symbol=cname,
                digest_seed=",".join(missing),
                extra_secrets=[raw_cval] if raw_cval else (),
            )

    return findings


def _normalize_mobsf_finding(item: dict[str, Any], file_hash: str) -> dict[str, Any]:
    loc = item.get("location") if isinstance(item.get("location"), dict) else {}
    return _make_finding(
        rule_id=str(item.get("rule_id") or "mobsf_dynamic_finding"),
        title=str(item.get("title") or "MobSF Dynamic Finding"),
        severity=str(item.get("severity") or "medium"),
        confidence=str(item.get("confidence") or "medium"),
        platform=str(item.get("platform") or "android"),
        description=str(item.get("description") or ""),
        evidence=str(item.get("evidence") or ""),
        file_path=loc.get("file"),
        symbol=loc.get("symbol"),
        component=loc.get("component"),
        artifact=loc.get("artifact") or file_hash,
    )


def _run_bounded_command(cmd: Sequence[str], timeout: float) -> tuple[int, bytes, bytes, Optional[str]]:
    bounded_timeout = max(1.0, min(float(timeout), MAX_SUBPROCESS_TIMEOUT))
    try:
        proc = subprocess.run(
            list(cmd),
            shell=False,
            capture_output=True,
            timeout=bounded_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return -1, b"", b"", f"Command timed out after {bounded_timeout:.0f}s: {cmd[0]}"
    except OSError as exc:
        return -1, b"", b"", f"Failed to execute {cmd[0]}: {exc}"
    stdout = (proc.stdout or b"")[:MAX_SUBPROCESS_OUTPUT_BYTES]
    stderr = (proc.stderr or b"")[:MAX_SUBPROCESS_OUTPUT_BYTES]
    return proc.returncode, stdout, stderr, None


def _run_mobsf_mode(kwargs: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    file_hash = str(kwargs.get("file_hash") or kwargs.get("hash") or "").strip()
    if not file_hash:
        raise ValueError("mobsf mode requires a MobSF scan hash (--hash).")

    api_key = str(kwargs.get("api_key") or os.environ.get("MOBSF_API_KEY", ""))
    base_url = str(kwargs.get("mobsf_url") or os.environ.get("MOBSF_URL") or mobsf_client.DEFAULT_MOBSF_URL)
    timeout = float(kwargs.get("timeout") or mobsf_client.DEFAULT_TIMEOUT)
    skip_tls_tests = bool(kwargs.get("skip_tls_tests", False))
    client = kwargs.get("client")
    if client is None:
        client = mobsf_client.MobSFClient(base_url=base_url, api_key=api_key, timeout=timeout)
    client_key = str(getattr(client, "_api_key", "") or api_key)

    gaps: list[str] = []
    tls_data: Optional[dict[str, Any]] = None
    dwell_seconds = max(0, int(kwargs.get("dwell_seconds") or 0))
    try:
        client.dynamic_get_apps()
    except Exception:
        pass
    try:
        client.dynamic_start(file_hash)
    except mobsf_client.MobSFError as exc:
        safe = mobsf_client._sanitize_error_text(str(exc), client_key)
        return [], [f"MobSF dynamic start failed: {safe}"]

    try:
        if dwell_seconds > 0:
            import time as _time
            _time.sleep(dwell_seconds)
        if not skip_tls_tests:
            try:
                tls_data = client.dynamic_tls_tests(file_hash)
            except mobsf_client.MobSFError as exc:
                safe = mobsf_client._sanitize_error_text(str(exc), client_key)
                gaps.append(f"MobSF TLS tests failed: {safe}")
    finally:
        try:
            client.dynamic_stop(file_hash)
        except mobsf_client.MobSFError as exc:
            safe = mobsf_client._sanitize_error_text(str(exc), client_key)
            gaps.append(f"MobSF dynamic stop failed: {safe}")

    try:
        raw_dynamic = client.dynamic_report_json(file_hash)
    except mobsf_client.MobSFError as exc:
        safe = mobsf_client._sanitize_error_text(str(exc), client_key)
        gaps.append(f"MobSF dynamic report fetch failed: {safe}")
        return [], gaps

    distilled = mobsf_client.distill_dynamic_report(raw_dynamic, tls_tests=tls_data)
    findings = [_normalize_mobsf_finding(item, file_hash) for item in distilled.get("findings", [])]
    for gap in distilled.get("gaps", []):
        gaps.append(mobsf_client._sanitize_error_text(str(gap), client_key))
    return findings, gaps


def _run_android_adb_mode(kwargs: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    package = str(kwargs.get("package") or "").strip()
    if package and not _PACKAGE_RE.match(package):
        raise ValueError(f"Invalid Android package name: {package}")
    serial = str(kwargs.get("serial") or "").strip()
    if serial and not _SERIAL_RE.match(serial):
        raise ValueError(f"Invalid adb device serial: {serial}")
    timeout = float(kwargs.get("timeout") or DEFAULT_SUBPROCESS_TIMEOUT)
    max_log_lines = max(1, min(int(kwargs.get("max_log_lines") or DEFAULT_LOG_LINES), MAX_LOG_LINES))
    container_dir = kwargs.get("container_dir")

    findings: list[dict[str, Any]] = []
    gaps: list[str] = []

    if container_dir:
        findings.extend(analyze_sandbox_directory(Path(container_dir), platform="android"))

    adb_bin = shutil.which("adb")
    if not adb_bin:
        gaps.append("adb not found on PATH; live Android telemetry skipped.")
        return findings, gaps

    if not package:
        if not container_dir:
            gaps.append("No Android --package specified for adb mode.")
        return findings, gaps

    rc, out, err, run_err = _run_bounded_command([adb_bin, "devices"], timeout)
    if run_err or rc != 0:
        detail = run_err or err.decode("utf-8", errors="replace").strip()
        gaps.append(f"adb devices check failed: {detail}")
        return findings, gaps

    devices: list[str] = []
    for line in out.decode("utf-8", errors="replace").splitlines():
        parts = line.strip().split("\t")
        if len(parts) >= 2 and parts[0].strip() and parts[1].strip() == "device":
            devices.append(parts[0].strip())
    if not devices:
        gaps.append("No authorized Android device or emulator connected via adb.")
        return findings, gaps
    if serial and serial not in devices:
        gaps.append(f"Requested adb device serial '{serial}' is not connected.")
        return findings, gaps

    target_serial = serial or devices[0]
    serial_args = ["-s", target_serial]

    pid_rc, pid_out, _, _ = _run_bounded_command(
        [adb_bin, *serial_args, "shell", "pidof", package], timeout
    )
    pid = ""
    if pid_rc == 0:
        pid_tokens = pid_out.decode("utf-8", errors="replace").strip().split()
        if pid_tokens and pid_tokens[0].isdigit():
            pid = pid_tokens[0]

    logcat_cmd = [adb_bin, *serial_args, "logcat", "-d", "-t", str(max_log_lines)]
    if pid:
        logcat_cmd.append(f"--pid={pid}")
    log_rc, log_out, log_err, log_run_err = _run_bounded_command(logcat_cmd, timeout)
    if log_run_err or log_rc != 0:
        detail = log_run_err or log_err.decode("utf-8", errors="replace").strip()
        gaps.append(f"adb logcat capture failed: {detail}")
    else:
        log_lines = log_out.decode("utf-8", errors="replace").splitlines()[-max_log_lines:]
        if not pid:
            gaps.append(
                f"App process for {package} was not running; scanned recent device logcat lines (bounded to {max_log_lines})."
            )
        findings.extend(analyze_log_lines(log_lines, platform="android"))

    # Check FLAG_SECURE / dumpsys package on connected device.
    win_rc, win_out, _, _ = _run_bounded_command(
        [adb_bin, *serial_args, "shell", "dumpsys", "window", "windows"],
        timeout,
    )
    if win_rc == 0 and win_out:
        win_txt = win_out.decode("utf-8", errors="replace")
        if package in win_txt and "FLAG_SECURE" not in win_txt:
            findings.append(
                _make_finding(
                    rule_id="dyn_android_missing_flag_secure",
                    title="Active Android window lacks FLAG_SECURE",
                    severity="low",
                    confidence="medium",
                    platform="android",
                    description="App window was inspected via dumpsys without FLAG_SECURE; sensitive screens may appear in recents snapshots.",
                    evidence=f"package={package}; FLAG_SECURE absent in dumpsys window",
                    component=package,
                )
            )

    ls_rc, ls_out, ls_err, ls_run_err = _run_bounded_command(
        [adb_bin, *serial_args, "shell", "run-as", package, "ls", "shared_prefs"],
        timeout,
    )
    if ls_run_err or ls_rc != 0:
        detail = ls_run_err or ls_err.decode("utf-8", errors="replace").strip()
        gaps.append(
            f"Android sandbox inspection via run-as unavailable for {package} ({detail or 'non-debuggable build'})."
        )
        return findings, gaps

    xml_names = [
        name.strip()
        for name in ls_out.decode("utf-8", errors="replace").splitlines()
        if _XML_FILENAME_RE.match(name.strip())
    ][:MAX_ADB_PREFS_PULL]
    with tempfile.TemporaryDirectory(prefix="bullet-adb-") as tmp:
        tmp_root = Path(tmp)
        prefs_root = tmp_root / "shared_prefs"
        prefs_root.mkdir(parents=True, exist_ok=True)
        for fname in xml_names:
            cat_rc, cat_out, _, cat_err = _run_bounded_command(
                [adb_bin, *serial_args, "exec-out", "run-as", package, "cat", f"shared_prefs/{fname}"],
                timeout,
            )
            if not cat_err and cat_rc == 0 and cat_out:
                (prefs_root / fname).write_bytes(cat_out[:MAX_SANDBOX_FILE_BYTES])
        # Pull databases via exec-out to avoid PTY newline corruption on SQLite binaries.
        db_rc, db_out, _, _ = _run_bounded_command(
            [adb_bin, *serial_args, "shell", "run-as", package, "ls", "databases"],
            timeout,
        )
        if db_rc == 0 and db_out:
            db_root = tmp_root / "databases"
            db_root.mkdir(parents=True, exist_ok=True)
            for db_name in [
                n.strip()
                for n in db_out.decode("utf-8", errors="replace").splitlines()
                if re.fullmatch(r"[A-Za-z0-9_.-]+\.(?:db|sqlite|sqlite3)", n.strip())
            ][:15]:
                b_rc, b_out, _, b_err = _run_bounded_command(
                    [adb_bin, *serial_args, "exec-out", "run-as", package, "cat", f"databases/{db_name}"],
                    timeout,
                )
                if not b_err and b_rc == 0 and b_out:
                    (db_root / db_name).write_bytes(b_out[:MAX_SANDBOX_FILE_BYTES])
        findings.extend(analyze_sandbox_directory(tmp_root, platform="android"))

    return findings, gaps


def _run_ios_simctl_mode(kwargs: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    bundle_id = str(kwargs.get("bundle_id") or "").strip()
    if bundle_id and not _BUNDLE_ID_RE.match(bundle_id):
        raise ValueError(f"Invalid iOS bundle identifier: {bundle_id}")
    device = str(kwargs.get("device") or "booted").strip()
    if not _DEVICE_RE.match(device):
        raise ValueError(f"Invalid iOS Simulator device specifier: {device}")
    timeout = float(kwargs.get("timeout") or DEFAULT_SUBPROCESS_TIMEOUT)
    max_log_lines = max(1, min(int(kwargs.get("max_log_lines") or DEFAULT_LOG_LINES), MAX_LOG_LINES))
    container_dir = kwargs.get("container_dir")

    findings: list[dict[str, Any]] = []
    gaps: list[str] = []

    if container_dir:
        findings.extend(analyze_sandbox_directory(Path(container_dir), platform="ios"))

    xcrun_bin = shutil.which("xcrun")
    if not xcrun_bin:
        gaps.append("xcrun not found on PATH; iOS Simulator telemetry requires macOS with Xcode command line tools.")
        return findings, gaps

    if not bundle_id:
        if not container_dir:
            gaps.append("No iOS --bundle-id specified for ios-simctl mode.")
        return findings, gaps

    c_rc, c_out, c_err, c_run_err = _run_bounded_command(
        [xcrun_bin, "simctl", "get_app_container", device, bundle_id, "data"],
        timeout,
    )
    if c_run_err or c_rc != 0:
        detail = c_run_err or c_err.decode("utf-8", errors="replace").strip()
        gaps.append(f"simctl app container lookup failed for {bundle_id}: {detail}")
    else:
        container_text = c_out.decode("utf-8", errors="replace").strip().splitlines()
        if container_text:
            candidate = Path(container_text[0].strip())
            if candidate.is_dir():
                findings.extend(analyze_sandbox_directory(candidate, platform="ios"))
            else:
                gaps.append(f"Reported iOS Simulator container path does not exist: {candidate}")

    predicate = f'subsystem BEGINSWITH "{bundle_id}"'
    l_rc, l_out, l_err, l_run_err = _run_bounded_command(
        [xcrun_bin, "simctl", "spawn", device, "log", "show", "--last", "5m", "--style", "compact", "--predicate", predicate],
        timeout,
    )
    if l_run_err or l_rc != 0:
        detail = l_run_err or l_err.decode("utf-8", errors="replace").strip()
        gaps.append(f"iOS Simulator log capture failed: {detail}")
    else:
        lines = l_out.decode("utf-8", errors="replace").splitlines()[-max_log_lines:]
        findings.extend(analyze_log_lines(lines, platform="ios"))

    return findings, gaps


def run_dynamic_probe(mode: str, authorized: bool, **kwargs: Any) -> dict[str, Any]:
    """Run defensive dynamic telemetry across MobSF, adb, simctl, or offline HAR."""
    require_authorization(authorized)
    if mode not in VALID_MODES:
        raise ValueError(f"Unsupported mode {mode!r}. Expected one of: {', '.join(VALID_MODES)}.")

    if mode == "mobsf":
        findings, gaps = _run_mobsf_mode(kwargs)
    elif mode == "android-adb":
        findings, gaps = _run_android_adb_mode(kwargs)
    elif mode == "ios-simctl":
        findings, gaps = _run_ios_simctl_mode(kwargs)
    else:
        har_arg = kwargs.get("har") or kwargs.get("har_path")
        if not har_arg:
            raise ValueError("proxy-check mode requires a HAR file path (--har).")
        findings = analyze_har_file(Path(har_arg))
        gaps = []

    return {
        "tool": "dynamic_probe",
        "mode": mode,
        "authorized": True,
        "findings": findings,
        "gaps": gaps,
    }


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Strictly defensive MASTG v2.0.0 runtime telemetry probe for authorized "
            "mobile apps, emulators, simulators, and offline HAR captures."
        )
    )
    parser.add_argument("--mode", required=True, choices=VALID_MODES, help="Dynamic telemetry mode.")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm written authorization to probe the target app, device, or HAR capture.",
    )
    parser.add_argument("--har", help="Path to an offline .har capture (proxy-check mode).")
    parser.add_argument("--package", help="Android package name (android-adb mode).")
    parser.add_argument("--serial", help="Optional adb device serial (android-adb mode).")
    parser.add_argument("--bundle-id", dest="bundle_id", help="iOS bundle identifier (ios-simctl mode).")
    parser.add_argument("--device", default="booted", help="iOS Simulator device UUID or 'booted'.")
    parser.add_argument("--container-dir", dest="container_dir", help="Optional local pulled sandbox directory.")
    parser.add_argument("--hash", dest="file_hash", help="MobSF scan hash (mobsf mode).")
    parser.add_argument(
        "--mobsf-url",
        dest="mobsf_url",
        default=os.environ.get("MOBSF_URL") or mobsf_client.DEFAULT_MOBSF_URL,
        help="MobSF base URL (defaults to MOBSF_URL).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Subprocess timeout (default 20s) or MobSF request timeout (default 120s).",
    )
    parser.add_argument("--skip-tls-tests", dest="skip_tls_tests", action="store_true", help="Skip MobSF TLS tests.")
    parser.add_argument("--out", help="Output path for probe envelope JSON (defaults to stdout).")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    try:
        result = run_dynamic_probe(
            args.mode,
            authorized=bool(args.authorized),
            har=args.har,
            package=args.package,
            serial=args.serial,
            bundle_id=args.bundle_id,
            device=args.device,
            container_dir=args.container_dir,
            file_hash=args.file_hash,
            mobsf_url=args.mobsf_url,
            timeout=args.timeout,
            skip_tls_tests=args.skip_tls_tests,
        )
    except PermissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(result, indent=2) + "\n"
    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
