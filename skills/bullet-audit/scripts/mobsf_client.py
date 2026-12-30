#!/usr/bin/env python3
"""MobSF REST API v1 client and token-safe report distiller for bullet-audit."""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
from typing import Any, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

DEFAULT_MOBSF_URL = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT = 120.0
DEFAULT_MAX_FINDINGS = 200
MAX_GENERIC_SECRET_FINDINGS = 20
VALID_DEPTHS = ("quick", "standard", "deep")
# (max_findings, max_generic_secrets, timeout_seconds)
DEPTH_DEFAULTS: dict[str, tuple[int, int, float]] = {
    "quick": (80, 5, 120.0),
    "standard": (200, 20, 180.0),
    "deep": (500, 50, 300.0),
}
MAX_FILES_PER_CODE_FINDING = 10
MAX_LOG_SECRET_SAMPLE = 3
MAX_DESCRIPTION_CHARS = 500
MAX_EVIDENCE_CHARS = 400
MAX_LIST_SUMMARY = 50
MAX_DOMAIN_SAMPLE = 20
MAX_DYNAMIC_LOG_LINES = 2000
MAX_ERROR_BODY_CHARS = 500

ZIP_EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".bullet",
        "build",
        "node_modules",
        ".dart_tool",
        "Pods",
        "DerivedData",
        ".gradle",
        "__pycache__",
    }
)

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
PASSING_STATUSES = frozenset({"secure", "good", "ok", "pass", "passed"})

IGNORED_CLEARTEXT_HOSTS = frozenset(
    {
        "127.0.0.1",
        "localhost",
        "::1",
        "schemas.android.com",
        "www.w3.org",
        "ns.adobe.com",
        "xmlpull.org",
    }
)

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")
_REDACTED_TAIL_RE = re.compile(r"^\s*\(sha256:[0-9a-f]{12}\)")
_REDACTED_VALUE_RE = re.compile(r"^(?:.{1,6}\.\.\..{1,6}|<redacted>|\[redacted\])$")
_EXACT_REDACTED_RE = re.compile(
    r"^(?:.{2}\.\.\..{2}|.{4}\.\.\..{4}|<redacted>|\[redacted\]|-----BEGIN\.\.\.KEY-----) \(sha256:[0-9a-f]{12}\)$"
)
_SHA256_MARKER_RE = re.compile(r"\(sha256:[0-9a-f]{12}\)")
_XML_SECRET_RE = re.compile(
    r"""(?is)(<string\b[^>]*\bname\s*=\s*["'][^"']*(?:password|passwd|client_?secret|secret|api_?key|auth_?token|access_?token|refresh_?token|token)[^"']*["'][^>]*>)([^<]+)(</string>)"""
)

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL,
)
_PREFIX_SECRET_RES = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bgh[po]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),
)
_BEARER_RE = re.compile(r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_SLACK_TOKEN_RE = re.compile(r"\bxox[bpars]-[A-Za-z0-9-]{10,}\b")
_HEX_SEQ_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_STANDARD_ALPHABETS = (
    "0123456789abcdef",
    "0123456789ABCDEF",
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=",
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
)
_KV_SECRET_RE = re.compile(
    r"""(?i)\b(password|passwd|client[_-]?secret|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|x-api-key|token)\b(["']?\s*[:=]\s*)(?:"([^"\r\n]{4,})("?)|'([^'\r\n]{4,})('?)|([^\s"',;}\]\)<>&]{4,}))"""
)
_IGNORED_KV_VALUES = frozenset({"true", "false", "null", "none", "undefined", "redacted"})


class MobSFError(RuntimeError):
    """Raised when a MobSF REST API request fails or returns an invalid payload."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _mask_secret(secret: str) -> str:
    """Mask a secret as prefix...suffix (sha256:<first12>)."""
    cleaned = secret.strip()
    digest = hashlib.sha256(cleaned.encode("utf-8", errors="replace")).hexdigest()[:12]
    if cleaned.startswith("-----BEGIN "):
        return f"-----BEGIN...KEY----- (sha256:{digest})"
    if len(cleaned) <= 6:
        return f"[redacted] (sha256:{digest})"
    if len(cleaned) <= 10:
        return f"{cleaned[:2]}...{cleaned[-2:]} (sha256:{digest})"
    return f"{cleaned[:4]}...{cleaned[-4:]} (sha256:{digest})"


def _is_already_redacted(text: str, end_pos: int, candidate: str) -> bool:
    if _REDACTED_TAIL_RE.match(text[end_pos:]):
        return True
    if _REDACTED_VALUE_RE.match(candidate) and "(sha256:" in text[end_pos : end_pos + 24]:
        return True
    return False


def redact_secrets(text: str) -> str:
    """Redact credentials, tokens, JWTs, PEM blocks, and secret key-value fields."""
    if not text:
        return ""

    result = _PEM_RE.sub(lambda m: _mask_secret(m.group(0)), text)

    for pattern in _PREFIX_SECRET_RES:
        def _replace_prefix(match: re.Match[str]) -> str:
            val = match.group(0)
            if _is_already_redacted(match.string, match.end(), val):
                return val
            return _mask_secret(val)

        result = pattern.sub(_replace_prefix, result)

    def _replace_bearer(match: re.Match[str]) -> str:
        prefix, val = match.group(1), match.group(2)
        if _is_already_redacted(match.string, match.end(), val):
            return match.group(0)
        return f"{prefix}{_mask_secret(val)}"

    result = _BEARER_RE.sub(_replace_bearer, result)

    def _replace_kv(match: re.Match[str]) -> str:
        key, sep, dq_val, dq_close, sq_val, sq_close, uq_val = match.groups()
        if dq_val is not None:
            quote, val, close_quote = '"', dq_val, dq_close
        elif sq_val is not None:
            quote, val, close_quote = "'", sq_val, sq_close
        else:
            quote, val, close_quote = "", uq_val, ""
        stripped = val.strip()
        if not stripped:
            return match.group(0)
        if _EXACT_REDACTED_RE.match(stripped) or (
            not quote and _is_already_redacted(match.string, match.end(), stripped)
        ):
            return match.group(0)
        if close_quote and _is_already_redacted(match.string, match.end(), stripped):
            return match.group(0)
        if stripped.lower() in _IGNORED_KV_VALUES:
            return match.group(0)
        if stripped.startswith("${") or stripped.startswith("$"):
            return match.group(0)
        return f"{key}{sep}{quote}{_mask_secret(val)}{close_quote}"

    result = _KV_SECRET_RE.sub(_replace_kv, result)
    return result


def _scrub_extra_secrets(text: str, extra_secrets: Sequence[str]) -> str:
    if not text or not extra_secrets:
        return text
    result = text
    for raw in extra_secrets:
        if raw and raw in result:
            result = result.replace(raw, _mask_secret(raw))
    return result


def _redact_xml_secrets(text: str) -> str:
    """Redact unpatterned values inside Android shared_prefs/XML secret <string> entries."""
    if not text or "<string" not in text.lower():
        return text

    def _replace_xml_secret(match: re.Match[str]) -> str:
        open_tag, raw_val, close_tag = match.group(1), match.group(2), match.group(3)
        stripped = raw_val.strip()
        if not stripped or stripped.lower() in _IGNORED_KV_VALUES:
            return match.group(0)
        if _SHA256_MARKER_RE.search(stripped):
            return match.group(0)
        return f"{open_tag}{_mask_secret(stripped)}{close_tag}"

    return _XML_SECRET_RE.sub(_replace_xml_secret, text)


def _clean_text(
    value: Any,
    limit: int = MAX_DESCRIPTION_CHARS,
    extra_secrets: Sequence[str] = (),
    center_on_redaction: bool = False,
) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        text = ", ".join(str(item) for item in value if item is not None)
    elif isinstance(value, dict):
        text = json.dumps(value, ensure_ascii=True, sort_keys=True)
    else:
        text = str(value)
    text = _HTML_TAG_RE.sub(" ", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    text = redact_secrets(text)
    text = _scrub_extra_secrets(text, extra_secrets)
    if len(text) > limit:
        if center_on_redaction:
            match = _SHA256_MARKER_RE.search(text)
            if match:
                target_start = max(0, match.start() - 20)
                target_end = match.end()
                avail = max(0, limit - 6)
                span = target_end - target_start
                if span >= avail:
                    start = max(0, target_end - avail)
                    end = min(len(text), target_end)
                else:
                    pad = (avail - span) // 2
                    start = max(0, target_start - pad)
                    end = min(len(text), start + avail)
                    start = max(0, end - avail)
                prefix = "..." if start > 0 else ""
                suffix = "..." if end < len(text) else ""
                return f"{prefix}{text[start:end]}{suffix}"
        return text[: max(0, limit - 3)] + "..."
    return text


def _normalize_severity(raw: Any, default: str = "info") -> Optional[str]:
    """Map MobSF severities to Bullet levels, returning None for passing checks."""
    if raw is None:
        return default
    label = str(raw).strip().lower()
    if not label:
        return default
    if label in PASSING_STATUSES:
        return None
    if label == "critical":
        return "critical"
    if label == "high":
        return "high"
    if label in ("warning", "medium", "moderate"):
        return "medium"
    if label == "low":
        return "low"
    if label in ("info", "informational", "hotspot"):
        return "info"
    return default


def _severity_from_cvss(cvss: Any) -> Optional[str]:
    try:
        score = float(cvss)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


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
    extra_secrets: Sequence[str] = (),
    center_on_redaction: bool = False,
) -> dict[str, Any]:
    clean_file = _scrub_extra_secrets(redact_secrets(str(file_path)), extra_secrets) if file_path else None
    clean_symbol = _scrub_extra_secrets(redact_secrets(str(symbol)), extra_secrets) if symbol else None
    clean_component = (
        _scrub_extra_secrets(redact_secrets(str(component)), extra_secrets) if component else None
    )
    return {
        "rule_id": str(rule_id),
        "title": _clean_mobsf_title(title, limit=200, extra_secrets=extra_secrets) or str(rule_id),
        "severity": severity,
        "confidence": confidence if confidence in ("high", "medium", "low") else "medium",
        "platform": platform,
        "layer": layer,
        "description": _clean_text(description, limit=MAX_DESCRIPTION_CHARS, extra_secrets=extra_secrets),
        "evidence": _clean_text(
            evidence,
            limit=MAX_EVIDENCE_CHARS,
            extra_secrets=extra_secrets,
            center_on_redaction=center_on_redaction,
        ),
        "location": {
            "file": clean_file,
            "symbol": clean_symbol,
            "component": clean_component,
        },
        "source_tool": "mobsf",
    }


def _sanitize_error_text(text: str, api_key: str) -> str:
    cleaned = text or ""
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED_API_KEY]")
        quoted = urllib.parse.quote(api_key, safe="")
        if quoted and quoted != api_key:
            cleaned = cleaned.replace(quoted, "[REDACTED_API_KEY]")
    cleaned = redact_secrets(cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if len(cleaned) > MAX_ERROR_BODY_CHARS:
        return cleaned[: MAX_ERROR_BODY_CHARS - 3] + "..."
    return cleaned


def _encode_multipart_file(field_name: str, file_path: Path) -> tuple[bytes, str]:
    """Encode a file as multipart/form-data using only Python stdlib."""
    safe_name = Path(file_path.name).name.replace("\r", "").replace("\n", "").replace('"', "").replace("\\", "")
    if not safe_name:
        safe_name = "upload.bin"
    content_type = mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
    boundary = f"----BulletMobSFBoundary{uuid.uuid4().hex}"
    data = file_path.read_bytes()

    parts = [
        f"--{boundary}\r\n".encode("ascii"),
        (
            f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_name}"\r\n'
        ).encode("utf-8"),
        f"Content-Type: {content_type}\r\n\r\n".encode("ascii"),
        data,
        f"\r\n--{boundary}--\r\n".encode("ascii"),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _require_hash(file_hash: str) -> str:
    cleaned = (file_hash or "").strip()
    if not cleaned:
        raise ValueError("file_hash must be a non-empty string.")
    return cleaned


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return scheme, host, port


class _RejectCrossOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject redirects that change scheme, host, or port so API keys never leak."""

    def __init__(self, expected_origin: tuple[str, str, int]) -> None:
        super().__init__()
        self._expected_origin = expected_origin

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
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


class MobSFClient:
    """Pure stdlib client for MobSF REST API v1 (static and dynamic analysis)."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        normalized = (base_url or "").strip().rstrip("/")
        parsed = urllib.parse.urlparse(normalized)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid MobSF base URL (expected http or https): {normalized}")
        if parsed.query or parsed.fragment:
            raise ValueError(
                f"Invalid MobSF base URL (query strings and fragments are not allowed): {normalized}"
            )
        if timeout <= 0:
            raise ValueError(f"timeout must be positive, got {timeout}")

        self.base_url = normalized
        self._api_key = (api_key or "").strip()
        self.timeout = float(timeout)

    def __repr__(self) -> str:
        return f"MobSFClient(base_url={self.base_url!r}, timeout={self.timeout!r})"

    def _headers(self, extra: Optional[dict[str, str]] = None) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._api_key:
            # Send both MobSF v3 (Authorization) and v4 (X-Mobsf-Api-Key) headers.
            headers["Authorization"] = self._api_key
            headers["X-Mobsf-Api-Key"] = self._api_key
        if extra:
            headers.update(extra)
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        data: Optional[bytes] = None,
        content_type: Optional[str] = None,
    ) -> dict[str, Any]:
        extra: dict[str, str] = {}
        if content_type:
            extra["Content-Type"] = content_type
        url = f"{self.base_url}{path}"
        request = urllib.request.Request(
            url=url,
            data=data,
            headers=self._headers(extra),
            method=method,
        )

        opener = urllib.request.build_opener(
            _RejectCrossOriginRedirectHandler(_origin_tuple(url))
        )
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw_bytes = response.read()
        except urllib.error.HTTPError as exc:
            detail = self._extract_http_error(exc)
            if exc.code in (401, 403):
                raise MobSFError(
                    f"MobSF rejected API key on {path} (HTTP {exc.code}). "
                    "Verify MOBSF_API_KEY matches the running MobSF container.",
                    status_code=exc.code,
                ) from None
            if exc.code == 404:
                raise MobSFError(
                    f"MobSF resource not found on {path} (HTTP 404). {detail}".strip(),
                    status_code=exc.code,
                ) from None
            raise MobSFError(
                f"MobSF request failed on {path} (HTTP {exc.code}): {detail}".strip(),
                status_code=exc.code,
            ) from None
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            safe_reason = _sanitize_error_text(str(reason), self._api_key)
            raise MobSFError(
                f"MobSF request failed on {path}: {safe_reason}. "
                "Verify MOBSF_URL and confirm the MobSF container is running."
            ) from None

        body = raw_bytes.decode("utf-8", errors="replace").strip()
        if not body:
            return {}
        try:
            parsed = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            raise MobSFError(
                f"MobSF returned non-JSON response for {path}. Check MOBSF_URL and reverse proxy config."
            ) from None
        if isinstance(parsed, dict):
            return parsed
        return {"data": parsed}

    def _extract_http_error(self, exc: urllib.error.HTTPError) -> str:
        try:
            raw = exc.read().decode("utf-8", errors="replace").strip()
        except OSError:
            return _sanitize_error_text(str(exc.reason), self._api_key)
        if not raw:
            return _sanitize_error_text(str(exc.reason), self._api_key)
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            return _sanitize_error_text(raw, self._api_key)
        if isinstance(parsed, dict):
            for key in ("error", "message", "detail"):
                val = parsed.get(key)
                if val:
                    return _sanitize_error_text(str(val), self._api_key)
        return _sanitize_error_text(raw, self._api_key)

    def _post_form(self, path: str, params: dict[str, str]) -> dict[str, Any]:
        encoded = urllib.parse.urlencode(params).encode("utf-8")
        return self._request(
            "POST",
            path,
            data=encoded,
            content_type="application/x-www-form-urlencoded",
        )

    def health(self) -> dict[str, Any]:
        """Probe MobSF authentication and reachability via GET /api/v1/scans."""
        return self._request("GET", "/api/v1/scans")

    def upload(self, file_path: Path) -> dict[str, Any]:
        """Upload an artifact or zipped source archive via multipart/form-data."""
        target = Path(file_path).expanduser()
        if not target.exists():
            raise FileNotFoundError(f"Upload file does not exist: {target}")
        if not target.is_file():
            raise ValueError(
                f"Upload path is not a file: {target}. Zip source directories with zip_source_directory first."
            )
        body, content_type = _encode_multipart_file("file", target)
        return self._request("POST", "/api/v1/upload", data=body, content_type=content_type)

    def scan(
        self,
        file_hash: str,
        scan_type: Optional[str] = None,
        file_name: Optional[str] = None,
        re_scan: bool = False,
    ) -> dict[str, Any]:
        """Trigger static analysis for a previously uploaded artifact hash."""
        params: dict[str, str] = {
            "hash": _require_hash(file_hash),
            "re_scan": "1" if re_scan else "0",
        }
        if scan_type:
            params["scan_type"] = scan_type.strip()
        if file_name:
            params["file_name"] = file_name.strip()
        return self._post_form("/api/v1/scan", params)

    def report_json(self, file_hash: str) -> dict[str, Any]:
        """Fetch full static JSON report for a completed scan hash."""
        return self._post_form("/api/v1/report_json", {"hash": _require_hash(file_hash)})

    def scorecard(self, file_hash: str) -> dict[str, Any]:
        """Fetch MobSF security scorecard for a completed scan hash."""
        return self._post_form("/api/v1/scorecard", {"hash": _require_hash(file_hash)})

    def delete_scan(self, file_hash: str) -> dict[str, Any]:
        """Delete a scan and its stored artifacts from MobSF."""
        return self._post_form("/api/v1/delete_scan", {"hash": _require_hash(file_hash)})

    def dynamic_get_apps(self) -> dict[str, Any]:
        """List apps available for MobSF dynamic analysis."""
        return self._request("GET", "/api/v1/dynamic/get_apps")

    def dynamic_start(self, file_hash: str) -> dict[str, Any]:
        """Start MobSF dynamic analysis for an Android app hash."""
        return self._post_form("/api/v1/dynamic/start_analysis", {"hash": _require_hash(file_hash)})

    def dynamic_tls_tests(self, file_hash: str) -> dict[str, Any]:
        """Run MobSF Android TLS and pinning tests."""
        return self._post_form("/api/v1/android/tls_tests", {"hash": _require_hash(file_hash)})

    def dynamic_stop(self, file_hash: str) -> dict[str, Any]:
        """Stop an active MobSF dynamic analysis session."""
        return self._post_form("/api/v1/dynamic/stop_analysis", {"hash": _require_hash(file_hash)})

    def dynamic_report_json(self, file_hash: str) -> dict[str, Any]:
        """Fetch MobSF dynamic analysis JSON report."""
        return self._post_form("/api/v1/dynamic/report_json", {"hash": _require_hash(file_hash)})


def zip_source_directory(source_dir: Path, out_zip: Path) -> Path:
    """Zip a source directory for MobSF static scan, excluding generated/VCS dirs."""
    src_root = Path(source_dir).expanduser().resolve()
    if not src_root.exists():
        raise FileNotFoundError(f"Source directory does not exist: {src_root}")
    if not src_root.is_dir():
        raise NotADirectoryError(f"Source path is not a directory: {src_root}")

    zip_target = Path(out_zip).expanduser().resolve()
    zip_target.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(src_root):
            dirnames[:] = sorted(d for d in dirnames if d not in ZIP_EXCLUDE_DIRS)
            current = Path(dirpath)
            for fname in sorted(filenames):
                fpath = current / fname
                if fpath.is_symlink():
                    continue
                if fpath.resolve() == zip_target:
                    continue
                if not fpath.is_file():
                    continue
                arcname = fpath.relative_to(src_root).as_posix()
                zf.write(fpath, arcname=arcname)

    return zip_target


def _infer_static_platform(raw_report: dict[str, Any]) -> str:
    app_type = str(raw_report.get("app_type") or "").strip().lower()
    file_name = str(raw_report.get("file_name") or "").strip().lower()
    if app_type in ("apk", "aab", "xapk", "apks", "android") or file_name.endswith(
        (".apk", ".aab", ".xapk", ".apks")
    ):
        return "android"
    if app_type in ("ipa", "ios", "swift", "objc") or file_name.endswith((".ipa", ".app")):
        return "ios"
    if any(
        raw_report.get(key)
        for key in ("bundle_id", "ats_analysis", "plist_analysis", "macho_analysis", "min_os_version")
    ):
        return "ios"
    if any(
        raw_report.get(key)
        for key in ("package_name", "manifest_analysis", "network_security", "android_api")
    ):
        return "android"
    return "cross-platform"


def _extract_app_info(raw_report: dict[str, Any], platform: str) -> dict[str, Any]:
    keys = (
        "app_name",
        "package_name",
        "bundle_id",
        "file_name",
        "version_name",
        "version_code",
        "min_sdk",
        "target_sdk",
        "max_sdk",
        "min_os_version",
        "sdk_name",
        "platform_version",
        "md5",
        "sha1",
        "sha256",
        "size",
    )
    info: dict[str, Any] = {"platform": platform}
    for key in keys:
        val = raw_report.get(key)
        if val not in (None, ""):
            info[key] = redact_secrets(str(val)) if isinstance(val, str) and key not in ("md5", "sha1", "sha256") else val
    if "package_name" not in info and raw_report.get("package"):
        info["package_name"] = raw_report["package"]
    if "md5" not in info and raw_report.get("hash"):
        info["md5"] = raw_report["hash"]
    return info


def _count_entry(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, list):
        return len(value)
    if isinstance(value, dict):
        if "detected_trackers" in value:
            return _count_entry(value["detected_trackers"])
        return len(value)
    return None


def _extract_scorecard(raw_report: dict[str, Any], scorecard: Optional[dict[str, Any]]) -> dict[str, Any]:
    source = scorecard if isinstance(scorecard, dict) else {}
    appsec = raw_report.get("appsec") if isinstance(raw_report.get("appsec"), dict) else {}
    result: dict[str, Any] = {}

    for key in ("security_score", "average_cvss"):
        val = source.get(key)
        if val is None:
            val = appsec.get(key)
        if val is None:
            val = raw_report.get(key)
        if val is not None:
            result[key] = val

    for key in ("high", "warning", "info", "secure", "hotspot"):
        raw_val = source.get(key)
        if raw_val is None:
            raw_val = appsec.get(key)
        count = _count_entry(raw_val)
        if count is not None:
            result[key] = count

    trackers = source.get("trackers")
    if trackers is None:
        trackers = raw_report.get("trackers")
    tracker_count = _count_entry(trackers)
    if tracker_count is not None:
        result["trackers_detected"] = tracker_count

    return result


def _collect_raw_secrets(raw_report: dict[str, Any]) -> tuple[list[tuple[str, Optional[str], str]], list[str]]:
    """Return (secret_entries, literal_values_for_scrubbing)."""
    raw_secrets = raw_report.get("secrets")
    entries: list[tuple[str, Optional[str], str]] = []
    literals: list[str] = []

    def _add(secret_val: Any, file_path: Optional[str] = None, rule: str = "mobsf_secret") -> None:
        if secret_val is None:
            return
        text = str(secret_val).strip()
        if not text:
            return
        entries.append((text, file_path, rule))
        if len(text) >= 6:
            literals.append(text)

    if isinstance(raw_secrets, list):
        for item in raw_secrets:
            if isinstance(item, dict):
                val = item.get("value") or item.get("secret") or item.get("match")
                fpath = item.get("file") or item.get("path")
                rule = str(item.get("rule") or "mobsf_secret")
                _add(val, str(fpath) if fpath else None, rule)
            else:
                _add(item)
    elif isinstance(raw_secrets, dict):
        for fpath, vals in raw_secrets.items():
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, dict):
                        val = item.get("value") or item.get("secret") or item.get("match")
                        _add(val, str(fpath), str(item.get("rule") or "mobsf_secret"))
                    else:
                        _add(item, str(fpath))
            else:
                _add(vals, str(fpath))

    unique_literals = sorted(set(literals), key=len, reverse=True)
    return entries, unique_literals


HIGH_RISK_ANDROID_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.READ_SMS": ("medium", "Reads SMS messages, including one-time passwords."),
    "android.permission.RECEIVE_SMS": ("medium", "Listens for incoming SMS messages."),
    "android.permission.SEND_SMS": ("medium", "Sends SMS messages without user typing."),
    "android.permission.SYSTEM_ALERT_WINDOW": ("medium", "Draws overlays over other apps (tapjacking risk)."),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("medium", "Prompts installation of external APK files."),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("medium", "Requests accessibility control over screen content."),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("medium", "Requests full read/write access to shared storage."),
    "android.permission.READ_CONTACTS": ("low", "Reads the user's contacts list."),
    "android.permission.READ_CALL_LOG": ("low", "Reads phone call history."),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("low", "Tracks device location while app is closed."),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("low", "Requests broad write access to shared storage."),
    "android.permission.READ_EXTERNAL_STORAGE": ("low", "Requests broad read access to shared storage."),
    "android.permission.QUERY_ALL_PACKAGES": ("low", "Lists every installed app on the device."),
}

_PASSING_HARDENING_PHRASES = (
    "has nx bit set",
    "build with -fpic",
    "built with -fpic",
    "has a stack canary",
    "automatic reference counting",
    "is encrypted.",
    "is signed with a code signing certificate",
    "binary is signed",
    "has pie flag set",
    "not applicable for dart/flutter",
    "no rpath set",
    "no runpath set",
)


def _clean_mobsf_title(
    title: str,
    limit: int = 200,
    extra_secrets: Sequence[str] = (),
) -> str:
    text = _clean_text(title, limit=limit, extra_secrets=extra_secrets)
    # MobSF sometimes joins text directly to '[' such as "found[android:name=...".
    text = re.sub(r"([A-Za-z0-9])\[", r"\1 [", text)
    # Collapse duplicate leading words emitted by MobSF (e.g. "Binary Binary uses...").
    return re.sub(r"(?i)^([A-Za-z]{3,})\s+\1\b", r"\1", text)


def _is_passing_hardening_note(check_name: str, check_val: dict[str, Any], severity: str) -> bool:
    if severity != "info":
        return False
    desc_low = str(check_val.get("description") or "").lower()
    if any(check_val.get(flag) is True for flag in ("has_pie", "has_nx", "has_canary", "has_arc", "is_encrypted", "is_signed")):
        return True
    if any(phrase in desc_low for phrase in _PASSING_HARDENING_PHRASES):
        return True
    if "not applicable" in desc_low:
        return True
    if check_name.lower() in ("pie", "nx", "stack_canary", "arc", "code_signature", "relocation_readonly") and (
        "enabled" in desc_low or "found" in desc_low or "set" in desc_low and "not set" not in desc_low
    ):
        return True
    return False


def _extract_manifest_findings(
    raw_report: dict[str, Any],
    extra_secrets: Sequence[str],
) -> list[dict[str, Any]]:
    block = raw_report.get("manifest_analysis")
    items: list[Any] = []
    if isinstance(block, dict):
        items = block.get("manifest_findings") if isinstance(block.get("manifest_findings"), list) else []
    elif isinstance(block, list):
        items = block

    findings: list[dict[str, Any]] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            continue
        severity = _normalize_severity(entry.get("severity"), default="medium")
        if severity is None:
            continue
        rule_id = str(entry.get("rule") or f"manifest_finding_{idx}")
        title = _clean_mobsf_title(str(entry.get("title") or entry.get("name") or rule_id))
        desc = entry.get("description") or title
        comp = entry.get("component")
        comp_str = ", ".join(str(c) for c in comp) if isinstance(comp, list) else (str(comp) if comp else None)
        findings.append(
            _make_finding(
                rule_id=f"mobsf_manifest_{rule_id}",
                title=title,
                severity=severity,
                confidence="high",
                platform="android",
                layer="config",
                description=desc,
                evidence=comp_str or desc,
                file_path="AndroidManifest.xml",
                component=comp_str,
                extra_secrets=extra_secrets,
            )
        )
    return findings


def _extract_network_security_findings(
    raw_report: dict[str, Any],
    extra_secrets: Sequence[str],
) -> list[dict[str, Any]]:
    block = raw_report.get("network_security")
    items: list[Any] = []
    if isinstance(block, dict):
        items = block.get("network_findings") if isinstance(block.get("network_findings"), list) else []
    elif isinstance(block, list):
        items = block

    findings: list[dict[str, Any]] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            continue
        severity = _normalize_severity(entry.get("severity"), default="medium")
        if severity is None:
            continue
        scope = entry.get("scope")
        scope_str = ", ".join(str(s) for s in scope) if isinstance(scope, list) else (str(scope) if scope else None)
        desc = entry.get("description") or entry.get("issue") or "Network security configuration issue."
        findings.append(
            _make_finding(
                rule_id=f"mobsf_network_security_{idx}",
                title=entry.get("title") or "Network Security Config Finding",
                severity=severity,
                confidence="high",
                platform="android",
                layer="config",
                description=desc,
                evidence=f"scope={scope_str}; {desc}" if scope_str else desc,
                file_path="network_security_config.xml",
                component=scope_str,
                extra_secrets=extra_secrets,
            )
        )
    return findings


def _extract_code_analysis_findings(
    raw_report: dict[str, Any],
    platform: str,
    extra_secrets: Sequence[str],
) -> list[dict[str, Any]]:
    block = raw_report.get("code_analysis")
    if not isinstance(block, dict):
        return []
    raw_findings = block.get("findings") if isinstance(block.get("findings"), dict) else block

    findings: list[dict[str, Any]] = []
    for rule_id, entry in raw_findings.items():
        if rule_id in ("summary", "status") or not isinstance(entry, dict):
            continue
        metadata = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
        raw_sev = metadata.get("severity") or entry.get("severity")
        if raw_sev is not None:
            severity = _normalize_severity(raw_sev)
        else:
            severity = _severity_from_cvss(metadata.get("cvss")) or "info"
        if severity is None:
            continue

        files_obj = entry.get("files")
        file_list: list[str] = []
        if isinstance(files_obj, dict):
            file_list = sorted(str(k) for k in files_obj.keys())
        elif isinstance(files_obj, list):
            file_list = [str(item) for item in files_obj]

        total_files = len(file_list)
        shown_files = file_list[:MAX_FILES_PER_CODE_FINDING]
        evidence_parts: list[str] = []
        if shown_files:
            file_summary = ", ".join(shown_files)
            if total_files > len(shown_files):
                file_summary += f" (+{total_files - len(shown_files)} more files)"
            evidence_parts.append(f"files: {file_summary}")
        if metadata.get("cwe"):
            evidence_parts.append(f"cwe: {metadata['cwe']}")
        desc = metadata.get("description") or entry.get("description") or rule_id
        if not evidence_parts:
            evidence_parts.append(str(desc))

        findings.append(
            _make_finding(
                rule_id=str(rule_id),
                title=metadata.get("title") or rule_id.replace("_", " ").title(),
                severity=severity,
                confidence="medium",
                platform=platform,
                layer="source",
                description=desc,
                evidence="; ".join(evidence_parts),
                file_path=file_list[0] if file_list else None,
                extra_secrets=extra_secrets,
            )
        )
    return findings


def _is_structured_secret(value: str, rule: str) -> bool:
    if rule != "mobsf_secret":
        return True
    if _PEM_RE.search(value) or _BEARER_RE.search(value) or _SLACK_TOKEN_RE.search(value):
        return True
    if _KV_SECRET_RE.search(value):
        return True
    return any(rx.search(value) for rx in _PREFIX_SECRET_RES)


def _is_trivial_lookup_sequence(value: str) -> bool:
    """Detect obvious monotonic hex or standard alphabet tables in generic secret hits."""
    s = value.strip()
    if len(s) < 12:
        return False
    for alpha in _STANDARD_ALPHABETS:
        if len(s) <= len(alpha) * 2 and s in (alpha * 3):
            return True
    if _HEX_SEQ_RE.match(s):
        # Monotonic single-nibble hex run (e.g. 0123456789abcdef...)
        digits = [int(ch, 16) for ch in s]
        if len(digits) >= 12:
            diffs = {(digits[i + 1] - digits[i]) % 16 for i in range(len(digits) - 1)}
            if len(diffs) == 1 and next(iter(diffs)) in (1, 15):
                return True
        # Monotonic byte-pair hex run (e.g. 00010203...feff)
        if len(s) >= 16 and len(s) % 2 == 0:
            bytes_seq = [int(s[i : i + 2], 16) for i in range(0, len(s), 2)]
            bdiffs = {(bytes_seq[i + 1] - bytes_seq[i]) % 256 for i in range(len(bytes_seq) - 1)}
            if len(bdiffs) == 1 and next(iter(bdiffs)) in (1, 255):
                return True
    return False


def _extract_binary_analysis_findings(
    raw_report: dict[str, Any],
    platform: str,
    extra_secrets: Sequence[str],
    hardening_passed: Optional[list[str]] = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    binary_file = str(raw_report.get("file_name") or "binary")

    def _record_pass(label: str) -> None:
        if hardening_passed is not None and label not in hardening_passed:
            hardening_passed.append(label)

    def _emit_from_dict(mapping: dict[str, Any], rule_prefix: str, title_prefix: str, file_label: Optional[str] = None) -> None:
        target_file = file_label or binary_file
        for check_name, check_val in mapping.items():
            if check_name in ("summary", "status", "name", "file") or not isinstance(check_val, dict):
                continue
            raw_sev = check_val.get("severity")
            if raw_sev is None and "description" not in check_val:
                continue
            severity = _normalize_severity(raw_sev, default="medium")
            if severity is None:
                _record_pass(f"{title_prefix} {check_name.replace('_', ' ')} passed ({Path(target_file).name})")
                continue
            if _is_passing_hardening_note(check_name, check_val, severity):
                _record_pass(f"{title_prefix} {check_name.replace('_', ' ')} enabled ({Path(target_file).name})")
                continue
            desc = check_val.get("description") or f"Binary hardening issue: {check_name}"
            clean_check = check_name.replace("_", " ").strip()
            if clean_check.lower() == title_prefix.lower() or clean_check.lower().startswith(title_prefix.lower() + " "):
                item_title = clean_check
            elif " " in clean_check and len(clean_check) > 18:
                item_title = clean_check
            else:
                item_title = f"{title_prefix} {clean_check} check"
            findings.append(
                _make_finding(
                    rule_id=f"{rule_prefix}_{check_name}",
                    title=item_title,
                    severity=severity,
                    confidence="high",
                    platform=platform,
                    layer="binary",
                    description=desc,
                    evidence=desc,
                    file_path=target_file,
                    extra_secrets=extra_secrets,
                )
            )

    def _emit_from_list(entries: list[Any]) -> None:
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            lib_name = str(entry.get("name") or entry.get("file") or f"binary_{idx}")
            # Nested ELF protection dict format.
            nested_found = False
            for check_name, check_val in entry.items():
                if check_name in ("name", "file") or not isinstance(check_val, dict):
                    continue
                if "severity" not in check_val and "description" not in check_val:
                    continue
                nested_found = True
                severity = _normalize_severity(check_val.get("severity"), default="medium")
                if severity is None:
                    _record_pass(f"{check_name.replace('_', ' ').upper()} passed in {Path(lib_name).name}")
                    continue
                if _is_passing_hardening_note(check_name, check_val, severity):
                    _record_pass(f"{check_name.replace('_', ' ').upper()} enabled in {Path(lib_name).name}")
                    continue
                desc = check_val.get("description") or f"Binary hardening issue: {check_name}"
                findings.append(
                    _make_finding(
                        rule_id=f"mobsf_binary_{check_name}",
                        title=f"{check_name.replace('_', ' ').upper()} issue in {Path(lib_name).name}",
                        severity=severity,
                        confidence="high",
                        platform=platform,
                        layer="binary",
                        description=desc,
                        evidence=f"{lib_name}: {desc}",
                        file_path=lib_name,
                        extra_secrets=extra_secrets,
                    )
                )
            if not nested_found and ("severity" in entry or "title" in entry):
                severity = _normalize_severity(entry.get("severity"), default="medium")
                if severity is None:
                    continue
                if _is_passing_hardening_note(str(entry.get("title") or ""), entry, severity):
                    _record_pass(str(entry.get("title") or Path(lib_name).name))
                    continue
                desc = entry.get("description") or entry.get("title") or lib_name
                findings.append(
                    _make_finding(
                        rule_id=f"mobsf_binary_{idx}",
                        title=entry.get("title") or f"Binary issue in {Path(lib_name).name}",
                        severity=severity,
                        confidence="high",
                        platform=platform,
                        layer="binary",
                        description=desc,
                        evidence=desc,
                        file_path=lib_name,
                        extra_secrets=extra_secrets,
                    )
                )

    block = raw_report.get("binary_analysis")
    if isinstance(block, dict) and "findings" in block:
        nested = block.get("findings")
        if isinstance(nested, list):
            _emit_from_list(nested)
        elif isinstance(nested, dict):
            _emit_from_dict(nested, "mobsf_binary", "Binary")
    elif isinstance(block, list):
        _emit_from_list(block)
    elif isinstance(block, dict):
        # iOS Mach-O hardening dict format.
        _emit_from_dict(block, "mobsf_binary", "Mach-O")

    # MobSF v4 separates iOS Mach-O checks into macho_analysis.
    macho_block = raw_report.get("macho_analysis")
    if isinstance(macho_block, dict):
        _emit_from_dict(macho_block, "mobsf_binary", "Mach-O")

    # MobSF v4 iOS embedded dynamic libraries (dylib_analysis).
    dylib_block = raw_report.get("dylib_analysis")
    if isinstance(dylib_block, list):
        for entry in dylib_block[:20]:
            if not isinstance(entry, dict):
                continue
            dylib_name = str(entry.get("name") or entry.get("file") or "embedded.dylib")
            _emit_from_dict(entry, "mobsf_dylib", "Dylib", file_label=dylib_name)

    return findings


def _extract_ios_config_findings(
    raw_report: dict[str, Any],
    extra_secrets: Sequence[str],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for key, list_key, prefix in (
        ("ats_analysis", "ats_findings", "mobsf_ats"),
        ("plist_analysis", "plist_findings", "mobsf_plist"),
    ):
        block = raw_report.get(key)
        items: list[Any] = []
        if isinstance(block, dict):
            nested = block.get(list_key) or block.get("findings")
            if isinstance(nested, list):
                items = nested
        elif isinstance(block, list):
            items = block

        for idx, entry in enumerate(items):
            if not isinstance(entry, dict):
                continue
            severity = _normalize_severity(entry.get("severity"), default="medium")
            if severity is None:
                continue
            issue = entry.get("issue") or entry.get("title") or f"{prefix}_{idx}"
            desc = entry.get("description") or issue
            findings.append(
                _make_finding(
                    rule_id=f"{prefix}_{idx}",
                    title=issue,
                    severity=severity,
                    confidence="high",
                    platform="ios",
                    layer="config",
                    description=desc,
                    evidence=desc,
                    file_path="Info.plist",
                    extra_secrets=extra_secrets,
                )
            )
    return findings


def _extract_certificate_findings(
    raw_report: dict[str, Any],
    platform: str,
    extra_secrets: Sequence[str],
    hardening_passed: Optional[list[str]] = None,
) -> list[dict[str, Any]]:
    block = raw_report.get("certificate_analysis")
    if not isinstance(block, dict):
        return []
    items = block.get("certificate_findings")
    if not isinstance(items, list):
        return []

    findings: list[dict[str, Any]] = []
    for idx, entry in enumerate(items):
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            raw_sev = entry[0]
            desc = entry[1]
            title = entry[2] if len(entry) >= 3 else "Certificate Finding"
        elif isinstance(entry, dict):
            raw_sev = entry.get("severity")
            desc = entry.get("description") or entry.get("title") or ""
            title = entry.get("title") or "Certificate Finding"
        else:
            continue
        severity = _normalize_severity(raw_sev, default="info")
        if severity is None:
            continue
        if _is_passing_hardening_note(str(title), {"description": desc}, severity):
            if hardening_passed is not None:
                label = f"{title}: {_clean_text(str(desc), limit=120)}"
                if label not in hardening_passed:
                    hardening_passed.append(label)
            continue
        findings.append(
            _make_finding(
                rule_id=f"mobsf_cert_{idx}",
                title=title,
                severity=severity,
                confidence="high",
                platform=platform,
                layer="binary",
                description=desc,
                evidence=desc,
                file_path=str(raw_report.get("file_name") or "") or None,
                extra_secrets=extra_secrets,
            )
        )
    return findings


def _extract_permission_findings(
    raw_report: dict[str, Any],
    platform: str,
    extra_secrets: Sequence[str],
) -> list[dict[str, Any]]:
    if platform != "android":
        return []
    perms = raw_report.get("permissions")
    if not isinstance(perms, dict):
        return []
    findings: list[dict[str, Any]] = []
    for perm_name in sorted(perms.keys()):
        spec = HIGH_RISK_ANDROID_PERMISSIONS.get(str(perm_name))
        if spec is None:
            continue
        severity, reason = spec
        findings.append(
            _make_finding(
                rule_id=f"mobsf_permission_{perm_name.rsplit('.', 1)[-1].lower()}",
                title=f"High-risk permission: {perm_name.rsplit('.', 1)[-1]}",
                severity=severity,
                confidence="high",
                platform="android",
                layer="config",
                description=f"AndroidManifest.xml requests {perm_name}. {reason}",
                evidence=perm_name,
                file_path="AndroidManifest.xml",
                component=perm_name,
                extra_secrets=extra_secrets,
            )
        )
    return findings


def _extract_tracker_findings(
    raw_report: dict[str, Any],
    platform: str,
    extra_secrets: Sequence[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    block = raw_report.get("trackers")
    if not isinstance(block, dict):
        return [], {"detected": 0, "total_trackers": 0, "names": []}
    items = block.get("trackers")
    if not isinstance(items, list) or not items:
        return [], {"detected": int(block.get("detected_trackers") or 0), "total_trackers": int(block.get("total_trackers") or 0), "names": []}
    names: list[str] = []
    for entry in items:
        if isinstance(entry, dict) and entry.get("name"):
            names.append(str(entry["name"]))
    unique_names = sorted(set(names))
    summary = {
        "detected": len(unique_names),
        "total_trackers": int(block.get("total_trackers") or 0),
        "names": unique_names[:MAX_LIST_SUMMARY],
    }
    if not unique_names:
        return [], summary
    listed = ", ".join(unique_names[:10])
    if len(unique_names) > 10:
        listed += f" (+{len(unique_names) - 10} more)"
    return [
        _make_finding(
            rule_id="mobsf_privacy_trackers",
            title=f"Embedded tracking SDKs detected ({len(unique_names)})",
            severity="low",
            confidence="medium",
            platform=platform,
            layer="config",
            description=(
                f"MobSF identified {len(unique_names)} tracking or analytics SDK(s): {listed}. "
                "Confirm user consent, privacy labels, and data-sharing disclosures cover each SDK."
            ),
            evidence=listed,
            file_path=str(raw_report.get("file_name") or "") or None,
            extra_secrets=extra_secrets,
        )
    ], summary


def _extract_network_exposure_findings(
    raw_report: dict[str, Any],
    platform: str,
    extra_secrets: Sequence[str],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    cleartext_urls: list[str] = []
    urls_block = raw_report.get("urls")
    if isinstance(urls_block, list):
        for entry in urls_block:
            candidates = entry.get("urls") if isinstance(entry, dict) else [entry]
            if not isinstance(candidates, list):
                continue
            for raw_url in candidates:
                url = str(raw_url).strip()
                if not url.lower().startswith("http://"):
                    continue
                host = (urllib.parse.urlparse(url).hostname or "").lower()
                if not host or host in IGNORED_CLEARTEXT_HOSTS:
                    continue
                cleartext_urls.append(_scrub_extra_secrets(redact_secrets(url), extra_secrets))
    unique_http = sorted(set(cleartext_urls))
    if unique_http:
        sample = ", ".join(unique_http[:8])
        if len(unique_http) > 8:
            sample += f" (+{len(unique_http) - 8} more)"
        findings.append(
            _make_finding(
                rule_id="mobsf_cleartext_http_urls",
                title=f"Plaintext HTTP URLs found in app ({len(unique_http)})",
                severity="medium",
                confidence="low",
                platform=platform,
                layer="source",
                description=(
                    "Unencrypted http:// URLs were extracted from the binary. Confirm whether any live API "
                    "or web request uses HTTP instead of HTTPS."
                ),
                evidence=sample,
                file_path=str(raw_report.get("file_name") or "") or None,
                extra_secrets=extra_secrets,
            )
        )

    fb_block = raw_report.get("firebase_urls")
    fb_urls: list[str] = []
    if isinstance(fb_block, list):
        for entry in fb_block:
            if isinstance(entry, dict) and entry.get("open") is True:
                fb_urls.append(_scrub_extra_secrets(redact_secrets(str(entry.get("url") or "")), extra_secrets))
    unique_fb = sorted(u for u in set(fb_urls) if u)
    if unique_fb:
        findings.append(
            _make_finding(
                rule_id="mobsf_firebase_open_db",
                title="Publicly readable Firebase database URL reported",
                severity="high",
                confidence="medium",
                platform=platform,
                layer="network",
                description="MobSF reported an open Firebase Realtime Database endpoint. Review Firebase security rules immediately.",
                evidence=", ".join(unique_fb[:5]),
                file_path=str(raw_report.get("file_name") or "") or None,
                extra_secrets=extra_secrets,
            )
        )
    return findings


def _extract_browsable_findings(
    raw_report: dict[str, Any],
    extra_secrets: Sequence[str],
) -> list[dict[str, Any]]:
    block = raw_report.get("browsable_activities")
    if not isinstance(block, dict) or not block:
        return []
    custom_schemes: list[str] = []
    for activity, info in sorted(block.items()):
        if not isinstance(info, dict):
            continue
        schemes = info.get("schemes") or []
        for s in schemes:
            sl = str(s).strip().lower()
            if sl and sl not in ("http", "https"):
                custom_schemes.append(f"{sl}:// ({activity})")
    if not custom_schemes:
        return []
    sample = ", ".join(sorted(set(custom_schemes))[:8])
    return [
        _make_finding(
            rule_id="mobsf_browsable_custom_scheme",
            title=f"Custom URL scheme deep links registered ({len(set(custom_schemes))})",
            severity="low",
            confidence="medium",
            platform="android",
            layer="config",
            description=(
                "Custom URL schemes can be registered by other installed apps. Use verified HTTPS App Links "
                "for sign-in callbacks or sensitive actions."
            ),
            evidence=sample,
            file_path="AndroidManifest.xml",
            extra_secrets=extra_secrets,
        )
    ]


def _summarize_permissions(raw_report: dict[str, Any]) -> dict[str, Any]:
    perms = raw_report.get("permissions")
    if isinstance(perms, dict):
        total = len(perms)
        dangerous = sorted(
            str(name)
            for name, meta in perms.items()
            if isinstance(meta, dict)
            and any(tag in str(meta.get("status", "")).lower() for tag in ("dangerous", "warning", "high"))
        )
    elif isinstance(perms, list):
        total = len(perms)
        dangerous = []
    else:
        return {"total": 0, "dangerous_count": 0, "dangerous": [], "truncated": False}

    return {
        "total": total,
        "dangerous_count": len(dangerous),
        "dangerous": dangerous[:MAX_LIST_SUMMARY],
        "truncated": len(dangerous) > MAX_LIST_SUMMARY,
    }


def _summarize_domains(raw_report: dict[str, Any]) -> dict[str, Any]:
    domains = raw_report.get("domains")
    if isinstance(domains, dict):
        names = sorted(str(d) for d in domains.keys())
        malicious = sorted(
            str(d)
            for d, meta in domains.items()
            if isinstance(meta, dict)
            and (str(meta.get("bad", "")).lower() == "yes" or meta.get("malicious") is True)
        )
    elif isinstance(domains, list):
        names = sorted(str(d) for d in domains)
        malicious = []
    else:
        return {"total": 0, "malicious_count": 0, "malicious": [], "sample": [], "truncated": False}

    return {
        "total": len(names),
        "malicious_count": len(malicious),
        "malicious": malicious[:MAX_LIST_SUMMARY],
        "sample": names[:MAX_DOMAIN_SAMPLE],
        "truncated": len(names) > MAX_DOMAIN_SAMPLE or len(malicious) > MAX_LIST_SUMMARY,
    }


def _finalize_envelope(
    *,
    mode: str,
    app_info: dict[str, Any],
    scorecard: dict[str, Any],
    raw_findings: list[dict[str, Any]],
    gaps: list[str],
    max_findings: int,
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    if max_findings < 0:
        raise ValueError(f"max_findings must be non-negative, got {max_findings}")

    sorted_findings = sorted(
        raw_findings,
        key=lambda f: (
            SEVERITY_RANK.get(f["severity"], 99),
            f["rule_id"],
            f["location"]["file"] or "",
            f["title"],
        ),
    )
    total_raw = len(sorted_findings)
    if total_raw > max_findings:
        # Pass 1: pick one representative per distinct rule_id across severity tiers
        # so high-volume rules (such as raw secrets) never starve lower-severity findings.
        kept: list[dict[str, Any]] = []
        remaining = max_findings
        tier_buckets: dict[int, dict[str, list[dict[str, Any]]]] = {}
        for item in sorted_findings:
            rank = SEVERITY_RANK.get(item["severity"], 99)
            rule_buckets = tier_buckets.setdefault(rank, {})
            rule_buckets.setdefault(item["rule_id"], []).append(item)

        ordered_ranks = sorted(tier_buckets.keys())
        for rank in ordered_ranks:
            if remaining <= 0:
                break
            for rule_id in sorted(tier_buckets[rank].keys()):
                if remaining <= 0:
                    break
                kept.append(tier_buckets[rank][rule_id][0])
                remaining -= 1

        # Pass 2: fill remaining budget severity-first round-robin across rules.
        for rank in ordered_ranks:
            if remaining <= 0:
                break
            rule_buckets = tier_buckets[rank]
            round_idx = 1
            while remaining > 0:
                picked_any = False
                for rule_id in sorted(rule_buckets.keys()):
                    items = rule_buckets[rule_id]
                    if round_idx < len(items):
                        kept.append(items[round_idx])
                        remaining -= 1
                        picked_any = True
                        if remaining <= 0:
                            break
                if not picked_any:
                    break
                round_idx += 1
        kept.sort(
            key=lambda f: (
                SEVERITY_RANK.get(f["severity"], 99),
                f["rule_id"],
                f["location"]["file"] or "",
                f["title"],
            )
        )
    else:
        kept = sorted_findings
    truncated = total_raw > len(kept)

    if truncated:
        gaps = list(gaps) + [
            f"Findings capped at {max_findings} of {total_raw} raw MobSF findings (sorted by severity)."
        ]

    by_severity = {level: 0 for level in SEVERITY_ORDER}
    for item in kept:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1

    envelope: dict[str, Any] = {
        "tool": "mobsf",
        "mode": mode,
        "app_info": app_info,
        "scorecard": scorecard,
        "findings": kept,
        "gaps": gaps,
        "truncated": truncated,
        "total_raw_findings": total_raw,
        "stats": {
            "total_raw_findings": total_raw,
            "returned_findings": len(kept),
            "truncated": truncated,
            "by_severity": by_severity,
        },
    }
    if extra:
        envelope.update(extra)
    return envelope


def distill_static_report(
    raw_report: dict[str, Any],
    scorecard: Optional[dict[str, Any]] = None,
    max_findings: int = DEFAULT_MAX_FINDINGS,
    max_generic_secrets: int = MAX_GENERIC_SECRET_FINDINGS,
    scan_depth: str = "standard",
) -> dict[str, Any]:
    """Distill a raw MobSF static JSON report into a compact, redacted envelope."""
    report = raw_report if isinstance(raw_report, dict) else {}
    gaps: list[str] = []
    if not report:
        gaps.append("Static report payload was empty.")

    platform = _infer_static_platform(report)
    app_info = _extract_app_info(report, platform)
    scorecard_summary = _extract_scorecard(report, scorecard)
    secret_entries, extra_secrets = _collect_raw_secrets(report)

    hardening_passed: list[str] = []
    findings: list[dict[str, Any]] = []
    findings.extend(_extract_manifest_findings(report, extra_secrets))
    findings.extend(_extract_network_security_findings(report, extra_secrets))
    findings.extend(_extract_code_analysis_findings(report, platform, extra_secrets))
    findings.extend(_extract_binary_analysis_findings(report, platform, extra_secrets, hardening_passed))
    findings.extend(_extract_ios_config_findings(report, extra_secrets))
    findings.extend(_extract_certificate_findings(report, platform, extra_secrets, hardening_passed))
    findings.extend(_extract_permission_findings(report, platform, extra_secrets))
    tracker_findings, trackers_summary = _extract_tracker_findings(report, platform, extra_secrets)
    findings.extend(tracker_findings)
    findings.extend(_extract_network_exposure_findings(report, platform, extra_secrets))
    findings.extend(_extract_browsable_findings(report, extra_secrets))

    seen_secrets: set[tuple[str, Optional[str], str]] = set()
    structured_secrets: list[tuple[str, Optional[str], str]] = []
    generic_secrets: list[tuple[str, Optional[str], str]] = []
    filtered_lookup_count = 0
    for raw_secret, file_path, rule in secret_entries:
        dedupe_key = (raw_secret, file_path, rule)
        if dedupe_key in seen_secrets:
            continue
        seen_secrets.add(dedupe_key)
        if _is_structured_secret(raw_secret, rule):
            structured_secrets.append(dedupe_key)
        elif _is_trivial_lookup_sequence(raw_secret):
            filtered_lookup_count += 1
        else:
            generic_secrets.append(dedupe_key)

    capped_generic_count = max(0, len(generic_secrets) - max_generic_secrets)
    kept_generic = generic_secrets[:max_generic_secrets]
    if filtered_lookup_count:
        gaps.append(
            f"Filtered {filtered_lookup_count} trivial hex or alphabet lookup sequence(s) from generic MobSF secret candidates."
        )
    if capped_generic_count:
        gaps.append(
            f"Generic MobSF secret candidates capped at {max_generic_secrets} of {len(generic_secrets)} (structured secrets kept)."
        )

    for raw_secret, file_path, rule in structured_secrets + kept_generic:
        masked = _mask_secret(raw_secret)
        findings.append(
            _make_finding(
                rule_id=rule,
                title="Hardcoded Secret Detected",
                severity="high",
                confidence="medium",
                platform=platform,
                layer="source",
                description=f"MobSF flagged a potential hardcoded secret: {masked}",
                evidence=masked,
                file_path=file_path,
            )
        )

    return _finalize_envelope(
        mode="static",
        app_info=app_info,
        scorecard=scorecard_summary,
        raw_findings=findings,
        gaps=gaps,
        max_findings=max_findings,
        extra={
            "scan_depth": scan_depth,
            "permissions_summary": _summarize_permissions(report),
            "domains_summary": _summarize_domains(report),
            "trackers_summary": trackers_summary,
            "hardening_passed": hardening_passed[:40],
        },
    )


def _extract_tls_findings(tls_tests: dict[str, Any]) -> list[dict[str, Any]]:
    flag_specs = (
        (
            "tls_misconfiguration",
            "mobsf_tls_misconfiguration",
            "TLS Misconfiguration Detected",
            "high",
            "MobSF TLS tests reported a TLS configuration weakness.",
        ),
        (
            "no_tls_pin_or_transparency",
            "mobsf_tls_no_pinning",
            "No TLS Pinning or Certificate Transparency",
            "medium",
            "MobSF TLS tests did not detect certificate pinning or transparency enforcement.",
        ),
        (
            "pin_or_transparency_bypassed",
            "mobsf_tls_pin_bypassed",
            "TLS Pinning or Transparency Bypassed",
            "high",
            "MobSF TLS tests bypassed certificate pinning or transparency checks.",
        ),
        (
            "has_cleartext",
            "mobsf_tls_cleartext",
            "Cleartext Traffic Permitted",
            "high",
            "MobSF TLS tests observed or permitted cleartext HTTP traffic.",
        ),
    )

    findings: list[dict[str, Any]] = []
    for key, rule_id, title, severity, desc in flag_specs:
        if tls_tests.get(key) is True:
            findings.append(
                _make_finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    confidence="high",
                    platform="android",
                    layer="dynamic",
                    description=desc,
                    evidence=f"{key}=true",
                    component="tls",
                )
            )
    return findings


def _iter_dynamic_log_lines(raw_dynamic: dict[str, Any]) -> tuple[list[str], bool]:
    logs = raw_dynamic.get("logs") or raw_dynamic.get("logcat")
    if isinstance(logs, str):
        lines = logs.splitlines()
    elif isinstance(logs, list):
        lines = [str(item) for item in logs]
    else:
        return [], False
    truncated = len(lines) > MAX_DYNAMIC_LOG_LINES
    return lines[:MAX_DYNAMIC_LOG_LINES], truncated


def _is_cleartext_interesting(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "http":
        return False
    host = (parsed.hostname or "").lower()
    if not host or host in IGNORED_CLEARTEXT_HOSTS:
        return False
    return True


def distill_dynamic_report(
    raw_dynamic: dict[str, Any],
    tls_tests: Optional[dict[str, Any]] = None,
    max_findings: int = DEFAULT_MAX_FINDINGS,
) -> dict[str, Any]:
    """Distill a raw MobSF dynamic JSON report and TLS test results safely."""
    report = raw_dynamic if isinstance(raw_dynamic, dict) else {}
    gaps: list[str] = []
    if not report:
        gaps.append("Dynamic report payload was empty.")

    effective_tls = tls_tests if isinstance(tls_tests, dict) else report.get("tls_tests")
    if not isinstance(effective_tls, dict):
        gaps.append("TLS tests were not provided.")
        effective_tls = None
    else:
        tls_error = effective_tls.get("error")
        has_tls_error = bool(tls_error.strip()) if isinstance(tls_error, str) else bool(tls_error)
        tls_status = str(effective_tls.get("status") or "").strip().lower()
        if has_tls_error or tls_status == "error":
            err_detail = _clean_text(
                tls_error if has_tls_error else (effective_tls.get("message") or "unknown error"),
                limit=300,
            )
            gaps.append(f"MobSF TLS tests returned an error payload: {err_detail}")
            effective_tls = None

    app_info = _extract_app_info(report, "android")
    secret_entries, extra_secrets = _collect_raw_secrets(report)
    findings: list[dict[str, Any]] = []

    if effective_tls is not None:
        findings.extend(_extract_tls_findings(effective_tls))

    log_lines, logs_truncated = _iter_dynamic_log_lines(report)
    if logs_truncated:
        gaps.append(f"Dynamic logs scanned only the first {MAX_DYNAMIC_LOG_LINES} lines.")
    log_secret_hits: list[str] = []
    for line in log_lines:
        redacted = redact_secrets(line)
        redacted = _scrub_extra_secrets(redacted, extra_secrets)
        if redacted != line:
            log_secret_hits.append(redacted)
    if log_secret_hits:
        sample_lines = log_secret_hits[:MAX_LOG_SECRET_SAMPLE]
        remainder = len(log_secret_hits) - len(sample_lines)
        evidence_text = " | ".join(sample_lines)
        if remainder > 0:
            evidence_text += f" (+{remainder} more lines)"
        findings.append(
            _make_finding(
                rule_id="mobsf_dynamic_log_secret",
                title=f"Sensitive Data Exposed in Runtime Logs ({len(log_secret_hits)} hit(s))",
                severity="high",
                confidence="medium",
                platform="android",
                layer="dynamic",
                description=(
                    f"Runtime log output contained {len(log_secret_hits)} line(s) matching "
                    "secret or credential patterns (redacted)."
                ),
                evidence=evidence_text,
                component="logcat",
                extra_secrets=extra_secrets,
                center_on_redaction=True,
            )
        )

    file_analysis = report.get("file_analysis")
    if isinstance(file_analysis, list):
        for idx, entry in enumerate(file_analysis):
            if not isinstance(entry, dict):
                continue
            issue = str(entry.get("issue") or f"Runtime file analysis issue {idx}")
            files = entry.get("files") if isinstance(entry.get("files"), list) else []
            first_file: Optional[str] = None
            evidence_parts: list[str] = []
            for fitem in files[:MAX_FILES_PER_CODE_FINDING]:
                if isinstance(fitem, dict):
                    fname = fitem.get("file") or fitem.get("path")
                    if fname and first_file is None:
                        first_file = str(fname)
                    snippet = fitem.get("evidence") or fitem.get("value") or fname
                    if snippet:
                        evidence_parts.append(str(snippet))
                elif fitem:
                    if first_file is None:
                        first_file = str(fitem)
                    evidence_parts.append(str(fitem))
            if len(files) > MAX_FILES_PER_CODE_FINDING:
                evidence_parts.append(f"(+{len(files) - MAX_FILES_PER_CODE_FINDING} more files)")
            findings.append(
                _make_finding(
                    rule_id="mobsf_dynamic_file_analysis",
                    title=issue,
                    severity="high" if "secret" in issue.lower() or "key" in issue.lower() else "medium",
                    confidence="medium",
                    platform="android",
                    layer="dynamic",
                    description=issue,
                    evidence="; ".join(evidence_parts) if evidence_parts else issue,
                    file_path=first_file,
                    component="storage",
                    extra_secrets=extra_secrets,
                )
            )

    for storage_key in ("shared_prefs", "xml", "sqlite_db", "databases"):
        block = report.get(storage_key)
        if not isinstance(block, dict):
            continue
        for fname, content in block.items():
            text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=True)
            redacted = redact_secrets(text)
            if storage_key in ("shared_prefs", "xml"):
                redacted = _redact_xml_secrets(redacted)
            redacted = _scrub_extra_secrets(redacted, extra_secrets)
            if redacted != text:
                findings.append(
                    _make_finding(
                        rule_id=f"mobsf_dynamic_{storage_key}_secret",
                        title=f"Secret Pattern in {storage_key}",
                        severity="high",
                        confidence="medium",
                        platform="android",
                        layer="dynamic",
                        description=f"App storage ({storage_key}) contained a secret or credential value (redacted).",
                        evidence=redacted,
                        file_path=str(fname),
                        component=storage_key,
                        extra_secrets=extra_secrets,
                        center_on_redaction=True,
                    )
                )

    clipboard = report.get("clipboard")
    if isinstance(clipboard, list):
        for entry in clipboard[:MAX_LIST_SUMMARY]:
            text = str(entry)
            if text.strip():
                findings.append(
                    _make_finding(
                        rule_id="mobsf_dynamic_clipboard_secret",
                        title="Clipboard Data Captured During Runtime",
                        severity="medium",
                        confidence="medium",
                        platform="android",
                        layer="dynamic",
                        description="Application wrote data to the system clipboard (value redacted).",
                        evidence=_mask_secret(text),
                        component="clipboard",
                    )
                )

    urls = report.get("urls")
    if isinstance(urls, list):
        seen_urls: set[str] = set()
        raw_url_items: list[str] = []
        for entry in urls:
            if isinstance(entry, dict):
                nested_urls = entry.get("urls")
                if isinstance(nested_urls, list):
                    raw_url_items.extend(str(u) for u in nested_urls)
                elif entry.get("url"):
                    raw_url_items.append(str(entry["url"]))
            elif entry:
                raw_url_items.append(str(entry))
        for raw_url in raw_url_items:
            url_str = raw_url.strip()
            if not url_str or url_str in seen_urls or not _is_cleartext_interesting(url_str):
                continue
            seen_urls.add(url_str)
            findings.append(
                _make_finding(
                    rule_id="mobsf_dynamic_cleartext_url",
                    title="Cleartext HTTP Endpoint Observed",
                    severity="medium",
                    confidence="high",
                    platform="android",
                    layer="dynamic",
                    description="Dynamic analysis observed a non-loopback cleartext http:// URL.",
                    evidence=url_str,
                    component="network",
                    extra_secrets=extra_secrets,
                )
            )

    domains = report.get("domains")
    if isinstance(domains, dict):
        for domain, meta in sorted(domains.items()):
            if isinstance(meta, dict) and (
                str(meta.get("bad", "")).lower() == "yes" or meta.get("malicious") is True
            ):
                findings.append(
                    _make_finding(
                        rule_id="mobsf_dynamic_malicious_domain",
                        title=f"Flagged Domain Contacted: {domain}",
                        severity="high",
                        confidence="medium",
                        platform="android",
                        layer="dynamic",
                        description=f"MobSF marked runtime domain {domain} as malicious.",
                        evidence=f"domain={domain}",
                        component="network",
                        extra_secrets=extra_secrets,
                    )
                )

    droidmon = report.get("droidmon")
    if isinstance(droidmon, dict):
        sensitive_cats = frozenset({"crypto", "ssl", "tls", "pinning", "webview", "reflection", "dexclassloader"})
        for category, calls in sorted(droidmon.items()):
            if not isinstance(calls, list) or not calls:
                continue
            sample = [str(c) for c in calls[:5]]
            ev = "; ".join(sample)
            if len(calls) > 5:
                ev += f" (+{len(calls) - 5} more calls)"
            cat_slug = re.sub(r"[^a-z0-9_]+", "_", str(category).lower()).strip("_") or "event"
            findings.append(
                _make_finding(
                    rule_id=f"mobsf_dynamic_api_{cat_slug}",
                    title=f"Runtime API Activity: {category}",
                    severity="medium" if cat_slug in sensitive_cats else "info",
                    confidence="medium",
                    platform="android",
                    layer="dynamic",
                    description=f"Dynamic instrumentation captured {len(calls)} {category} API call(s).",
                    evidence=ev,
                    component=f"api:{cat_slug}",
                    extra_secrets=extra_secrets,
                )
            )

    android_api = report.get("android_api")
    if isinstance(android_api, dict):
        for api_rule, entry in sorted(android_api.items()):
            if not isinstance(entry, dict):
                continue
            meta = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
            desc = meta.get("description") or entry.get("description") or f"Dynamic API usage: {api_rule}"
            sev = _normalize_severity(meta.get("severity") or entry.get("severity"), default="info")
            if sev is None:
                continue
            files_obj = entry.get("files")
            file_list = sorted(str(k) for k in files_obj.keys()) if isinstance(files_obj, dict) else []
            ev = ", ".join(file_list[:MAX_FILES_PER_CODE_FINDING]) if file_list else str(desc)
            findings.append(
                _make_finding(
                    rule_id=f"mobsf_dynamic_{api_rule}",
                    title=meta.get("title") or str(api_rule).replace("_", " ").title(),
                    severity=sev,
                    confidence="medium",
                    platform="android",
                    layer="dynamic",
                    description=desc,
                    evidence=ev,
                    file_path=file_list[0] if file_list else None,
                    component="api",
                    extra_secrets=extra_secrets,
                )
            )

    exported = report.get("exported_activity_tester")
    if isinstance(exported, dict):
        for activity, status in sorted(exported.items()):
            if status and str(status).lower() not in ("failed", "not_launched", "false"):
                findings.append(
                    _make_finding(
                        rule_id="mobsf_dynamic_exported_activity",
                        title="Exported Activity Launched Dynamically",
                        severity="medium",
                        confidence="high",
                        platform="android",
                        layer="dynamic",
                        description=f"Dynamic analysis launched exported activity {activity}.",
                        evidence=f"{activity}: {status}",
                        component=str(activity),
                        extra_secrets=extra_secrets,
                    )
                )

    for raw_secret, file_path, rule in secret_entries:
        masked = _mask_secret(raw_secret)
        findings.append(
            _make_finding(
                rule_id=rule,
                title="Hardcoded Secret Observed Dynamically",
                severity="high",
                confidence="medium",
                platform="android",
                layer="dynamic",
                description=f"MobSF flagged a secret during dynamic analysis: {masked}",
                evidence=masked,
                file_path=file_path,
            )
        )

    return _finalize_envelope(
        mode="dynamic",
        app_info=app_info,
        scorecard={},
        raw_findings=findings,
        gaps=gaps,
        max_findings=max_findings,
    )


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    target = path.expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def _build_client(args: argparse.Namespace) -> MobSFClient:
    return MobSFClient(
        base_url=args.mobsf_url,
        api_key=args.api_key,
        timeout=args.timeout if args.timeout is not None else DEFAULT_TIMEOUT,
    )


def _cmd_health(args: argparse.Namespace) -> int:
    client = _build_client(args)
    data = client.health()
    summary = {
        "url": client.base_url,
        "reachable": True,
        "authenticated": True,
        "scan_count": data.get("count", len(data.get("content", [])) if isinstance(data.get("content"), list) else 0),
    }
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0


def _resolve_depth_params(args: argparse.Namespace) -> tuple[str, int, int, float]:
    depth = getattr(args, "depth", "standard") or "standard"
    d_max, d_secrets, d_timeout = DEPTH_DEFAULTS[depth]
    max_findings = args.max_findings if args.max_findings is not None else d_max
    timeout = args.timeout if args.timeout is not None else d_timeout
    return depth, max_findings, d_secrets, timeout


def _cmd_static_scan(args: argparse.Namespace) -> int:
    depth, max_findings, max_generic_secrets, timeout = _resolve_depth_params(args)
    args.timeout = timeout
    client = _build_client(args)
    target = Path(args.file).expanduser().resolve()
    out_dir = Path(args.out).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    with tempfile.TemporaryDirectory(prefix="bullet-mobsf-") as tmp:
        upload_path = target
        if target.is_dir():
            upload_path = zip_source_directory(target, Path(tmp) / f"{target.name}.zip")

        upload_resp = client.upload(upload_path)
        file_hash = str(upload_resp.get("hash") or "").strip()
        if not file_hash:
            raise MobSFError("MobSF upload response did not include a scan hash.")

        try:
            client.scan(
                file_hash,
                scan_type=upload_resp.get("scan_type"),
                file_name=upload_resp.get("file_name") or upload_path.name,
                re_scan=bool(args.re_scan),
            )
            raw_report = client.report_json(file_hash)

            scorecard_data: Optional[dict[str, Any]] = None
            scorecard_gap: Optional[str] = None
            try:
                scorecard_data = client.scorecard(file_hash)
            except MobSFError as exc:
                scorecard_gap = f"MobSF scorecard unavailable: {exc}"

            distilled = distill_static_report(
                raw_report,
                scorecard=scorecard_data,
                max_findings=max_findings,
                max_generic_secrets=max_generic_secrets,
                scan_depth=depth,
            )
            if scorecard_gap:
                distilled["gaps"].append(scorecard_gap)

            distilled_path = _write_json(out_dir / "mobsf-distilled.json", distilled)
            if args.save_raw:
                _write_json(out_dir / "mobsf-raw-report.json", raw_report)
                if scorecard_data is not None:
                    _write_json(out_dir / "mobsf-scorecard.json", scorecard_data)
        finally:
            if args.cleanup:
                try:
                    client.delete_scan(file_hash)
                except MobSFError as exc:
                    safe_exc = _sanitize_error_text(str(exc), client._api_key)
                    print(
                        f"warning: MobSF cleanup failed for {file_hash}: {safe_exc}",
                        file=sys.stderr,
                    )

    summary = {
        "hash": file_hash,
        "out_file": str(distilled_path),
        "total_raw_findings": distilled["total_raw_findings"],
        "returned_findings": len(distilled["findings"]),
        "truncated": distilled["truncated"],
    }
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0


def _cmd_dynamic_status(args: argparse.Namespace) -> int:
    client = _build_client(args)
    data = client.dynamic_get_apps()
    sys.stdout.write(json.dumps(data, indent=2) + "\n")
    return 0


def _cmd_dynamic_run(args: argparse.Namespace) -> int:
    depth, max_findings, _max_generic_secrets, timeout = _resolve_depth_params(args)
    args.timeout = timeout
    client = _build_client(args)
    file_hash = _require_hash(args.hash)
    out_arg = Path(args.out).expanduser().resolve()
    out_path = out_arg if out_arg.suffix.lower() == ".json" else out_arg / "mobsf-dynamic-distilled.json"

    tls_data: Optional[dict[str, Any]] = None
    tls_gap: Optional[str] = None
    stop_gap: Optional[str] = None

    client.dynamic_start(file_hash)
    try:
        if not args.skip_tls_tests:
            try:
                tls_data = client.dynamic_tls_tests(file_hash)
            except MobSFError as exc:
                tls_gap = f"MobSF TLS tests failed: {exc}"
    finally:
        try:
            client.dynamic_stop(file_hash)
        except MobSFError as exc:
            stop_gap = f"MobSF dynamic stop failed: {exc}"

    raw_dynamic = client.dynamic_report_json(file_hash)
    distilled = distill_dynamic_report(
        raw_dynamic,
        tls_tests=tls_data,
        max_findings=max_findings,
    )
    distilled["scan_depth"] = depth
    if tls_gap:
        distilled["gaps"].append(tls_gap)
    if stop_gap:
        distilled["gaps"].append(stop_gap)

    written = _write_json(out_path, distilled)
    summary = {
        "hash": file_hash,
        "out_file": str(written),
        "total_raw_findings": distilled["total_raw_findings"],
        "returned_findings": len(distilled["findings"]),
        "truncated": distilled["truncated"],
    }
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0


def _cmd_cleanup(args: argparse.Namespace) -> int:
    client = _build_client(args)
    result = client.delete_scan(args.hash)
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--mobsf-url",
        default=os.environ.get("MOBSF_URL") or DEFAULT_MOBSF_URL,
        help=f"MobSF base URL (defaults to MOBSF_URL or {DEFAULT_MOBSF_URL}).",
    )
    common.add_argument(
        "--api-key",
        default=os.environ.get("MOBSF_API_KEY", ""),
        help="MobSF API key. Prefer setting MOBSF_API_KEY in the environment instead of passing on CLI.",
    )
    common.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=f"HTTP timeout in seconds (overrides --depth default; base default: {DEFAULT_TIMEOUT}).",
    )

    parser = argparse.ArgumentParser(
        description="MobSF REST API v1 client and token-safe report distiller for bullet-audit."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    health_p = subparsers.add_parser("health", parents=[common], help="Check MobSF reachability and API key.")
    health_p.set_defaults(func=_cmd_health)

    static_p = subparsers.add_parser(
        "static-scan",
        parents=[common],
        help="Upload an artifact or zipped source directory, scan it, and write a distilled JSON report.",
    )
    static_p.add_argument("--file", required=True, help="Path to mobile binary or source directory.")
    static_p.add_argument("--out", required=True, help="Directory for mobsf-distilled.json output.")
    static_p.add_argument(
        "--depth",
        choices=VALID_DEPTHS,
        default="standard",
        help="Scan depth level: quick, standard (default), or deep.",
    )
    static_p.add_argument(
        "--max-findings",
        type=int,
        default=None,
        help=f"Maximum distilled findings to retain (overrides --depth default; standard: {DEFAULT_MAX_FINDINGS}).",
    )
    static_p.add_argument("--re-scan", action="store_true", help="Force MobSF to re-scan the uploaded hash.")
    static_p.add_argument(
        "--save-raw",
        action="store_true",
        help="Also write unredacted mobsf-raw-report.json and mobsf-scorecard.json.",
    )
    static_p.add_argument(
        "--cleanup",
        action="store_true",
        help="Delete the scan from MobSF after writing the report.",
    )
    static_p.set_defaults(func=_cmd_static_scan)

    dyn_status_p = subparsers.add_parser(
        "dynamic-status",
        parents=[common],
        help="List apps available in MobSF dynamic analyzer.",
    )
    dyn_status_p.set_defaults(func=_cmd_dynamic_status)

    dyn_run_p = subparsers.add_parser(
        "dynamic-run",
        parents=[common],
        help="Run MobSF Android dynamic analysis and TLS tests for a scan hash.",
    )
    dyn_run_p.add_argument("--hash", required=True, help="MobSF scan hash (MD5).")
    dyn_run_p.add_argument("--out", required=True, help="Output directory or .json file path.")
    dyn_run_p.add_argument(
        "--depth",
        choices=VALID_DEPTHS,
        default="standard",
        help="Scan depth level: quick, standard (default), or deep.",
    )
    dyn_run_p.add_argument(
        "--max-findings",
        type=int,
        default=None,
        help=f"Maximum distilled findings to retain (overrides --depth default; standard: {DEFAULT_MAX_FINDINGS}).",
    )
    dyn_run_p.add_argument("--skip-tls-tests", action="store_true", help="Skip /api/v1/android/tls_tests.")
    dyn_run_p.set_defaults(func=_cmd_dynamic_run)

    cleanup_p = subparsers.add_parser(
        "cleanup",
        parents=[common],
        help="Delete a scan hash from MobSF.",
    )
    cleanup_p.add_argument("--hash", required=True, help="MobSF scan hash (MD5) to delete.")
    cleanup_p.set_defaults(func=_cmd_cleanup)

    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    try:
        return int(args.func(args))
    except (MobSFError, FileNotFoundError, NotADirectoryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
