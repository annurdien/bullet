"""Shared pure-stdlib security primitives synced into every Bullet skill.

Provides canonical idempotent secret redaction, untrusted-text sanitization,
guarded XML/ZIP/zlib parsing, cross-origin redirect rejection, proxy-safe HTTP
openers, capped response reading, and atomic 0600 file writes.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
from pathlib import Path
import re
from typing import Any, Callable, Optional, Union
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from xml.parsers import expat
import zipfile
import zlib

# Idempotency guard matching outputs emitted by _mask_value.
_REDACTED_TAIL_RE = re.compile(r"^\s*\(sha256:[0-9a-f]{12}\)")
_REDACTED_VALUE_RE = re.compile(r"^(?:.{1,6}\.\.\..{1,6}|<redacted>|\[redacted\]|-----BEGIN\.\.\.KEY-----)$")
_EXACT_REDACTED_RE = re.compile(
    r"^(?:.{2}\.\.\..{2}|.{4}\.\.\..{4}|<redacted>|\[redacted\]|-----BEGIN\.\.\.KEY-----) \(sha256:[0-9a-f]{12}\)$"
)
_SHA256_MARKER_RE = re.compile(r"\(sha256:[0-9a-f]{12}\)")

# Template variable placeholders that should not be redacted.
_ENV_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Z_][A-Z0-9_]{2,})$"
)

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_OPEN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:\s+[A-Za-z0-9+/=_-]{8,})?"
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"
)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GOOGLE_API_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_STRIPE_KEY_RE = re.compile(r"\b(?:sk_live|sk_test|rk_live|rk_test)_[0-9A-Za-z]{16,}\b")
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")
_AUTH_BEARER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*bearer\s+|bearer\s+)([A-Za-z0-9._~+/=-]{8,})"
)
_AUTH_BASIC_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*basic\s+|basic\s+)([A-Za-z0-9+/=]{8,})"
)
_URL_CREDS_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@?#]+):([^/\s@?#]+)@"
)
_KV_SECRET_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9])((?:[A-Za-z0-9_.-]*_)?(?:password|passwd|pwd|client[_-]?secret|secret[_-]?access[_-]?key|secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key|signing[_-]?key|x-api-key|token))\b(["']?\s*[:=]\s*)(?:"([^"\r\n]{4,})("?)|'([^'\r\n]{4,})('?)|([^\s"',;}\]\)<>&]{4,}))"""
)
_XML_SECRET_RE = re.compile(
    r"""(?is)(<(?:string|item|entry|key)\b[^>]*\bname\s*=\s*["'][^"']*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|token)[^"']*["'][^>]*>)([^<]{4,})(</(?:string|item|entry|key)>)"""
)
_IGNORED_KV_VALUES = frozenset(
    {"true", "false", "null", "none", "undefined", "empty", "placeholder", "example", "changeme", "redacted"}
)

# ANSI CSI / OSC / single-char escape sequences.
_ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
# C0/C1 control characters excluding tab (\x09), LF (\x0a), and CR (\x0d).
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# Unicode bidirectional override/isolate marks and BOM.
_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

_DTD_OR_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def _sha256_prefix(value: str, length: int = 12) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:length]


def _is_already_redacted(text: str, end_pos: int, candidate: str) -> bool:
    if _REDACTED_TAIL_RE.match(text[end_pos:]):
        return True
    stripped = candidate.strip()
    if _EXACT_REDACTED_RE.fullmatch(stripped):
        return True
    if _REDACTED_VALUE_RE.fullmatch(stripped) and "(sha256:" in text[end_pos : end_pos + 28]:
        return True
    return False


def _mask_value(value: str) -> str:
    """Mask a secret as prefix...suffix (sha256:<12>) idempotently."""
    raw = value.strip()
    if not raw:
        return value
    if _EXACT_REDACTED_RE.fullmatch(raw):
        return value
    if raw.startswith("[REDACTED") or raw == "[redacted]":
        return value
    if _ENV_PLACEHOLDER_RE.fullmatch(raw):
        return value
    if raw.startswith("-----BEGIN "):
        return f"-----BEGIN...KEY----- (sha256:{_sha256_prefix(raw)})"
    digest = _sha256_prefix(raw)
    if len(raw) <= 6:
        return f"[redacted] (sha256:{digest})"
    if len(raw) <= 10:
        return f"{raw[:2]}...{raw[-2:]} (sha256:{digest})"
    return f"{raw[:4]}...{raw[-4:]} (sha256:{digest})"


def _redact_kv_match(match: re.Match[str]) -> str:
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
    if _is_already_redacted(match.string, match.end(), stripped):
        return match.group(0)
    if stripped.lower() in _IGNORED_KV_VALUES:
        return match.group(0)
    if _ENV_PLACEHOLDER_RE.fullmatch(stripped):
        return match.group(0)
    if stripped.startswith("$") and re.fullmatch(r"\$[A-Z_][A-Z0-9_]*", stripped):
        return match.group(0)
    return f"{key}{sep}{quote}{_mask_value(stripped)}{close_quote}"


def _redact_xml_match(match: re.Match[str]) -> str:
    open_tag, body, close_tag = match.groups()
    stripped = body.strip()
    if not stripped or _is_already_redacted(stripped, len(stripped), stripped):
        return match.group(0)
    if stripped.lower() in _IGNORED_KV_VALUES or _ENV_PLACEHOLDER_RE.fullmatch(stripped):
        return match.group(0)
    return f"{open_tag}{_mask_value(stripped)}{close_tag}"


def _redact_pem_match(match: re.Match[str]) -> str:
    block = match.group(0)
    if _is_already_redacted(match.string, match.end(), block):
        return block
    return f"-----BEGIN...KEY----- (sha256:{_sha256_prefix(block)})"


def _sub_with_tail_guard(pattern: re.Pattern[str], text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        val = match.group(0)
        if _is_already_redacted(match.string, match.end(), val):
            return val
        return _mask_value(val)

    return pattern.sub(_repl, text)


def redact_secrets(text: str) -> str:
    """Idempotently redact tokens, keys, credentials, PEM blocks, and secret KV/XML values."""
    if not text:
        return "" if text == "" else text
    if not isinstance(text, str):
        text = str(text)

    out = _PEM_BLOCK_RE.sub(_redact_pem_match, text)
    if "-----BEGIN " in out and "PRIVATE KEY" in out:
        out = _PEM_OPEN_RE.sub(_redact_pem_match, out)

    out = _URL_CREDS_RE.sub(
        lambda m: m.group(0)
        if _is_already_redacted(m.string, m.end(), m.group(3)) or _EXACT_REDACTED_RE.match(m.group(3))
        else f"{m.group(1)}{m.group(2)}:{_mask_value(m.group(3))}@",
        out,
    )
    out = _AUTH_BEARER_RE.sub(
        lambda m: m.group(0)
        if _is_already_redacted(m.string, m.end(), m.group(2))
        else f"{m.group(1)}{_mask_value(m.group(2))}",
        out,
    )
    out = _AUTH_BASIC_RE.sub(
        lambda m: m.group(0)
        if _is_already_redacted(m.string, m.end(), m.group(2))
        else f"{m.group(1)}{_mask_value(m.group(2))}",
        out,
    )
    out = _XML_SECRET_RE.sub(_redact_xml_match, out)
    out = _KV_SECRET_RE.sub(_redact_kv_match, out)
    for rx in (_JWT_RE, _AWS_KEY_RE, _GOOGLE_API_RE, _STRIPE_KEY_RE, _GITHUB_TOKEN_RE, _SLACK_TOKEN_RE):
        out = _sub_with_tail_guard(rx, out)
    return out


def sanitize_untrusted_text(text: str, *, max_len: int = 0) -> str:
    """Strip ANSI escape codes, control chars, and Unicode bidi overrides from target text."""
    if not text:
        return ""
    if not isinstance(text, str):
        text = str(text)
    cleaned = _ANSI_RE.sub("", text)
    cleaned = _BIDI_RE.sub("", cleaned)
    cleaned = _CTRL_RE.sub("", cleaned)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned


def clean_and_redact(text: str, *, max_len: int = 0) -> str:
    """Sanitize untrusted terminal/bidi chars and redact secrets in one call."""
    return redact_secrets(sanitize_untrusted_text(text, max_len=max_len))


def safe_parse_xml(
    raw: Union[str, bytes],
    *,
    max_bytes: int = 10 * 1024 * 1024,
) -> ET.Element:
    """Parse XML safely with byte cap, DTD/ENTITY rejection, and ExpatError wrapping."""
    if isinstance(raw, str):
        data = raw.encode("utf-8", errors="replace")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise ValueError(f"Expected str or bytes XML input, got {type(raw).__name__}")

    if len(data) > max_bytes:
        raise ValueError(f"XML payload exceeds maximum size of {max_bytes} bytes")
    if _DTD_OR_ENTITY_RE.search(data):
        raise ValueError("XML payload rejected: DOCTYPE or ENTITY declarations are forbidden")

    try:
        return ET.fromstring(data)
    except (ET.ParseError, expat.ExpatError, ValueError) as exc:
        raise ValueError(f"Malformed XML payload: {exc}") from exc


def safe_read_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_bytes: int = 16 * 1024 * 1024,
) -> bytes:
    """Stream-read a ZIP member enforcing max_bytes without trusting spoofable info.file_size."""
    with zf.open(info, "r") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(
            f"ZIP member {info.filename!r} exceeds maximum decompressed size of {max_bytes} bytes"
        )
    return data


def safe_zlib_decompress(
    data: bytes,
    *,
    max_bytes: int = 32 * 1024 * 1024,
) -> bytes:
    """Decompress zlib stream with strict output cap to defeat decompression bombs."""
    decompressor = zlib.decompressobj()
    out = decompressor.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or decompressor.unconsumed_tail:
        raise ValueError(f"zlib stream exceeds maximum decompressed size of {max_bytes} bytes")
    tail = decompressor.flush()
    if len(out) + len(tail) > max_bytes:
        raise ValueError(f"zlib stream exceeds maximum decompressed size of {max_bytes} bytes")
    return out + tail


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def is_loopback_url(url: str) -> bool:
    """Return True when url points strictly to localhost / loopback."""
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_remote_plaintext_http(url: str) -> bool:
    """Return True when url uses plaintext http:// to a non-loopback host."""
    parsed = urllib.parse.urlparse(url)
    return (parsed.scheme or "").lower() == "http" and not is_loopback_url(url)


class RejectCrossOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects that change scheme, host, or port (prevents API key leaks)."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        if _origin_tuple(req.full_url) != _origin_tuple(newurl):
            raise ValueError(
                f"Refusing cross-origin redirect from {req.full_url} to {newurl}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_safe_opener(
    base_url: str,
    *,
    respect_proxy: bool = False,
) -> urllib.request.OpenerDirector:
    """Build a urllib opener rejecting cross-origin redirects and bypassing proxies on loopback."""
    handlers: list[Any] = [RejectCrossOriginRedirectHandler()]
    if is_loopback_url(base_url) or not respect_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def read_capped_response(
    resp: Any,
    max_bytes: int = 64 * 1024 * 1024,
) -> bytes:
    """Read an HTTP response body with a strict upper bound."""
    try:
        data = resp.read(max_bytes + 1)
    except TypeError:
        data = resp.read()
    if len(data) > max_bytes:
        raise ValueError(f"HTTP response exceeds maximum size of {max_bytes} bytes")
    return data


def atomic_write_secret_file(path: Path, content: str) -> None:
    """Create or overwrite a secret file atomically with mode 0600 from creation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(str(tmp_path), str(path))
        os.chmod(str(path), 0o600)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def load_helper(script_dir: Path) -> Any:
    """No-op marker helper for compatibility documentation."""
    return None


def redact_recursive(obj: Any, *, sanitize: bool = True) -> Any:
    """Recursively sanitize and redact strings inside JSON-like structures."""
    if isinstance(obj, str):
        return clean_and_redact(obj) if sanitize else redact_secrets(obj)
    if isinstance(obj, list):
        return [redact_recursive(item, sanitize=sanitize) for item in obj]
    if isinstance(obj, dict):
        return {
            key: redact_recursive(val, sanitize=sanitize)
            for key, val in obj.items()
        }
    return obj


def safe_call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Invoke callable directly (convenience shim)."""
    return fn(*args, **kwargs)
