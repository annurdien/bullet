#!/usr/bin/env python3
"""Hardened PDF report generator and antislop copy linter for Bullet."""

from __future__ import annotations

import argparse
import base64
import csv
from dataclasses import dataclass
import hashlib
import html
import importlib.util
import json
import math
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from typing import Any, Optional, Sequence
from urllib.parse import unquote_to_bytes, urlparse
import xml.etree.ElementTree as ET
import zlib


def _load_security_helper():
    helper_path = Path(__file__).resolve().parent / "_bullet_security.py"
    mod_name = "bullet_report_security_helper"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, helper_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load security helper: {helper_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_bsec = _load_security_helper()

VALID_PROFILES = ("full", "executive", "compliance")
VALID_ENGINES = ("auto", "weasyprint", "chromium", "wkhtmltopdf", "stdlib")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 12,
    "medium": 5,
    "low": 2,
    "info": 0,
}

# Consulting penetration test report palette: full-bleed dark cover (#0B0D11)
# with crimson spine (#C82829), crisp white interior pages, and bold semantic text.
PALETTE = {
    "cover_bg": "#0B0D11",
    "spine": "#C82829",
    "ink": "#14171F",
    "ink_mid": "#262B36",
    "muted": "#5F6675",
    "rule": "#1F2937",
    "rule_soft": "#D1D5DB",
    "rule_hair": "#DFE3EB",
    "paper": "#FFFFFF",
    "code_bg": "#F9FAFB",
    "pass": "#15703D",
}

SEVERITY_COLORS = {
    "critical": ("#B42318", "#FDF2F2", "#B42318"),
    "high": ("#B5400B", "#FFFFFF", "#B5400B"),
    "medium": ("#8A5A00", "#FFFFFF", "#8A5A00"),
    "low": ("#1F4E79", "#FFFFFF", "#1F4E79"),
    "info": ("#475569", "#FFFFFF", "#475569"),
}

SEVERITY_RGB = {
    "critical": (0.706, 0.137, 0.094),
    "high": (0.710, 0.251, 0.043),
    "medium": (0.541, 0.353, 0.000),
    "low": (0.122, 0.306, 0.475),
    "info": (0.278, 0.333, 0.412),
    "pass": (0.082, 0.439, 0.239),
    "slate": (0.078, 0.090, 0.122),
    "muted": (0.373, 0.400, 0.459),
    "accent": (0.784, 0.157, 0.161),
    "tint": (0.976, 0.980, 0.984),
    "border": (0.820, 0.835, 0.859),
    "white": (1.0, 1.0, 1.0),
    "dark_ink": (0.149, 0.169, 0.212),
}

MASVS_CATEGORIES = (
    ("MASVS-STORAGE", "Storage"),
    ("MASVS-CRYPTO", "Cryptography"),
    ("MASVS-AUTH", "Authentication"),
    ("MASVS-NETWORK", "Network"),
    ("MASVS-PLATFORM", "Platform"),
    ("MASVS-CODE", "Code Quality"),
    ("MASVS-RESILIENCE", "Resilience"),
    ("MASVS-PRIVACY", "Privacy"),
)

RESOLUTION_LABELS = {
    "open": "Open",
    "patched_unverified_toolchain": "Patched (Awaiting Local Check)",
    "patched_awaiting_dynamic_retest": "Patched (Awaiting Runtime Retest)",
    "verified_fixed": "Verified Fixed",
    "verification_failed": "Fix Check Failed",
    "escalated": "Escalated",
    "wont_fix": "Won't Fix",
}

FIXABILITY_LABELS = {
    "tier-1-auto": "Config fix",
    "tier-2-guided": "Code change",
    "tier-3-human": "Manual fix",
    "binary-only-advisory": "Build review",
}


def _format_review_status(status: str, *, lowercase: bool = False) -> str:
    labels = {
        "confirmed": "Confirmed",
        "needs_manual_check": "Needs review",
        "untriaged": "Unreviewed",
        "false_positive": "Dismissed",
    }
    raw = str(status or "untriaged").strip().lower()
    text = labels.get(raw, raw.replace("_", " ").capitalize())
    return text.lower() if lowercase else text


def _plural(count: int, singular: str, plural: Optional[str] = None) -> str:
    return f"{count} {singular if count == 1 else (plural or singular + 's')}"


def _format_platforms(platforms: Sequence[Any]) -> str:
    names = {
        "android": "Android",
        "ios": "iOS",
        "flutter": "Flutter",
        "react-native": "React Native",
        "capacitor": "Capacitor",
        "cross-platform": "Cross-Platform",
    }
    out = [names.get(str(p).lower(), str(p)) for p in (platforms or []) if str(p).strip()]
    return ", ".join(out) if out else "Not detected"


def _clean_display_title(title: str) -> str:
    cleaned = re.sub(r"(?i)^([A-Za-z]{3,})\s+\1\b", r"\1", str(title or "").strip())
    return re.sub(r"\bMACHO\b", "Mach-O", cleaned)


def _format_target_scope_text(doc: dict[str, Any]) -> str:
    artifacts = doc.get("artifacts") or []
    if isinstance(artifacts, list) and artifacts:
        parts = []
        for art in artifacts[:4]:
            if not isinstance(art, dict):
                continue
            name = str(art.get("name") or art.get("path") or "").strip()
            sha = str(art.get("sha256") or "").strip()
            if name:
                parts.append(f"{name} ({sha[:12]})" if sha else name)
        if parts:
            return "; ".join(parts)
    return _display_target(doc.get("target") or "")

CSP_POLICY = "default-src 'none'; style-src 'unsafe-inline'; img-src data:;"

CHROMIUM_BINARIES = (
    "google-chrome",
    "chromium",
    "chromium-browser",
    "msedge",
    "brave-browser",
)

MACOS_CHROMIUM_PATHS = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
)

DEFAULT_LOGO_PATH = Path(__file__).resolve().parents[1] / "assets" / "bullet-logo.svg"
DEFAULT_REPORT_LOGO_PATH = Path(__file__).resolve().parents[1] / "assets" / "bullet-logo-without-word.png"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

# --- Secret redaction (standalone mirror of Bullet redaction contract) ---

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
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),
)
_BEARER_RE = re.compile(r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_KV_SECRET_RE = re.compile(
    r"""(?i)\b(password|passwd|client[_-]?secret|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|x-api-key|token)\b(["']?\s*[:=]\s*)(?:"([^"\r\n]{4,})("?)|'([^'\r\n]{4,})('?)|([^\s"',;}\]\)<>&]{4,}))"""
)
_IGNORED_KV_VALUES = frozenset({"true", "false", "null", "none", "undefined", "redacted"})

# --- Antislop copy linter rules ---

_BUZZWORD_RE = re.compile(
    r"(?i)\b(?:"
    r"delve\w*|seamless\w*|robust\w*|holistic\w*|"
    r"cutting[- ]edge|next[- ]generation|revolutionary|"
    r"game[- ]changer|testament|tapestry|"
    r"rapidly evolving|ever[- ]evolving|threat landscape|peace of mind|"
    r"in today['\u2019]s digital|it is worth noting|it['\u2019]s worth noting|"
    r"foster a culture|paramount|beacon|embark\w*|"
    r"at its core|let['\u2019]?s dive in|in conclusion"
    r")\b"
)
_STIFF_JARGON_RE = re.compile(
    r"(?i)\b(?:"
    r"leverage[ds]?|leveraging|utiliz\w+|facilitat\w+|ameliorat\w+|"
    r"endeavor\w*|aforementioned|synerg\w+|paradigm\w*|suboptimal|"
    r"pervasive|actionable insights|warrant attention|bounded coverage|"
    r"remediation posture|mitigation landscape|holistically|spearhead\w*|"
    r"best[- ]in[- ]class|world[- ]class|industry[- ]leading|state[- ]of[- ]the[- ]art"
    r")\b"
)
_CHATBOT_RE = re.compile(
    r"(?i)(?:"
    r"\bgreat question\b|"
    r"\bcertainly!|"
    r"\babsolutely!|"
    r"\bi hope this helps\b|"
    r"\blet me know if\b|"
    r"\bi['\u2019]d be happy to help\b|"
    r"\bwould you like me to\b|"
    r"\byou['\u2019]re welcome\b"
    r")"
)
_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:\bTBD\b|\bTODO\b|\bFIXME\b|\bXXX\b|\blorem ipsum\b|\[INSERT[^\]]*\]|\{\{[^}]+\}\})"
)
_EMOJI_CHAR_CLASS = r"[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U00002B50]"
_EMOJI_HEADING_RE = re.compile(
    rf"^(?:\s*#{{1,6}}\s*|\s*<h[1-6][^>]*>\s*|\s*){_EMOJI_CHAR_CLASS}"
)
_MD_HEADING_EMOJI_RE = re.compile(rf"^\s*#{{1,6}}\s+.*{_EMOJI_CHAR_CLASS}")
_HTML_HEADING_EMOJI_RE = re.compile(rf"(?is)<h[1-6][^>]*>[^<]*{_EMOJI_CHAR_CLASS}")
_SPACED_DOUBLE_HYPHEN_RE = re.compile(r"(?<!-) -- (?!-)")

_DISALLOWED_SVG_RE = re.compile(
    r"(?is)<script\b|<foreignObject\b|\bon[a-z]+\s*=|javascript:|data:text/html|"
    r"""(?:xlink:)?href\s*=\s*["']?\s*https?:|url\(\s*['"]?\s*https?:"""
)


def _mask_secret(secret: str) -> str:
    """Mask a secret value as prefix...suffix (sha256:<first12>)."""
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
    """Delegate secret redaction to shared _bullet_security helper."""
    return _bsec.redact_secrets(text)


def _redact_xml_secrets(text: str) -> str:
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


def _redact_finding(finding: dict[str, Any]) -> dict[str, Any]:
    loc = dict(finding.get("location") or {})
    for key in ("file", "symbol", "component", "artifact"):
        if loc.get(key) is not None:
            loc[key] = redact_secrets(str(loc[key]))
    triage = dict(finding.get("triage") or {})
    triage["rationale"] = redact_secrets(str(triage.get("rationale") or ""))
    remediation = dict(finding.get("remediation") or {})
    for key in ("summary", "reference_doc", "verification_hint"):
        remediation[key] = redact_secrets(str(remediation.get(key) or ""))
    resolution = dict(finding.get("resolution") or {})
    resolution["files_modified"] = [
        redact_secrets(str(p)) for p in (resolution.get("files_modified") or [])
    ]
    if resolution.get("verification_evidence") is not None:
        resolution["verification_evidence"] = redact_secrets(str(resolution["verification_evidence"]))

    copied = dict(finding)
    copied["title"] = redact_secrets(str(copied.get("title") or ""))
    copied["evidence"] = redact_secrets(str(copied.get("evidence") or ""))
    copied["masvs"] = redact_secrets(str(copied.get("masvs") or ""))
    copied["maswe"] = redact_secrets(str(copied.get("maswe") or ""))
    copied["cwe"] = redact_secrets(str(copied.get("cwe") or ""))
    copied["rule_id"] = redact_secrets(str(copied.get("rule_id") or ""))
    copied["mastg"] = [redact_secrets(str(m)) for m in (copied.get("mastg") or [])]
    copied["source_tools"] = [redact_secrets(str(t)) for t in (copied.get("source_tools") or [])]
    copied["location"] = loc
    copied["triage"] = triage
    copied["remediation"] = remediation
    copied["resolution"] = resolution
    return copied


def _redact_document(document: dict[str, Any]) -> dict[str, Any]:
    doc = dict(document)
    doc["target"] = redact_secrets(str(doc.get("target") or ""))
    coverage = dict(doc.get("coverage") or {})
    coverage["local_static_tools"] = [
        redact_secrets(str(t)) for t in (coverage.get("local_static_tools") or [])
    ]
    coverage["local_dynamic_tools"] = [
        redact_secrets(str(t)) for t in (coverage.get("local_dynamic_tools") or [])
    ]
    coverage["gaps"] = [redact_secrets(str(g)) for g in (coverage.get("gaps") or [])]
    doc["coverage"] = coverage
    if isinstance(doc.get("artifacts"), list):
        doc["artifacts"] = [
            {k: redact_secrets(str(v)) if isinstance(v, str) else v for k, v in art.items()}
            for art in doc["artifacts"]
            if isinstance(art, dict)
        ]
    if isinstance(doc.get("attack_chains"), list):
        safe_chains: list[dict[str, Any]] = []
        for ch in doc["attack_chains"]:
            if not isinstance(ch, dict):
                continue
            c_copy = dict(ch)
            for key in ("id", "title", "severity", "artifact", "component", "summary"):
                if isinstance(c_copy.get(key), str):
                    c_copy[key] = redact_secrets(c_copy[key])
            if isinstance(c_copy.get("steps"), list):
                c_copy["steps"] = [redact_secrets(str(s)) for s in c_copy["steps"]]
            if isinstance(c_copy.get("finding_ids"), list):
                c_copy["finding_ids"] = [redact_secrets(str(x)) for x in c_copy["finding_ids"]]
            safe_chains.append(c_copy)
        doc["attack_chains"] = safe_chains
    doc["findings"] = [_redact_finding(f) for f in (doc.get("findings") or [])]
    return doc


_LOCAL_HOME_RE = re.compile(
    r"^(?:/Users/[^/\s]+|/home/[^/\s]+|[A-Za-z]:\\Users\\[^\\\s]+)[/\\]+(.+)$"
)
_ARCHIVE_SUFFIXES = (".apk", ".ipa", ".aab", ".xapk", ".apks", ".zip")


def _display_target(target: str) -> str:
    raw = str(target or "").strip()
    if not raw:
        return "Not specified"
    if "<" in raw or ">" in raw:
        return raw
    match = _LOCAL_HOME_RE.match(raw)
    if match:
        rel = match.group(1)
        if rel.lower().endswith(_ARCHIVE_SUFFIXES):
            return Path(rel.replace("\\", "/")).name
        return f"~/{rel}"
    return raw


def _redact_branding(branding: Optional[dict[str, Any]], doc: dict[str, Any]) -> dict[str, str]:
    raw = branding or {}
    target_name = Path(str(doc.get("target") or "Mobile Application")).name or "Mobile Application"
    return {
        "client": redact_secrets(str(raw.get("client") or "").strip()) or "Unspecified Client",
        "app_name": redact_secrets(str(raw.get("app_name") or "").strip()) or target_name,
        "app_version": redact_secrets(str(raw.get("app_version") or "").strip()) or "Not specified",
        "report_version": redact_secrets(str(raw.get("report_version") or "").strip()) or "1.0",
        "assessor": redact_secrets(str(raw.get("assessor") or "").strip()) or "Bullet Security Assessment",
        "classification": redact_secrets(str(raw.get("classification") or "").strip()) or "Confidential",
    }


def _redact_string_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [redact_secrets(str(item).strip()) for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [redact_secrets(line.strip()) for line in value.splitlines() if line.strip()]
    return []


def _redact_narrative(narrative: Optional[dict[str, Any]]) -> dict[str, Any]:
    if not narrative:
        return {
            "assessment_overview": [],
            "executive_summary": [],
            "overview_key": "assessment_overview",
            "key_decisions": [],
            "positive_controls": [],
            "roadmap": [],
            "revision_history": [],
            "finding_notes": {},
        }
    overview_key = "assessment_overview" if narrative.get("assessment_overview") else "executive_summary"
    raw_exec = narrative.get("assessment_overview") or narrative.get("executive_summary")
    if isinstance(raw_exec, list):
        exec_paragraphs = [redact_secrets(str(p).strip()) for p in raw_exec if str(p).strip()]
    elif isinstance(raw_exec, str) and raw_exec.strip():
        exec_paragraphs = [
            redact_secrets(p.strip())
            for p in re.split(r"\n\s*\n", raw_exec.strip())
            if p.strip()
        ]
    else:
        exec_paragraphs = []

    raw_decisions = narrative.get("key_decisions") or []
    key_decisions = [redact_secrets(str(item).strip()) for item in raw_decisions if str(item).strip()]

    raw_positive = narrative.get("positive_controls") or []
    positive_controls = [
        redact_secrets(str(item).strip())
        for item in raw_positive
        if isinstance(item, str) and item.strip()
    ]

    raw_roadmap = narrative.get("roadmap") or []
    roadmap: list[dict[str, str]] = []
    if isinstance(raw_roadmap, list):
        for entry in raw_roadmap:
            if not isinstance(entry, dict):
                continue
            roadmap.append(
                {
                    "window": redact_secrets(str(entry.get("window") or "").strip()),
                    "owner": redact_secrets(str(entry.get("owner") or "").strip()),
                    "finding_ids": redact_secrets(str(entry.get("finding_ids") or "").strip()),
                    "next_step": redact_secrets(str(entry.get("next_step") or "").strip()),
                }
            )

    raw_revisions = narrative.get("revision_history") or []
    revision_history: list[dict[str, str]] = []
    if isinstance(raw_revisions, list):
        for entry in raw_revisions:
            if not isinstance(entry, dict):
                continue
            revision_history.append(
                {
                    "version": redact_secrets(str(entry.get("version") or "").strip()),
                    "date": redact_secrets(str(entry.get("date") or "").strip()),
                    "author": redact_secrets(str(entry.get("author") or "").strip()),
                    "summary": redact_secrets(str(entry.get("summary") or "").strip()),
                }
            )

    raw_notes = narrative.get("finding_notes") or {}
    finding_notes: dict[str, dict[str, Any]] = {}
    if isinstance(raw_notes, dict):
        for fid, note in raw_notes.items():
            if isinstance(note, dict):
                finding_notes[str(fid)] = {
                    "what_is_wrong": redact_secrets(str(note.get("what_is_wrong") or "").strip()),
                    "how_it_fails": redact_secrets(str(note.get("how_it_fails") or "").strip()),
                    "how_to_fix": redact_secrets(str(note.get("how_to_fix") or "").strip()),
                    "how_to_verify": redact_secrets(str(note.get("how_to_verify") or "").strip()),
                    "business_impact": redact_secrets(str(note.get("business_impact") or "").strip()),
                    "code_example": redact_secrets(str(note.get("code_example") or "").strip()),
                    "difficulty": redact_secrets(str(note.get("difficulty") or "").strip()),
                    "likelihood": redact_secrets(str(note.get("likelihood") or "").strip()),
                    "cvss_score": redact_secrets(str(note.get("cvss_score") or "").strip()),
                    "cvss_vector": redact_secrets(str(note.get("cvss_vector") or "").strip()),
                    "reproduction_steps": _redact_string_list(note.get("reproduction_steps")),
                    "references": _redact_string_list(note.get("references")),
                }
            elif isinstance(note, str) and note.strip():
                finding_notes[str(fid)] = {
                    "what_is_wrong": redact_secrets(note.strip()),
                    "how_it_fails": "",
                    "how_to_fix": "",
                    "how_to_verify": "",
                    "business_impact": "",
                    "code_example": "",
                    "difficulty": "",
                    "likelihood": "",
                    "cvss_score": "",
                    "cvss_vector": "",
                    "reproduction_steps": [],
                    "references": [],
                }
    return {
        "assessment_overview": exec_paragraphs,
        "executive_summary": exec_paragraphs,
        "overview_key": overview_key,
        "key_decisions": key_decisions,
        "positive_controls": positive_controls,
        "roadmap": roadmap,
        "revision_history": revision_history,
        "finding_notes": finding_notes,
    }


# --- Antislop Copy Linter ---

def lint_antislop_text(text: str) -> list[dict[str, Any]]:
    """Scan prose for AI-slop tells, em dashes, emoji headings, chatbot phrasing, and placeholders."""
    if not text:
        return []
    violations: list[dict[str, Any]] = []
    in_code_fence = False

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if in_code_fence:
            continue

        if "\u2014" in line:
            violations.append(
                {
                    "rule": "R-02",
                    "code": "em_dash",
                    "match": "\u2014",
                    "line": line_no,
                    "message": "Em dash found; replace with comma, period, colon, or parentheses.",
                }
            )
        for m in _SPACED_DOUBLE_HYPHEN_RE.finditer(line):
            violations.append(
                {
                    "rule": "R-02",
                    "code": "spaced_double_hyphen",
                    "match": m.group(0),
                    "line": line_no,
                    "message": "Spaced double hyphen used as dash; rewrite punctuation.",
                }
            )
        for m in _BUZZWORD_RE.finditer(line):
            violations.append(
                {
                    "rule": "R-16",
                    "code": "buzzword",
                    "match": m.group(0),
                    "line": line_no,
                    "message": f"Banned AI buzzword or cliche: '{m.group(0)}'.",
                }
            )
        for m in _STIFF_JARGON_RE.finditer(line):
            violations.append(
                {
                    "rule": "R-16",
                    "code": "stiff_jargon",
                    "match": m.group(0),
                    "line": line_no,
                    "message": f"Use simpler everyday phrasing instead of '{m.group(0)}'.",
                }
            )
        if (
            _EMOJI_HEADING_RE.search(line)
            or _MD_HEADING_EMOJI_RE.search(line)
            or _HTML_HEADING_EMOJI_RE.search(line)
        ):
            violations.append(
                {
                    "rule": "R-36",
                    "code": "emoji_heading",
                    "match": stripped[:40],
                    "line": line_no,
                    "message": "Decorative emoji found in heading or line start.",
                }
            )
        for m in _CHATBOT_RE.finditer(line):
            violations.append(
                {
                    "rule": "R-02",
                    "code": "chatbot_phrase",
                    "match": m.group(0),
                    "line": line_no,
                    "message": f"Chatbot opener or closer found: '{m.group(0)}'.",
                }
            )
        for m in _PLACEHOLDER_RE.finditer(line):
            violations.append(
                {
                    "rule": "R-38",
                    "code": "placeholder",
                    "match": m.group(0),
                    "line": line_no,
                    "message": f"Unreplaced placeholder found: '{m.group(0)}'.",
                }
            )
    return violations


def _lint_report_copy(
    narrative: dict[str, Any],
    branding: dict[str, str],
) -> list[dict[str, Any]]:
    chunks: list[tuple[str, str]] = []
    ov_key = str(narrative.get("overview_key") or "assessment_overview")
    ov_paras = narrative.get("assessment_overview") or narrative.get("executive_summary") or []
    for idx, para in enumerate(ov_paras):
        chunks.append((f"{ov_key}[{idx}]", para))
    for idx, dec in enumerate(narrative.get("key_decisions") or []):
        chunks.append((f"key_decisions[{idx}]", dec))
    for idx, pc in enumerate(narrative.get("positive_controls") or []):
        chunks.append((f"positive_controls[{idx}]", pc))
    for idx, row in enumerate(narrative.get("roadmap") or []):
        if isinstance(row, dict):
            for field in ("window", "owner", "next_step"):
                val = row.get(field)
                if val:
                    chunks.append((f"roadmap[{idx}].{field}", str(val)))
    for idx, rev in enumerate(narrative.get("revision_history") or []):
        if isinstance(rev, dict) and rev.get("summary"):
            chunks.append((f"revision_history[{idx}].summary", str(rev["summary"])))
    for fid, note in (narrative.get("finding_notes") or {}).items():
        for field, val in note.items():
            # Skip non-prose fields so code identifiers, CVSS vectors, and citations are preserved verbatim.
            if field in ("code_example", "cvss_score", "cvss_vector", "references"):
                continue
            if field == "reproduction_steps" and isinstance(val, list):
                for step_idx, step_val in enumerate(val):
                    if step_val:
                        chunks.append((f"finding_notes.{fid}.reproduction_steps[{step_idx}]", str(step_val)))
            elif val:
                chunks.append((f"finding_notes.{fid}.{field}", str(val)))
    for field, val in branding.items():
        if val:
            chunks.append((f"branding.{field}", val))

    all_violations: list[dict[str, Any]] = []
    for source, text in chunks:
        for item in lint_antislop_text(text):
            enriched = dict(item)
            enriched["source"] = source
            all_violations.append(enriched)
    return all_violations


_SCORE_MENTION_RE = re.compile(r"\b(\d{1,3})\s*/\s*100\b")
_ZERO_CRIT_RE = re.compile(r"(?i)\b(?:zero|0|no)\s+(?:open\s+|confirmed\s+)?critical\s+(?:findings?|issues?|items?|vulnerabilities?)\b")
_ZERO_HIGH_RE = re.compile(r"(?i)\b(?:zero|0|no)\s+(?:open\s+|confirmed\s+)?high\s+(?:findings?|issues?|items?|vulnerabilities?)\b")


def validate_narrative_consistency(
    document: dict[str, Any],
    posture: dict[str, Any],
    narrative: dict[str, Any],
) -> list[dict[str, Any]]:
    """Flag placeholder markers and explicit numeric contradictions in narrative copy."""
    issues: list[dict[str, Any]] = []
    ov_key = str(narrative.get("overview_key") or "assessment_overview")
    ov_paras = narrative.get("assessment_overview") or narrative.get("executive_summary") or []
    chunks: list[tuple[str, str]] = [(f"{ov_key}[{i}]", str(p)) for i, p in enumerate(ov_paras)]
    for i, d in enumerate(narrative.get("key_decisions") or []):
        chunks.append((f"key_decisions[{i}]", str(d)))

    confirmed = posture.get("confirmed_counts") or posture.get("open_counts") or {}
    expected_score = int(posture.get("score", 0))
    crit_count = int(confirmed.get("critical", 0))
    high_count = int(confirmed.get("high", 0))

    for source, text in chunks:
        for m in _SCORE_MENTION_RE.finditer(text):
            claimed = int(m.group(1))
            if claimed != expected_score:
                issues.append(
                    {
                        "rule": "CONSISTENCY",
                        "code": "score_mismatch",
                        "match": m.group(0),
                        "line": 1,
                        "source": source,
                        "message": f"Narrative claims score {claimed}/100, but measured score is {expected_score}/100.",
                    }
                )
        if crit_count > 0 and _ZERO_CRIT_RE.search(text):
            issues.append(
                {
                    "rule": "CONSISTENCY",
                    "code": "critical_count_mismatch",
                    "match": _ZERO_CRIT_RE.search(text).group(0),  # type: ignore[union-attr]
                    "line": 1,
                    "source": source,
                    "message": f"Narrative claims zero critical findings, but {crit_count} confirmed critical finding(s) exist.",
                }
            )
        if high_count > 0 and _ZERO_HIGH_RE.search(text):
            issues.append(
                {
                    "rule": "CONSISTENCY",
                    "code": "high_count_mismatch",
                    "match": _ZERO_HIGH_RE.search(text).group(0),  # type: ignore[union-attr]
                    "line": 1,
                    "source": source,
                    "message": f"Narrative claims zero high findings, but {high_count} confirmed high finding(s) exist.",
                }
            )
    return issues


# --- Deterministic CVSS v3.1 Base Score Calculator ---

_CVSS31_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS31_AC = {"L": 0.77, "H": 0.44}
_CVSS31_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS31_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS31_UI = {"N": 0.85, "R": 0.62}
_CVSS31_CIA = {"N": 0.00, "L": 0.22, "H": 0.56}

_CVSS_BASELINE_BY_MASWE = {
    "MASWE-0004": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "MASWE-0005": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "MASWE-0006": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "MASWE-0007": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "MASWE-0008": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "MASWE-0012": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "MASWE-0026": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "MASWE-0027": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "MASWE-0029": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "MASWE-0032": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "MASWE-0034": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
    "MASWE-0038": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "MASWE-0039": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    "MASWE-0045": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
    "MASWE-0049": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "MASWE-0050": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "MASWE-0061": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "MASWE-0063": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
}
_CVSS_BASELINE_BY_SEVERITY = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "high": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "medium": "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "low": "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "info": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
}


def _cvss31_roundup(value: float) -> float:
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _cvss_rating(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


def _score_cvss31_vector(vector: str) -> Optional[float]:
    raw = str(vector or "").strip()
    if not raw.startswith("CVSS:3.1/") and not raw.startswith("CVSS:3.0/"):
        return None
    metrics: dict[str, str] = {}
    for part in raw.split("/")[1:]:
        if ":" not in part:
            return None
        k, v = part.split(":", 1)
        metrics[k.upper()] = v.upper()
    try:
        av = _CVSS31_AV[metrics["AV"]]
        ac = _CVSS31_AC[metrics["AC"]]
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        pr = (_CVSS31_PR_C if scope == "C" else _CVSS31_PR_U)[metrics["PR"]]
        ui = _CVSS31_UI[metrics["UI"]]
        c_val = _CVSS31_CIA[metrics["C"]]
        i_val = _CVSS31_CIA[metrics["I"]]
        a_val = _CVSS31_CIA[metrics["A"]]
    except KeyError:
        return None
    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        return _cvss31_roundup(min(impact + exploitability, 10.0))
    return _cvss31_roundup(min(1.08 * (impact + exploitability), 10.0))


def compute_cvss(finding: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Compute or extract deterministic CVSS v3.1 metadata for a finding."""
    cvss_obj = finding.get("cvss")
    if isinstance(cvss_obj, dict) and isinstance(cvss_obj.get("score"), (int, float)):
        score = float(cvss_obj["score"])
        vector = str(cvss_obj.get("vector") or "").strip()
        return {
            "version": str(cvss_obj.get("version") or "3.1"),
            "score": round(score, 1),
            "vector": vector,
            "rating": str(cvss_obj.get("rating") or _cvss_rating(score)),
            "source": "verified",
        }
    cve_obj = finding.get("cve")
    if isinstance(cve_obj, dict) and isinstance(cve_obj.get("cvss_score"), (int, float)):
        score = float(cve_obj["cvss_score"])
        vector = str(cve_obj.get("cvss_vector") or "").strip()
        return {
            "version": "3.1",
            "score": round(score, 1),
            "vector": vector,
            "rating": _cvss_rating(score),
            "source": "verified",
        }
    maswe = str(finding.get("maswe") or "").strip().upper()
    sev = str(finding.get("severity") or "info").strip().lower()
    vector = _CVSS_BASELINE_BY_MASWE.get(maswe) or _CVSS_BASELINE_BY_SEVERITY.get(sev)
    if not vector:
        return None
    computed = _score_cvss31_vector(vector)
    if computed is None:
        return None
    rating = _cvss_rating(computed)
    # Keep estimated baselines consistent with the finding's assigned severity band.
    if rating.lower() != sev and sev in _CVSS_BASELINE_BY_SEVERITY:
        alt_vec = _CVSS_BASELINE_BY_SEVERITY[sev]
        alt_score = _score_cvss31_vector(alt_vec)
        if alt_score is not None:
            vector, computed, rating = alt_vec, alt_score, _cvss_rating(alt_score)
    return {
        "version": "3.1",
        "score": round(computed, 1),
        "vector": vector,
        "rating": rating,
        "source": "estimated",
    }


# --- Posture & Metrics ---

def _masvs_category(masvs_id: str) -> Optional[str]:
    upper = str(masvs_id or "").upper().strip()
    for code, _label in MASVS_CATEGORIES:
        if upper == code or upper.startswith(code + "-"):
            return code
    return None


def compute_risk_posture(document: dict[str, Any]) -> dict[str, Any]:
    """Compute Two-Track risk posture: Track 1 confirmed dedup score, Track 2 pending verification."""
    open_counts = {sev: 0 for sev in SEVERITY_ORDER}
    confirmed_counts = {sev: 0 for sev in SEVERITY_ORDER}
    pending_counts = {sev: 0 for sev in SEVERITY_ORDER}
    resolved_counts = {
        "verified_fixed": 0,
        "escalated": 0,
        "patched_unverified_toolchain": 0,
        "patched_awaiting_dynamic_retest": 0,
        "verification_failed": 0,
        "wont_fix": 0,
        "false_positive": 0,
        "waived": 0,
    }
    sev_rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

    masvs_posture: dict[str, dict[str, Any]] = {
        code: {
            "category": code,
            "label": label,
            "open": 0,
            "verified_fixed": 0,
            "false_positive": 0,
            "highest_severity": "none",
            "status": "pass",
            "controls": [],
        }
        for code, label in MASVS_CATEGORIES
    }
    masvs_controls: dict[str, set[str]] = {code: set() for code, _ in MASVS_CATEGORIES}
    grouped_confirmed: dict[tuple[str, str], list[str]] = {}
    total_non_dismissed = 0

    for finding in document.get("findings") or []:
        triage_status = str((finding.get("triage") or {}).get("status") or "untriaged").lower()
        res_status = str((finding.get("resolution") or {}).get("status") or "open").lower()
        waiver_active = bool((finding.get("waiver") or {}).get("active") is True)
        severity = str(finding.get("severity") or "info").lower()
        if severity not in open_counts:
            severity = "info"
        masvs_id = str(finding.get("masvs") or "").strip()
        cat = _masvs_category(masvs_id)
        if cat and masvs_id:
            masvs_controls[cat].add(masvs_id)

        if triage_status == "false_positive":
            resolved_counts["false_positive"] += 1
            if cat:
                masvs_posture[cat]["false_positive"] += 1
            continue

        total_non_dismissed += 1

        if res_status == "verified_fixed":
            resolved_counts["verified_fixed"] += 1
            if cat:
                masvs_posture[cat]["verified_fixed"] += 1
            continue

        if res_status == "wont_fix":
            resolved_counts["wont_fix"] += 1
            continue

        if waiver_active:
            resolved_counts["waived"] += 1
            continue

        if res_status in resolved_counts:
            resolved_counts[res_status] += 1

        open_counts[severity] += 1
        if triage_status == "confirmed":
            confirmed_counts[severity] += 1
            rule_key = (str(finding.get("rule_id") or finding.get("title") or "").strip().lower(), masvs_id.upper())
            grouped_confirmed.setdefault(rule_key, []).append(severity)
        else:
            pending_counts[severity] += 1

        if cat:
            entry = masvs_posture[cat]
            entry["open"] += 1
            current = entry["highest_severity"]
            if current == "none" or sev_rank[severity] < sev_rank[current]:
                entry["highest_severity"] = severity

    for code, _label in MASVS_CATEGORIES:
        entry = masvs_posture[code]
        entry["controls"] = sorted(masvs_controls[code])
        highest = entry["highest_severity"]
        if highest in ("critical", "high"):
            entry["status"] = "fail"
        elif highest in ("medium", "low"):
            entry["status"] = "warn"
        elif highest == "info":
            entry["status"] = "info"
        else:
            entry["status"] = "pass"

    # Track 1 diminishing-return dedup per (rule_id, masvs) group, capped at 2.0 * top weight.
    diminishing_factors = (1.0, 0.5, 0.25, 0.1)
    total_penalty = 0.0
    for sevs in grouped_confirmed.values():
        sevs_sorted = sorted(sevs, key=lambda s: sev_rank.get(s, 99))
        top_w = float(SEVERITY_WEIGHTS[sevs_sorted[0]])
        group_penalty = 0.0
        for idx, sev in enumerate(sevs_sorted):
            factor = diminishing_factors[idx] if idx < len(diminishing_factors) else 0.1
            group_penalty += SEVERITY_WEIGHTS[sev] * factor
        cap = 2.0 * top_w
        total_penalty += min(group_penalty, cap)

    score = max(0, min(100, 100 - int(round(total_penalty))))

    if score >= 90 and confirmed_counts["critical"] == 0:
        grade = "A"
    elif score >= 80 and confirmed_counts["critical"] == 0:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"

    open_counts["total"] = sum(open_counts[sev] for sev in SEVERITY_ORDER)
    confirmed_counts["total"] = sum(confirmed_counts[sev] for sev in SEVERITY_ORDER)
    pending_counts["total"] = sum(pending_counts[sev] for sev in SEVERITY_ORDER)
    verif_cov = (
        100.0
        if total_non_dismissed == 0
        else round(100.0 * (total_non_dismissed - pending_counts["total"]) / total_non_dismissed, 1)
    )
    return {
        "score": score,
        "grade": grade,
        "open_counts": open_counts,
        "confirmed_counts": confirmed_counts,
        "pending_counts": pending_counts,
        "pending_verification_count": pending_counts["total"],
        "verification_coverage_pct": verif_cov,
        "resolved_counts": resolved_counts,
        "masvs_posture": masvs_posture,
    }


def _has_remediation_activity(posture: dict[str, Any]) -> bool:
    rc = posture["resolved_counts"]
    return any(
        rc.get(key, 0) > 0
        for key in (
            "verified_fixed",
            "escalated",
            "patched_unverified_toolchain",
            "patched_awaiting_dynamic_retest",
            "verification_failed",
        )
    )


def _format_location(loc: dict[str, Any]) -> str:
    parts: list[str] = []
    if loc.get("file"):
        path_str = str(loc["file"])
        start = loc.get("start_line")
        end = loc.get("end_line")
        if start is not None and end is not None and end != start:
            path_str = f"{path_str}:{start}-{end}"
        elif start is not None:
            path_str = f"{path_str}:{start}"
        parts.append(path_str)
    if loc.get("artifact") and str(loc["artifact"]) != str(loc.get("file") or ""):
        parts.append(f"artifact={loc['artifact']}")
    if loc.get("component"):
        parts.append(f"component={loc['component']}")
    if loc.get("symbol"):
        parts.append(f"symbol={loc['symbol']}")
    return " | ".join(parts) if parts else "Not specified"


def _default_executive_summary(
    doc: dict[str, Any],
    posture: dict[str, Any],
    branding: dict[str, str],
) -> tuple[list[str], list[str]]:
    oc = posture["open_counts"]
    cc = posture.get("confirmed_counts") or oc
    pc = posture.get("pending_counts") or {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}
    rc = posture["resolved_counts"]
    platforms = _format_platforms(doc.get("platforms_detected") or [])
    mode = str(doc.get("input_mode") or "source")

    if oc["total"] == 0:
        first = (
            f"Bullet completed a {mode} security assessment of {branding['app_name']} "
            f"({platforms}) with zero open confirmed or unreviewed findings recorded. "
            f"The measured score is {posture['score']}/100 (Grade {posture['grade']})."
        )
    else:
        first = (
            f"Bullet ran a {mode} security check on {branding['app_name']} "
            f"({platforms}) and recorded {_plural(oc['total'], 'open finding')}: "
            f"{cc['total']} confirmed ({cc['critical']} critical, {cc['high']} high, "
            f"{cc['medium']} medium, {cc['low']} low, {cc['info']} info) and "
            f"{pc['total']} pending verification. "
            f"The confirmed score is {posture['score']}/100 (Grade {posture['grade']})."
        )

    paragraphs = [first]
    if rc["verified_fixed"] or rc["escalated"] or rc["false_positive"] or rc.get("waived", 0):
        paragraphs.append(
            f"Fix tracking shows {_plural(rc['verified_fixed'], 'item')} verified fixed, "
            f"{_plural(rc['escalated'], 'item')} handed to engineers or backend teams, "
            f"{_plural(rc.get('waived', 0), 'item')} waived, and "
            f"{_plural(rc['false_positive'], 'item')} marked as false alarms with written reasons."
        )
    gaps = (doc.get("coverage") or {}).get("gaps") or []
    if gaps:
        paragraphs.append(
            f"This check has {_plural(len(gaps), 'gap')} listed in the scope table. "
            f"Results cover only the tools and tests that actually ran."
        )

    decisions: list[str] = []
    if cc["critical"] > 0:
        decisions.append(
            f"Fix {_plural(cc['critical'], 'confirmed critical item')} before releasing this build."
        )
    if cc["high"] > 0:
        decisions.append(
            f"Assign an owner and due date for {_plural(cc['high'], 'confirmed high item')}."
        )
    if pc["total"] > 0:
        decisions.append(
            f"Verify {_plural(pc['total'], 'pending item')} against source code or runtime testing."
        )
    if rc["escalated"] > 0:
        decisions.append(
            f"Plan engineering or key-rotation work for {_plural(rc['escalated'], 'escalated item')}."
        )
    if gaps:
        decisions.append(
            "Run follow-up checks to close the listed gaps before final sign-off."
        )
    if not decisions:
        decisions.append("Save this report as your baseline and run Bullet again before the next big release.")
    return paragraphs, decisions


def _release_verdict(posture: dict[str, Any]) -> tuple[str, str]:
    cc = posture.get("confirmed_counts") or posture["open_counts"]
    pc = posture.get("pending_counts") or {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}
    grade = str(posture.get("grade") or "F")
    if cc.get("critical", 0) > 0 or grade in ("D", "F"):
        return ("Hold Release", "#B42318")
    if cc.get("high", 0) > 0 or grade == "C":
        return ("Conditional Release", "#B5400B")
    if cc.get("medium", 0) > 0 or pc.get("critical", 0) > 0 or pc.get("high", 0) > 0 or pc.get("medium", 0) > 0:
        return ("Review Before Release", "#8A5A00")
    return ("Ready for Release", "#15703D")


def _default_finding_notes(finding: dict[str, Any]) -> dict[str, Any]:
    triage = finding.get("triage") or {}
    rem = finding.get("remediation") or {}
    res = finding.get("resolution") or {}
    sev = str(finding.get("severity") or "info")
    layer = str(finding.get("layer") or "source")
    return {
        "what_is_wrong": _clean_display_title(str(finding.get("title") or "Security issue reported.")),
        "how_it_fails": (
            str(triage.get("rationale") or "").strip()
            or f"This {sev} issue in the {layer} layer weakens {finding.get('masvs', 'OWASP MASVS')}."
        ),
        "how_to_fix": (
            str(rem.get("summary") or "").strip()
            or "Review the affected code or build configuration and apply the corresponding OWASP MASVS control."
        ),
        "how_to_verify": (
            str(res.get("verification_evidence") or "").strip()
            or str(rem.get("verification_hint") or "").strip()
            or "Run the check and app tests again after the fix."
        ),
        "business_impact": "",
        "code_example": "",
        "difficulty": "",
        "likelihood": "",
        "cvss_score": "",
        "cvss_vector": "",
        "reproduction_steps": [],
        "references": [],
    }


def _sorted_active_findings(document: dict[str, Any]) -> list[dict[str, Any]]:
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    active = [
        f
        for f in (document.get("findings") or [])
        if str((f.get("triage") or {}).get("status") or "") != "false_positive"
    ]
    return sorted(
        active,
        key=lambda f: (
            rank.get(str(f.get("severity") or "info").lower(), 99),
            0 if str((f.get("resolution") or {}).get("status") or "open") != "verified_fixed" else 1,
            str(f.get("id") or ""),
        ),
    )


def _dismissed_findings(document: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(
        [
            f
            for f in (document.get("findings") or [])
            if str((f.get("triage") or {}).get("status") or "") == "false_positive"
        ],
        key=lambda f: str(f.get("id") or ""),
    )


# --- SVG Asset & Chart Generators ---

def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _encode_logo_data_uri(logo_svg: Optional[str]) -> Optional[str]:
    if logo_svg is not None:
        svg_text = logo_svg
        if not svg_text.strip() or _DISALLOWED_SVG_RE.search(svg_text):
            return None
        try:
            root = _bsec.safe_parse_xml(svg_text)
        except (ET.ParseError, ValueError):
            return None
        if not root.tag.lower().endswith("svg"):
            return None
        encoded = base64.b64encode(svg_text.encode("utf-8")).decode("ascii")
        return f"data:image/svg+xml;base64,{encoded}"
    if DEFAULT_REPORT_LOGO_PATH.exists():
        raw = DEFAULT_REPORT_LOGO_PATH.read_bytes()
        if raw.startswith(_PNG_MAGIC):
            encoded = base64.b64encode(raw).decode("ascii")
            return f"data:image/png;base64,{encoded}"
    if DEFAULT_LOGO_PATH.exists():
        svg_text = DEFAULT_LOGO_PATH.read_text(encoding="utf-8")
        if svg_text.strip() and not _DISALLOWED_SVG_RE.search(svg_text):
            try:
                root = _bsec.safe_parse_xml(svg_text)
            except (ET.ParseError, ValueError):
                return None
            if root.tag.lower().endswith("svg"):
                encoded = base64.b64encode(svg_text.encode("utf-8")).decode("ascii")
                return f"data:image/svg+xml;base64,{encoded}"
    return None


def _render_severity_chart_svg(open_counts: dict[str, int]) -> str:
    bar_colors = {
        "critical": "#B42318",
        "high": "#C25912",
        "medium": "#B58105",
        "low": "#3B6E9C",
        "info": "#7B8794",
    }
    max_count = max([open_counts.get(s, 0) for s in SEVERITY_ORDER] + [1])
    bar_max_w = 538
    label_x = 86
    rows: list[str] = []
    for idx, sev in enumerate(SEVERITY_ORDER):
        y = 30 + idx * 23
        count = int(open_counts.get(sev, 0))
        color = bar_colors[sev]
        width = 0 if count == 0 else max(6, int(round((count / max_count) * bar_max_w)))
        rows.append(
            f'<text x="74" y="{y + 10.5}" text-anchor="end" font-size="10" font-weight="600" '
            f'fill="#232730">{_esc(sev.title())}</text>'
            f'<rect x="{label_x}" y="{y + 1}" width="{bar_max_w}" height="12" rx="2" fill="#EEF1F6"/>'
            + (
                f'<rect x="{label_x}" y="{y + 1}" width="{width}" height="12" rx="2" fill="{color}"/>'
                if width > 0
                else ""
            )
            + f'<text x="{label_x + bar_max_w + 12}" y="{y + 10.5}" font-size="10" font-weight="700" '
            f'fill="#171A21">{count}</text>'
        )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 150" role="img" '
        'font-family="Helvetica Neue, Helvetica, Liberation Sans, Arial, sans-serif" '
        'aria-label="Open findings severity distribution chart" class="inline-chart">'
        '<title>Open Findings by Severity</title>'
        '<desc>Horizontal bar chart of measured open findings grouped by severity level.</desc>'
        '<line x1="8" y1="22" x2="672" y2="22" stroke="#1F2937" stroke-width="1"/>'
        '<text x="8" y="15" font-size="10.2" font-weight="700" letter-spacing="0.4" fill="#14171F">'
        'OPEN FINDINGS BY SEVERITY</text>'
        + "".join(rows)
        + "</svg>"
    )


def _render_masvs_heatmap_svg(masvs_posture: dict[str, dict[str, Any]]) -> str:
    status_style = {
        "fail": ("#B42318", "Action Required"),
        "warn": ("#B58105", "Review"),
        "info": ("#7B8794", "Info Only"),
        "pass": ("#15703D", "No Open Findings"),
    }
    cells: list[str] = []
    cell_w = 166
    cell_h = 72
    gap_x = 12
    gap_y = 10
    for idx, (code, label) in enumerate(MASVS_CATEGORIES):
        col = idx % 4
        row = idx // 4
        x = 8 + col * (cell_w + gap_x)
        y = 32 + row * (cell_h + gap_y)
        entry = masvs_posture[code]
        accent_color, status_text = status_style[entry["status"]]
        open_n = entry["open"]
        fixed_n = entry["verified_fixed"]
        detail = f"Open: {open_n} | Fixed: {fixed_n}"
        cells.append(
            f'<g>'
            f'<rect x="{x}" y="{y}" width="{cell_w}" height="{cell_h}" rx="2" '
            f'fill="#FFFFFF" stroke="#DCE2EC" stroke-width="0.9"/>'
            f'<rect x="{x}" y="{y}" width="{cell_w}" height="3" rx="0" fill="{accent_color}"/>'
            f'<text x="{x + 10}" y="{y + 21}" font-size="9.4" font-weight="700" fill="#171A21">{_esc(code)}</text>'
            f'<text x="{x + 10}" y="{y + 35}" font-size="9" fill="#545B69">{_esc(label)}</text>'
            f'<rect x="{x + 10}" y="{y + 44}" width="6" height="6" rx="1" fill="{accent_color}"/>'
            f'<text x="{x + 21}" y="{y + 50.5}" font-size="8.9" font-weight="600" fill="#171A21">'
            f'{_esc(status_text)}</text>'
            f'<text x="{x + 10}" y="{y + 64}" font-size="8.2" fill="#545B69">'
            f'{_esc(detail)}</text>'
            f'</g>'
        )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 716 196" role="img" '
        'font-family="Helvetica Neue, Helvetica, Liberation Sans, Arial, sans-serif" '
        'aria-label="OWASP MASVS v2.1.0 domain status grid" class="inline-chart">'
        '<title>OWASP MASVS v2.1.0 Domain Status</title>'
        '<desc>Eight-category grid showing open and verified fixed findings per MASVS domain.</desc>'
        '<line x1="8" y1="23" x2="708" y2="23" stroke="#1F2937" stroke-width="1"/>'
        '<text x="8" y="15" font-size="10.2" font-weight="700" letter-spacing="0.4" fill="#14171F">'
        'OWASP MASVS v2.1.0 DOMAIN STATUS</text>'
        + "".join(cells)
        + "</svg>"
    )


# --- HTML Renderer ---

def _css_escape_string(value: str) -> str:
    cleaned = _bsec.sanitize_untrusted_text(str(value or ""))
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    # Escape CSS string specials and HTML tag delimiters so <style> breakout is impossible.
    out = []
    for ch in cleaned[:120]:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch in "<>&'":
            out.append(f"\\{ord(ch):x} ")
        else:
            out.append(ch)
    return "".join(out)


def _build_report_css(branding: Optional[dict[str, str]] = None) -> str:
    assessor = _css_escape_string((branding or {}).get("assessor") or "Bullet Security Assessment")
    classification = _css_escape_string((branding or {}).get("classification") or "Confidential")
    return (
        _REPORT_CSS
        .replace('content: "Bullet Security Assessment";', f'content: "{assessor}";')
        .replace('content: "Confidential";', f'content: "{classification}";')
    )


_REPORT_CSS = """
:root {
  --font-sans: "Helvetica Neue", Helvetica, "Liberation Sans", Arial, sans-serif;
  --font-mono: "Menlo", "PT Mono", "DejaVu Sans Mono", monospace;
}
@page {
  size: A4;
  margin: 20mm 18mm 20mm 18mm;
  @top-left { content: "Bullet Security Assessment"; font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; font-size: 7.5pt; color: #6B7280; font-weight: 500; }
  @top-right { content: "OWASP MASVS v2.1.0"; font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; font-size: 7.5pt; color: #6B7280; font-weight: 400; }
  @bottom-left { content: "Confidential"; font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; font-size: 7.5pt; color: #6B7280; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; font-size: 7.5pt; color: #6B7280; font-variant-numeric: tabular-nums; }
}
@page :first {
  size: A4;
  margin: 0;
  @top-left { content: none; }
  @top-right { content: none; }
  @bottom-left { content: none; }
  @bottom-right { content: none; }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: var(--font-sans);
  color: #262B36;
  background: #FFFFFF;
  font-size: 9.2pt;
  line-height: 1.5;
  text-rendering: optimizeLegibility;
  font-variant-numeric: tabular-nums;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
h1, h2, h3, h4 { color: #14171F; margin: 0; font-weight: 700; }
h2, h3, h4 { break-after: avoid; page-break-after: avoid; }
h2 {
  font-size: 14pt;
  letter-spacing: -0.015em;
  border-bottom: 1.25px solid #1F2937;
  padding-bottom: 5px;
  margin: 18px 0 11px 0;
  bookmark-level: 1;
}
.sec-num {
  color: #C82829;
  font-weight: 700;
  margin-right: 6px;
}
h3 {
  font-size: 10.5pt;
  font-weight: 700;
  color: #1D3557;
  margin: 15px 0 6px 0;
}
h3.sev-group-heading {
  font-size: 10.8pt;
  font-weight: 700;
  margin: 16px 0 6px 0;
  bookmark-level: 2;
}
h3.sev-group-critical { color: #B42318; }
h3.sev-group-high { color: #B5400B; }
h3.sev-group-medium { color: #8A5A00; }
h3.sev-group-low { color: #1F4E79; }
h3.sev-group-info { color: #475569; }
p { margin: 0 0 8px 0; }
ul { margin: 0 0 9px 18px; padding: 0; }
li { margin-bottom: 3px; }
.cover {
  width: 210mm;
  height: 297mm;
  background: #0B0D11;
  color: #FFFFFF;
  padding: 24mm 22mm 18mm 24mm;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  position: relative;
  overflow: hidden;
  page-break-after: always;
  break-after: page;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
.cover-spine {
  position: absolute;
  left: 0;
  top: 0;
  bottom: 0;
  width: 4.5mm;
  background: #C82829;
}
.cover-head-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}
.brand-mark-crop {
  position: relative;
  width: 184px;
  height: 32px;
  overflow: hidden;
  flex-shrink: 0;
}
.brand-logo-mark {
  position: absolute;
  left: -36px;
  top: -43px;
  width: 250px;
  height: 125px;
  max-width: none;
  display: block;
}
.brand-logo-svg { display: block; width: 185px; height: auto; }
.brand-wordmark {
  font-size: 24pt;
  font-weight: 700;
  letter-spacing: 0.14em;
  color: #FFFFFF;
}
.classification-label {
  font-size: 8pt;
  font-weight: 500;
  color: #9CA3AF;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  white-space: nowrap;
}
.cover-hero {
  margin-top: 26mm;
}
.cover-kicker {
  font-size: 10pt;
  font-weight: 500;
  color: #E05252;
  margin: 0 0 10px 0;
}
.cover-title {
  color: #FFFFFF;
  font-size: 31pt;
  font-weight: 700;
  line-height: 1.08;
  letter-spacing: -0.025em;
  margin: 0;
}
.cover-app-line {
  font-size: 13.5pt;
  font-weight: 300;
  color: #D1D5DB;
  margin: 12px 0 0 0;
}
.cover-subtitle {
  color: #9CA3AF;
  font-size: 10pt;
  font-weight: 400;
  line-height: 1.5;
  max-width: 80%;
  margin: 14px 0 0 0;
}
.cover-bottom {
  width: 100%;
}
.cover-meta {
  width: 100%;
  border-collapse: collapse;
  border-top: 0.75px solid rgba(255, 255, 255, 0.22);
  border-bottom: 0.75px solid rgba(255, 255, 255, 0.22);
  margin-bottom: 14px;
}
.cover-meta th, .cover-meta td {
  text-align: left;
  padding: 8px 8px 8px 0;
  border: none;
  border-bottom: 0.5px solid rgba(255, 255, 255, 0.14);
  font-size: 8.6pt;
  vertical-align: top;
  overflow-wrap: break-word;
}
.cover-meta tr:last-child th, .cover-meta tr:last-child td { border-bottom: none; }
.cover-meta th {
  width: 17%;
  color: #9CA3AF;
  font-weight: 500;
  font-size: 8.1pt;
  white-space: nowrap;
}
.cover-meta td { width: 33%; color: #F9FAFB; font-weight: 400; font-size: 8.3pt; }
.cover-meta code { color: #F9FAFB; background: transparent; padding: 0; }
.cover-footer {
  border-top: 0.5px solid rgba(255, 255, 255, 0.14);
  padding-top: 10px;
  color: #6B7280;
  font-size: 7.6pt;
  display: flex;
  justify-content: space-between;
}
.doc-control-page { page-break-after: always; break-after: page; }
.meta-grid {
  width: 100%;
  border-collapse: collapse;
  margin-top: 10px;
  border-top: 1.25px solid #1F2937;
  border-bottom: 1.25px solid #1F2937;
}
.meta-grid th, .meta-grid td {
  text-align: left;
  padding: 7px 8px 7px 0;
  border: none;
  border-bottom: 0.5px solid #DFE3EB;
  font-size: 8.6pt;
  vertical-align: top;
}
.meta-grid td { overflow-wrap: break-word; color: #262B36; }
.meta-grid th {
  width: 22%;
  background: #FFFFFF;
  color: #14171F;
  font-weight: 700;
  font-size: 8.2pt;
}
.meta-grid tr:last-child th, .meta-grid tr:last-child td { border-bottom: none; }
.toc-section { margin-top: 22px; }
.toc-list {
  margin: 6px 0 0 0;
  padding: 0;
  list-style: none;
  font-size: 9.2pt;
  line-height: 1.95;
  border-top: 1.25px solid #1F2937;
  border-bottom: 1px solid #1F2937;
}
.toc-list li {
  padding: 2.5px 0;
  border-bottom: 0.5px solid #DFE3EB;
  display: flex;
  align-items: baseline;
}
.toc-list li:last-child { border-bottom: none; }
.toc-list li.toc-appendix { color: #262B36; }
.toc-num {
  display: inline-block;
  min-width: 22px;
  font-weight: 700;
  color: #C82829;
  flex-shrink: 0;
}
.page-break-before { page-break-before: always; break-before: page; }
.section-lead { break-after: avoid; page-break-after: avoid; color: #5F6675; font-size: 8.8pt; }
a.toc-link, a.id-link { color: #14171F; text-decoration: none; cursor: pointer; }
a.toc-link { flex: 1; display: flex; justify-content: space-between; align-items: baseline; }
a.toc-link::after {
  content: target-counter(attr(href), page);
  font-variant-numeric: tabular-nums;
  color: #5F6675;
  font-size: 8.4pt;
  margin-left: 12px;
}
a.toc-link:hover, a.id-link:hover { color: #C82829; text-decoration: underline; }
.lead-line {
  font-size: 9.8pt;
  line-height: 1.5;
  color: #14171F;
  font-weight: 500;
  margin: 0 0 10px 0;
}
.summary-kv th {
  width: 28%;
  color: #14171F;
  font-weight: 700;
  background: #FFFFFF;
  text-align: left;
  padding: 5.5px 8px 5.5px 0;
  border: none;
  border-bottom: 0.5px solid #DFE3EB;
  font-size: 8.4pt;
}
.summary-kv td {
  padding: 5.5px 0;
  border: none;
  border-bottom: 0.5px solid #DFE3EB;
  font-size: 8.6pt;
  color: #262B36;
}
.summary-kv tr:last-child th, .summary-kv tr:last-child td { border-bottom: none; }
.positive-section {
  background: #FFFFFF;
  border-top: 1.25px solid #15703D;
  border-bottom: 0.5px solid #DFE3EB;
  padding: 8px 0;
  margin: 14px 0 10px 0;
}
.positive-section h3 { margin: 0 0 5px 0; color: #15703D; }
.positive-section ul { margin: 0 0 0 18px; color: #262B36; }
.data-table {
  width: 100%;
  border-collapse: collapse;
  margin: 7px 0 13px 0;
  font-size: 8.1pt;
  border-top: 1.25px solid #1F2937;
  border-bottom: 1.25px solid #1F2937;
}
.data-table-compact { font-size: 7.7pt; }
.data-table-fixed { table-layout: fixed; }
.data-table-fixed td { word-break: normal; overflow-wrap: break-word; }
.data-table-fixed td.nowrap code { font-size: 6.9pt; }
.data-table-fixed td.loc-cell,
.data-table-fixed td.loc-cell code {
  font-size: 6.8pt;
  word-break: normal;
  overflow-wrap: anywhere;
}
.data-table thead { display: table-header-group; }
.data-table th {
  background: #FFFFFF;
  color: #14171F;
  text-align: left;
  padding: 6px 6px 6px 0;
  font-weight: 700;
  border: none;
  border-bottom: 1px solid #1F2937;
  font-size: 8pt;
}
.data-table th.num, .data-table td.num {
  text-align: right;
  font-variant-numeric: tabular-nums;
}
.data-table td {
  padding: 5px 6px 5px 0;
  border: none;
  border-bottom: 0.5px solid #DFE3EB;
  vertical-align: top;
  word-break: break-word;
  color: #262B36;
}
.data-table-compact th, .data-table-compact td {
  padding: 4.5px 5px 4.5px 0;
}
.data-table tbody tr:last-child td { border-bottom: none; }
.data-table tr.total-row td {
  background: #FFFFFF;
  color: #14171F;
  font-weight: 700;
  border-top: 1px solid #1F2937;
}
.data-table td.nowrap,
.data-table th.nowrap,
.data-table code.nowrap,
.data-table .nowrap code,
.nowrap {
  white-space: nowrap;
  word-break: normal;
}
.data-table td.loc-cell,
.data-table td.loc-cell code {
  font-size: 6.8pt;
  overflow-wrap: break-word;
  word-break: normal;
}
.data-table-compact code { font-size: 7pt; }
.data-table tr { break-inside: avoid; page-break-inside: avoid; }
.sev-text {
  font-weight: 700;
  white-space: nowrap;
}
.sev-critical { color: #B42318; }
.sev-high { color: #B5400B; }
.sev-medium { color: #8A5A00; }
.sev-low { color: #1F4E79; }
.sev-info { color: #475569; }
.status-text {
  font-weight: 500;
  white-space: nowrap;
  color: #4B5563;
}
.status-fixed { color: #15703D; font-weight: 700; }
.status-escalated { color: #8A5A00; font-weight: 700; }
.status-open { color: #4B5563; font-weight: 500; }
.status-failed { color: #B42318; font-weight: 700; }
.status-pending { color: #1F4E79; font-weight: 600; }
.finding-entry {
  margin: 16px 0 20px 0;
}
.finding-top {
  break-inside: avoid;
  page-break-inside: avoid;
  break-after: avoid;
  page-break-after: avoid;
}
.finding-title-line {
  font-size: 11pt;
  font-weight: 700;
  color: #14171F;
  line-height: 1.3;
  padding-bottom: 5px;
  border-bottom: 1.5px solid #1F2937;
  overflow-wrap: break-word;
  bookmark-level: 3;
}
.finding-sev-critical { color: #B42318; border-bottom-color: #B42318; }
.finding-sev-high { color: #B5400B; border-bottom-color: #B5400B; }
.finding-sev-medium { color: #8A5A00; border-bottom-color: #8A5A00; }
.finding-sev-low { color: #1F4E79; border-bottom-color: #1F4E79; }
.finding-sev-info { color: #475569; border-bottom-color: #475569; }
.finding-num {
  color: inherit;
  margin-right: 6px;
}
.finding-id-inline {
  font-family: var(--font-mono);
  font-size: 8.4pt;
  font-weight: 700;
  color: #14171F;
  margin-right: 8px;
}
.finding-body { padding: 4px 0 0 0; }
.finding-spec {
  width: 100%;
  border-collapse: collapse;
  margin: 0 0 8px 0;
  font-size: 7.9pt;
  border-bottom: 0.75px solid #1F2937;
}
.finding-spec th, .finding-spec td {
  padding: 3.5px 8px 3.5px 0;
  border: none;
  border-bottom: 0.5px solid #DFE3EB;
  vertical-align: top;
  text-align: left;
  overflow-wrap: break-word;
}
.finding-spec tr:last-child th, .finding-spec tr:last-child td { border-bottom: none; }
.finding-spec th {
  width: 18%;
  background: #FFFFFF;
  color: #14171F;
  font-weight: 700;
  font-size: 7.8pt;
}
.finding-spec td { width: 32%; color: #262B36; }
.finding-spec td.loc-cell,
.finding-spec td.loc-cell code {
  font-size: 7.1pt;
  overflow-wrap: anywhere;
  word-break: normal;
}
.standards-inline {
  font-family: var(--font-mono);
  font-size: 7.2pt;
  color: #262B36;
}
.finding-section {
  margin: 6px 0;
  break-inside: avoid;
  page-break-inside: avoid;
}
.finding-kicker {
  font-size: 8.8pt;
  font-weight: 700;
  color: #1D3557;
  margin: 7px 0 2px 0;
}
.finding-prose {
  font-size: 8.8pt;
  line-height: 1.48;
  color: #262B36;
  margin: 0;
  overflow-wrap: break-word;
}
.poc-steps {
  margin: 2px 0 2px 18px;
  padding: 0;
  font-size: 8.6pt;
  line-height: 1.44;
  color: #262B36;
}
.poc-steps li { margin-bottom: 2px; }
.finding-refs {
  font-size: 7.8pt;
  color: #5F6675;
  border-top: 0.5px solid #DFE3EB;
  padding-top: 4px;
  margin-top: 7px;
  overflow-wrap: break-word;
}
pre.evidence, pre.code-box {
  font-family: var(--font-mono);
  font-size: 7.2pt;
  line-height: 1.4;
  background: #F9FAFB;
  color: #14171F;
  border: 0.75px solid #D1D5DB;
  border-radius: 0;
  padding: 6px 9px;
  white-space: pre-wrap;
  word-break: normal;
  overflow-wrap: break-word;
  margin: 2px 0 0 0;
  break-inside: avoid;
  page-break-inside: avoid;
}
.code-label {
  font-size: 8.8pt;
  font-weight: 700;
  color: #1D3557;
  margin: 7px 0 2px 0;
  break-after: avoid;
  page-break-after: avoid;
}
.proof-note {
  background: #FFFFFF;
  border-top: 0.75px solid #15703D;
  border-bottom: 0.5px solid #DFE3EB;
  color: #15703D;
  padding: 5px 0;
  font-size: 7.8pt;
  margin-top: 6px;
  break-inside: avoid;
  page-break-inside: avoid;
}
.note-line {
  background: #FFFFFF;
  border-top: 0.75px solid #D1D5DB;
  border-bottom: 0.75px solid #D1D5DB;
  padding: 7px 0;
  font-size: 8.6pt;
  color: #262B36;
  margin: 8px 0;
}
#sec-roadmap h3 {
  margin: 12px 0 4px 0;
}
#sec-roadmap .data-table {
  margin: 4px 0 13px 0;
}
#sec-roadmap .data-table th:first-child,
#sec-roadmap .data-table td:first-child {
  padding-right: 10px;
}
#sec-roadmap .data-table th.num,
#sec-roadmap .data-table td.num {
  padding-right: 12px;
}
#sec-roadmap .data-table td.id-list-cell,
#sec-roadmap .data-table td.id-list-cell code {
  font-size: 6.4pt;
  line-height: 1.42;
  overflow-wrap: break-word;
  word-break: normal;
}
#sec-roadmap .priority-note {
  font-size: 8.1pt;
  color: #5F6675;
  margin: 0 0 4px 0;
  break-after: avoid;
  page-break-after: avoid;
}
.risk-matrix th, .risk-matrix td {
  text-align: center;
  padding: 6px 8px;
  font-size: 8pt;
}
.risk-matrix thead th {
  border-bottom: 1px solid #1F2937;
}
.risk-matrix thead th:first-child {
  text-align: left;
}
.risk-matrix tbody th, .risk-matrix tbody td {
  border-bottom: 0.5px solid #DFE3EB;
}
.risk-matrix tbody th {
  text-align: left;
  font-weight: 700;
  color: #14171F;
}
.risk-matrix tbody tr:last-child th,
.risk-matrix tbody tr:last-child td {
  border-bottom: none;
}
.data-table .rm-low { background: #FFFFFF; color: #1F4E79; font-weight: 700; }
.data-table .rm-medium { background: #FFFFFF; color: #8A5A00; font-weight: 700; }
.data-table .rm-high { background: #FFFFFF; color: #B5400B; font-weight: 700; }
.data-table .rm-critical { background: #FFFFFF; color: #B42318; font-weight: 700; }
code {
  font-family: var(--font-mono);
  font-size: 7.8pt;
  background: transparent;
  color: #14171F;
  padding: 0;
}
.section-block { margin-bottom: 14px; }
.no-break { break-inside: avoid; page-break-inside: avoid; }
.keep-with-next { break-after: avoid; page-break-after: avoid; }
"""


def _status_badge_html(status: str, *, plain_open: bool = False) -> str:
    label = RESOLUTION_LABELS.get(status, status.replace("_", " ").title())
    css = "status-open"
    if status == "verified_fixed":
        css = "status-fixed"
    elif status == "escalated":
        css = "status-escalated"
    elif status == "verification_failed":
        css = "status-failed"
    elif status in ("patched_unverified_toolchain", "patched_awaiting_dynamic_retest"):
        css = "status-pending"
    return f'<span class="status-text {css}">{_esc(label)}</span>'


def _severity_badge_html(severity: str) -> str:
    sev = severity.lower() if severity.lower() in SEVERITY_COLORS else "info"
    return f'<span class="sev-text sev-{sev}">{_esc(sev.title())}</span>'


def _has_dynamic_coverage(doc: dict[str, Any]) -> bool:
    cov = doc.get("coverage") or {}
    return bool(cov.get("mobsf_dynamic")) or bool(cov.get("local_dynamic_tools"))


def _testing_approach_label(input_mode: str, doc: Optional[dict[str, Any]] = None) -> str:
    base = {
        "binary": "Black-Box (Compiled Binary)",
        "source": "White-Box (Source Code)",
        "hybrid": "Grey-Box (Binary and Static Analysis)",
    }.get(str(input_mode or "").lower(), str(input_mode or "source"))
    if doc is not None and not _has_dynamic_coverage(doc):
        return f"{base}, Static Only"
    return base


def _section_heading_html(title: str, sec_num: Optional[str] = None) -> str:
    prefix = f'<span class="sec-num">{_esc(sec_num)}</span>' if sec_num else ""
    return f"<h2>{prefix}{_esc(title)}</h2>"


def _render_cover_html(
    doc: dict[str, Any],
    profile: str,
    branding: dict[str, str],
    logo_uri: Optional[str],
) -> str:
    dynamic_ran = _has_dynamic_coverage(doc)
    full_title = (
        "Mobile Penetration Testing Report"
        if dynamic_ran
        else "Mobile Security Assessment Report"
    )
    titles = {
        "full": (full_title, "Security assessment findings, OWASP MASVS v2.1.0 posture, and remediation verification"),
        "executive": ("Security Assessment Brief", "Risk posture, priority actions, and remediation progress"),
        "compliance": ("OWASP MASVS v2.1.0 Compliance Report", "Control-by-control assessment mapping across MASWE v1.0.0 and MASTG v2.0.0"),
    }
    title, subtitle = titles[profile]
    if logo_uri and logo_uri.startswith("data:image/png;"):
        logo_html = (
            '<div class="brand-mark-crop">'
            f'<img class="brand-logo-mark" src="{logo_uri}" alt="Bullet" width="250" height="125">'
            '</div>'
        )
    elif logo_uri:
        logo_html = f'<img class="brand-logo-svg" src="{logo_uri}" alt="Bullet logo" width="185" height="46">'
    else:
        logo_html = '<div class="brand-wordmark">BULLET</div>'
    platforms = _format_platforms(doc.get("platforms_detected") or [])
    generated_at = str(doc.get("generated_at") or "Not specified")
    gen_date = generated_at[:10] if len(generated_at) >= 10 else generated_at
    approach = _testing_approach_label(str(doc.get("input_mode") or "source"), doc)
    ver_display = branding["app_version"].strip()
    app_line = (
        f'{branding["app_name"]} {ver_display}'
        if "(" in ver_display
        else f'{branding["app_name"]} v{ver_display.lstrip("v")}'
    )
    target_html = f'<code>{_esc(_format_target_scope_text(doc))}</code>'
    return (
        '<section class="cover">'
        '<div class="cover-spine"></div>'
        '<div>'
        '<div class="cover-head-row">'
        f"{logo_html}"
        f'<div class="classification-label">{_esc(branding["classification"])}</div>'
        '</div>'
        '<div class="cover-hero">'
        '<div class="cover-kicker">Mobile Security Assessment</div>'
        f'<h1 class="cover-title">{_esc(title)}</h1>'
        f'<div class="cover-app-line">{_esc(app_line)}</div>'
        f'<p class="cover-subtitle">{_esc(subtitle)}</p>'
        '</div>'
        '</div>'
        '<div class="cover-bottom">'
        '<table class="cover-meta">'
        f'<tr><th>Prepared For</th><td>{_esc(branding["client"])}</td><th>Prepared By</th><td>{_esc(branding["assessor"])}</td></tr>'
        f'<tr><th>Assessment Date</th><td>{_esc(gen_date)}</td><th>Report Version</th><td>v{_esc(branding["report_version"].lstrip("v"))} ({_esc(profile.title())})</td></tr>'
        f'<tr><th>Platforms</th><td>{_esc(platforms)}</td><th>Testing Approach</th><td>{_esc(approach)}</td></tr>'
        f'<tr><th>Target</th><td colspan="3">{target_html}</td></tr>'
        '</table>'
        '<div class="cover-footer">'
        '<span>Aligned with OWASP MASVS v2.1.0, MASWE v1.0.0, and MASTG v2.0.0</span>'
        f'<span>{_esc(branding["classification"])} &middot; Report v{_esc(branding["report_version"].lstrip("v"))}</span>'
        '</div>'
        '</div>'
        '</section>'
    )


def _render_document_control_and_toc_html(
    doc: dict[str, Any],
    posture: dict[str, Any],
    branding: dict[str, str],
    narrative: dict[str, Any],
    toc_entries: list[tuple[str, str]],
) -> str:
    stage = "Retest Verification" if _has_remediation_activity(posture) else "Initial Assessment"
    generated_at = str(doc.get("generated_at") or "Not specified")
    gen_date = generated_at[:10] if len(generated_at) >= 10 else generated_at
    platforms = _format_platforms(doc.get("platforms_detected") or [])
    mode = str(doc.get("input_mode") or "source")

    revisions = narrative.get("revision_history") or []
    if not revisions:
        revisions = [
            {
                "version": branding["report_version"],
                "date": gen_date,
                "author": branding["assessor"],
                "summary": f"{stage} report.",
            }
        ]
    rev_rows = "".join(
        "<tr>"
        f'<td class="nowrap"><code>v{_esc(r.get("version") or branding["report_version"]).lstrip("v")}</code></td>'
        f'<td class="nowrap">{_esc(r.get("date") or gen_date)}</td>'
        f'<td>{_esc(r.get("author") or branding["assessor"])}</td>'
        f'<td>{_esc(r.get("summary") or "")}</td>'
        "</tr>"
        for r in revisions
    )
    toc_parts: list[str] = []
    section_num = 0
    for sec_id, label in toc_entries:
        if label.startswith("Appendix "):
            toc_parts.append(
                f'<li class="toc-appendix"><a class="toc-link" href="#{_esc(sec_id)}">{_esc(label)}</a></li>'
            )
        else:
            section_num += 1
            toc_parts.append(
                f'<li><span class="toc-num">{section_num}.</span>'
                f'<a class="toc-link" href="#{_esc(sec_id)}">{_esc(label)}</a></li>'
            )
    toc_items = "".join(toc_parts)
    toc_html = (
        '<div class="toc-section no-break">'
        '<h3>Table of Contents</h3>'
        f'<ul class="toc-list">{toc_items}</ul>'
        '</div>'
        if toc_entries
        else ""
    )
    return (
        '<section class="section-block doc-control-page">'
        '<h2>Document Control</h2>'
        '<table class="meta-grid" style="margin-top:8px">'
        f'<tr><th>Document Version</th><td>v{_esc(branding["report_version"].lstrip("v"))}</td>'
        f'<th>Assessment Stage</th><td>{_esc(stage)}</td></tr>'
        f'<tr><th>Assessment Date</th><td>{_esc(gen_date)}</td>'
        f'<th>Classification</th><td>{_esc(branding["classification"])}</td></tr>'
        f'<tr><th>Client</th><td>{_esc(branding["client"])}</td>'
        f'<th>Assessor</th><td>{_esc(branding["assessor"])}</td></tr>'
        f'<tr><th>Platforms / Mode</th><td colspan="3">{_esc(platforms)} / {_esc(_testing_approach_label(mode, doc))}</td></tr>'
        f'<tr><th>Target Scope</th><td colspan="3"><code>{_esc(_format_target_scope_text(doc))}</code></td></tr>'
        '</table>'
        '<h3>Revision History</h3>'
        '<table class="data-table data-table-compact">'
        '<thead><tr><th class="nowrap">Version</th><th class="nowrap">Date</th><th>Author</th><th>Summary</th></tr></thead>'
        f'<tbody>{rev_rows}</tbody></table>'
        f'{toc_html}'
        '</section>'
    )


def _render_positive_controls_html(narrative: Optional[dict[str, Any]]) -> str:
    positive = (narrative or {}).get("positive_controls") or []
    if not positive:
        return ""
    return (
        '<div class="positive-section no-break">'
        '<h3>Positive Controls Checked</h3>'
        '<ul>'
        + "".join(f"<li>{_esc(p)}</li>" for p in positive)
        + '</ul></div>'
    )


def _render_domain_severity_table_html(doc: dict[str, Any]) -> str:
    matrix: dict[str, dict[str, int]] = {
        code: {s: 0 for s in SEVERITY_ORDER} for code, _ in MASVS_CATEGORIES
    }
    for f in _sorted_active_findings(doc):
        if str((f.get("resolution") or {}).get("status") or "open") in ("verified_fixed", "wont_fix"):
            continue
        cat = _masvs_category(str(f.get("masvs") or ""))
        sev = str(f.get("severity") or "info").lower()
        if cat and sev in matrix[cat]:
            matrix[cat][sev] += 1

    rows = []
    totals = {s: 0 for s in SEVERITY_ORDER}
    grand_total = 0
    for code, label in MASVS_CATEGORIES:
        counts = matrix[code]
        row_total = sum(counts.values())
        if row_total == 0:
            continue
        grand_total += row_total
        for s in SEVERITY_ORDER:
            totals[s] += counts[s]
        rows.append(
            "<tr>"
            f'<td><strong>{_esc(label)}</strong> <span style="color:#8A94A6;margin:0 3px;">&middot;</span> <code class="nowrap">{_esc(code)}</code></td>'
            + "".join(f'<td class="num">{counts[s] or "-"}</td>' for s in SEVERITY_ORDER)
            + f'<td class="num"><strong>{row_total}</strong></td>'
            "</tr>"
        )
    if not rows:
        return ""
    rows.append(
        '<tr class="total-row">'
        '<td>Total Open Findings</td>'
        + "".join(f'<td class="num">{totals[s]}</td>' for s in SEVERITY_ORDER)
        + f'<td class="num">{grand_total}</td>'
        '</tr>'
    )
    return (
        '<div class="no-break">'
        '<h3>Findings by Security Domain and Severity</h3>'
        '<table class="data-table data-table-compact">'
        '<thead><tr><th>Security Domain</th><th class="num">Critical</th><th class="num">High</th>'
        '<th class="num">Medium</th><th class="num">Low</th><th class="num">Info</th><th class="num">Total</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
        '</div>'
    )


def _render_executive_section_html(
    doc: dict[str, Any],
    posture: dict[str, Any],
    branding: dict[str, str],
    narrative: dict[str, Any],
    sec_num: Optional[str] = None,
) -> str:
    oc = posture["open_counts"]
    cc = posture.get("confirmed_counts") or oc
    pc = posture.get("pending_counts") or {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}
    verif_cov = posture.get("verification_coverage_pct", 100.0)
    rc = posture["resolved_counts"]
    verdict_label, verdict_color = _release_verdict(posture)
    exec_paras = narrative.get("assessment_overview") or narrative.get("executive_summary") or []
    decisions = narrative.get("key_decisions") or []
    if not exec_paras:
        exec_paras, default_decisions = _default_executive_summary(doc, posture, branding)
        if not decisions:
            decisions = default_decisions

    sev_summary = ", ".join(f"{cc[s]} {s}" for s in SEVERITY_ORDER if cc[s] > 0) or "none confirmed open"
    decisions_html = (
        "<h3>Recommended Actions</h3><ul>"
        + "".join(f"<li>{_esc(item)}</li>" for item in decisions)
        + "</ul>"
        if decisions
        else ""
    )
    para_html = "".join(f"<p>{_esc(p)}</p>" for p in exec_paras)
    lead_text = (
        f"Release recommendation: {verdict_label}. "
        f"Confirmed score is {posture['score']}/100 (Grade {posture['grade']}) across "
        f"{_plural(cc['total'], 'confirmed open finding')} ({sev_summary}), "
        f"with {_plural(pc['total'], 'pending verification item')}."
    )
    return (
        '<section class="section-block" id="sec-overview">'
        f'{_section_heading_html("Assessment Overview", sec_num)}'
        f'<p class="lead-line">{_esc(lead_text)}</p>'
        '<h3>Assessment Summary</h3>'
        '<table class="data-table data-table-compact summary-kv no-break">'
        '<tbody>'
        f'<tr><th>Release Recommendation</th><td><span style="color:{verdict_color};font-weight:700">{_esc(verdict_label)}</span></td></tr>'
        f'<tr><th>Track 1: Confirmed Score</th><td><strong>{posture["score"]}/100</strong> (Grade {_esc(posture["grade"])}) from {_plural(cc["total"], "confirmed finding")} ({cc["critical"]} critical, {cc["high"]} high, {cc["medium"]} medium, {cc["low"]} low, {cc["info"]} info)</td></tr>'
        f'<tr><th>Track 2: Pending Verification</th><td>{_plural(pc["total"], "item")} awaiting source or runtime verification ({verif_cov:.1f}% verification coverage)</td></tr>'
        f'<tr><th>Fix Tracking</th><td>{rc["verified_fixed"]} verified fixed, {rc["escalated"]} escalated, {rc.get("waived", 0)} waived, {rc["false_positive"]} dismissed</td></tr>'
        '</tbody></table>'
        f"{para_html}"
        f"{decisions_html}"
        f"{_render_domain_severity_table_html(doc)}"
        '</section>'
    )


def _render_remediation_section_html(
    doc: dict[str, Any],
    posture: dict[str, Any],
    sec_num: Optional[str] = None,
) -> str:
    if not _has_remediation_activity(posture):
        return ""
    rc = posture["resolved_counts"]
    tracked_statuses = {
        "verified_fixed",
        "escalated",
        "patched_unverified_toolchain",
        "patched_awaiting_dynamic_retest",
        "verification_failed",
    }
    rows_data = [
        f
        for f in (doc.get("findings") or [])
        if str((f.get("triage") or {}).get("status") or "") != "false_positive"
        and str((f.get("resolution") or {}).get("status") or "") in tracked_statuses
    ]
    rows_html = []
    for f in rows_data:
        res = f.get("resolution") or {}
        files = ", ".join(res.get("files_modified") or []) or "None recorded"
        verified_at = str(res.get("verified_at") or "Not verified")
        rows_html.append(
            "<tr>"
            f'<td><code>{_esc(f.get("id"))}</code></td>'
            f'<td>{_esc(_clean_display_title(str(f.get("title") or "")))}</td>'
            f'<td>{_severity_badge_html(str(f.get("severity") or "info"))}</td>'
            f'<td>{_status_badge_html(str(res.get("status") or "open"))}</td>'
            f'<td>{_esc(files)}</td>'
            f'<td>{_esc(verified_at)}</td>'
            "</tr>"
        )
    initial_triaged = posture["open_counts"]["total"] + rc["verified_fixed"] + rc["wont_fix"]
    table_html = (
        '<table class="data-table">'
        '<thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Status</th><th>Files Modified</th><th>Verified At</th></tr></thead>'
        f'<tbody>{"".join(rows_html)}</tbody></table>'
        if rows_html
        else ""
    )
    return (
        '<section class="section-block" id="sec-remediation">'
        f'{_section_heading_html("Remediation Progress Summary", sec_num)}'
        f'<p>Fix status: {_plural(initial_triaged, "active finding")} tracked, '
        f'{rc["verified_fixed"]} verified fixed, {rc["escalated"]} escalated, '
        f'{rc["patched_unverified_toolchain"]} awaiting local checks, '
        f'{rc["patched_awaiting_dynamic_retest"]} awaiting runtime retest, '
        f'{rc["verification_failed"]} failed checks, {rc.get("waived", 0)} waived, and '
        f'{posture["open_counts"]["total"]} remaining open.</p>'
        f"{table_html}"
        '</section>'
    )


def _format_coverage_status(value: Any) -> str:
    if isinstance(value, bool):
        return "Completed" if value else "Not run"
    if value is None or str(value).strip() == "":
        return "Not run"
    return str(value)


def _format_id_list_html(raw_ids: str) -> str:
    tokens = [tok.strip() for tok in str(raw_ids or "").split(",") if tok.strip()]
    if not tokens:
        return ""
    return ", ".join(f'<code class="nowrap">{_esc(tok)}</code>' for tok in tokens)


def _soft_wrap_title_html(text: str) -> str:
    escaped = _esc(text)
    escaped = escaped.replace(".", ".<wbr>").replace("_", "_<wbr>").replace("/", "/<wbr>")
    return re.sub(r"([a-z])([A-Z])", r"\1<wbr>\2", escaped)


_GENERIC_FIX_TEXT = "Review the evidence location and apply the platform control guidance in the linked reference."
_OBFUSCATED_ANDROID_CHECKS = {
    "android hardcoded": "hardcoded string",
    "android sql raw query": "raw SQL",
    "android sha1": "SHA-1",
    "android insecure random": "insecure random",
    "android read write external": "external read/write",
    "android temp file": "temp file",
}
_NOISY_MEDIUM_MARKERS = (
    "fortify issue in ",
    "missing stack canary",
    "makes use of ",
    "android hardcoded",
    "android sha1",
    "android insecure random",
    "android sql raw query",
    "android read write external",
    "android temp file",
)


def _first_sentence(text: str, max_len: int = 150) -> str:
    cleaned = " ".join(str(text or "").split())
    if not cleaned:
        return ""
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z])", cleaned, maxsplit=1)
    first = parts[0].strip()
    if len(first) <= max_len:
        return first
    cut = first[: max_len - 3].rsplit(" ", 1)[0].rstrip(",;:")
    return (cut or first[: max_len - 3]) + "..."


def _concise_issue_text(finding: dict[str, Any], notes_map: dict[str, Any]) -> str:
    fid = str(finding.get("id") or "")
    raw_title = str(finding.get("title") or "").strip()
    clean_title = _clean_display_title(raw_title)
    custom = notes_map.get(fid) if isinstance(notes_map.get(fid), dict) else {}
    what = str(custom.get("what_is_wrong") or "").strip()
    if what and what.lower() not in (raw_title.lower(), clean_title.lower()):
        return _first_sentence(what, 185)
    host_match = re.search(r"\[android:host=([^\]]+)\]", clean_title)
    base = re.sub(r"\[android:[^\]]+\]", "", clean_title).strip()
    base = re.sub(r"\s+", " ", base)
    if host_match:
        return _first_sentence(f"{base} ({host_match.group(1)})", 185)
    return _first_sentence(base, 185)


def _concise_action_text(finding: dict[str, Any], notes_map: dict[str, Any]) -> str:
    fid = str(finding.get("id") or "")
    custom = notes_map.get(fid) if isinstance(notes_map.get(fid), dict) else {}
    how_fix = str(custom.get("how_to_fix") or "").strip()
    if how_fix and how_fix != _GENERIC_FIX_TEXT:
        return _first_sentence(how_fix, 195)
    rem_summary = str((finding.get("remediation") or {}).get("summary") or "").strip()
    if not rem_summary or rem_summary == _GENERIC_FIX_TEXT:
        return "Verify in source code and apply the platform fix if first-party code is affected."
    return _first_sentence(rem_summary, 195)


def _roadmap_window_tier(window: str) -> Optional[int]:
    low = str(window or "").lower()
    if any(k in low for k in ("before release", "immediate", "blocker", "priority 1", "p1", "urgent")):
        return 1
    if any(k in low for k in ("next sprint", "sprint", "short-term", "short term", "priority 2", "p2")):
        return 2
    if any(k in low for k in ("follow-up", "follow up", "backlog", "audit", "later", "priority 3", "p3", "hardening")):
        return 3
    return None


def _classify_priority_tiers(
    doc: dict[str, Any],
    narrative: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    open_items = [
        f
        for f in _sorted_active_findings(doc)
        if str((f.get("resolution") or {}).get("status") or "open") not in ("verified_fixed", "wont_fix")
    ]
    explicit_tier: dict[str, int] = {}
    explicit_order: dict[str, int] = {}
    order_idx = 0
    for row in narrative.get("roadmap") or []:
        if not isinstance(row, dict):
            continue
        tier = _roadmap_window_tier(str(row.get("window") or ""))
        if tier is None:
            continue
        for tok in str(row.get("finding_ids") or "").split(","):
            fid = tok.strip()
            if fid and fid not in explicit_tier:
                explicit_tier[fid] = tier
                explicit_order[fid] = order_idx
                order_idx += 1

    tier1: list[dict[str, Any]] = []
    tier2: list[dict[str, Any]] = []
    tier3: list[dict[str, Any]] = []
    priority_cats = {"MASVS-NETWORK", "MASVS-STORAGE", "MASVS-AUTH", "MASVS-CRYPTO", "MASVS-PLATFORM"}

    for f in open_items:
        fid = str(f.get("id") or "")
        sev = str(f.get("severity") or "info").lower()
        review = str((f.get("triage") or {}).get("status") or "untriaged").lower()
        cat = _masvs_category(str(f.get("masvs") or "")) or ""
        layer = str(f.get("layer") or "").lower()
        rule_id = str(f.get("rule_id") or "").lower()
        tools = [str(t).lower() for t in (f.get("source_tools") or [])]
        title_low = _clean_display_title(str(f.get("title") or "")).lower()

        if sev == "critical":
            tier1.append(f)
        elif fid in explicit_tier:
            target_tier = explicit_tier[fid]
            if target_tier == 1:
                tier1.append(f)
            elif target_tier == 2:
                tier2.append(f)
            else:
                tier3.append(f)
        elif (
            rule_id.startswith("attack_chain_")
            or "bullet_correlator" in tools
            or (sev == "high" and review == "confirmed")
            or (sev == "medium" and review == "confirmed" and (cat in priority_cats or layer == "dependency"))
        ):
            tier1.append(f)
        elif sev == "high" or (sev == "medium" and review == "confirmed"):
            tier2.append(f)
        elif (
            sev == "medium"
            and cat in priority_cats
            and not any(m in title_low for m in _NOISY_MEDIUM_MARKERS)
        ):
            tier2.append(f)
        else:
            tier3.append(f)

    sev_rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

    def _sort_key(item: dict[str, Any]) -> tuple[int, int, int, str]:
        fid = str(item.get("id") or "")
        sev = str(item.get("severity") or "info").lower()
        review = str((item.get("triage") or {}).get("status") or "untriaged").lower()
        return (
            sev_rank.get(sev, 99),
            0 if review == "confirmed" else 1,
            explicit_order.get(fid, 9999),
            fid,
        )

    tier1.sort(key=_sort_key)
    tier2.sort(key=_sort_key)
    tier3.sort(key=_sort_key)
    return tier1, tier2, tier3


def _group_backlog_findings(
    findings: list[dict[str, Any]],
    notes_map: dict[str, Any],
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    for f in findings:
        fid = str(f.get("id") or "")
        sev = str(f.get("severity") or "info").lower()
        plat = str(f.get("platform") or "").lower()
        review = str((f.get("triage") or {}).get("status") or "untriaged").lower()
        title = _clean_display_title(str(f.get("title") or ""))
        title_low = title.lower()
        loc = f.get("location") or {}
        loc_file = str(loc.get("file") or loc.get("artifact") or loc.get("component") or "").strip()

        if "fortify issue in " in title_low:
            key = ("fortify_so", sev, plat, review)
            detail = Path(title.split("in ", 1)[-1].strip()).name
            action = "Keep upstream native plugins and SDKs updated; rebuild with FORTIFY flags only for first-party native code."
        elif "missing stack canary" in title_low:
            key = ("macho_canary", sev, plat, review)
            detail = Path(loc_file).name if loc_file else title
            action = "Review Xcode and CocoaPods build flags (-fstack-protector-strong) during dependency upgrades."
        elif "high-risk permission:" in title_low:
            key = ("high_risk_perm", sev, plat, review)
            detail = title.split(":", 1)[-1].strip()
            action = "Remove legacy storage permissions or scope with android:maxSdkVersion if scoped storage is used."
        elif "embedded tracking sdks detected" in title_low:
            key = ("tracking_sdk", sev, review)
            detail = plat
            action = "Verify PrivacyInfo.xcprivacy, Play Data Safety, and user consent disclosures match SDK telemetry."
        elif sev == "info" and "logging" in title_low:
            key = ("logging_info", sev, review)
            detail = f"{plat}: {loc_file}" if loc_file else plat
            action = "Confirm release builds strip verbose logs and never log tokens or user data."
        elif plat == "ios" and "makes use of " in title_low:
            key = ("ios_bin_api", sev, plat, review)
            detail = re.sub(r"(?i)^binary makes use of (?:the )?", "", title)
            detail = re.sub(r"(?i)\s+check$", "", detail).strip()
            action = "Check in source and dependencies whether these originate from system/Flutter frameworks or custom native code."
        elif plat == "android" and review == "needs_manual_check" and title_low in _OBFUSCATED_ANDROID_CHECKS:
            key = ("android_obf_java", sev, plat, review)
            short_lbl = _OBFUSCATED_ANDROID_CHECKS[title_low]
            detail = f"{short_lbl} ({loc_file})" if loc_file else short_lbl
            action = "Re-scan against the source repository to separate first-party code from third-party SDKs and confirm sensitive data handling."
        else:
            rule_key = str(f.get("rule_id") or title_low)
            key = ("other", rule_key, sev, plat, review)
            detail = _concise_issue_text(f, notes_map)
            action = _concise_action_text(f, notes_map)

        entry = groups.get(key)
        if entry is None:
            entry = {
                "kind": key[0],
                "ids": [],
                "severity": sev,
                "platforms": [],
                "review": review,
                "details": [],
                "action": action,
                "first_finding": f,
            }
            groups[key] = entry
        entry["ids"].append(fid)
        if plat and plat not in entry["platforms"]:
            entry["platforms"].append(plat)
        if detail and detail not in entry["details"]:
            entry["details"].append(detail)

    result: list[dict[str, Any]] = []
    for entry in groups.values():
        kind = entry["kind"]
        count = len(entry["ids"])
        details = entry["details"]
        if kind == "fortify_so":
            joined = ", ".join(details[:6]) + (f" (+{len(details) - 6} more)" if len(details) > 6 else "")
            issue = f"Missing FORTIFY flags across third-party native .so libraries ({joined})."
        elif kind == "macho_canary":
            joined = ", ".join(details[:6]) + (f" (+{len(details) - 6} more)" if len(details) > 6 else "")
            issue = f"Mach-O binaries missing stack canary ({joined})."
        elif kind == "high_risk_perm":
            issue = f"Legacy storage permissions ({', '.join(details)})."
        elif kind == "tracking_sdk":
            issue = "Embedded tracking SDKs detected."
        elif kind == "logging_info":
            issue = "Logging calls detected in compiled binaries."
        elif kind == "ios_bin_api":
            issue = f"Compiled iOS binary API checks ({', '.join(details)})."
        elif kind == "android_obf_java":
            issue = f"Obfuscated Java matches: {', '.join(details)}."
        elif count > 1:
            issue = _concise_issue_text(entry["first_finding"], notes_map)
        else:
            issue = details[0] if details else _concise_issue_text(entry["first_finding"], notes_map)

        result.append(
            {
                "ids": entry["ids"],
                "count": count,
                "severity": entry["severity"],
                "platforms": entry["platforms"],
                "review": entry["review"],
                "issue": issue,
                "action": entry["action"],
            }
        )

    sev_rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    result.sort(
        key=lambda g: (
            sev_rank.get(g["severity"], 99),
            0 if g["review"] == "confirmed" else 1,
            -g["count"],
            g["ids"][0] if g["ids"] else "",
        )
    )
    return result


def _soft_wrap_issue_html(text: str) -> str:
    escaped = _esc(text)
    escaped = escaped.replace("_", "_<wbr>").replace("/", "/<wbr>")
    return re.sub(r"([a-z])([A-Z])", r"\1<wbr>\2", escaped)


def _format_id_links_html(ids: Sequence[str], link_findings: bool) -> str:
    parts: list[str] = []
    for fid in ids:
        code_el = f'<code class="nowrap">{_esc(fid)}</code>'
        if link_findings:
            parts.append(f'<a class="id-link" href="#finding-{_esc(fid)}">{code_el}</a>')
        else:
            parts.append(code_el)
    return ", ".join(parts)


def _render_roadmap_section_html(
    doc: dict[str, Any],
    narrative: dict[str, Any],
    sec_num: Optional[str] = None,
    *,
    link_findings: bool = True,
) -> str:
    tier1, tier2, tier3 = _classify_priority_tiers(doc, narrative)
    if not (tier1 or tier2 or tier3):
        return ""
    notes_map = narrative.get("finding_notes") or {}
    blocks: list[str] = [
        '<section class="section-block" id="sec-roadmap">',
        _section_heading_html("Prioritized Fix Plan", sec_num),
        '<p class="section-lead">Open findings grouped by release priority so teams fix the highest-impact confirmed issues first.</p>',
    ]

    if tier1:
        rows1 = []
        for idx, f in enumerate(tier1, start=1):
            fid = str(f.get("id") or "")
            sev = str(f.get("severity") or "info").lower()
            plat = _format_platforms([f.get("platform")]) if f.get("platform") else "-"
            review_label = _format_review_status(str((f.get("triage") or {}).get("status") or "untriaged"))
            rows1.append(
                "<tr>"
                f'<td class="nowrap"><strong>{idx}</strong></td>'
                f'<td class="nowrap">{_format_id_links_html([fid], link_findings)}</td>'
                f'<td class="nowrap">{_severity_badge_html(sev)}</td>'
                f'<td class="nowrap">{_esc(plat)}</td>'
                f'<td>{_esc(review_label)}</td>'
                f'<td>{_soft_wrap_issue_html(_concise_issue_text(f, notes_map))}</td>'
                f'<td>{_soft_wrap_issue_html(_concise_action_text(f, notes_map))}</td>'
                "</tr>"
            )
        blocks.append(
            '<div class="no-break">'
            '<h3>Priority 1: Fix Before Release</h3>'
            '<p class="priority-note">Address these confirmed or release-blocking items before shipping.</p>'
            '<table class="data-table data-table-compact data-table-fixed">'
            '<colgroup>'
            '<col style="width:4%">'
            '<col style="width:13.5%">'
            '<col style="width:9%">'
            '<col style="width:9%">'
            '<col style="width:11.5%">'
            '<col style="width:26%">'
            '<col style="width:27%">'
            '</colgroup>'
            '<thead><tr><th class="nowrap">#</th><th class="nowrap">ID</th><th class="nowrap">Severity</th>'
            '<th class="nowrap">Platform</th><th>Review</th><th>Issue</th><th>Action</th></tr></thead>'
            f'<tbody>{"".join(rows1)}</tbody></table>'
            '</div>'
        )

    if tier2:
        rows2 = []
        for f in tier2:
            fid = str(f.get("id") or "")
            sev = str(f.get("severity") or "info").lower()
            plat = _format_platforms([f.get("platform")]) if f.get("platform") else "-"
            review_label = _format_review_status(str((f.get("triage") or {}).get("status") or "untriaged"))
            rows2.append(
                "<tr>"
                f'<td class="nowrap">{_format_id_links_html([fid], link_findings)}</td>'
                f'<td class="nowrap">{_severity_badge_html(sev)}</td>'
                f'<td class="nowrap">{_esc(plat)}</td>'
                f'<td>{_esc(review_label)}</td>'
                f'<td>{_soft_wrap_issue_html(_concise_issue_text(f, notes_map))}</td>'
                f'<td>{_soft_wrap_issue_html(_concise_action_text(f, notes_map))}</td>'
                "</tr>"
            )
        blocks.append(
            '<div class="no-break">'
            '<h3>Priority 2: Next Sprint</h3>'
            '<p class="priority-note">Follow-up hardening, SDK updates, and policy decisions to schedule next.</p>'
            '<table class="data-table data-table-compact data-table-fixed">'
            '<colgroup>'
            '<col style="width:14%">'
            '<col style="width:9%">'
            '<col style="width:9.5%">'
            '<col style="width:12%">'
            '<col style="width:27.5%">'
            '<col style="width:28%">'
            '</colgroup>'
            '<thead><tr><th class="nowrap">ID</th><th class="nowrap">Severity</th>'
            '<th class="nowrap">Platform</th><th>Review</th><th>Issue</th><th>Action</th></tr></thead>'
            f'<tbody>{"".join(rows2)}</tbody></table>'
            '</div>'
        )

    if tier3:
        grouped = _group_backlog_findings(tier3, notes_map)
        rows3 = []
        for g in grouped:
            plat = _format_platforms(g["platforms"]) if g["platforms"] else "-"
            review_label = _format_review_status(g["review"])
            rows3.append(
                "<tr>"
                f'<td class="id-list-cell">{_format_id_links_html(g["ids"], link_findings)}</td>'
                f'<td class="num nowrap"><strong>{g["count"]}</strong></td>'
                f'<td class="nowrap">{_severity_badge_html(g["severity"])}</td>'
                f'<td>{_esc(plat)}</td>'
                f'<td>{_esc(review_label)}</td>'
                f'<td>{_soft_wrap_issue_html(g["issue"])}</td>'
                f'<td>{_soft_wrap_issue_html(g["action"])}</td>'
                "</tr>"
            )
        blocks.append(
            f'<h3>Priority 3: Source Verification and Backlog ({len(tier3)})</h3>'
            '<p class="priority-note">Similar binary, native library, and low-severity items are grouped to keep focus on unique issues.</p>'
            '<table class="data-table data-table-compact data-table-fixed">'
            '<colgroup>'
            '<col style="width:24%">'
            '<col style="width:7.5%">'
            '<col style="width:8.5%">'
            '<col style="width:9%">'
            '<col style="width:10.5%">'
            '<col style="width:20.5%">'
            '<col style="width:20%">'
            '</colgroup>'
            '<thead><tr><th>Finding IDs</th><th class="num nowrap">Count</th><th class="nowrap">Severity</th>'
            '<th>Platform</th><th>Review</th><th>Issue</th><th>Action</th></tr></thead>'
            f'<tbody>{"".join(rows3)}</tbody></table>'
        )

    custom = narrative.get("roadmap") or []
    if custom:
        owner_rows = []
        for row in custom:
            if not isinstance(row, dict):
                continue
            raw_ids = [tok.strip() for tok in str(row.get("finding_ids") or "").split(",") if tok.strip()]
            owner_rows.append(
                "<tr>"
                f'<td class="nowrap"><strong>{_esc(row.get("window"))}</strong></td>'
                f'<td>{_esc(row.get("owner"))}</td>'
                f'<td class="id-list-cell">{_format_id_links_html(raw_ids, link_findings)}</td>'
                f'<td>{_esc(row.get("next_step"))}</td>'
                "</tr>"
            )
        if owner_rows:
            blocks.append(
                '<div class="no-break">'
                '<h3>Ownership and Schedule</h3>'
                '<table class="data-table data-table-compact data-table-fixed">'
                '<colgroup><col style="width:17%"><col style="width:19%"><col style="width:24%"><col style="width:40%"></colgroup>'
                '<thead><tr><th>When</th><th>Owner</th><th>Finding IDs</th><th>Next Step</th></tr></thead>'
                f'<tbody>{"".join(owner_rows)}</tbody></table>'
                '</div>'
            )

    blocks.append("</section>")
    return "".join(blocks)


def _work_package_rows(cov: dict[str, Any]) -> list[tuple[str, str, str]]:
    static_tools = [str(t) for t in (cov.get("local_static_tools") or [])]
    dynamic_tools = [str(t) for t in (cov.get("local_dynamic_tools") or [])]
    mobsf_static = _format_coverage_status(cov.get("mobsf_static"))
    mobsf_dynamic = _format_coverage_status(cov.get("mobsf_dynamic"))

    def _match(pool: list[str], keywords: tuple[str, ...]) -> list[str]:
        return [t for t in pool if any(k in t.lower() for k in keywords)]

    wp1_tools = (["MobSF static"] if mobsf_static != "Not run" else []) + _match(
        static_tools, ("semgrep", "gitleaks", "trufflehog", "mobsf")
    )
    wp2_tools = _match(static_tools, ("binary_inspect", "apktool", "jadx", "readelf", "lief", "rabin2", "bundletool"))
    wp3_tools = _match(static_tools, ("cve_scanner", "syft", "grype", "trivy", "osv", "cve-bin-tool", "sbom"))
    wp4_tools = _match(static_tools, ("deep_engines", "mariana", "quark", "oxo"))
    wp5_tools = (["MobSF dynamic"] if mobsf_dynamic != "Not run" else []) + dynamic_tools

    packages = (
        ("Static code and config review", wp1_tools),
        ("Binary and manifest checks", wp2_tools),
        ("Dependency and CVE scan", wp3_tools),
        ("Deep code-flow analysis", wp4_tools),
        ("Runtime analysis", wp5_tools),
    )
    rows: list[tuple[str, str, str]] = []
    for label, matched in packages:
        deduped = list(dict.fromkeys(matched))
        if deduped:
            rows.append((label, "Completed", ", ".join(deduped)))
        else:
            rows.append((label, "Not run", "Not run in this assessment"))
    return rows


def _render_coverage_section_html(
    doc: dict[str, Any],
    narrative: Optional[dict[str, Any]] = None,
    sec_num: Optional[str] = None,
) -> str:
    cov = doc.get("coverage") or {}
    mobsf_static = _format_coverage_status(cov.get("mobsf_static"))
    mobsf_dynamic = _format_coverage_status(cov.get("mobsf_dynamic"))
    local_static = ", ".join(cov.get("local_static_tools") or []) or "None"
    local_dynamic = ", ".join(cov.get("local_dynamic_tools") or []) or "None"
    gaps = cov.get("gaps") or []
    gaps_html = (
        "<ul>" + "".join(f"<li>{_esc(g)}</li>" for g in gaps) + "</ul>"
        if gaps
        else "None recorded."
    )
    wp_rows = "".join(
        "<tr>"
        f'<td><strong>{_esc(name)}</strong></td>'
        f'<td class="nowrap">{_esc(status)}</td>'
        f'<td>{_esc(tools)}</td>'
        "</tr>"
        for name, status, tools in _work_package_rows(cov)
    )
    artifacts = doc.get("artifacts") or []
    artifacts_html = ""
    if isinstance(artifacts, list) and artifacts:
        art_rows = []
        for art in artifacts:
            if not isinstance(art, dict):
                continue
            sdks = ""
            if art.get("min_sdk") is not None or art.get("target_sdk") is not None:
                sdks = f"min {art.get('min_sdk') or '-'} / target {art.get('target_sdk') or '-'}"
            sha = str(art.get("sha256") or "")
            sig = str(art.get("signing_cert_sha256") or "")
            art_rows.append(
                "<tr>"
                f'<td><strong>{_esc(art.get("name") or "-")}</strong></td>'
                f'<td class="nowrap">{_esc(_format_platforms([art.get("platform")]) if art.get("platform") else "-")}</td>'
                f'<td class="nowrap">{_esc(art.get("version") or "-")}</td>'
                f'<td class="loc-cell"><code>{_esc(art.get("package_id") or "-")}</code></td>'
                f'<td class="nowrap">{_esc(sdks or "-")}</td>'
                f'<td class="loc-cell"><code>{_esc(sha[:16] + "..." if len(sha) > 16 else (sha or "-"))}</code></td>'
                f'<td class="loc-cell"><code>{_esc(sig[:16] + "..." if len(sig) > 16 else (sig or "-"))}</code></td>'
                "</tr>"
            )
        if art_rows:
            artifacts_html = (
                '<div class="no-break">'
                '<h3>Assessed Artifacts</h3>'
                '<table class="data-table data-table-compact data-table-fixed">'
                '<colgroup><col style="width:19%"><col style="width:10%"><col style="width:10%">'
                '<col style="width:18%"><col style="width:13%"><col style="width:15%"><col style="width:15%"></colgroup>'
                '<thead><tr><th>Artifact</th><th>Platform</th><th>Version</th><th>Package ID</th>'
                '<th>SDKs</th><th>SHA-256</th><th>Signing Cert</th></tr></thead>'
                f'<tbody>{"".join(art_rows)}</tbody></table>'
                '</div>'
            )
    positive_html = _render_positive_controls_html(narrative)
    return (
        '<section class="section-block" id="sec-scope">'
        f'{_section_heading_html("Assessment Scope and Coverage Gaps", sec_num)}'
        f'{artifacts_html}'
        '<table class="data-table no-break">'
        '<thead><tr><th>Capability</th><th>Status or Tools Used</th></tr></thead>'
        '<tbody>'
        f'<tr><td>MobSF Static Analysis</td><td>{_esc(mobsf_static)}</td></tr>'
        f'<tr><td>MobSF Dynamic Analysis</td><td>{_esc(mobsf_dynamic)}</td></tr>'
        f'<tr><td>Local Static Tools</td><td>{_esc(local_static)}</td></tr>'
        f'<tr><td>Local Dynamic Tools</td><td>{_esc(local_dynamic)}</td></tr>'
        '</tbody></table>'
        '<h3>Known Coverage Gaps</h3>'
        f'{gaps_html if gaps else "<p>None recorded.</p>"}'
        '<div class="no-break">'
        '<h3>Analysis Coverage</h3>'
        '<table class="data-table data-table-compact">'
        '<thead><tr><th>Check Area</th><th class="nowrap">Status</th><th>Tools Run</th></tr></thead>'
        f'<tbody>{wp_rows}</tbody></table>'
        '</div>'
        f"{positive_html}"
        '</section>'
    )


def _render_findings_index_html(doc: dict[str, Any], sec_num: Optional[str] = None) -> str:
    active = _sorted_active_findings(doc)
    if not active:
        return ""
    rows = []
    for f in active:
        fid = str(f.get("id") or "")
        sev = str(f.get("severity") or "info").lower()
        review_label = _format_review_status(str((f.get("triage") or {}).get("status") or "untriaged"))
        res_status = str((f.get("resolution") or {}).get("status") or "open")
        idx_title = _clean_display_title(str(f.get("title") or ""))
        if "fairplay encrypted" in idx_title.lower():
            loc_obj = f.get("location") or {}
            bin_ref = str(loc_obj.get("file") or loc_obj.get("artifact") or "").strip()
            if bin_ref:
                idx_title = f"{idx_title} ({Path(bin_ref).name})"
        rows.append(
            "<tr>"
            f'<td class="nowrap"><a class="id-link" href="#finding-{_esc(fid)}"><code>{_esc(fid)}</code></a></td>'
            f'<td>{_soft_wrap_title_html(idx_title)}</td>'
            f'<td class="nowrap">{_severity_badge_html(sev)}</td>'
            f'<td class="nowrap">{_esc(_format_platforms([f.get("platform")]) if f.get("platform") else "-")}</td>'
            f'<td class="nowrap"><code>{_esc(f.get("masvs") or "-")}</code></td>'
            f'<td>{_esc(review_label)}</td>'
            f'<td class="nowrap">{_status_badge_html(res_status, plain_open=True)}</td>'
            "</tr>"
        )
    return (
        '<section class="section-block page-break-before" id="sec-findings-index">'
        f'{_section_heading_html("Summary of Findings", sec_num)}'
        '<p class="section-lead">All active findings ordered by severity. Select an ID to jump to the write-up.</p>'
        '<table class="data-table data-table-compact data-table-fixed">'
        '<colgroup>'
        '<col style="width:13.5%">'
        '<col style="width:28.5%">'
        '<col style="width:9.5%">'
        '<col style="width:9%">'
        '<col style="width:14.5%">'
        '<col style="width:14%">'
        '<col style="width:11%">'
        '</colgroup>'
        '<thead><tr><th class="nowrap">ID</th><th>Title</th><th class="nowrap">Severity</th>'
        '<th class="nowrap">Platform</th><th class="nowrap">MASVS</th>'
        '<th class="nowrap">Review</th><th class="nowrap">Status</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
        '</section>'
    )


def _render_executive_highlights_html(doc: dict[str, Any], sec_num: Optional[str] = None) -> str:
    open_findings = [
        f
        for f in _sorted_active_findings(doc)
        if str((f.get("resolution") or {}).get("status") or "open") not in ("verified_fixed", "wont_fix")
    ]
    priority = [f for f in open_findings if str(f.get("severity") or "").lower() in ("critical", "high")]
    if not priority:
        priority = open_findings[:5]
    if not priority:
        return (
            '<section class="section-block">'
            '<h2>Key Open Findings</h2>'
            '<div class="note-line">No open findings remain after review and fix checks.</div>'
            '</section>'
        )
    rows = []
    for f in priority:
        res_status = str((f.get("resolution") or {}).get("status") or "open")
        fix_label = FIXABILITY_LABELS.get(str(f.get("fixability") or ""), str(f.get("fixability") or ""))
        rows.append(
            "<tr>"
            f'<td><code>{_esc(f.get("id"))}</code></td>'
            f'<td>{_severity_badge_html(str(f.get("severity") or "info"))}</td>'
            f'<td>{_esc(_clean_display_title(str(f.get("title") or "")))}</td>'
            f'<td><code>{_esc(f.get("masvs"))}</code></td>'
            f'<td>{_esc(fix_label)}</td>'
            f'<td>{_status_badge_html(res_status, plain_open=True)}</td>'
            "</tr>"
        )
    return (
        '<section class="section-block" id="sec-highlights">'
        f'{_section_heading_html("Key Open Findings", sec_num)}'
        '<table class="data-table">'
        '<thead><tr><th>ID</th><th>Severity</th><th>Issue</th><th>MASVS</th><th>Fix Scope</th><th>Status</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
        '</section>'
    )


def _render_compliance_matrix_html(
    doc: dict[str, Any],
    posture: dict[str, Any],
    include_chart: bool,
    sec_num: Optional[str] = None,
) -> str:
    chart_html = (
        f'<div class="chart-wrap">{_render_masvs_heatmap_svg(posture["masvs_posture"])}</div>'
        if include_chart
        else ""
    )
    summary_rows = []
    for code, label in MASVS_CATEGORIES:
        entry = posture["masvs_posture"][code]
        controls_html = (
            ", ".join(f'<span class="nowrap">{_esc(c)}</span>' for c in entry["controls"])
            if entry["controls"]
            else "No findings mapped"
        )
        status_label = {
            "fail": "Action Required",
            "warn": "Review",
            "info": "Info Only",
            "pass": "No Open Findings",
        }[entry["status"]]
        summary_rows.append(
            "<tr>"
            f'<td><code>{_esc(code)}</code></td>'
            f'<td class="nowrap">{_esc(label)}</td>'
            f'<td>{_esc(status_label)}</td>'
            f'<td>{entry["open"]}</td>'
            f'<td>{entry["verified_fixed"]}</td>'
            f'<td>{entry["false_positive"]}</td>'
            f'<td>{controls_html}</td>'
            "</tr>"
        )

    mapping_rows = []
    for f in _sorted_active_findings(doc):
        mastg_ids = f.get("mastg") or []
        mastg_html = (
            " ".join(f'<code class="nowrap">{_esc(m)}</code>' for m in mastg_ids)
            if mastg_ids
            else "-"
        )
        mapping_rows.append(
            "<tr>"
            f'<td class="nowrap"><code>{_esc(f.get("masvs"))}</code></td>'
            f'<td class="nowrap"><code>{_esc(f.get("maswe") or "-")}</code></td>'
            f'<td>{mastg_html}</td>'
            f'<td class="nowrap"><code>{_esc(f.get("cwe") or "-")}</code></td>'
            f'<td class="nowrap"><code>{_esc(f.get("id"))}</code></td>'
            f'<td class="nowrap">{_severity_badge_html(str(f.get("severity") or "info"))}</td>'
            f'<td class="nowrap">{_esc(_format_review_status(str((f.get("triage") or {}).get("status") or "untriaged"), lowercase=False))}</td>'
            f'<td class="nowrap">{_status_badge_html(str((f.get("resolution") or {}).get("status") or "open"), plain_open=True)}</td>'
            "</tr>"
        )
    detail_table = (
        '<table class="data-table data-table-compact">'
        '<thead><tr><th class="nowrap">MASVS</th><th class="nowrap">MASWE</th>'
        '<th class="nowrap">MASTG</th><th class="nowrap">CWE</th>'
        '<th class="nowrap">Finding ID</th><th class="nowrap">Severity</th>'
        '<th class="nowrap">Review</th><th class="nowrap">Status</th></tr></thead>'
        f'<tbody>{"".join(mapping_rows)}</tbody></table>'
        if mapping_rows
        else '<div class="note-line">No active findings mapped to OWASP MASVS controls.</div>'
    )
    return (
        '<section class="section-block" id="sec-compliance">'
        f'<div class="no-break">{_section_heading_html("OWASP MASVS v2.1.0 Compliance Matrix", sec_num)}'
        '<table class="data-table">'
        '<colgroup><col style="width:18%"><col style="width:16%"><col style="width:15%">'
        '<col style="width:7%"><col style="width:7%"><col style="width:10%"><col style="width:27%"></colgroup>'
        '<thead><tr><th>Category</th><th class="nowrap">Domain</th><th>Status</th><th>Open</th><th>Fixed</th><th>Dismissed</th><th>Mapped Controls</th></tr></thead>'
        f'<tbody>{"".join(summary_rows)}</tbody></table></div>'
        '<h3 style="margin-top:14px;">Control-Level Finding Mapping</h3>'
        f"{detail_table}"
        '</section>'
    )


_BINARY_HARDENING_MARKERS = (
    "fortify",
    "stack canary",
    "canary",
    "pie",
    "relro",
    "nx",
    "rpath",
    "16kb",
    "16 kb",
    "arc",
    "fairplay",
    "cryptid",
)


def _is_binary_hardening_finding(finding: dict[str, Any]) -> bool:
    maswe = str(finding.get("maswe") or "").upper()
    layer = str(finding.get("layer") or "").lower()
    title_low = _clean_display_title(str(finding.get("title") or "")).lower()
    if maswe == "MASWE-0045":
        return True
    if layer == "binary" and any(m in title_low for m in _BINARY_HARDENING_MARKERS):
        return True
    return False


def _is_collapsible_native_hardening(finding: dict[str, Any]) -> bool:
    title_low = _clean_display_title(str(finding.get("title") or "")).lower()
    review = str((finding.get("triage") or {}).get("status") or "").lower()
    if review == "confirmed" and str(finding.get("severity") or "").lower() in ("critical", "high"):
        return False
    return "fortify issue in " in title_low or "missing stack canary" in title_low


def _render_binary_hardening_matrix_html(active: list[dict[str, Any]]) -> str:
    bh_items = [f for f in active if _is_binary_hardening_finding(f)]
    if len(bh_items) < 3:
        return ""
    rows = []
    for f in bh_items:
        fid = str(f.get("id") or "")
        loc = f.get("location") or {}
        binary_name = str(loc.get("file") or loc.get("artifact") or loc.get("component") or "-")
        abis = ", ".join(str(a) for a in (f.get("affected_abis") or [])) or "-"
        sev = str(f.get("severity") or "info").lower()
        res_status = str((f.get("resolution") or {}).get("status") or "open")
        rows.append(
            "<tr>"
            f'<td class="nowrap"><a class="id-link" href="#finding-{_esc(fid)}"><code>{_esc(fid)}</code></a></td>'
            f'<td class="loc-cell"><code>{_esc(Path(binary_name).name if "/" in binary_name else binary_name)}</code></td>'
            f'<td class="nowrap">{_esc(abis)}</td>'
            f'<td>{_esc(_clean_display_title(str(f.get("title") or "")))}</td>'
            f'<td class="nowrap">{_severity_badge_html(sev)}</td>'
            f'<td class="nowrap">{_status_badge_html(res_status, plain_open=True)}</td>'
            "</tr>"
        )
    return (
        '<div class="no-break">'
        '<h3>Binary Hardening Matrix</h3>'
        '<p class="priority-note">Consolidated compiler and binary protection checks across native libraries and executables.</p>'
        '<table class="data-table data-table-compact data-table-fixed">'
        '<colgroup><col style="width:13%"><col style="width:20%"><col style="width:14%">'
        '<col style="width:33%"><col style="width:9%"><col style="width:11%"></colgroup>'
        '<thead><tr><th>ID</th><th>Binary / Library</th><th>ABIs</th><th>Check</th><th>Severity</th><th>Status</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
        '</div>'
    )


def _render_findings_section_html(
    doc: dict[str, Any],
    narrative: dict[str, Any],
    sec_num: Optional[str] = None,
) -> str:
    active = _sorted_active_findings(doc)
    if not active:
        return (
            '<section class="section-block" id="sec-findings">'
            f'{_section_heading_html("Detailed Technical Findings", sec_num)}'
            '<div class="note-line">No active findings remain after review.</div>'
            '</section>'
        )

    notes_map = narrative.get("finding_notes") or {}
    blocks: list[str] = [
        f'<section class="section-block" id="sec-findings">{_section_heading_html("Detailed Technical Findings", sec_num)}'
    ]
    bh_matrix_html = _render_binary_hardening_matrix_html(active)
    if bh_matrix_html:
        blocks.append(bh_matrix_html)

    # Collapse repeated native library FORTIFY/canary cards when >= 3 exist, keeping anchor spans.
    collapsible = [f for f in active if _is_collapsible_native_hardening(f)]
    collapsed_ids: set[str] = set()
    if len(collapsible) >= 3:
        collapsed_ids = {str(f.get("id") or "") for f in collapsible}

    sec_base = (sec_num or "6").rstrip(".")
    finding_idx = 0
    for sev in SEVERITY_ORDER:
        group = [
            f
            for f in active
            if str(f.get("severity") or "info").lower() == sev
            and str(f.get("id") or "") not in collapsed_ids
        ]
        if not group:
            continue
        blocks.append(f'<h3 class="sev-group-heading sev-group-{sev}">{_esc(sev.title())} Severity ({len(group)})</h3>')
        for f in group:
            finding_idx += 1
            f_num = f"{sec_base}.{finding_idx}"
            fid = str(f.get("id") or "")
            res = f.get("resolution") or {}
            res_status = str(res.get("status") or "open")
            review_label = _format_review_status(str((f.get("triage") or {}).get("status") or "untriaged"))
            fix_label = FIXABILITY_LABELS.get(str(f.get("fixability") or ""), str(f.get("fixability") or ""))
            std_parts = [str(f.get("masvs"))] if f.get("masvs") else []
            if f.get("maswe"):
                std_parts.append(str(f["maswe"]))
            for mastg_id in f.get("mastg") or []:
                std_parts.append(str(mastg_id))
            if f.get("cwe"):
                std_parts.append(str(f["cwe"]))
            standards_text = " · ".join(std_parts) if std_parts else "-"

            note = dict(_default_finding_notes(f))
            custom = notes_map.get(fid)
            if isinstance(custom, dict):
                for key in (
                    "what_is_wrong",
                    "how_it_fails",
                    "how_to_fix",
                    "how_to_verify",
                    "business_impact",
                    "code_example",
                    "difficulty",
                    "likelihood",
                    "cvss_score",
                    "cvss_vector",
                    "reproduction_steps",
                    "references",
                ):
                    if custom.get(key):
                        note[key] = custom[key]

            detected_by = ", ".join(str(t) for t in (f.get("source_tools") or [])) or "unknown"
            cvss_source_note = ""
            if not note.get("cvss_score") and not note.get("cvss_vector"):
                computed_cvss = compute_cvss(f)
                if computed_cvss:
                    note["cvss_score"] = f"{computed_cvss['score']:.1f}"
                    note["cvss_vector"] = computed_cvss["vector"]
                    cvss_source_note = f" ({computed_cvss['source']})"

            rating_row = ""
            if note.get("difficulty") or note.get("likelihood") or note.get("cvss_score") or note.get("cvss_vector"):
                left_bits = []
                if note.get("difficulty"):
                    left_bits.append(f"Difficulty: {note['difficulty']}")
                if note.get("likelihood"):
                    left_bits.append(f"Likelihood: {note['likelihood']}")
                cvss_bits = []
                if note.get("cvss_score"):
                    cvss_bits.append(f"{_esc(note['cvss_score'])}{_esc(cvss_source_note)}")
                if note.get("cvss_vector"):
                    cvss_bits.append(f'<code>{_esc(note["cvss_vector"])}</code>')
                left_html = _esc(" | ".join(left_bits)) if left_bits else "Not rated"
                right_html = " ".join(cvss_bits) if cvss_bits else "Not scored"
                rating_row = f'<tr><th>Exploit Rating</th><td>{left_html}</td><th>CVSS</th><td>{right_html}</td></tr>'

            def _prose_section(heading: str, content: str) -> str:
                if not content:
                    return ""
                return (
                    '<div class="finding-section">'
                    f'<div class="finding-kicker">{_esc(heading)}</div>'
                    f'<p class="finding-prose">{_esc(content)}</p>'
                    '</div>'
                )

            steps = note.get("reproduction_steps") or []
            steps_html = (
                '<div class="finding-section">'
                '<div class="finding-kicker">Reproduction Steps</div>'
                '<ol class="poc-steps">'
                + "".join(f"<li>{_esc(s)}</li>" for s in steps)
                + "</ol></div>"
                if steps
                else ""
            )
            dedup_refs = [
                r for r in dict.fromkeys(
                    [str(label) for label in (f.get("masvs"), f.get("maswe"), f.get("cwe")) if label]
                    + [str(m) for m in (f.get("mastg") or []) if m]
                    + [str(c) for c in (note.get("references") or []) if c]
                )
            ]
            refs_html = (
                f'<div class="finding-refs"><strong>References:</strong> {_esc(", ".join(dedup_refs))}</div>'
                if dedup_refs and not standards_text
                else (
                    f'<div class="finding-refs"><strong>References:</strong> {_esc(", ".join(str(c) for c in (note.get("references") or []) if c))}</div>'
                    if any(str(c).strip() for c in (note.get("references") or []))
                    else ""
                )
            )
            code_val = str(note.get("code_example") or "").strip()
            code_html = (
                f'<div class="code-label">Fix example</div>'
                f'<pre class="code-box">{_esc(code_val)}</pre>'
                if code_val
                else ""
            )
            evidence = str(f.get("evidence") or "").strip()
            evidence_html = (
                f'<div class="code-label">Technical Evidence</div>'
                f'<pre class="evidence">{_esc(evidence)}</pre>'
                if evidence
                else ""
            )
            proof_parts: list[str] = []
            if res.get("files_modified"):
                proof_parts.append(f"Files modified: {', '.join(res['files_modified'])}")
            if res.get("verified_at"):
                proof_parts.append(f"Verified at: {res['verified_at']}")
            if res.get("verification_evidence"):
                proof_parts.append(f"Verification evidence: {res['verification_evidence']}")
            proof_html = (
                f'<div class="proof-note">{_esc(" | ".join(proof_parts))}</div>'
                if proof_parts
                else ""
            )
            abis_row = ""
            if f.get("affected_abis"):
                abis_row = f'<tr><th>Affected ABIs</th><td colspan="3"><code>{_esc(", ".join(str(a) for a in f["affected_abis"]))}</code></td></tr>'
            card_html = (
                f'<article class="finding-entry" id="finding-{_esc(fid)}">'
                '<div class="finding-top">'
                f'<h4 class="finding-title-line finding-sev-{sev}"><span class="finding-num">{_esc(f_num)}</span> <span class="finding-id-inline">{_esc(fid)}</span> {_esc(_clean_display_title(str(f.get("title") or "")))}</h4>'
                '<table class="finding-spec">'
                f'<tr><th>Severity</th><td>{_severity_badge_html(sev)}</td>'
                f'<th>Status</th><td>{_status_badge_html(res_status)}</td></tr>'
                f'<tr><th>Platform / Layer</th><td>{_esc(_format_platforms([f.get("platform")]))} / {_esc(str(f.get("layer") or "").capitalize())}</td>'
                f'<th>Confidence / Review</th><td>{_esc(str(f.get("confidence") or "").capitalize())} / {_esc(review_label)}</td></tr>'
                f'<tr><th>Fix Scope</th><td>{_esc(fix_label)}</td>'
                f'<th>Detected By</th><td>{_esc(detected_by)}</td></tr>'
                f'{rating_row}'
                f'{abis_row}'
                f'<tr><th>Affected Location</th><td colspan="3" class="loc-cell"><code>{_format_location_html(f.get("location") or {})}</code></td></tr>'
                f'<tr><th>Standards</th><td colspan="3" class="standards-inline">{_esc(standards_text)}</td></tr>'
                '</table>'
                '</div>'
                '<div class="finding-body">'
                f'{_prose_section("What is wrong", str(note["what_is_wrong"]))}'
                f'{_prose_section("Why it matters", str(note.get("business_impact") or ""))}'
                f'{_prose_section("How it fails", str(note["how_it_fails"]))}'
                f'{steps_html}'
                f'{_prose_section("How to fix", str(note["how_to_fix"]))}'
                f'{_prose_section("How to verify", str(note["how_to_verify"]))}'
                f'{code_html}'
                f'{evidence_html}'
                f'{proof_html}'
                f'{refs_html}'
                '</div></article>'
            )
            blocks.append(card_html)

    if collapsed_ids:
        finding_idx += 1
        f_num = f"{sec_base}.{finding_idx}"
        anchor_spans = "".join(
            f'<span id="finding-{_esc(str(cf.get("id") or ""))}"></span>'
            for cf in collapsible
        )
        lib_names = sorted(
            {
                Path(
                    str(
                        (cf.get("location") or {}).get("file")
                        or (cf.get("location") or {}).get("artifact")
                        or cf.get("title")
                        or ""
                    )
                ).name
                for cf in collapsible
            }
        )
        blocks.append(
            '<article class="finding-entry">'
            f'{anchor_spans}'
            '<div class="finding-top">'
            f'<h4 class="finding-title-line finding-sev-low"><span class="finding-num">{_esc(f_num)}</span> Consolidated Native Binary Hardening Findings ({len(collapsible)})</h4>'
            '</div>'
            '<div class="finding-body">'
            '<p class="finding-prose">Individual FORTIFY and stack canary findings across third-party native libraries are summarized in the Binary Hardening Matrix above to keep focus on unique code risks.</p>'
            f'<p class="finding-prose"><strong>Affected libraries ({len(lib_names)}):</strong> {_esc(", ".join(lib_names[:20]) + ("..." if len(lib_names) > 20 else ""))}</p>'
            '</div></article>'
        )

    blocks.append("</section>")
    return "".join(blocks)


def _format_location_html(loc: dict[str, Any]) -> str:
    escaped = _esc(_format_location(loc))
    return escaped.replace(" | ", " | <wbr>").replace("/", "/<wbr>").replace(", ", ", <wbr>")


def _render_appendices_html(doc: dict[str, Any]) -> str:
    dismissed = _dismissed_findings(doc)
    if dismissed:
        rows = []
        for f in dismissed:
            rows.append(
                "<tr>"
                f'<td class="nowrap"><code>{_esc(f.get("id"))}</code></td>'
                f'<td>{_esc(_clean_display_title(str(f.get("title") or "")))}</td>'
                f'<td class="nowrap">{_severity_badge_html(str(f.get("severity") or "info"))}</td>'
                f'<td class="nowrap"><code>{_esc(f.get("masvs"))}</code></td>'
                f'<td class="loc-cell"><code>{_format_location_html(f.get("location") or {})}</code></td>'
                f'<td>{_esc((f.get("triage") or {}).get("rationale") or "No rationale recorded.")}</td>'
                "</tr>"
            )
        app_a_body = (
            '<table class="data-table data-table-compact data-table-fixed">'
            '<colgroup>'
            '<col style="width:13%">'
            '<col style="width:20%">'
            '<col style="width:9.5%">'
            '<col style="width:15.5%">'
            '<col style="width:19%">'
            '<col style="width:23%">'
            '</colgroup>'
            '<thead><tr><th class="nowrap">ID</th><th>Title</th><th class="nowrap">Severity</th>'
            '<th class="nowrap">MASVS</th><th>Location</th><th>Reason Dismissed</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table>'
        )
    else:
        app_a_body = '<div class="note-line">No findings were dismissed during review.</div>'

    return (
        '<section class="section-block" id="sec-appendix-a">'
        '<h2>Appendix A: Dismissed Findings</h2>'
        f"{app_a_body}"
        '</section>'
        '<div id="sec-appendix-b"></div>'
        '<section class="section-block no-break"><h2>Appendix B: Methodology and Standards</h2>'
        '<p>This assessment maps findings against OWASP MASVS v2.1.0, MASWE v1.0.0, and MASTG v2.0.0. '
        'Secret values are redacted to prefix, suffix, and a 12-character SHA-256 fingerprint prior to report generation. '
        'All counts and scores are calculated directly from the assessment results without synthetic metrics.</p>'
        '<table class="data-table">'
        '<thead><tr><th>Scoring or Fix Rule</th><th>Definition</th></tr></thead>'
        '<tbody>'
        '<tr><td>Security Score (0 to 100)</td><td>Track 1 starts at 100 and subtracts diminishing penalties per (rule, MASVS) group of confirmed open findings: 25 critical, 12 high, 5 medium, 2 low, 0 info (factors 1.0, 0.5, 0.25, 0.1; capped at 2x top weight per group). Track 2 tracks pending items separately.</td></tr>'
        '<tr><td>Grade Scale</td><td>A: 90+ with 0 critical. B: 80+ with 0 critical. C: 65+. D: 45+. F: below 45.</td></tr>'
        '<tr><td>Config fix</td><td>Manifest, plist, XML, or build setting change verified by build and rescan checks.</td></tr>'
        '<tr><td>Code change</td><td>Source refactor that needs review and testing before merging.</td></tr>'
        '<tr><td>Manual fix</td><td>Key rotation, backend change, certificate pinning, or platform setup handled by engineering or security owners.</td></tr>'
        '</tbody></table>'
        '</section>'
        '<section class="section-block" id="sec-appendix-c">'
        '<div class="no-break">'
        '<h2>Appendix C: Severity and Exploit Difficulty Definitions</h2>'
        '<h3>Qualitative Risk Matrix (Likelihood vs. Impact)</h3>'
        '<table class="data-table data-table-compact risk-matrix">'
        '<thead><tr><th>Likelihood / Impact</th><th>Low Impact</th><th>Medium Impact</th><th>High Impact</th></tr></thead>'
        '<tbody>'
        '<tr><th>High Likelihood</th><td class="rm-medium">MEDIUM</td><td class="rm-high">HIGH</td><td class="rm-critical">CRITICAL</td></tr>'
        '<tr><th>Medium Likelihood</th><td class="rm-low">LOW</td><td class="rm-medium">MEDIUM</td><td class="rm-high">HIGH</td></tr>'
        '<tr><th>Low Likelihood</th><td class="rm-low">LOW</td><td class="rm-low">LOW</td><td class="rm-medium">MEDIUM</td></tr>'
        '</tbody></table>'
        '</div>'
        '<div class="no-break">'
        '<h3>Mobile Severity Definitions</h3>'
        '<table class="data-table data-table-compact">'
        '<thead><tr><th class="nowrap">Severity</th><th>Mobile Security Impact Criteria</th></tr></thead>'
        '<tbody>'
        f'<tr><td class="nowrap">{_severity_badge_html("critical")}</td><td>Immediate risk of account takeover, exposed production secrets, remote code execution, or full bypass of authentication or TLS on default devices.</td></tr>'
        f'<tr><td class="nowrap">{_severity_badge_html("high")}</td><td>Serious risk to user data, session tokens, or backend APIs, such as broken certificate checks, unencrypted sensitive storage, or exploitable exported components.</td></tr>'
        f'<tr><td class="nowrap">{_severity_badge_html("medium")}</td><td>Meaningful weakness that requires specific conditions, user action, or a nearby attacker, such as leftover dev URLs, broad permissions, or weak crypto defaults.</td></tr>'
        f'<tr><td class="nowrap">{_severity_badge_html("low")}</td><td>Limited direct impact or defense-in-depth gap, such as missing binary flags or minor configuration hardening items.</td></tr>'
        f'<tr><td class="nowrap">{_severity_badge_html("info")}</td><td>Observation, inventory note, or manual follow-up item with no confirmed direct vulnerability.</td></tr>'
        '</tbody></table>'
        '</div>'
        '<div class="no-break">'
        '<h3>Exploit Difficulty Definitions</h3>'
        '<table class="data-table data-table-compact">'
        '<thead><tr><th class="nowrap">Difficulty</th><th>Required Attacker Effort</th></tr></thead>'
        '<tbody>'
        '<tr><td class="nowrap"><strong>Low</strong></td><td>Trivial to trigger with standard tools, a malicious link, or unprivileged network access.</td></tr>'
        '<tr><td class="nowrap"><strong>Medium</strong></td><td>Needs moderate skill, specific app state, local access, or chained conditions to trigger.</td></tr>'
        '<tr><td class="nowrap"><strong>High</strong></td><td>Needs advanced skills, root or jailbreak access, custom tooling, or rare timing conditions.</td></tr>'
        '</tbody></table>'
        '</div>'
        '<div class="note-line">'
        '<strong>Review and Fix Status:</strong> '
        '<strong>Confirmed</strong> items were verified directly in the build or source. '
        '<strong>Needs review</strong> items require source code, server access, or authorized runtime testing to confirm. '
        '<strong>Verified fixed</strong> items passed post-fix build and rescan checks. '
        '<strong>Escalated</strong> items require owner action such as key rotation or backend changes.'
        '</div>'
        '</section>'
    )


def _render_attack_chains_html(doc: dict[str, Any], sec_num: Optional[str] = None) -> str:
    root_chains = [c for c in (doc.get("attack_chains") or []) if isinstance(c, dict)]
    legacy_chains = [
        f
        for f in _sorted_active_findings(doc)
        if str(f.get("rule_id") or "").startswith("attack_chain_")
        or "bullet_correlator" in [str(t).lower() for t in (f.get("source_tools") or [])]
    ]
    if not root_chains and not legacy_chains:
        return ""
    rows = []
    if root_chains:
        for ch in root_chains:
            sev = str(ch.get("severity") or "high").lower()
            linked = [str(x) for x in (ch.get("finding_ids") or []) if str(x).strip()]
            links_html = ", ".join(
                f'<a class="id-link" href="#finding-{_esc(fid)}"><code>{_esc(fid)}</code></a>'
                for fid in linked
            ) or "-"
            steps = ch.get("steps") or []
            detail_text = str(ch.get("summary") or "")
            if steps:
                detail_text = (detail_text + " Steps: " + " -> ".join(str(s) for s in steps)).strip()
            rows.append(
                "<tr>"
                f'<td class="nowrap"><code>{_esc(ch.get("id") or "-")}</code></td>'
                f'<td class="nowrap">{_severity_badge_html(sev)}</td>'
                f'<td><strong>{_esc(_clean_display_title(str(ch.get("title") or "")))}</strong></td>'
                f'<td class="id-list-cell">{links_html}</td>'
                f'<td>{_esc(detail_text[:300])}</td>'
                "</tr>"
            )
    else:
        for f in legacy_chains:
            fid = str(f.get("id") or "")
            sev = str(f.get("severity") or "high").lower()
            rows.append(
                "<tr>"
                f'<td class="nowrap"><a class="id-link" href="#finding-{_esc(fid)}"><code>{_esc(fid)}</code></a></td>'
                f'<td class="nowrap">{_severity_badge_html(sev)}</td>'
                f'<td><strong>{_esc(_clean_display_title(str(f.get("title") or "")))}</strong></td>'
                f'<td class="id-list-cell"><code>{_esc(fid)}</code></td>'
                f'<td>{_esc(" ".join(str(f.get("evidence") or "").split())[:260])}</td>'
                "</tr>"
            )
    return (
        '<section class="section-block" id="sec-attack-chains">'
        f'{_section_heading_html("Correlated Attack Chains", sec_num)}'
        '<p>These issues combine two separate weaknesses (such as an exported entry point and an unsafe data flow) into a realistic attack path. Fix them first.</p>'
        '<table class="data-table data-table-compact data-table-fixed">'
        '<colgroup><col style="width:14%"><col style="width:10%"><col style="width:24%">'
        '<col style="width:18%"><col style="width:34%"></colgroup>'
        '<thead><tr><th>Chain ID</th><th>Severity</th><th>Attack Chain</th><th>Linked Findings</th><th>Summary</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
        '</section>'
    )


def _finding_match_key(finding: dict[str, Any]) -> str:
    fp = str(finding.get("fingerprint") or "").strip()
    if fp:
        return f"fp:{fp}"
    loc = finding.get("location") or {}
    rule = str(finding.get("rule_id") or "").strip().lower()
    masvs = str(finding.get("masvs") or "").strip().upper()
    fpath = str(loc.get("file") or loc.get("artifact") or "").strip().lower()
    comp = str(loc.get("component") or "").strip().lower()
    if rule or fpath:
        return f"key:{rule}|{masvs}|{fpath}|{comp}"
    return f"id:{finding.get('id') or ''}"


def compute_retest_delta(
    current_doc: dict[str, Any],
    baseline_doc: Optional[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    """Compute finding and score delta between current assessment and baseline."""
    if not baseline_doc:
        has_bs = any(f.get("baseline_status") for f in (current_doc.get("findings") or []))
        if not has_bs:
            return None
        counts = {"new": 0, "fixed": 0, "still_open": 0, "regressed": 0}
        for f in current_doc.get("findings") or []:
            bs = str(f.get("baseline_status") or "").lower()
            if bs in counts:
                counts[bs] += 1
        return {"has_baseline_doc": False, "score_delta": None, "counts": counts}

    def _active_map(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for f in doc.get("findings") or []:
            if str((f.get("triage") or {}).get("status") or "").lower() == "false_positive":
                continue
            out[_finding_match_key(f)] = f
        return out

    base_map = _active_map(baseline_doc)
    curr_map = _active_map(current_doc)
    new_ids: list[str] = []
    fixed_ids: list[str] = []
    still_open_ids: list[str] = []
    regressed_ids: list[str] = []

    for k, cf in curr_map.items():
        c_res = str((cf.get("resolution") or {}).get("status") or "open").lower()
        cid = str(cf.get("id") or k)
        if k not in base_map:
            if c_res != "verified_fixed":
                new_ids.append(cid)
        else:
            b_res = str((base_map[k].get("resolution") or {}).get("status") or "open").lower()
            if b_res == "verified_fixed" and c_res != "verified_fixed":
                regressed_ids.append(cid)
            elif c_res == "verified_fixed":
                fixed_ids.append(cid)
            else:
                still_open_ids.append(cid)
    for k, bf in base_map.items():
        if k not in curr_map:
            b_res = str((bf.get("resolution") or {}).get("status") or "open").lower()
            if b_res != "verified_fixed":
                fixed_ids.append(str(bf.get("id") or k))

    base_posture = compute_risk_posture(baseline_doc)
    curr_posture = compute_risk_posture(current_doc)
    return {
        "has_baseline_doc": True,
        "baseline_date": str(baseline_doc.get("generated_at") or "")[:10],
        "baseline_score": base_posture["score"],
        "baseline_grade": base_posture["grade"],
        "current_score": curr_posture["score"],
        "current_grade": curr_posture["grade"],
        "score_delta": curr_posture["score"] - base_posture["score"],
        "counts": {
            "new": len(new_ids),
            "fixed": len(fixed_ids),
            "still_open": len(still_open_ids),
            "regressed": len(regressed_ids),
        },
        "new_ids": sorted(new_ids),
        "fixed_ids": sorted(fixed_ids),
        "regressed_ids": sorted(regressed_ids),
    }


def _render_retest_delta_html(
    delta: Optional[dict[str, Any]],
    sec_num: Optional[str] = None,
) -> str:
    if not delta:
        return ""
    counts = delta["counts"]
    score_line = ""
    if delta.get("has_baseline_doc"):
        sd = int(delta["score_delta"])
        sign = "+" if sd > 0 else ""
        score_line = (
            f'<p>Baseline score ({_esc(delta.get("baseline_date") or "previous")}): '
            f'<strong>{delta["baseline_score"]}/100 (Grade {_esc(delta["baseline_grade"])})</strong>. '
            f'Current score: <strong>{delta["current_score"]}/100 (Grade {_esc(delta["current_grade"])})</strong> '
            f'({sign}{sd} points).</p>'
        )
    return (
        '<section class="section-block no-break" id="sec-retest-delta">'
        f'{_section_heading_html("Retest Delta and Attestation", sec_num)}'
        f'{score_line}'
        '<table class="data-table data-table-compact">'
        '<thead><tr><th>New</th><th>Fixed</th><th>Still Open</th><th>Regressed</th></tr></thead>'
        f'<tbody><tr><td><strong>{counts["new"]}</strong></td>'
        f'<td><strong>{counts["fixed"]}</strong></td>'
        f'<td>{counts["still_open"]}</td>'
        f'<td><strong>{counts["regressed"]}</strong></td></tr></tbody></table>'
        '</section>'
    )


def _render_cve_summary_html(doc: dict[str, Any], sec_num: Optional[str] = None) -> str:
    cves = [
        f
        for f in _sorted_active_findings(doc)
        if str(f.get("rule_id") or "").lower().startswith(("cve:", "cve-", "ghsa-"))
        or str(f.get("layer") or "").lower() == "dependency"
    ]
    if not cves:
        return ""
    rows = []
    for f in cves[:40]:
        loc = f.get("location") or {}
        comp = str(loc.get("component") or loc.get("symbol") or "-")
        rem = (f.get("remediation") or {}).get("summary") or "Upgrade to a patched version."
        rows.append(
            "<tr>"
            f'<td class="nowrap"><code>{_esc(f.get("id"))}</code></td>'
            f'<td class="nowrap">{_severity_badge_html(str(f.get("severity") or "medium"))}</td>'
            f'<td>{_esc(_clean_display_title(str(f.get("title") or "")))}</td>'
            f'<td class="loc-cell">{_esc(comp)}</td>'
            f'<td>{_esc(" ".join(str(rem or "").split())[:180])}</td>'
            "</tr>"
        )
    return (
        '<section class="section-block" id="sec-cves">'
        f'{_section_heading_html("Known CVEs and Vulnerable Libraries", sec_num)}'
        '<table class="data-table data-table-compact data-table-fixed">'
        '<colgroup><col style="width:13%"><col style="width:10%"><col style="width:28%">'
        '<col style="width:19%"><col style="width:30%"></colgroup>'
        '<thead><tr><th>ID</th><th>Severity</th><th>Vulnerability</th><th>Library</th><th>Recommended Fix</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
        '</section>'
    )


def render_html_report(
    document: dict[str, Any],
    profile: str = "full",
    branding: Optional[dict[str, Any]] = None,
    narrative: Optional[dict[str, Any]] = None,
    logo_svg: Optional[str] = None,
    baseline_doc: Optional[dict[str, Any]] = None,
) -> str:
    """Render a hardened, self-contained HTML report with strict CSP and escaped dynamic content."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unsupported profile '{profile}'. Expected one of: {', '.join(VALID_PROFILES)}")

    safe_doc = _redact_document(document)
    safe_branding = _redact_branding(branding, safe_doc)
    safe_narrative = _redact_narrative(narrative)
    safe_baseline = _redact_document(baseline_doc) if baseline_doc else None
    posture = compute_risk_posture(safe_doc)
    retest_delta = compute_retest_delta(safe_doc, safe_baseline)
    logo_uri = _encode_logo_data_uri(logo_svg)

    body_sections: list[str] = []
    toc_entries: list[tuple[str, str]] = []
    sec_idx = 0

    def _next_num() -> str:
        nonlocal sec_idx
        sec_idx += 1
        return f"{sec_idx}."

    if profile == "executive":
        body_sections.append(_render_executive_section_html(safe_doc, posture, safe_branding, safe_narrative, sec_num=_next_num()))
        toc_entries.append(("sec-overview", "Assessment Overview"))
        if retest_delta:
            body_sections.append(_render_retest_delta_html(retest_delta, sec_num=_next_num()))
            toc_entries.append(("sec-retest-delta", "Retest Delta and Attestation"))
        pos_html = _render_positive_controls_html(safe_narrative)
        if pos_html:
            body_sections.append(f'<section class="section-block">{pos_html}</section>')
        if _render_attack_chains_html(safe_doc):
            body_sections.append(_render_attack_chains_html(safe_doc, sec_num=_next_num()))
            toc_entries.append(("sec-attack-chains", "Correlated Attack Chains"))
        if _render_roadmap_section_html(safe_doc, safe_narrative, link_findings=False):
            body_sections.append(_render_roadmap_section_html(safe_doc, safe_narrative, sec_num=_next_num(), link_findings=False))
            toc_entries.append(("sec-roadmap", "Prioritized Fix Plan"))
        if _render_remediation_section_html(safe_doc, posture):
            body_sections.append(_render_remediation_section_html(safe_doc, posture, sec_num=_next_num()))
            toc_entries.append(("sec-remediation", "Remediation Progress Summary"))
        body_sections.append(_render_executive_highlights_html(safe_doc, sec_num=_next_num()))
        toc_entries.append(("sec-highlights", "Key Open Findings"))
    elif profile == "compliance":
        body_sections.append(_render_compliance_matrix_html(safe_doc, posture, include_chart=True, sec_num=_next_num()))
        toc_entries.append(("sec-compliance", "OWASP MASVS v2.1.0 Compliance Matrix"))
        if retest_delta:
            body_sections.append(_render_retest_delta_html(retest_delta, sec_num=_next_num()))
            toc_entries.append(("sec-retest-delta", "Retest Delta and Attestation"))
        if _render_cve_summary_html(safe_doc):
            body_sections.append(_render_cve_summary_html(safe_doc, sec_num=_next_num()))
            toc_entries.append(("sec-cves", "Known CVEs and Vulnerable Libraries"))
        if _render_remediation_section_html(safe_doc, posture):
            body_sections.append(_render_remediation_section_html(safe_doc, posture, sec_num=_next_num()))
            toc_entries.append(("sec-remediation", "Remediation Progress Summary"))
        body_sections.append(_render_coverage_section_html(safe_doc, safe_narrative, sec_num=_next_num()))
        toc_entries.append(("sec-scope", "Assessment Scope and Coverage Gaps"))
        body_sections.append(_render_appendices_html(safe_doc))
        toc_entries.append(("sec-appendix-a", "Appendix A: Dismissed Findings"))
        toc_entries.append(("sec-appendix-b", "Appendix B: Methodology and Standards"))
        toc_entries.append(("sec-appendix-c", "Appendix C: Severity and Exploit Difficulty Definitions"))
    else:
        body_sections.append(_render_executive_section_html(safe_doc, posture, safe_branding, safe_narrative, sec_num=_next_num()))
        toc_entries.append(("sec-overview", "Assessment Overview"))
        if retest_delta:
            body_sections.append(_render_retest_delta_html(retest_delta, sec_num=_next_num()))
            toc_entries.append(("sec-retest-delta", "Retest Delta and Attestation"))
        if _render_attack_chains_html(safe_doc):
            body_sections.append(_render_attack_chains_html(safe_doc, sec_num=_next_num()))
            toc_entries.append(("sec-attack-chains", "Correlated Attack Chains"))
        if _render_roadmap_section_html(safe_doc, safe_narrative, link_findings=True):
            body_sections.append(_render_roadmap_section_html(safe_doc, safe_narrative, sec_num=_next_num(), link_findings=True))
            toc_entries.append(("sec-roadmap", "Prioritized Fix Plan"))
        if _render_remediation_section_html(safe_doc, posture):
            body_sections.append(_render_remediation_section_html(safe_doc, posture, sec_num=_next_num()))
            toc_entries.append(("sec-remediation", "Remediation Progress Summary"))
        body_sections.append(_render_coverage_section_html(safe_doc, safe_narrative, sec_num=_next_num()))
        toc_entries.append(("sec-scope", "Assessment Scope and Coverage Gaps"))
        body_sections.append(_render_compliance_matrix_html(safe_doc, posture, include_chart=False, sec_num=_next_num()))
        toc_entries.append(("sec-compliance", "OWASP MASVS v2.1.0 Compliance Matrix"))
        if _render_cve_summary_html(safe_doc):
            body_sections.append(_render_cve_summary_html(safe_doc, sec_num=_next_num()))
            toc_entries.append(("sec-cves", "Known CVEs and Vulnerable Libraries"))
        if _render_findings_index_html(safe_doc):
            body_sections.append(_render_findings_index_html(safe_doc, sec_num=_next_num()))
            toc_entries.append(("sec-findings-index", "Summary of Findings"))
        body_sections.append(_render_findings_section_html(safe_doc, safe_narrative, sec_num=_next_num()))
        toc_entries.append(("sec-findings", "Detailed Technical Findings"))
        body_sections.append(_render_appendices_html(safe_doc))
        toc_entries.append(("sec-appendix-a", "Appendix A: Dismissed Findings"))
        toc_entries.append(("sec-appendix-b", "Appendix B: Methodology and Standards"))
        toc_entries.append(("sec-appendix-c", "Appendix C: Severity and Exploit Difficulty Definitions"))

    sections: list[str] = [
        _render_cover_html(safe_doc, profile, safe_branding, logo_uri),
        _render_document_control_and_toc_html(safe_doc, posture, safe_branding, safe_narrative, toc_entries),
        *body_sections,
    ]

    page_title = f"Bullet Security Report: {safe_branding['app_name']}"
    report_css = _build_report_css(safe_branding)
    return (
        "<!DOCTYPE html>"
        '<html lang="en">'
        "<head>"
        '<meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{_esc(page_title)}</title>"
        f"<style>{report_css}</style>"
        "</head>"
        f"<body><main>{''.join(sections)}</main></body>"
        "</html>"
    )


# --- PDF Engine Detection & External Runners ---

def _weasyprint_available() -> bool:
    try:
        import weasyprint  # noqa: F401
        return True
    except Exception:
        return False


def _find_chromium_executable() -> Optional[str]:
    for name in CHROMIUM_BINARIES:
        found = shutil.which(name)
        if found:
            return found
    for raw_path in MACOS_CHROMIUM_PATHS:
        candidate = Path(raw_path)
        if candidate.exists():
            return str(candidate)
    return None


def detect_pdf_engine(preferred: str = "auto") -> dict[str, Any]:
    """Detect available PDF rendering engines in priority order."""
    if preferred not in VALID_ENGINES:
        raise ValueError(f"Unsupported engine '{preferred}'. Expected one of: {', '.join(VALID_ENGINES)}")

    if preferred != "auto":
        return _detect_single_engine(preferred)

    for candidate in ("weasyprint", "chromium", "wkhtmltopdf", "stdlib"):
        info = _detect_single_engine(candidate)
        if info["available"]:
            return info
    return _detect_single_engine("stdlib")


_OBJSTM_LENGTH_RE = re.compile(rb"/Length\s+(\d+)")
_PAGES_COUNT_FWD_RE = re.compile(rb"/Type\s*/Pages\b[^>]*?/Count\s+(\d+)")
_PAGES_COUNT_REV_RE = re.compile(rb"/Count\s+(\d+)[^>]*?/Type\s*/Pages\b")


def _extract_pdf_structural_bytes(pdf_bytes: bytes) -> bytes:
    chunks: list[bytes] = []
    seen = 0
    for match in re.finditer(rb"stream(?:\r\n|\n)", pdf_bytes):
        if seen >= 64:
            break
        start = match.end()
        header = pdf_bytes[max(0, match.start() - 512) : match.start()]
        if b"/ObjStm" not in header:
            continue
        seen += 1
        len_matches = _OBJSTM_LENGTH_RE.findall(header)
        raw_stream: Optional[bytes] = None
        if len_matches:
            length = int(len_matches[-1])
            if 0 < length <= 8 * 1024 * 1024 and start + length <= len(pdf_bytes):
                raw_stream = pdf_bytes[start : start + length]
        if raw_stream is None:
            end = pdf_bytes.find(b"endstream", start)
            if end == -1:
                continue
            raw_stream = pdf_bytes[start:end].strip(b"\r\n")
        try:
            chunks.append(_bsec.safe_zlib_decompress(raw_stream, max_bytes=8 * 1024 * 1024))
        except (zlib.error, ValueError):
            continue
    if not chunks:
        return pdf_bytes
    return pdf_bytes + b"\n" + b"\n".join(chunks)


def _count_pdf_pages(pdf_bytes: bytes) -> int:
    structural = _extract_pdf_structural_bytes(pdf_bytes)
    pages = re.findall(rb"/Type\s*/Page\b(?!s)", structural)
    if pages:
        return len(pages)
    counts = [int(c) for c in _PAGES_COUNT_FWD_RE.findall(structural)]
    counts.extend(int(c) for c in _PAGES_COUNT_REV_RE.findall(structural))
    return max(counts) if counts else 0


def _pdf_has_outlines(pdf_bytes: bytes) -> bool:
    return b"/Outlines" in _extract_pdf_structural_bytes(pdf_bytes)


def _validate_pdf_file(out_pdf: Path) -> tuple[int, int]:
    if not out_pdf.exists():
        raise RuntimeError(f"Expected PDF output was not created: {out_pdf}")
    pdf_bytes = out_pdf.read_bytes()
    if not pdf_bytes.startswith(b"%PDF-"):
        raise RuntimeError(f"Output file is not a valid PDF (missing %PDF- header): {out_pdf}")
    page_count = _count_pdf_pages(pdf_bytes)
    if page_count < 1:
        raise RuntimeError(f"Generated PDF contains zero pages: {out_pdf}")
    return page_count, len(pdf_bytes)


def _assert_data_uri(url: str) -> None:
    parsed = urlparse(str(url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme != "data":
        raise ValueError(f"Blocked non-data URI in PDF renderer: scheme={scheme or 'none'}")


def _decode_data_uri(url: str) -> dict[str, Any]:
    raw = str(url or "").strip()
    _assert_data_uri(raw)
    if "," not in raw:
        raise ValueError("Malformed data URI in PDF renderer")
    header, payload = raw[5:].split(",", 1)
    parts = [p.strip() for p in header.split(";") if p.strip()]
    is_base64 = bool(parts and parts[-1].lower() == "base64")
    if is_base64:
        parts = parts[:-1]
    mime_type = parts[0] if parts else "text/plain"
    if is_base64:
        data = base64.b64decode(payload)
    else:
        data = unquote_to_bytes(payload)
    return {"string": data, "mime_type": mime_type}


def _make_safe_weasyprint_url_fetcher(default_fetcher: Any):
    def _safe_url_fetcher(url: str, *args: Any, **kwargs: Any) -> Any:
        _assert_data_uri(url)
        if default_fetcher is None:
            return _decode_data_uri(url)
        return default_fetcher(url, *args, **kwargs)

    # WeasyPrint 70+ reads url_fetcher._fail_on_errors directly on fetch exceptions.
    _safe_url_fetcher._fail_on_errors = False  # type: ignore[attr-defined]
    return _safe_url_fetcher


def _build_weasyprint_url_fetcher(weasyprint_mod: Any) -> Any:
    url_fetcher_cls = getattr(weasyprint_mod, "URLFetcher", None)
    wp_urls = None
    if url_fetcher_cls is None:
        try:
            import weasyprint.urls as wp_urls  # type: ignore[import-not-found]
            url_fetcher_cls = getattr(wp_urls, "URLFetcher", None)
        except Exception:
            wp_urls = None

    if isinstance(url_fetcher_cls, type):
        has_fetch = hasattr(url_fetcher_cls, "fetch")

        class _DataOnlyURLFetcher(url_fetcher_cls):  # type: ignore[valid-type, misc]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                if not hasattr(self, "_fail_on_errors"):
                    self._fail_on_errors = False

            if has_fetch:
                def fetch(self, url: str, *args: Any, **kwargs: Any) -> Any:
                    _assert_data_uri(url)
                    return super().fetch(url, *args, **kwargs)

            def __call__(self, url: str, *args: Any, **kwargs: Any) -> Any:
                _assert_data_uri(url)
                return super().__call__(url, *args, **kwargs)

        return _DataOnlyURLFetcher()

    default_fetcher = getattr(weasyprint_mod, "default_url_fetcher", None)
    if default_fetcher is None and wp_urls is not None:
        default_fetcher = getattr(wp_urls, "default_url_fetcher", None)
    return _make_safe_weasyprint_url_fetcher(default_fetcher)


def _render_with_weasyprint(html_content: str, out_pdf: Path) -> None:
    import weasyprint  # type: ignore[import-not-found]
    out_resolved = out_pdf.resolve()
    out_resolved.parent.mkdir(parents=True, exist_ok=True)
    safe_fetcher = _build_weasyprint_url_fetcher(weasyprint)
    weasyprint.HTML(string=html_content, base_url=None, url_fetcher=safe_fetcher).write_pdf(str(out_resolved))


def _render_with_chromium(executable: str, html_content: str, out_pdf: Path) -> None:
    out_resolved = out_pdf.resolve()
    out_resolved.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        temp_html = tmp_path / "report.html"
        profile_dir = tmp_path / "chrome-profile"
        profile_dir.mkdir()
        temp_html.write_text(html_content, encoding="utf-8")
        cmd = [
            executable,
            "--headless",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--user-data-dir={profile_dir}",
            f"--print-to-pdf={out_resolved}",
            temp_html.as_uri(),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Chromium PDF rendering timed out after 60s: {exc}") from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:400]
            raise RuntimeError(f"Chromium exited with status {proc.returncode}: {err}")


def _render_with_wkhtmltopdf(executable: str, html_content: str, out_pdf: Path) -> None:
    out_resolved = out_pdf.resolve()
    out_resolved.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        temp_html = Path(tmp) / "report.html"
        temp_html.write_text(html_content, encoding="utf-8")
        cmd = [
            executable,
            "--disable-javascript",
            "--disable-external-links",
            "--disable-local-file-access",
            str(temp_html),
            str(out_resolved),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"wkhtmltopdf timed out after 60s: {exc}") from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:400]
            raise RuntimeError(f"wkhtmltopdf exited with status {proc.returncode}: {err}")


# --- Pure-Python Stdlib PDF 1.4 Vector Writer ---

_PDF_UNICODE_MAP = str.maketrans(
    {
        "\u2014": "-",
        "\u2013": "-",
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2026": "...",
        "\u2192": "->",
        "\u2190": "<-",
        "\u00b7": ".",
        "\u00d7": "x",
        "\u2264": "<=",
        "\u2265": ">=",
        "\u00a0": " ",
    }
)


def _pdf_escape(text: str) -> str:
    cleaned = _bsec.sanitize_untrusted_text(str(text or ""))
    cleaned = cleaned.translate(_PDF_UNICODE_MAP)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    latin = cleaned.encode("cp1252", errors="replace").decode("cp1252")
    ascii_text = latin.encode("ascii", errors="replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_pdf_lines(text: str, max_chars: int) -> list[str]:
    normalized = str(text or "").translate(_PDF_UNICODE_MAP).replace("\r\n", "\n")
    lines: list[str] = []
    width = max(12, max_chars)
    for raw_para in normalized.split("\n"):
        if not raw_para.strip():
            continue
        wrapped = textwrap.wrap(
            raw_para.strip(),
            width=width,
            break_long_words=True,
            break_on_hyphens=True,
        )
        lines.extend(wrapped if wrapped else [""])
    return lines or [""]


@dataclass
class _PdfCanvas:
    width: float = 595.0
    height: float = 842.0
    margin_x: float = 38.0
    margin_top: float = 42.0
    margin_bottom: float = 44.0

    def __post_init__(self) -> None:
        self.pages: list[list[str]] = []
        self.outlines: list[tuple[str, int]] = []
        self.y: float = 0.0
        self.new_page()

    @property
    def content_w(self) -> float:
        return self.width - 2 * self.margin_x

    def new_page(self) -> None:
        self.pages.append([])
        self.y = self.height - self.margin_top

    def cmd(self, instruction: str) -> None:
        self.pages[-1].append(instruction)

    def ensure_space(self, needed: float) -> None:
        if self.y - needed < self.margin_bottom:
            self.new_page()

    def fill_rect(self, x: float, y: float, w: float, h: float, rgb: tuple[float, float, float]) -> None:
        r, g, b = rgb
        self.cmd(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def stroke_rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        rgb: tuple[float, float, float],
        line_w: float = 0.7,
    ) -> None:
        r, g, b = rgb
        self.cmd(f"{line_w:.2f} w {r:.3f} {g:.3f} {b:.3f} RG {x:.2f} {y:.2f} {w:.2f} {h:.2f} re S")

    def line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        rgb: tuple[float, float, float],
        line_w: float = 0.8,
    ) -> None:
        r, g, b = rgb
        self.cmd(
            f"{line_w:.2f} w {r:.3f} {g:.3f} {b:.3f} RG "
            f"{x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S"
        )

    def text(
        self,
        x: float,
        y: float,
        value: str,
        font: str = "F1",
        size: float = 9.0,
        rgb: tuple[float, float, float] = SEVERITY_RGB["dark_ink"],
    ) -> None:
        r, g, b = rgb
        self.cmd(
            f"BT /{font} {size:.2f} Tf {r:.3f} {g:.3f} {b:.3f} rg "
            f"1 0 0 1 {x:.2f} {y:.2f} Tm ({_pdf_escape(value)}) Tj ET"
        )

    def badge(
        self,
        x: float,
        y: float,
        label: str,
        rgb: tuple[float, float, float],
        min_w: float = 48.0,
    ) -> float:
        text_w = max(min_w, len(label) * 4.7 + 10.0)
        self.fill_rect(x, y, text_w, 13.0, rgb)
        self.text(x + 5.0, y + 3.6, label, font="F2", size=7.2, rgb=SEVERITY_RGB["white"])
        return text_w

    def section_heading(self, title: str) -> None:
        self.ensure_space(34.0)
        self.outlines.append((str(title or "Section"), len(self.pages) - 1))
        self.y -= 8.0
        self.text(self.margin_x, self.y, title, font="F2", size=12.0, rgb=SEVERITY_RGB["slate"])
        self.y -= 5.0
        self.line(self.margin_x, self.y, self.margin_x + self.content_w, self.y, SEVERITY_RGB["slate"], 1.3)
        self.y -= 13.0

    def paragraph(self, value: str, size: float = 9.0, font: str = "F1") -> None:
        max_chars = int(self.content_w / (size * 0.50))
        lines = _wrap_pdf_lines(value, max_chars)
        leading = size + 3.4
        for line_text in lines:
            self.ensure_space(leading + 2.0)
            self.text(self.margin_x, self.y, line_text, font=font, size=size)
            self.y -= leading
        self.y -= 3.0

    def finalize_bytes(self, header_label: str) -> bytes:
        total = len(self.pages)
        rendered_streams: list[bytes] = []
        for idx, cmds in enumerate(self.pages, start=1):
            page_cmds = list(cmds)
            if idx > 1:
                hy = self.height - 22.0
                r, g, b = SEVERITY_RGB["muted"]
                page_cmds.append(
                    f"BT /F1 7.50 Tf {r:.3f} {g:.3f} {b:.3f} rg "
                    f"1 0 0 1 {self.margin_x:.2f} {hy:.2f} Tm ({_pdf_escape(header_label)}) Tj ET"
                )
                lr, lg, lb = SEVERITY_RGB["border"]
                page_cmds.append(
                    f"0.50 w {lr:.3f} {lg:.3f} {lb:.3f} RG "
                    f"{self.margin_x:.2f} {hy - 5.0:.2f} m "
                    f"{self.margin_x + self.content_w:.2f} {hy - 5.0:.2f} l S"
                )
            fy = 20.0
            lr, lg, lb = SEVERITY_RGB["border"]
            page_cmds.append(
                f"0.50 w {lr:.3f} {lg:.3f} {lb:.3f} RG "
                f"{self.margin_x:.2f} {fy + 11.0:.2f} m "
                f"{self.margin_x + self.content_w:.2f} {fy + 11.0:.2f} l S"
            )
            r, g, b = SEVERITY_RGB["muted"]
            left_note = "Bullet Mobile Security Report (OWASP MASVS v2.1.0)"
            page_label = f"Page {idx} of {total}"
            page_cmds.append(
                f"BT /F1 7.50 Tf {r:.3f} {g:.3f} {b:.3f} rg "
                f"1 0 0 1 {self.margin_x:.2f} {fy:.2f} Tm ({_pdf_escape(left_note)}) Tj ET"
            )
            right_x = self.width - self.margin_x - (len(page_label) * 3.9)
            page_cmds.append(
                f"BT /F1 7.50 Tf {r:.3f} {g:.3f} {b:.3f} rg "
                f"1 0 0 1 {right_x:.2f} {fy:.2f} Tm ({_pdf_escape(page_label)}) Tj ET"
            )
            rendered_streams.append(("\n".join(page_cmds) + "\n").encode("latin-1"))

        objects: list[bytes] = []
        page_obj_ids = [6 + idx * 2 + 1 for idx in range(total)]
        has_outlines = bool(self.outlines)
        outlines_root_id = 6 + total * 2 if has_outlines else 0
        if has_outlines:
            objects.append(f"<< /Type /Catalog /Pages 2 0 R /Outlines {outlines_root_id} 0 R /PageMode /UseOutlines >>".encode("ascii"))
        else:
            objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {total} >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

        for idx, stream_data in enumerate(rendered_streams):
            stream_obj_id = 6 + idx * 2
            objects.append(
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"endstream"
            )
            objects.append(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {int(self.width)} {int(self.height)}] "
                    f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                    f"/Contents {stream_obj_id} 0 R >>"
                ).encode("ascii")
            )

        if has_outlines:
            first_item_id = outlines_root_id + 1
            last_item_id = outlines_root_id + len(self.outlines)
            objects.append(
                f"<< /Type /Outlines /First {first_item_id} 0 R /Last {last_item_id} 0 R /Count {len(self.outlines)} >>".encode("ascii")
            )
            for idx, (otitle, page_idx) in enumerate(self.outlines):
                item_id = first_item_id + idx
                target_page_id = page_obj_ids[max(0, min(page_idx, total - 1))]
                prev_part = f" /Prev {item_id - 1} 0 R" if idx > 0 else ""
                next_part = f" /Next {item_id + 1} 0 R" if idx + 1 < len(self.outlines) else ""
                objects.append(
                    f"<< /Title ({_pdf_escape(otitle)}) /Parent {outlines_root_id} 0 R{prev_part}{next_part} /Dest [{target_page_id} 0 R /Fit] >>".encode("ascii")
                )

        buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for obj_id, body in enumerate(objects, start=1):
            offsets.append(len(buf))
            buf.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            buf.extend(body)
            buf.extend(b"\nendobj\n")

        xref_offset = len(buf)
        buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        buf.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        buf.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_offset}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(buf)


def _draw_stdlib_cover_banner(
    canvas: _PdfCanvas,
    profile: str,
    branding: dict[str, str],
) -> None:
    banner_h = 92.0
    banner_y = canvas.y - banner_h
    canvas.fill_rect(canvas.margin_x, banner_y, canvas.content_w, banner_h, SEVERITY_RGB["slate"])
    canvas.fill_rect(canvas.margin_x, banner_y, canvas.content_w, 5.0, SEVERITY_RGB["accent"])

    # Minimal vector bullet mark beside wordmark
    canvas.line(canvas.margin_x + 18, banner_y + 67, canvas.margin_x + 112, banner_y + 67, SEVERITY_RGB["accent"], 1.8)
    canvas.text(canvas.margin_x + 18, banner_y + 58, "BULLET", font="F2", size=21.0, rgb=SEVERITY_RGB["white"])
    canvas.fill_rect(canvas.margin_x + 112, banner_y + 63, 18, 8, (0.851, 0.467, 0.024))
    canvas.cmd(
        f"0.961 0.620 0.043 rg {canvas.margin_x + 130:.2f} {banner_y + 63:.2f} m "
        f"{canvas.margin_x + 144:.2f} {banner_y + 67:.2f} l "
        f"{canvas.margin_x + 130:.2f} {banner_y + 71:.2f} l f"
    )

    canvas.badge(canvas.margin_x + canvas.content_w - 92, banner_y + 61, branding["classification"].upper()[:14], SEVERITY_RGB["accent"], min_w=74.0)
    titles = {
        "full": "Mobile Penetration Testing Report",
        "executive": "Security Assessment Brief",
        "compliance": "OWASP MASVS v2.1.0 Compliance Report",
    }
    canvas.text(canvas.margin_x + 18, banner_y + 33, titles[profile], font="F2", size=14.0, rgb=SEVERITY_RGB["white"])
    canvas.text(
        canvas.margin_x + 18,
        banner_y + 16,
        f"Client: {branding['client']}  |  App: {branding['app_name']} ({branding['app_version']})",
        font="F1",
        size=8.8,
        rgb=(0.886, 0.910, 0.941),
    )
    canvas.y = banner_y - 16.0


def _draw_stdlib_scorecard(
    canvas: _PdfCanvas,
    doc: dict[str, Any],
    posture: dict[str, Any],
    branding: dict[str, str],
) -> None:
    canvas.ensure_space(102.0)
    # Metadata strip
    meta_h = 34.0
    meta_y = canvas.y - meta_h
    canvas.fill_rect(canvas.margin_x, meta_y, canvas.content_w, meta_h, SEVERITY_RGB["tint"])
    canvas.stroke_rect(canvas.margin_x, meta_y, canvas.content_w, meta_h, SEVERITY_RGB["border"])
    platforms = _format_platforms(doc.get("platforms_detected") or [])
    verdict_label, _verdict_hex = _release_verdict(posture)
    canvas.text(
        canvas.margin_x + 8,
        meta_y + 20,
        f"Assessor: {branding['assessor']}  |  Report v{branding['report_version'].lstrip('v')}  |  Date: {doc.get('generated_at', '')}",
        font="F1",
        size=8.0,
    )
    canvas.text(
        canvas.margin_x + 8,
        meta_y + 8,
        f"Platforms: {platforms}  |  Mode: {doc.get('input_mode', 'source')}  |  Target: {_display_target(doc.get('target') or '')[:64]}",
        font="F3",
        size=7.2,
        rgb=SEVERITY_RGB["muted"],
    )
    canvas.y = meta_y - 12.0

    # Risk score box + severity pills
    box_h = 54.0
    box_y = canvas.y - box_h
    score_w = 136.0
    canvas.fill_rect(canvas.margin_x, box_y, score_w, box_h, SEVERITY_RGB["slate"])
    canvas.text(canvas.margin_x + 10, box_y + 39, "SECURITY POSTURE", font="F2", size=7.2, rgb=(0.886, 0.910, 0.941))
    canvas.text(canvas.margin_x + 10, box_y + 17, f"{posture['score']}/100  ({posture['grade']})", font="F2", size=16.0, rgb=SEVERITY_RGB["white"])
    canvas.text(canvas.margin_x + 10, box_y + 6, f"{verdict_label} | Open: {posture['open_counts']['total']}", font="F1", size=7.1, rgb=(0.996, 0.843, 0.667))

    rx = canvas.margin_x + score_w + 10.0
    rw = canvas.content_w - score_w - 10.0
    canvas.fill_rect(rx, box_y, rw, box_h, SEVERITY_RGB["tint"])
    canvas.stroke_rect(rx, box_y, rw, box_h, SEVERITY_RGB["border"])
    canvas.text(rx + 10, box_y + 39, "OPEN COUNTS BY SEVERITY", font="F2", size=7.2, rgb=SEVERITY_RGB["muted"])
    bx = rx + 10.0
    for sev in SEVERITY_ORDER:
        bx += canvas.badge(bx, box_y + 20, f"{sev.upper()}:{posture['open_counts'][sev]}", SEVERITY_RGB[sev], min_w=54.0) + 5.0
    rc = posture["resolved_counts"]
    canvas.text(
        rx + 10,
        box_y + 7,
        f"Verified Fixed: {rc['verified_fixed']}  |  Escalated: {rc['escalated']}  |  Dismissed FP: {rc['false_positive']}",
        font="F1",
        size=7.8,
        rgb=SEVERITY_RGB["dark_ink"],
    )
    canvas.y = box_y - 12.0


def _draw_stdlib_bar_chart(canvas: _PdfCanvas, open_counts: dict[str, int]) -> None:
    canvas.ensure_space(102.0)
    chart_h = 92.0
    chart_y = canvas.y - chart_h
    canvas.fill_rect(canvas.margin_x, chart_y, canvas.content_w, chart_h, SEVERITY_RGB["tint"])
    canvas.stroke_rect(canvas.margin_x, chart_y, canvas.content_w, chart_h, SEVERITY_RGB["border"])
    canvas.text(canvas.margin_x + 10, chart_y + chart_h - 14, "Open Findings Severity Distribution", font="F2", size=8.6, rgb=SEVERITY_RGB["slate"])

    max_count = max([open_counts.get(s, 0) for s in SEVERITY_ORDER] + [1])
    bar_x = canvas.margin_x + 76.0
    bar_max_w = canvas.content_w - 118.0
    for idx, sev in enumerate(SEVERITY_ORDER):
        ry = chart_y + chart_h - 32.0 - idx * 14.0
        count = int(open_counts.get(sev, 0))
        canvas.text(canvas.margin_x + 12, ry + 1.5, sev.title(), font="F2", size=7.8, rgb=SEVERITY_RGB["dark_ink"])
        canvas.fill_rect(bar_x, ry, bar_max_w, 8.5, SEVERITY_RGB["border"])
        if count > 0:
            fill_w = max(6.0, (count / max_count) * bar_max_w)
            canvas.fill_rect(bar_x, ry, fill_w, 8.5, SEVERITY_RGB[sev])
        canvas.text(bar_x + bar_max_w + 8, ry + 1.5, str(count), font="F2", size=7.8, rgb=SEVERITY_RGB["slate"])
    canvas.y = chart_y - 12.0


def _draw_stdlib_masvs_table(canvas: _PdfCanvas, masvs_posture: dict[str, dict[str, Any]]) -> None:
    canvas.section_heading("OWASP MASVS v2.1.0 Category Posture")
    row_h = 15.0
    headers = [("Category", 0), ("Domain", 118), ("Posture", 220), ("Open", 336), ("Fixed", 386), ("Dismissed", 438)]
    canvas.ensure_space(row_h * 9 + 10)
    hy = canvas.y - row_h
    canvas.fill_rect(canvas.margin_x, hy, canvas.content_w, row_h, SEVERITY_RGB["slate"])
    for label, off in headers:
        canvas.text(canvas.margin_x + off + 6, hy + 4.2, label, font="F2", size=7.6, rgb=SEVERITY_RGB["white"])
    canvas.y = hy

    for idx, (code, label) in enumerate(MASVS_CATEGORIES):
        entry = masvs_posture[code]
        ry = canvas.y - row_h
        if idx % 2 == 1:
            canvas.fill_rect(canvas.margin_x, ry, canvas.content_w, row_h, SEVERITY_RGB["tint"])
        canvas.stroke_rect(canvas.margin_x, ry, canvas.content_w, row_h, SEVERITY_RGB["border"], 0.4)
        status_text, status_rgb = {
            "fail": ("Action Required", SEVERITY_RGB["critical"]),
            "warn": ("Review", SEVERITY_RGB["medium"]),
            "info": ("Info Only", SEVERITY_RGB["info"]),
            "pass": ("No Open Findings", SEVERITY_RGB["pass"]),
        }[entry["status"]]
        canvas.text(canvas.margin_x + 6, ry + 4.2, code, font="F3", size=7.2, rgb=SEVERITY_RGB["slate"])
        canvas.text(canvas.margin_x + 124, ry + 4.2, label, font="F1", size=7.8)
        canvas.text(canvas.margin_x + 226, ry + 4.2, status_text, font="F2", size=7.5, rgb=status_rgb)
        canvas.text(canvas.margin_x + 342, ry + 4.2, str(entry["open"]), font="F1", size=7.8)
        canvas.text(canvas.margin_x + 392, ry + 4.2, str(entry["verified_fixed"]), font="F1", size=7.8)
        canvas.text(canvas.margin_x + 444, ry + 4.2, str(entry["false_positive"]), font="F1", size=7.8)
        canvas.y = ry
    canvas.y -= 10.0


def _draw_stdlib_finding_card(
    canvas: _PdfCanvas,
    finding: dict[str, Any],
    notes_map: dict[str, dict[str, str]],
) -> None:
    fid = str(finding.get("id") or "")
    sev = str(finding.get("severity") or "info").lower()
    if sev not in SEVERITY_RGB:
        sev = "info"
    res = finding.get("resolution") or {}
    res_status = str(res.get("status") or "open")
    res_label = RESOLUTION_LABELS.get(res_status, res_status)
    res_rgb = SEVERITY_RGB["pass"] if res_status == "verified_fixed" else SEVERITY_RGB["slate"]
    notes = dict(_default_finding_notes(finding))
    if isinstance(notes_map.get(fid), dict):
        for key in ("what_is_wrong", "how_it_fails", "how_to_fix", "how_to_verify"):
            if notes_map[fid].get(key):
                notes[key] = notes_map[fid][key]

    title_lines = _wrap_pdf_lines(f"{fid}: {finding.get('title', '')}", 82)
    meta_line = (
        f"MASVS: {finding.get('masvs', '-')} | MASWE: {finding.get('maswe') or '-'} | "
        f"CWE: {finding.get('cwe') or '-'} | Platform: {finding.get('platform', '-')}"
    )
    loc_lines = _wrap_pdf_lines(f"Location: {_format_location(finding.get('location') or {})}", 90)
    body_lines: list[tuple[str, str, float]] = []
    for label, key in (
        ("What is wrong", "what_is_wrong"),
        ("How it fails", "how_it_fails"),
        ("How to fix", "how_to_fix"),
        ("How to verify", "how_to_verify"),
    ):
        for wline in _wrap_pdf_lines(f"{label}: {notes[key]}", 94):
            body_lines.append(("F1", wline, 10.5))

    evidence = str(finding.get("evidence") or "").strip()
    ev_lines = _wrap_pdf_lines(evidence, 84) if evidence else []

    card_h = (
        28.0
        + len(title_lines) * 11.5
        + 12.0
        + len(loc_lines) * 10.0
        + len(body_lines) * 10.5
        + (len(ev_lines) * 9.8 + 10.0 if ev_lines else 0.0)
        + 12.0
    )
    usable_h = canvas.height - canvas.margin_top - canvas.margin_bottom
    if card_h <= usable_h:
        canvas.ensure_space(card_h)
        top_y = canvas.y
        bottom_y = top_y - card_h

        canvas.fill_rect(canvas.margin_x, bottom_y, canvas.content_w, card_h, SEVERITY_RGB["white"])
        canvas.stroke_rect(canvas.margin_x, bottom_y, canvas.content_w, card_h, SEVERITY_RGB["border"], 0.8)
        canvas.fill_rect(canvas.margin_x, top_y - 22.0, canvas.content_w, 22.0, SEVERITY_RGB["tint"])

        bx = canvas.margin_x + 8.0
        bx += canvas.badge(bx, top_y - 17.5, sev.upper(), SEVERITY_RGB[sev], min_w=46.0) + 6.0
        canvas.badge(bx, top_y - 17.5, res_label.upper()[:24], res_rgb, min_w=48.0)

        cy = top_y - 34.0
        for tline in title_lines:
            canvas.text(canvas.margin_x + 8.0, cy, tline, font="F2", size=9.6, rgb=SEVERITY_RGB["slate"])
            cy -= 11.5
        canvas.text(canvas.margin_x + 8.0, cy, meta_line[:108], font="F3", size=7.2, rgb=SEVERITY_RGB["muted"])
        cy -= 10.5
        for lline in loc_lines:
            canvas.text(canvas.margin_x + 8.0, cy, lline, font="F3", size=7.2, rgb=SEVERITY_RGB["dark_ink"])
            cy -= 10.0
        cy -= 2.0
        for font_name, btext, step in body_lines:
            canvas.text(canvas.margin_x + 8.0, cy, btext, font=font_name, size=7.8, rgb=SEVERITY_RGB["dark_ink"])
            cy -= step
        if ev_lines:
            ev_box_h = len(ev_lines) * 9.8 + 8.0
            ev_y = cy - ev_box_h + 6.0
            canvas.fill_rect(canvas.margin_x + 8.0, ev_y, canvas.content_w - 16.0, ev_box_h, SEVERITY_RGB["slate"])
            ey = ev_y + ev_box_h - 10.5
            for eline in ev_lines:
                canvas.text(canvas.margin_x + 14.0, ey, eline, font="F3", size=7.0, rgb=SEVERITY_RGB["white"])
                ey -= 9.8

        canvas.y = bottom_y - 10.0
        return

    # Paginated path for oversized cards exceeding printable page height.
    floor_y = canvas.margin_bottom + 6.0
    sr, sg, sb = SEVERITY_RGB[sev]
    br, bg_c, bb = SEVERITY_RGB["border"]
    wr, wg, wb = SEVERITY_RGB["white"]
    tr, tg, tb = SEVERITY_RGB["tint"]
    er, eg, eb = SEVERITY_RGB["slate"]

    def _open_segment(is_continuation: bool) -> tuple[int, float, float]:
        min_start = 52.0 if not is_continuation else 42.0
        canvas.ensure_space(min_start)
        seg_top = canvas.y
        bg_idx = len(canvas.pages[-1])
        canvas.fill_rect(canvas.margin_x, seg_top - 22.0, canvas.content_w, 22.0, (tr, tg, tb))
        bx = canvas.margin_x + 10.0
        bx += canvas.badge(bx, seg_top - 17.5, sev.upper(), SEVERITY_RGB[sev], min_w=46.0) + 6.0
        bx += canvas.badge(bx, seg_top - 17.5, res_label.upper()[:24], res_rgb, min_w=48.0) + 6.0
        if is_continuation:
            canvas.text(
                bx,
                seg_top - 13.8,
                f"{fid} (continued)",
                font="F2",
                size=7.6,
                rgb=SEVERITY_RGB["slate"],
            )
        return bg_idx, seg_top, seg_top - 34.0

    def _close_segment(bg_idx: int, seg_top: float, seg_bottom: float) -> None:
        clamped_bottom = max(canvas.margin_bottom, seg_bottom)
        seg_h = max(24.0, seg_top - clamped_bottom)
        bg_cmd = f"{wr:.3f} {wg:.3f} {wb:.3f} rg {canvas.margin_x:.2f} {clamped_bottom:.2f} {canvas.content_w:.2f} {seg_h:.2f} re f"
        canvas.pages[-1].insert(bg_idx, bg_cmd)
        canvas.cmd(
            f"0.80 w {br:.3f} {bg_c:.3f} {bb:.3f} RG "
            f"{canvas.margin_x:.2f} {clamped_bottom:.2f} {canvas.content_w:.2f} {seg_h:.2f} re S"
        )
        canvas.fill_rect(canvas.margin_x, clamped_bottom, 3.0, seg_h, (sr, sg, sb))
        canvas.y = clamped_bottom - 10.0

    seg_bg_idx, seg_top, cy = _open_segment(False)

    flow_rows: list[tuple[str, float, str, tuple[float, float, float], float]] = []
    for tline in title_lines:
        flow_rows.append(("F2", 9.6, tline, SEVERITY_RGB["slate"], 11.5))
    flow_rows.append(("F3", 7.2, meta_line[:108], SEVERITY_RGB["muted"], 10.5))
    for lline in loc_lines:
        flow_rows.append(("F3", 7.2, lline, SEVERITY_RGB["dark_ink"], 10.0))
    for font_name, btext, step in body_lines:
        flow_rows.append((font_name, 7.8, btext, SEVERITY_RGB["dark_ink"], step))

    for font_name, font_size, text_val, rgb, step in flow_rows:
        if cy - step < floor_y:
            _close_segment(seg_bg_idx, seg_top, cy + 4.0)
            canvas.new_page()
            seg_bg_idx, seg_top, cy = _open_segment(True)
        canvas.text(canvas.margin_x + 10.0, cy, text_val, font=font_name, size=font_size, rgb=rgb)
        cy -= step

    if ev_lines:
        ev_step = 9.8
        ev_bg_idx: Optional[int] = None
        ev_top_y: Optional[float] = None
        ev_last_y: Optional[float] = None

        def _flush_evidence_bg() -> None:
            nonlocal ev_bg_idx, ev_top_y, ev_last_y
            if ev_bg_idx is not None and ev_top_y is not None and ev_last_y is not None:
                box_bottom = max(canvas.margin_bottom + 2.0, ev_last_y - 4.0)
                box_top = ev_top_y + 10.0
                box_h = max(12.0, box_top - box_bottom)
                ev_rect = (
                    f"{er:.3f} {eg:.3f} {eb:.3f} rg "
                    f"{canvas.margin_x + 10.0:.2f} {box_bottom:.2f} {canvas.content_w - 20.0:.2f} {box_h:.2f} re f"
                )
                canvas.pages[-1].insert(ev_bg_idx, ev_rect)
            ev_bg_idx = None
            ev_top_y = None
            ev_last_y = None

        cy -= 4.0
        for eline in ev_lines:
            if cy - ev_step < floor_y + 2.0:
                _flush_evidence_bg()
                _close_segment(seg_bg_idx, seg_top, cy + 4.0)
                canvas.new_page()
                seg_bg_idx, seg_top, cy = _open_segment(True)
                cy -= 4.0
            if ev_bg_idx is None:
                ev_bg_idx = len(canvas.pages[-1])
                ev_top_y = cy
            canvas.text(canvas.margin_x + 16.0, cy, eline, font="F3", size=7.0, rgb=SEVERITY_RGB["white"])
            ev_last_y = cy
            cy -= ev_step
        _flush_evidence_bg()
        cy -= 2.0

    _close_segment(seg_bg_idx, seg_top, cy)


def write_stdlib_pdf(
    document: dict[str, Any],
    out_pdf: Path,
    profile: str = "full",
    branding: Optional[dict[str, Any]] = None,
    narrative: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Generate a valid multi-page PDF 1.4 report using only Python standard library."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unsupported profile '{profile}'. Expected one of: {', '.join(VALID_PROFILES)}")

    safe_doc = _redact_document(document)
    safe_branding = _redact_branding(branding, safe_doc)
    safe_narrative = _redact_narrative(narrative)
    posture = compute_risk_posture(safe_doc)
    canvas = _PdfCanvas()

    _draw_stdlib_cover_banner(canvas, profile, safe_branding)
    _draw_stdlib_scorecard(canvas, safe_doc, posture, safe_branding)

    if profile in ("full", "executive"):
        canvas.section_heading("Assessment Overview")
        exec_paras = safe_narrative.get("assessment_overview") or safe_narrative["executive_summary"]
        decisions = safe_narrative["key_decisions"]
        if not exec_paras:
            exec_paras, def_decisions = _default_executive_summary(safe_doc, posture, safe_branding)
            if not decisions:
                decisions = def_decisions
        for para in exec_paras:
            canvas.paragraph(para, size=8.8)
        for item in decisions:
            canvas.paragraph(f"* {item}", size=8.4)
        _draw_stdlib_bar_chart(canvas, posture["open_counts"])

    if profile in ("full", "executive"):
        tier1, tier2, tier3 = _classify_priority_tiers(safe_doc, safe_narrative)
        if tier1 or tier2 or tier3:
            canvas.section_heading("Prioritized Fix Plan")
            for label, items in (
                ("Priority 1 (Fix Before Release)", tier1),
                ("Priority 2 (Next Sprint)", tier2),
                ("Priority 3 (Source Verification and Backlog)", tier3),
            ):
                if not items:
                    continue
                id_list = ", ".join(str(f.get("id") or "") for f in items[:12])
                if len(items) > 12:
                    id_list += f" (+{len(items) - 12} more)"
                canvas.paragraph(f"{label} [{len(items)}]: {id_list}", size=8.2)

    _draw_stdlib_masvs_table(canvas, posture["masvs_posture"])

    if _has_remediation_activity(posture):
        rc = posture["resolved_counts"]
        canvas.section_heading("Remediation Progress Summary")
        canvas.paragraph(
            f"Verified fixed: {rc['verified_fixed']} | Escalated: {rc['escalated']} | "
            f"Unverified toolchain: {rc['patched_unverified_toolchain']} | "
            f"Awaiting dynamic retest: {rc['patched_awaiting_dynamic_retest']} | "
            f"Failed verification: {rc['verification_failed']} | "
            f"Remaining open: {posture['open_counts']['total']}.",
            size=8.6,
        )

    if profile in ("full", "compliance"):
        cov = safe_doc.get("coverage") or {}
        canvas.section_heading("Assessment Scope and Coverage Gaps")
        canvas.paragraph(
            f"MobSF static: {_format_coverage_status(cov.get('mobsf_static'))} | "
            f"MobSF dynamic: {_format_coverage_status(cov.get('mobsf_dynamic'))} | "
            f"Local static: {', '.join(cov.get('local_static_tools') or []) or 'None'} | "
            f"Local dynamic: {', '.join(cov.get('local_dynamic_tools') or []) or 'None'}",
            size=8.4,
        )
        gaps = cov.get("gaps") or []
        canvas.paragraph(
            f"Coverage gaps: {'; '.join(gaps) if gaps else 'None recorded.'}",
            size=8.4,
        )
        positive_controls = safe_narrative.get("positive_controls") or []
        if positive_controls:
            canvas.section_heading("Positive Controls Checked")
            for item in positive_controls:
                canvas.paragraph(f"* {item}", size=8.3)

    if profile == "executive":
        canvas.section_heading("Key Open Findings")
        open_items = [
            f for f in _sorted_active_findings(safe_doc)
            if str((f.get("resolution") or {}).get("status") or "open") not in ("verified_fixed", "wont_fix")
        ]
        if not open_items:
            canvas.paragraph("No open findings remain after review and fix checks.", size=8.6)
        else:
            for item in open_items[:8]:
                canvas.paragraph(
                    f"[{str(item.get('severity', 'info')).upper()}] {item.get('id')}: "
                    f"{_clean_display_title(str(item.get('title') or ''))} ({item.get('masvs', '-')})",
                    size=8.4,
                )
    elif profile == "compliance":
        canvas.section_heading("Control-Level Finding Mapping")
        active = _sorted_active_findings(safe_doc)
        if not active:
            canvas.paragraph("No active findings mapped to OWASP MASVS controls.", size=8.6)
        else:
            for item in active:
                res_status = str((item.get("resolution") or {}).get("status") or "open")
                canvas.paragraph(
                    f"{item.get('masvs', '-')} | {item.get('maswe') or '-'} | "
                    f"{item.get('cwe') or '-'} | {item.get('id')} | "
                    f"{str(item.get('severity', 'info')).upper()} | {res_status}",
                    size=7.6,
                    font="F3",
                )
    else:
        canvas.section_heading("Detailed Technical Findings")
        active = _sorted_active_findings(safe_doc)
        if not active:
            canvas.paragraph("No active findings remain after review.", size=8.8)
        else:
            for item in active:
                _draw_stdlib_finding_card(canvas, item, safe_narrative["finding_notes"])

    if profile in ("full", "compliance"):
        canvas.section_heading("Appendix A: Dismissed Findings")
        dismissed = _dismissed_findings(safe_doc)
        if not dismissed:
            canvas.paragraph("No findings were dismissed during review.", size=8.4)
        else:
            for item in dismissed:
                rationale = str((item.get("triage") or {}).get("rationale") or "No reason recorded.")
                canvas.paragraph(
                    f"{item.get('id')} ({str(item.get('severity', 'info')).upper()}): "
                    f"{_clean_display_title(str(item.get('title') or ''))} - {rationale}",
                    size=8.1,
                )

    out_path = Path(out_pdf)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header_label = f"BULLET | {safe_branding['app_name']} | {safe_branding['classification']}"
    pdf_bytes = canvas.finalize_bytes(header_label)
    out_path.write_bytes(pdf_bytes)
    return {
        "engine_used": "stdlib",
        "out_pdf": str(out_path),
        "page_count": len(canvas.pages),
        "bytes": len(pdf_bytes),
        "warnings": [],
    }


# --- Multi-Format Exporters (CSV, SARIF 2.1.0, Markdown) ---

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe_cell(value: Any) -> str:
    cleaned = redact_secrets(str(value if value is not None else ""))
    if cleaned and cleaned[0] in _CSV_FORMULA_PREFIXES:
        return "'" + cleaned
    return cleaned


def export_csv(document: dict[str, Any], out_path: Path) -> Path:
    """Write a formula-safe, secret-redacted CSV export of findings."""
    safe_doc = _redact_document(document)
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "id",
        "title",
        "severity",
        "confidence",
        "cvss_score",
        "cvss_vector",
        "platform",
        "layer",
        "masvs",
        "maswe",
        "cwe",
        "rule_id",
        "location",
        "triage_status",
        "resolution_status",
        "fixability",
        "remediation_summary",
    ]
    with dest.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in safe_doc.get("findings") or []:
            cvss = compute_cvss(f) or {}
            writer.writerow(
                {
                    "id": _csv_safe_cell(f.get("id")),
                    "title": _csv_safe_cell(_clean_display_title(str(f.get("title") or ""))),
                    "severity": _csv_safe_cell(f.get("severity")),
                    "confidence": _csv_safe_cell(f.get("confidence")),
                    "cvss_score": _csv_safe_cell(cvss.get("score", "")),
                    "cvss_vector": _csv_safe_cell(cvss.get("vector", "")),
                    "platform": _csv_safe_cell(f.get("platform")),
                    "layer": _csv_safe_cell(f.get("layer")),
                    "masvs": _csv_safe_cell(f.get("masvs")),
                    "maswe": _csv_safe_cell(f.get("maswe")),
                    "cwe": _csv_safe_cell(f.get("cwe")),
                    "rule_id": _csv_safe_cell(f.get("rule_id")),
                    "location": _csv_safe_cell(_format_location(f.get("location") or {})),
                    "triage_status": _csv_safe_cell((f.get("triage") or {}).get("status")),
                    "resolution_status": _csv_safe_cell((f.get("resolution") or {}).get("status")),
                    "fixability": _csv_safe_cell(f.get("fixability")),
                    "remediation_summary": _csv_safe_cell((f.get("remediation") or {}).get("summary")),
                }
            )
    return dest


def export_sarif(document: dict[str, Any], out_path: Path) -> Path:
    """Write a standalone GitHub Code Scanning SARIF 2.1.0 export."""
    safe_doc = _redact_document(document)
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in safe_doc.get("findings") or []:
        rule_id = str(f.get("rule_id") or f.get("id") or "bullet-finding")
        sev = str(f.get("severity") or "info").lower()
        conf = str(f.get("confidence") or "medium").lower()
        cvss = compute_cvss(f)
        sec_score = f"{cvss['score']:.1f}" if cvss else {"critical": "9.5", "high": "7.5", "medium": "5.3", "low": "3.1", "info": "0.0"}.get(sev, "5.0")
        precision = "very-high" if conf == "high" else ("medium" if conf == "medium" else "low")
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": redact_secrets(_clean_display_title(str(f.get("title") or "")))},
                "help": {"text": redact_secrets(str((f.get("remediation") or {}).get("summary") or ""))},
                "properties": {
                    "masvs": f.get("masvs"),
                    "maswe": f.get("maswe"),
                    "mastg": f.get("mastg") or [],
                    "cwe": f.get("cwe"),
                    "security-severity": sec_score,
                    "precision": precision,
                    "tags": ["security", str(f.get("masvs") or ""), str(f.get("platform") or ""), str(f.get("layer") or "")],
                },
            }
        level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
        evidence = str(f.get("evidence") or "")
        msg = f"{_clean_display_title(str(f.get('title') or ''))} ({f.get('id')})"
        if evidence:
            msg += f": {evidence}"
        fp = str(f.get("fingerprint") or hashlib.sha256(f"{rule_id}|{f.get('id')}".encode("utf-8")).hexdigest()[:24])
        res_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": redact_secrets(msg)},
            "partialFingerprints": {
                "bulletId": str(f.get("id") or ""),
                "primaryLocationLineHash": fp,
            },
        }
        loc = f.get("location") or {}
        uri = loc.get("file") or loc.get("artifact")
        if uri:
            phys: dict[str, Any] = {
                "artifactLocation": {
                    "uri": str(uri).replace("\\", "/").lstrip("/"),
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
            res_obj["locations"] = [{"physicalLocation": phys}]
        if str((f.get("triage") or {}).get("status") or "").lower() == "false_positive":
            res_obj["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": redact_secrets(str((f.get("triage") or {}).get("rationale") or "Dismissed.")),
                }
            ]
        elif (f.get("waiver") or {}).get("active") is True:
            res_obj["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": redact_secrets(str((f.get("waiver") or {}).get("reason") or "Waived.")),
                }
            ]
        results.append(res_obj)
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Bullet",
                        "semanticVersion": str(safe_doc.get("schema_version") or "1.1.0"),
                        "rules": [rules_map[k] for k in sorted(rules_map)],
                    }
                },
                "results": results,
            }
        ],
    }
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return dest


def export_markdown(
    document: dict[str, Any],
    out_path: Path,
    branding: Optional[dict[str, Any]] = None,
    baseline_doc: Optional[dict[str, Any]] = None,
) -> Path:
    """Write a clean GitHub-Flavored Markdown security summary report."""
    safe_doc = _redact_document(document)
    safe_branding = _redact_branding(branding, safe_doc)
    posture = compute_risk_posture(safe_doc)
    verdict_label, _ = _release_verdict(posture)
    cc = posture["confirmed_counts"]
    pc = posture["pending_counts"]
    lines = [
        f"# Bullet Security Report: {safe_branding['app_name']}",
        "",
        f"- **Release Recommendation:** {verdict_label}",
        f"- **Track 1 (Confirmed Score):** {posture['score']}/100 (Grade {posture['grade']})",
        f"- **Confirmed Open Findings:** {cc['total']} ({cc['critical']} critical, {cc['high']} high, {cc['medium']} medium, {cc['low']} low, {cc['info']} info)",
        f"- **Track 2 (Pending Verification):** {pc['total']} ({posture['verification_coverage_pct']:.1f}% verification coverage)",
        f"- **Target:** `{_display_target(safe_doc.get('target') or '')}`",
        "",
    ]
    delta = compute_retest_delta(safe_doc, _redact_document(baseline_doc) if baseline_doc else None)
    if delta:
        dc = delta["counts"]
        lines.extend(
            [
                "## Retest Delta",
                "",
                f"| New | Fixed | Still Open | Regressed |",
                f"| --- | --- | --- | --- |",
                f"| {dc['new']} | {dc['fixed']} | {dc['still_open']} | {dc['regressed']} |",
                "",
            ]
        )
    active = _sorted_active_findings(safe_doc)
    lines.extend(["## Active Findings", ""])
    if not active:
        lines.append("No active findings recorded.")
    else:
        lines.extend(
            [
                "| ID | Severity | Review | MASVS | Title |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in active:
            title_cell = _clean_display_title(str(f.get("title") or "")).replace("|", "\\|")
            review = _format_review_status(str((f.get("triage") or {}).get("status") or "untriaged"))
            lines.append(
                f"| `{f.get('id')}` | {str(f.get('severity') or 'info').title()} | {review} | `{f.get('masvs') or '-'}` | {title_cell} |"
            )
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dest


# --- Orchestrator & CLI ---

def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RuntimeError(f"Unable to read {label} file '{path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON in {label} file '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {label} file '{path}'.")
    return data


def _detect_single_engine(name: str) -> dict[str, Any]:
    if name == "weasyprint":
        if _weasyprint_available():
            return {
                "engine": "weasyprint",
                "executable": "python:weasyprint",
                "available": True,
                "reason": "WeasyPrint Python module is importable.",
            }
        return {
            "engine": "weasyprint",
            "executable": None,
            "available": False,
            "reason": "WeasyPrint is not installed in this Python environment.",
        }
    if name == "chromium":
        chrome = _find_chromium_executable()
        if chrome:
            return {
                "engine": "chromium",
                "executable": chrome,
                "available": True,
                "reason": f"Found Chromium-family executable at {chrome}.",
            }
        return {
            "engine": "chromium",
            "executable": None,
            "available": False,
            "reason": "No Chromium-family browser found on PATH or standard macOS app paths.",
        }
    if name == "wkhtmltopdf":
        wk = shutil.which("wkhtmltopdf")
        if wk:
            return {
                "engine": "wkhtmltopdf",
                "executable": wk,
                "available": True,
                "reason": f"Found wkhtmltopdf at {wk}.",
            }
        return {
            "engine": "wkhtmltopdf",
            "executable": None,
            "available": False,
            "reason": "wkhtmltopdf is not installed on PATH.",
        }
    return {
        "engine": "stdlib",
        "executable": "builtin:stdlib-pdf-1.4",
        "available": True,
        "reason": "Using built-in zero-dependency PDF 1.4 vector writer.",
    }


def _engine_order(preferred: str) -> list[dict[str, Any]]:
    primary = detect_pdf_engine(preferred)
    if preferred != "auto":
        if not primary["available"]:
            raise RuntimeError(primary["reason"])
        return [primary]

    candidates = [primary]
    order = ("weasyprint", "chromium", "wkhtmltopdf", "stdlib")
    start_idx = order.index(primary["engine"]) + 1 if primary["engine"] in order else len(order)
    for eng in order[start_idx:]:
        info = _detect_single_engine(eng)
        if info["available"]:
            candidates.append(info)
    return candidates


def generate_pdf_report(
    findings_path: Path,
    out_pdf: Path,
    profile: str = "full",
    branding: Optional[dict[str, Any]] = None,
    narrative_path: Optional[Path] = None,
    engine: str = "auto",
    save_html: bool = False,
    antislop_check: bool = True,
    strict_copy: bool = False,
    baseline_path: Optional[Path] = None,
    export_csv_path: Optional[Path] = None,
    export_sarif_path: Optional[Path] = None,
    export_md_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Build a hardened PDF deliverable (and optional HTML/CSV/SARIF/MD) from bullet-findings.json."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unsupported profile '{profile}'. Expected one of: {', '.join(VALID_PROFILES)}")
    if engine not in VALID_ENGINES:
        raise ValueError(f"Unsupported engine '{engine}'. Expected one of: {', '.join(VALID_ENGINES)}")

    findings_file = Path(findings_path)
    out_file = Path(out_pdf)
    raw_doc = _load_json_object(findings_file, "findings")
    raw_narrative = _load_json_object(Path(narrative_path), "narrative") if narrative_path else None
    raw_baseline = _load_json_object(Path(baseline_path), "baseline") if baseline_path else None

    safe_doc = _redact_document(raw_doc)
    safe_baseline = _redact_document(raw_baseline) if raw_baseline else None
    safe_branding = _redact_branding(branding, safe_doc)
    safe_narrative = _redact_narrative(raw_narrative)
    posture = compute_risk_posture(safe_doc)

    lint_violations: list[dict[str, Any]] = []
    if antislop_check or strict_copy:
        lint_violations = _lint_report_copy(safe_narrative, safe_branding)
        if strict_copy:
            lint_violations.extend(validate_narrative_consistency(safe_doc, posture, safe_narrative))
        if strict_copy and lint_violations:
            preview = "; ".join(
                f"{v.get('source', 'text')}:{v['line']} [{v['code']}] {v['match']}"
                for v in lint_violations[:6]
            )
            raise ValueError(
                f"Antislop copy check failed with {len(lint_violations)} violation(s): {preview}"
            )

    html_content = render_html_report(
        safe_doc,
        profile=profile,
        branding=safe_branding,
        narrative=safe_narrative,
        baseline_doc=safe_baseline,
    )
    html_path: Optional[Path] = None
    if save_html:
        html_path = out_file.with_suffix(".html")
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(html_content, encoding="utf-8")

    csv_written = str(export_csv(safe_doc, Path(export_csv_path))) if export_csv_path else None
    sarif_written = str(export_sarif(safe_doc, Path(export_sarif_path))) if export_sarif_path else None
    md_written = str(export_markdown(safe_doc, Path(export_md_path), branding=safe_branding, baseline_doc=safe_baseline)) if export_md_path else None

    warnings: list[str] = []
    engine_used = "stdlib"
    page_count = 0
    size_bytes = 0
    candidates = _engine_order(engine)

    for candidate in candidates:
        name = candidate["engine"]
        try:
            if name == "weasyprint":
                _render_with_weasyprint(html_content, out_file)
                page_count, size_bytes = _validate_pdf_file(out_file)
                engine_used = "weasyprint"
                break
            if name == "chromium":
                _render_with_chromium(str(candidate["executable"]), html_content, out_file)
                page_count, size_bytes = _validate_pdf_file(out_file)
                engine_used = "chromium"
                break
            if name == "wkhtmltopdf":
                _render_with_wkhtmltopdf(str(candidate["executable"]), html_content, out_file)
                page_count, size_bytes = _validate_pdf_file(out_file)
                engine_used = "wkhtmltopdf"
                break
            stdlib_meta = write_stdlib_pdf(
                safe_doc,
                out_file,
                profile=profile,
                branding=safe_branding,
                narrative=safe_narrative,
            )
            page_count, size_bytes = _validate_pdf_file(out_file)
            engine_used = stdlib_meta["engine_used"]
            break
        except Exception as exc:
            if engine != "auto":
                raise RuntimeError(f"PDF engine '{name}' failed: {exc}") from exc
            warnings.append(f"PDF engine '{name}' failed ({exc}); falling back to next engine.")
    else:
        raise RuntimeError("No PDF rendering engine succeeded.")

    if engine_used == "stdlib" and engine == "auto":
        warnings.append(
            "Generated with pure-Python stdlib PDF 1.4 fallback. "
            "Install WeasyPrint or Chrome/Chromium for full HTML/SVG print styling."
        )

    return {
        "engine_used": engine_used,
        "out_pdf": str(out_file),
        "html_path": str(html_path) if html_path else None,
        "csv_path": csv_written,
        "sarif_path": sarif_written,
        "md_path": md_written,
        "profile": profile,
        "page_count": page_count,
        "bytes": size_bytes,
        "risk_posture": posture,
        "antislop_violations": lint_violations,
        "warnings": warnings,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="generate_report.py",
        description="Generate hardened, consultancy-grade PDF mobile security reports from bullet-findings.json.",
    )
    parser.add_argument("--findings", required=True, help="Path to .bullet/bullet-findings.json.")
    parser.add_argument("--out", required=True, help="Destination PDF output path.")
    parser.add_argument(
        "--profile",
        choices=VALID_PROFILES,
        default="full",
        help="Report layout profile (default: full).",
    )
    parser.add_argument("--narrative", default=None, help="Optional narrative overlay JSON file.")
    parser.add_argument("--baseline", default=None, help="Optional previous bullet-findings.json for retest delta.")
    parser.add_argument("--export-csv", default=None, help="Optional destination path for formula-safe CSV export.")
    parser.add_argument("--export-sarif", default=None, help="Optional destination path for SARIF 2.1.0 export.")
    parser.add_argument("--export-md", default=None, help="Optional destination path for Markdown summary export.")
    parser.add_argument("--client", default="", help="Client or organization name for cover metadata.")
    parser.add_argument("--app-name", default="", help="Application display name.")
    parser.add_argument("--app-version", default="", help="Application version string.")
    parser.add_argument("--report-version", default="1.0", help="Report document version (default: 1.0).")
    parser.add_argument("--assessor", default="Bullet Security Assessment", help="Assessor name or team.")
    parser.add_argument("--classification", default="Confidential", help="Report classification banner label.")
    parser.add_argument("--html", action="store_true", help="Also write standalone print-ready HTML beside the PDF.")
    parser.add_argument(
        "--engine",
        choices=VALID_ENGINES,
        default="auto",
        help="PDF rendering engine preference (default: auto).",
    )
    parser.add_argument(
        "--strict-copy",
        action="store_true",
        help="Fail with a non-zero exit code if antislop copy linter finds violations.",
    )
    parser.add_argument(
        "--no-antislop-check",
        action="store_true",
        help="Skip antislop linting on narrative and branding fields.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    branding = {
        "client": args.client,
        "app_name": args.app_name,
        "app_version": args.app_version,
        "report_version": args.report_version,
        "assessor": args.assessor,
        "classification": args.classification,
    }
    try:
        result = generate_pdf_report(
            findings_path=Path(args.findings),
            out_pdf=Path(args.out),
            profile=args.profile,
            branding=branding,
            narrative_path=Path(args.narrative) if args.narrative else None,
            engine=args.engine,
            save_html=bool(args.html),
            antislop_check=not args.no_antislop_check,
            strict_copy=bool(args.strict_copy),
            baseline_path=Path(args.baseline) if args.baseline else None,
            export_csv_path=Path(args.export_csv) if args.export_csv else None,
            export_sarif_path=Path(args.export_sarif) if args.export_sarif else None,
            export_md_path=Path(args.export_md) if args.export_md else None,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
