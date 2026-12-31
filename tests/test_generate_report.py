"""Unit tests for skills/bullet-report/scripts/generate_report.py."""

from __future__ import annotations

import ast
from html.parser import HTMLParser
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "skills" / "bullet-report" / "scripts" / "generate_report.py"
LOGO_PATH = REPO_ROOT / "skills" / "bullet-report" / "assets" / "bullet-logo.svg"


def _load_module():
    spec = importlib.util.spec_from_file_location("bullet_generate_report", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_finding(
    finding_id: str = "BLT-0001",
    *,
    title: str = "Android debuggable flag enabled",
    severity: str = "high",
    confidence: str = "high",
    platform: str = "android",
    layer: str = "config",
    masvs: str = "MASVS-RESILIENCE-4",
    maswe: str = "MASWE-0063",
    mastg: list[str] | None = None,
    cwe: str = "CWE-489",
    rule_id: str = "bullet-android-manifest-debuggable",
    source_tools: list[str] | None = None,
    file_path: str | None = "app/src/main/AndroidManifest.xml",
    start_line: int | None = 12,
    end_line: int | None = 12,
    symbol: str | None = None,
    component: str | None = "application",
    artifact: str | None = None,
    evidence: str = 'android:debuggable="true"',
    triage_status: str = "confirmed",
    triage_rationale: str = "Confirmed in release manifest merge.",
    fixability: str = "tier-1-auto",
    remediation_summary: str = "Set android:debuggable to false for release builds.",
    reference_doc: str = "references/remediation-android.md",
    verification_hint: str = "Verify release manifest contains debuggable=false.",
    resolution_status: str = "open",
    files_modified: list[str] | None = None,
    verified_at: str | None = None,
    verification_evidence: str | None = None,
) -> dict:
    return {
        "id": finding_id,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "platform": platform,
        "layer": layer,
        "masvs": masvs,
        "maswe": maswe,
        "mastg": ["MASTG-TEST-0250"] if mastg is None else mastg,
        "cwe": cwe,
        "rule_id": rule_id,
        "source_tools": ["semgrep"] if source_tools is None else source_tools,
        "location": {
            "file": file_path,
            "start_line": start_line,
            "end_line": end_line,
            "symbol": symbol,
            "component": component,
            "artifact": artifact,
        },
        "evidence": evidence,
        "triage": {
            "status": triage_status,
            "rationale": triage_rationale,
        },
        "fixability": fixability,
        "remediation": {
            "summary": remediation_summary,
            "reference_doc": reference_doc,
            "verification_hint": verification_hint,
        },
        "resolution": {
            "status": resolution_status,
            "files_modified": [] if files_modified is None else files_modified,
            "verified_at": verified_at,
            "verification_evidence": verification_evidence,
        },
    }


def _make_document(
    findings: list[dict] | None = None,
    *,
    target: str = "/workspace/demo-mobile-app",
    platforms: list[str] | None = None,
    input_mode: str = "hybrid",
    gaps: list[str] | None = None,
) -> dict:
    items = findings if findings is not None else [
        _make_finding(
            "BLT-0001",
            title="Cleartext HTTP traffic allowed",
            severity="critical",
            masvs="MASVS-NETWORK-1",
            maswe="MASWE-0026",
            mastg=["MASTG-TEST-0235"],
            cwe="CWE-319",
            evidence='android:usesCleartextTraffic="true"',
            triage_status="confirmed",
            resolution_status="open",
        ),
        _make_finding(
            "BLT-0002",
            title="Backup enabled in release manifest",
            severity="high",
            masvs="MASVS-STORAGE-2",
            maswe="MASWE-0006",
            mastg=["MASTG-TEST-0203"],
            cwe="CWE-530",
            evidence='android:allowBackup="true"',
            triage_status="confirmed",
            resolution_status="verified_fixed",
            files_modified=["app/src/main/AndroidManifest.xml"],
            verified_at="2026-12-29T12:00:00Z",
            verification_evidence="Manifest rescan passed and assembleDebug succeeded.",
        ),
        _make_finding(
            "BLT-0003",
            title="Legacy crypto dependency flagged",
            severity="medium",
            masvs="MASVS-CRYPTO-1",
            maswe="MASWE-0010",
            mastg=["MASTG-TEST-0211"],
            cwe="CWE-327",
            evidence="cipher = Cipher.getInstance(\"AES\")",
            triage_status="confirmed",
            resolution_status="escalated",
        ),
        _make_finding(
            "BLT-0004",
            title="Debug fixture token ignored",
            severity="low",
            masvs="MASVS-STORAGE-1",
            maswe="MASWE-0004",
            mastg=["MASTG-TEST-0209"],
            cwe="CWE-798",
            evidence="sample placeholder in test resource",
            triage_status="false_positive",
            triage_rationale="Test-only fixture not packaged in release builds.",
            resolution_status="wont_fix",
        ),
    ]
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    by_fix = {
        "tier-1-auto": 0,
        "tier-2-guided": 0,
        "tier-3-human": 0,
        "binary-only-advisory": 0,
    }
    fp_count = 0
    vf_count = 0
    esc_count = 0
    for f in items:
        if f["triage"]["status"] == "false_positive":
            fp_count += 1
            continue
        if f["resolution"]["status"] == "verified_fixed":
            vf_count += 1
            continue
        if f["resolution"]["status"] == "escalated":
            esc_count += 1
        by_sev[f["severity"]] += 1
        by_fix[f["fixability"]] += 1
    return {
        "schema_version": "1.0.0",
        "generated_at": "2026-12-29T12:30:00Z",
        "target": target,
        "platforms_detected": ["android", "ios"] if platforms is None else platforms,
        "input_mode": input_mode,
        "coverage": {
            "mobsf_static": True,
            "mobsf_dynamic": False,
            "local_static_tools": ["semgrep", "gitleaks", "trivy"],
            "local_dynamic_tools": ["adb"],
            "gaps": ["iOS dynamic testing unavailable on headless runner"] if gaps is None else gaps,
        },
        "summary": {
            "total_open": sum(by_sev.values()),
            "by_severity": by_sev,
            "by_fixability": by_fix,
            "false_positives": fp_count,
            "verified_fixed": vf_count,
            "escalated": esc_count,
        },
        "findings": items,
    }


def _make_clean_narrative() -> dict:
    return {
        "executive_summary": (
            "The mobile application passed static review with three confirmed findings "
            "requiring action across network transport, backup settings, and cryptography. "
            "Engineering verified one fix in the release manifest and escalated the "
            "cryptography change for backend compatibility review. Release readiness "
            "depends on closing the remaining critical cleartext traffic finding."
        ),
        "key_decisions": [
            "Block release promotion until cleartext HTTP traffic is disabled across production domains.",
            "Schedule the escalated cryptography update with the backend team before the next minor release.",
        ],
        "finding_notes": {
            "BLT-0001": {
                "what_is_wrong": "The release manifest permits unencrypted HTTP requests.",
                "how_it_fails": "An attacker on the same Wi-Fi network can read or change traffic in transit.",
                "how_to_fix": "Set usesCleartextTraffic to false and add a strict network security config.",
                "how_to_verify": "Run the manifest check and confirm HTTP calls fail while HTTPS succeeds.",
            },
            "BLT-0002": {
                "what_is_wrong": "Automatic cloud backup includes app private storage.",
                "how_it_fails": "Extracted backup archives can expose local tokens and user settings.",
                "how_to_fix": "Set allowBackup to false and define data_extraction_rules.xml.",
                "how_to_verify": "Confirm the merged release manifest keeps allowBackup disabled.",
            },
        },
    }


def _verify_pdf_xref_and_structure(pdf_bytes: bytes) -> int:
    """Validate PDF 1.4 header, EOF, exact xref byte offsets, and return page count."""
    if not pdf_bytes.startswith(b"%PDF-1.4"):
        raise AssertionError("PDF does not start with %PDF-1.4")
    if b"%%EOF" not in pdf_bytes[-64:]:
        raise AssertionError("PDF missing trailing %%EOF")
    match = re.search(rb"startxref\s+(\d+)\s+%%EOF", pdf_bytes)
    if not match:
        raise AssertionError("PDF missing valid startxref/%%EOF block")
    xref_offset = int(match.group(1))
    if pdf_bytes[xref_offset : xref_offset + 4] != b"xref":
        raise AssertionError(
            f"startxref offset {xref_offset} points to {pdf_bytes[xref_offset:xref_offset+16]!r}, expected b'xref'"
        )
    xref_end = pdf_bytes.index(b"trailer", xref_offset)
    xref_text = pdf_bytes[xref_offset:xref_end].decode("ascii")
    lines = [line.strip() for line in xref_text.splitlines() if line.strip()]
    header = lines[1].split()
    first_obj = int(header[0])
    count = int(header[1])
    entries = lines[2:]
    if len(entries) != count:
        raise AssertionError(f"xref declared {count} entries, found {len(entries)}")
    for idx, entry in enumerate(entries):
        parts = entry.split()
        offset = int(parts[0])
        flag = parts[2]
        obj_num = first_obj + idx
        if flag == "n":
            expected_prefix = f"{obj_num} 0 obj".encode("ascii")
            actual = pdf_bytes[offset : offset + len(expected_prefix)]
            if actual != expected_prefix:
                raise AssertionError(
                    f"xref object {obj_num} offset {offset} points to {actual!r}, expected {expected_prefix!r}"
                )
    pages = re.findall(rb"/Type\s*/Page\b(?!s)", pdf_bytes)
    return len(pages)


class TestGenerateReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_hostile_strings_escaped_and_csp_enforced(self) -> None:
        payload_script = "<script>alert(1)</script>"
        payload_img = "<img src=x onerror=fetch('http://evil')>"
        payload_js = "javascript:alert(1)"
        doc = _make_document(
            [
                _make_finding(
                    "BLT-XSS1",
                    title=f"Title {payload_script}",
                    evidence=f"{payload_img} {payload_js}",
                    triage_rationale=f"Rationale {payload_script} {payload_js}",
                    remediation_summary=f"Fix {payload_img}",
                    reference_doc=payload_js,
                    verification_hint=payload_script,
                    component=payload_img,
                    file_path=f"src/{payload_script}.kt",
                    symbol=payload_js,
                    artifact=payload_img,
                )
            ],
            target=f"/app/{payload_script}",
            gaps=[f"Gap {payload_img} {payload_js}"],
        )
        branding = {
            "client": f"Acme {payload_script}",
            "app_name": f"BankApp {payload_img}",
            "app_version": f"1.0 {payload_js}",
            "assessor": f"Team {payload_script}",
            "classification": f"Confidential {payload_img}",
        }
        narrative = {
            "executive_summary": f"Summary {payload_script} {payload_img}",
            "key_decisions": [f"Decision {payload_js}"],
            "finding_notes": {
                "BLT-XSS1": {
                    "what_is_wrong": payload_script,
                    "how_it_fails": payload_img,
                    "how_to_fix": payload_js,
                    "how_to_verify": payload_script,
                }
            },
        }
        html_out = self.mod.render_html_report(
            doc, profile="full", branding=branding, narrative=narrative
        )
        self.assertIn(
            'content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:;"',
            html_out,
        )
        self.assertIn('http-equiv="Content-Security-Policy"', html_out)
        self.assertNotIn("<script", html_out.lower())
        self.assertNotIn("<img src=x", html_out.lower())
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("&lt;img src=x onerror=fetch(&#x27;http://evil&#x27;)&gt;", html_out)

        class _SafetyParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                self.tags.append((tag.lower(), attrs))

        parser = _SafetyParser()
        parser.feed(html_out)
        for tag, attrs in parser.tags:
            self.assertNotEqual(tag, "script")
            self.assertNotEqual(tag, "iframe")
            self.assertNotEqual(tag, "object")
            for attr_name, attr_val in attrs:
                low_name = attr_name.lower()
                val = (attr_val or "").strip().lower()
                self.assertFalse(low_name.startswith("on"), f"Unexpected event handler {attr_name} on <{tag}>")
                if low_name in ("src", "href", "xlink:href"):
                    self.assertFalse(val.startswith(("http://", "https://", "javascript:")), f"Unsafe {attr_name}={val}")
                    if low_name == "src":
                        self.assertTrue(
                            val.startswith(("data:image/png;base64,", "data:image/svg+xml;base64,")),
                            f"Unexpected src={val}",
                        )

        # Zero external src=/href= URLs and zero CSS external imports/urls
        self.assertIsNone(re.search(r'\b(?:src|href)\s*=\s*["\']?\s*https?://', html_out, re.I))
        self.assertIsNone(re.search(r'\bhref\s*=\s*["\']?\s*javascript:', html_out, re.I))
        self.assertIsNone(re.search(r"@import\b", html_out, re.I))
        self.assertIsNone(re.search(r"url\(\s*['\"]?https?://", html_out, re.I))

    def test_pdf_redacts_raw_secrets(self) -> None:
        raw_aws = "AKIAIOSFODNN7EXAMPLE"
        raw_stripe = "sk_live_51H9xYzAbCdEfGhIjKlMnOp"
        raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        raw_xml = '<string name="api_key">super_secret_xml_token_999</string>'
        raw_refresh = "rft_9876543210abcdefSECRET"
        raw_quoted_pw = "my secret pass"
        raw_quoted_sq = "single quoted secret"
        raw_ghs = "ghs_1234567890abcdefghijklMNOP"
        raw_secrets = (
            raw_aws,
            raw_stripe,
            raw_jwt,
            "super_secret_xml_token_999",
            raw_refresh,
            raw_quoted_pw,
            raw_quoted_sq,
            raw_ghs,
        )
        doc = _make_document(
            [
                _make_finding(
                    "BLT-SEC1",
                    title=f"Hardcoded key {raw_aws}",
                    evidence=(
                        f"aws={raw_aws} stripe={raw_stripe} jwt={raw_jwt} {raw_xml} "
                        f'refresh_token={raw_refresh} password="{raw_quoted_pw}" '
                        f"passwd='{raw_quoted_sq}' token={raw_ghs}"
                    ),
                    triage_rationale=f"Found live {raw_stripe} and {raw_ghs}",
                    remediation_summary=f"Rotate {raw_aws} and refresh_token={raw_refresh}",
                    verification_evidence=f'Removed password="{raw_quoted_pw}" and {raw_stripe}',
                )
            ]
        )
        narrative = {
            "executive_summary": f"Exposed credential {raw_aws} and {raw_ghs} require rotation.",
            "key_decisions": [f"Rotate {raw_stripe} and refresh_token={raw_refresh} immediately."],
            "finding_notes": {
                "BLT-SEC1": {
                    "what_is_wrong": f'Key {raw_aws} and password="{raw_quoted_pw}" committed to source.',
                    "how_it_fails": f"Attackers can reuse {raw_stripe} or {raw_ghs}.",
                    "how_to_fix": "Move secrets to backend environment variables.",
                    "how_to_verify": "Run secret scan and confirm zero matches.",
                }
            },
        }
        once = self.mod.redact_secrets(
            f'refresh_token={raw_refresh} password="{raw_quoted_pw}" passwd=\'{raw_quoted_sq}\' token={raw_ghs}'
        )
        self.assertEqual(self.mod.redact_secrets(once), once)
        html_out = self.mod.render_html_report(doc, profile="full", narrative=narrative)
        for secret in raw_secrets:
            self.assertNotIn(secret, html_out)
        self.assertIn("(sha256:", html_out)
        # Ensure idempotent re-redaction does not re-mask already masked output
        self.assertEqual(self.mod.redact_secrets(html_out), html_out)

        # Truncated opening quote and composite value with plaintext prefix before (sha256:...)
        trunc_raw = "supersecretvalue"
        trunc_out = self.mod.redact_secrets(f'password="{trunc_raw}')
        self.assertNotIn(trunc_raw, trunc_out)
        self.assertIn("(sha256:", trunc_out)
        self.assertEqual(self.mod.redact_secrets(trunc_out), trunc_out)

        comp_out = self.mod.redact_secrets('password="plaintext_prefix abcd...efgh (sha256:0123456789ab)"')
        self.assertNotIn("plaintext_prefix", comp_out)
        self.assertEqual(self.mod.redact_secrets(comp_out), comp_out)

        with tempfile.TemporaryDirectory() as tmp:
            out_pdf = Path(tmp) / "redacted.pdf"
            meta = self.mod.write_stdlib_pdf(doc, out_pdf, profile="full", narrative=narrative)
            self.assertEqual(meta["engine_used"], "stdlib")
            pdf_bytes = out_pdf.read_bytes()
            for secret in raw_secrets:
                self.assertNotIn(secret.encode("ascii"), pdf_bytes)
            self.assertIn(b"(sha256:", pdf_bytes)

    def test_weasyprint_creates_missing_parent_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_pdf = Path(tmp) / "nested" / "reports" / "weasy.pdf"
            self.assertFalse(out_pdf.parent.exists())
            captured: dict[str, object] = {}

            class _FakeHTML:
                def __init__(self, string: str, base_url=None, url_fetcher=None) -> None:
                    captured["html"] = string
                    captured["base_url"] = base_url
                    captured["url_fetcher"] = url_fetcher

                def write_pdf(self, target: str) -> None:
                    self_path = Path(target)
                    captured["parent_existed"] = self_path.parent.exists()
                    self_path.write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n%%EOF\n")

            fake_module = type("FakeWeasyPrint", (), {"HTML": _FakeHTML, "default_url_fetcher": lambda u, *a, **k: {"string": b"ok"}})()
            with mock.patch.dict(sys.modules, {"weasyprint": fake_module}):
                self.mod._render_with_weasyprint("<html></html>", out_pdf)

            self.assertTrue(out_pdf.parent.exists())
            self.assertTrue(captured.get("parent_existed"))
            self.assertIsNone(captured.get("base_url"))
            fetcher = captured.get("url_fetcher")
            self.assertIsNotNone(fetcher)
            with self.assertRaises(ValueError):
                fetcher("http://evil.example/x.png")  # type: ignore[misc]
            with self.assertRaises(ValueError):
                fetcher("file:///etc/passwd")  # type: ignore[misc]
            self.assertEqual(fetcher("data:image/png;base64,AA=="), {"string": b"ok"})  # type: ignore[misc]
            self.assertTrue(out_pdf.exists())

    def test_weasyprint_70_url_fetcher_subclass_blocks_non_data_and_exposes_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_pdf = Path(tmp) / "wp70.pdf"
            captured: dict[str, object] = {}

            class _FakeURLFetcher:
                def __init__(self) -> None:
                    self._fail_on_errors = False

                def fetch(self, url: str, headers=None):
                    return {"string": b"fetched", "url": url, "headers": headers}

                def __call__(self, url: str):
                    return self.fetch(url)

            class _FakeHTML:
                def __init__(self, string: str, base_url=None, url_fetcher=None) -> None:
                    captured["url_fetcher"] = url_fetcher

                def write_pdf(self, target: str) -> None:
                    Path(target).write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n%%EOF\n")

            fake_urls = type("FakeURLs", (), {"URLFetcher": _FakeURLFetcher})()
            fake_wp = type("FakeWeasyPrint70", (), {"HTML": _FakeHTML, "urls": fake_urls})()
            with mock.patch.dict(sys.modules, {"weasyprint": fake_wp, "weasyprint.urls": fake_urls}):
                self.mod._render_with_weasyprint("<html></html>", out_pdf)

            fetcher = captured["url_fetcher"]
            self.assertIsInstance(fetcher, _FakeURLFetcher)
            self.assertTrue(hasattr(fetcher, "_fail_on_errors"))
            self.assertFalse(fetcher._fail_on_errors)  # type: ignore[union-attr]
            self.assertEqual(fetcher("data:image/png;base64,AA==")["string"], b"fetched")  # type: ignore[misc]
            self.assertEqual(fetcher.fetch("data:image/png;base64,AA==")["string"], b"fetched")  # type: ignore[union-attr]
            for bad in ("http://evil.example/x.png", "https://evil.example/y.css", "file:///etc/passwd"):
                with self.assertRaises(ValueError):
                    fetcher(bad)  # type: ignore[misc]
                with self.assertRaises(ValueError):
                    fetcher.fetch(bad)  # type: ignore[union-attr]

    def test_count_pages_and_outlines_in_compressed_pdf_objstm(self) -> None:
        import zlib
        inner = (
            b"1 0 2 40 3 90 "
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >> "
            b"<< /Type /Page /Parent 2 0 R >> "
            b"<< /Type /Page /Parent 2 0 R >> "
        )
        compressed = zlib.compress(inner)
        pdf_bytes = (
            b"%PDF-1.7\n10 0 obj\n<< /Type /ObjStm /N 3 /First 15 /Filter /FlateDecode /Length "
            + str(len(compressed)).encode("ascii")
            + b" >>\nstream\n"
            + compressed
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        self.assertEqual(self.mod._count_pdf_pages(pdf_bytes), 2)
        self.assertTrue(self.mod._pdf_has_outlines(pdf_bytes))
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "objstm.pdf"
            p.write_bytes(pdf_bytes)
            pages, size = self.mod._validate_pdf_file(p)
            self.assertEqual(pages, 2)
            self.assertEqual(size, len(pdf_bytes))

    def test_stdlib_oversized_finding_card_paginates_above_footer_floor(self) -> None:
        long_evidence = "\n".join(
            f"evidence_line_{idx:03d}: sample redacted payload entry for pagination check"
            for idx in range(1, 121)
        )
        long_narrative_note = " ".join(
            f"Sentence {idx} describes how the mobile component handles sensitive state during execution."
            for idx in range(1, 80)
        )
        doc = _make_document(
            [
                _make_finding(
                    "BLT-LONG",
                    title="Oversized multi-page finding card regression check",
                    severity="high",
                    evidence=long_evidence,
                )
            ]
        )
        narrative = {
            "executive_summary": "Single oversized finding verifies line-by-line card pagination.",
            "key_decisions": [],
            "finding_notes": {
                "BLT-LONG": {
                    "what_is_wrong": long_narrative_note,
                    "how_it_fails": long_narrative_note,
                    "how_to_fix": "Refactor storage and add regression coverage.",
                    "how_to_verify": "Run automated verification suite and confirm zero regressions.",
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            out_pdf = Path(tmp) / "oversized.pdf"
            meta = self.mod.write_stdlib_pdf(doc, out_pdf, profile="full", narrative=narrative)
            pdf_bytes = out_pdf.read_bytes()
            page_count = _verify_pdf_xref_and_structure(pdf_bytes)
            self.assertGreaterEqual(page_count, 3)
            self.assertEqual(meta["page_count"], page_count)
            self.assertIn(rb"\(continued\)", pdf_bytes)

            # Every drawn body Tm Y coordinate (excluding page footer at y=20.0) must stay >= margin_bottom (44.0)
            streams = re.findall(rb"stream\n(.*?)\nendstream", pdf_bytes, re.DOTALL)
            self.assertEqual(len(streams), page_count)
            for page_idx, stream in enumerate(streams, start=1):
                text = stream.decode("latin-1")
                for match in re.finditer(r"1 0 0 1 [\d.-]+ ([\d.-]+) Tm \(((?:\\.|[^\\)])*)\)", text):
                    y_val = float(match.group(1))
                    snippet = match.group(2).replace(r"\(", "(").replace(r"\)", ")")
                    if "Bullet Mobile Security Report (OWASP MASVS v2.1.0)" in snippet or re.match(
                        r"Page \d+ of \d+", snippet
                    ):
                        continue
                    self.assertGreaterEqual(
                        y_val,
                        44.0,
                        f"Page {page_idx} text crossed below footer margin (y={y_val}): {snippet!r}",
                    )
                for match in re.finditer(r"[\d.-]+ ([\d.-]+) Td", text):
                    y_val = float(match.group(1))
                    self.assertGreaterEqual(
                        y_val,
                        44.0,
                        f"Page {page_idx} Td coordinate below footer margin (y={y_val})",
                    )

    def test_lint_antislop_text_detects_and_passes(self) -> None:
        sloppy = (
            "🚀 Launch Summary\n"
            "Great question! In today's rapidly evolving threat landscape — "
            "this robust solution -- built for seamless security -- is TBD.\n"
            "Lorem ipsum dolor sit amet. [INSERT CLIENT NAME].\n"
            "I hope this helps!"
        )
        violations = self.mod.lint_antislop_text(sloppy)
        codes = {v["code"] for v in violations}
        self.assertIn("em_dash", codes)
        self.assertIn("spaced_double_hyphen", codes)
        self.assertIn("buzzword", codes)
        self.assertIn("emoji_heading", codes)
        self.assertIn("chatbot_phrase", codes)
        self.assertIn("placeholder", codes)

        matched_text = " ".join(v["match"].lower() for v in violations)
        self.assertIn("rapidly evolving", matched_text)
        self.assertIn("threat landscape", matched_text)
        self.assertIn("seamless", matched_text)
        self.assertIn("robust", matched_text)
        self.assertIn("tbd", matched_text)

        clean_narrative = _make_clean_narrative()
        all_clean_chunks = [clean_narrative["executive_summary"]] + clean_narrative["key_decisions"]
        for note in clean_narrative["finding_notes"].values():
            all_clean_chunks.extend(note.values())
        self.assertEqual(self.mod.lint_antislop_text("\n".join(all_clean_chunks)), [])

    def test_strict_copy_raises_and_cli_exits_nonzero(self) -> None:
        doc = _make_document()
        bad_narrative = {
            "executive_summary": "In today's rapidly evolving threat landscape — this is seamless and TBD.",
            "key_decisions": [],
            "finding_notes": {},
        }
        with tempfile.TemporaryDirectory() as tmp:
            findings_path = Path(tmp) / "findings.json"
            narrative_path = Path(tmp) / "narrative.json"
            out_pdf = Path(tmp) / "out.pdf"
            findings_path.write_text(json.dumps(doc), encoding="utf-8")
            narrative_path.write_text(json.dumps(bad_narrative), encoding="utf-8")

            with self.assertRaises(ValueError):
                self.mod.generate_pdf_report(
                    findings_path=findings_path,
                    out_pdf=out_pdf,
                    narrative_path=narrative_path,
                    engine="stdlib",
                    strict_copy=True,
                )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--findings",
                    str(findings_path),
                    "--narrative",
                    str(narrative_path),
                    "--out",
                    str(out_pdf),
                    "--engine",
                    "stdlib",
                    "--strict-copy",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("antislop", (proc.stderr + proc.stdout).lower())

    def test_compute_risk_posture_measures_open_resolved_and_masvs(self) -> None:
        doc = _make_document()
        posture = self.mod.compute_risk_posture(doc)
        self.assertEqual(posture["open_counts"]["critical"], 1)
        self.assertEqual(posture["open_counts"]["high"], 0)
        self.assertEqual(posture["open_counts"]["medium"], 1)
        self.assertEqual(posture["open_counts"]["low"], 0)
        self.assertEqual(posture["open_counts"]["total"], 2)
        self.assertEqual(posture["resolved_counts"]["verified_fixed"], 1)
        self.assertEqual(posture["resolved_counts"]["escalated"], 1)
        self.assertEqual(posture["resolved_counts"]["false_positive"], 1)
        self.assertEqual(posture["score"], 70)
        self.assertEqual(posture["grade"], "C")
        expected_cats = {
            "MASVS-STORAGE",
            "MASVS-CRYPTO",
            "MASVS-AUTH",
            "MASVS-NETWORK",
            "MASVS-PLATFORM",
            "MASVS-CODE",
            "MASVS-RESILIENCE",
            "MASVS-PRIVACY",
        }
        self.assertEqual(set(posture["masvs_posture"].keys()), expected_cats)
        self.assertEqual(posture["masvs_posture"]["MASVS-NETWORK"]["status"], "fail")
        self.assertEqual(posture["masvs_posture"]["MASVS-CRYPTO"]["status"], "warn")
        self.assertEqual(posture["masvs_posture"]["MASVS-STORAGE"]["verified_fixed"], 1)
        self.assertEqual(posture["masvs_posture"]["MASVS-STORAGE"]["false_positive"], 1)
        self.assertEqual(posture["masvs_posture"]["MASVS-AUTH"]["open"], 0)

        # Clean document scores 100 / A
        clean_doc = _make_document([])
        clean_posture = self.mod.compute_risk_posture(clean_doc)
        self.assertEqual(clean_posture["score"], 100)
        self.assertEqual(clean_posture["grade"], "A")

    def test_all_three_profiles_with_and_without_narrative(self) -> None:
        doc = _make_document()
        narrative = _make_clean_narrative()
        logo_svg = LOGO_PATH.read_text(encoding="utf-8")

        for profile in ("full", "executive", "compliance"):
            for use_narrative in (False, True):
                with self.subTest(profile=profile, narrative=use_narrative):
                    html_out = self.mod.render_html_report(
                        doc,
                        profile=profile,
                        branding={
                            "client": "Northwind Mobile",
                            "app_name": "Wallet",
                            "app_version": "4.2.0",
                            "assessor": "Bullet QA",
                            "classification": "Internal",
                        },
                        narrative=narrative if use_narrative else None,
                        logo_svg=logo_svg,
                    )
                    self.assertIn("data:image/svg+xml;base64,", html_out)
                    self.assertIn("Bullet", html_out)
                    self.assertIn("Northwind Mobile", html_out)
                    expected_cats = (
                        (
                            "MASVS-STORAGE",
                            "MASVS-CRYPTO",
                            "MASVS-AUTH",
                            "MASVS-NETWORK",
                            "MASVS-PLATFORM",
                            "MASVS-CODE",
                            "MASVS-RESILIENCE",
                            "MASVS-PRIVACY",
                        )
                        if profile in ("full", "compliance")
                        else ("MASVS-CRYPTO", "MASVS-NETWORK")
                    )
                    for cat in expected_cats:
                        self.assertIn(cat, html_out)
                    # Remediation delta shown because verified_fixed == 1
                    self.assertIn("Remediation Progress", html_out)
                    self.assertIn("Verified Fixed", html_out)
                    self.assertNotIn("Executive Summary", html_out)
                    if profile == "full":
                        self.assertIn("Assessment Summary", html_out)
                        self.assertIn("Detailed Technical Findings", html_out)
                        self.assertIn("Appendix A: Dismissed", html_out)
                        self.assertIn("Appendix B: Methodology", html_out)
                    elif profile == "executive":
                        self.assertIn("Assessment Summary", html_out)
                        self.assertIn("Security Assessment Brief", html_out)
                        self.assertIn("Assessment Overview", html_out)
                    elif profile == "compliance":
                        self.assertIn("Compliance Matrix", html_out)
                        self.assertIn("MASWE-0026", html_out)
                    if use_narrative and profile in ("full", "executive"):
                        self.assertIn("Block release promotion", html_out)
                    if use_narrative and profile == "full":
                        self.assertIn("An attacker on the same Wi-Fi network", html_out)

    def test_stdlib_pdf_valid_multipage_with_xref_and_eof(self) -> None:
        many_findings = [
            _make_finding(
                f"BLT-{idx:04d}",
                title=f"Security issue #{idx} affecting mobile storage and networking",
                severity=("critical", "high", "medium", "low", "info")[idx % 5],
                evidence=f"line_{idx} = 'sample evidence string (with parens) \\ backslash' " * 3,
                remediation_summary=(
                    "Replace the insecure configuration with a hardened alternative, "
                    "add regression tests, and confirm the release bundle passes verification."
                ),
                resolution_status="verified_fixed" if idx % 6 == 0 else "open",
            )
            for idx in range(1, 20)
        ]
        doc = _make_document(many_findings)
        with tempfile.TemporaryDirectory() as tmp:
            out_pdf = Path(tmp) / "multipage.pdf"
            result = self.mod.write_stdlib_pdf(
                doc,
                out_pdf,
                profile="full",
                branding={"client": "Test Corp", "app_name": "Demo", "app_version": "1.0"},
                narrative=_make_clean_narrative(),
            )
            pdf_bytes = out_pdf.read_bytes()
            page_count = _verify_pdf_xref_and_structure(pdf_bytes)
            self.assertGreaterEqual(page_count, 2)
            self.assertEqual(result["page_count"], page_count)
            self.assertEqual(result["engine_used"], "stdlib")
            self.assertEqual(result["bytes"], len(pdf_bytes))
            self.assertIn(f"Page 1 of {page_count}".encode("ascii"), pdf_bytes)
            self.assertIn(f"Page {page_count} of {page_count}".encode("ascii"), pdf_bytes)

    def test_detect_pdf_engine_and_auto_fallback(self) -> None:
        with mock.patch.object(self.mod, "_weasyprint_available", return_value=False):
            with mock.patch.object(self.mod.shutil, "which", return_value=None):
                with mock.patch.object(
                    Path,
                    "exists",
                    autospec=True,
                    side_effect=lambda p: str(p)
                    == "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                ):
                    info = self.mod.detect_pdf_engine("auto")
                    self.assertEqual(info["engine"], "chromium")
                    self.assertTrue(info["available"])
                    self.assertIn("Google Chrome", info["executable"])

        with mock.patch.object(self.mod, "_weasyprint_available", return_value=False):
            with mock.patch.object(self.mod.shutil, "which", return_value=None):
                with mock.patch.object(Path, "exists", return_value=False):
                    info = self.mod.detect_pdf_engine("auto")
                    self.assertEqual(info["engine"], "stdlib")
                    self.assertTrue(info["available"])

        # Auto fallback when detected browser fails to render
        doc = _make_document()
        with tempfile.TemporaryDirectory() as tmp:
            findings_path = Path(tmp) / "findings.json"
            out_pdf = Path(tmp) / "fallback.pdf"
            findings_path.write_text(json.dumps(doc), encoding="utf-8")
            with mock.patch.object(
                self.mod,
                "detect_pdf_engine",
                return_value={
                    "engine": "chromium",
                    "executable": "/fake/chrome",
                    "available": True,
                    "reason": "mocked",
                },
            ):
                with mock.patch.object(
                    self.mod,
                    "_render_with_chromium",
                    side_effect=RuntimeError("sandbox blocked"),
                ):
                    res = self.mod.generate_pdf_report(
                        findings_path=findings_path,
                        out_pdf=out_pdf,
                        engine="auto",
                    )
            self.assertEqual(res["engine_used"], "stdlib")
            self.assertTrue(res["warnings"])
            self.assertGreaterEqual(res["page_count"], 1)
            self.assertTrue(out_pdf.read_bytes().startswith(b"%PDF-1.4"))

    def test_live_headless_engine_when_available(self) -> None:
        info = self.mod.detect_pdf_engine("auto")
        if info["engine"] not in ("weasyprint", "chromium", "wkhtmltopdf"):
            self.skipTest("No external PDF engine (weasyprint/chromium/wkhtmltopdf) installed")

        doc = _make_document()
        with tempfile.TemporaryDirectory() as tmp:
            findings_path = Path(tmp) / "findings.json"
            out_pdf = Path(tmp) / "live.pdf"
            findings_path.write_text(json.dumps(doc), encoding="utf-8")
            try:
                res = self.mod.generate_pdf_report(
                    findings_path=findings_path,
                    out_pdf=out_pdf,
                    profile="full",
                    narrative_path=None,
                    engine=info["engine"],
                )
            except RuntimeError as exc:
                self.skipTest(f"External engine {info['engine']} blocked in current environment: {exc}")
            pdf_bytes = out_pdf.read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
            self.assertGreater(len(pdf_bytes), 10240)
            self.assertGreaterEqual(res["page_count"], 1)
            self.assertEqual(res["engine_used"], info["engine"])

    def test_cli_help_and_html_output(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0)
        for flag in ("--findings", "--out", "--profile", "--narrative", "--html", "--engine", "--strict-copy"):
            self.assertIn(flag, help_proc.stdout)

        doc = _make_document()
        with tempfile.TemporaryDirectory() as tmp:
            findings_path = Path(tmp) / "findings.json"
            narrative_path = Path(tmp) / "narrative.json"
            out_pdf = Path(tmp) / "report.pdf"
            findings_path.write_text(json.dumps(doc), encoding="utf-8")
            narrative_path.write_text(json.dumps(_make_clean_narrative()), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--findings",
                    str(findings_path),
                    "--out",
                    str(out_pdf),
                    "--profile",
                    "full",
                    "--narrative",
                    str(narrative_path),
                    "--client",
                    "Acme Corp",
                    "--app-name",
                    "PayMobile",
                    "--app-version",
                    "2.1.0",
                    "--assessor",
                    "Bullet AppSec",
                    "--classification",
                    "Confidential",
                    "--html",
                    "--engine",
                    "stdlib",
                    "--strict-copy",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertEqual(summary["engine_used"], "stdlib")
            self.assertGreaterEqual(summary["page_count"], 1)
            self.assertTrue(out_pdf.exists())
            html_path = out_pdf.with_suffix(".html")
            self.assertTrue(html_path.exists())
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("Acme Corp", html_text)
            self.assertIn("PayMobile", html_text)

    def test_print_layout_and_svg_heatmap_geometry(self) -> None:
        doc = _make_document()
        posture = self.mod.compute_risk_posture(doc)
        svg = self.mod._render_masvs_heatmap_svg(posture["masvs_posture"])
        self.assertNotIn("No Open Findings (", svg)
        self.assertNotIn("Action Required (", svg)
        self.assertIn(">No Open Findings</text>", svg)
        self.assertIn(">Action Required</text>", svg)
        self.assertIn(">Open: 0 | Fixed: 0</text>", svg)

        html_out = self.mod.render_html_report(doc, profile="full")
        self.assertIn("break-after: avoid; page-break-after: avoid;", html_out)
        self.assertIn("white-space: nowrap;", html_out)
        self.assertIn('<section class="section-block no-break"><h2>Appendix B: Methodology and Standards</h2>', html_out)
        self.assertIn('<td>MobSF Static Analysis</td><td>Completed</td>', html_out)
        self.assertIn('<td>MobSF Dynamic Analysis</td><td>Not run</td>', html_out)
        self.assertNotIn('<td>MobSF Static Analysis</td><td>True</td>', html_out)
        self.assertNotIn('<td>MobSF Dynamic Analysis</td><td>False</td>', html_out)
        self.assertIn('<td class="nowrap">Confirmed</td>', html_out)
        self.assertIn('<table class="data-table data-table-compact data-table-fixed"><colgroup>', html_out)
        self.assertIn('<col style="width:13%"><col style="width:20%"><col style="width:9.5%"><col style="width:15.5%"><col style="width:19%"><col style="width:23%">', html_out)
        self.assertIn("table-layout: fixed;", html_out)
        self.assertIn("overflow-wrap: anywhere;", html_out)
        loc_doc = _make_document(
            [
                _make_finding(
                    "BLT-FP1",
                    title="Dismissed manifest note",
                    triage_status="false_positive",
                    triage_rationale="Debug only.",
                    file_path="app/src/main/AndroidManifest.xml",
                    component="Broadcast Receiver, com.example.pkg.Receiver, Permission: <script>x</script>",
                )
            ]
        )
        loc_html = self.mod.render_html_report(loc_doc, profile="full")
        self.assertIn('class="loc-cell"', loc_html)
        self.assertIn(
            "app/<wbr>src/<wbr>main/<wbr>AndroidManifest.xml:12 | <wbr>component=Broadcast Receiver, <wbr>com.example.pkg.Receiver, <wbr>Permission: &lt;script&gt;x&lt;/<wbr>script&gt;",
            loc_html,
        )
        self.assertNotIn("<script>x</script>", loc_html)
        for margin_box in ("@top-left", "@top-right", "@bottom-left", "@bottom-right"):
            match = re.search(rf"{margin_box}\s*\{{([^}}]+)\}}", html_out)
            self.assertIsNotNone(match, f"Missing {margin_box} rule")
            self.assertIn("font-family:", match.group(1), f"Missing font-family in {margin_box}")

    def test_standalone_no_cross_skill_imports(self) -> None:
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        forbidden = {"mobsf_client", "normalize_findings", "binary_inspect", "dynamic_probe", "preflight", "verify_fix"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)
        self.assertNotIn("../..", source)

    def test_plain_english_linter_and_detailed_report_sections(self) -> None:
        violations = self.mod.lint_antislop_text(
            "We should utilize this aforementioned mitigation to ameliorate pervasive suboptimal risk."
        )
        codes = {v["code"] for v in violations}
        self.assertIn("stiff_jargon", codes)
        self.assertGreaterEqual(len(violations), 4)

        doc = _make_document()
        narrative = {
            "executive_summary": ["The app scored 70/100. Fix one high issue before launch."],
            "key_decisions": ["Update network settings before release."],
            "positive_controls": ["iOS Runner enables PIE and stack canaries."],
            "finding_notes": {
                "BLT-0001": {
                    "what_is_wrong": "Plain HTTP is allowed.",
                    "business_impact": "Attackers on public Wi-Fi could read login data.",
                    "how_it_fails": "Traffic leaves the phone without encryption.",
                    "how_to_fix": "Turn off cleartext traffic in config.",
                    "how_to_verify": "Re-run MobSF and check config.",
                    "code_example": "<base-config cleartextTrafficPermitted=\"false\" />",
                }
            },
        }
        html_out = self.mod.render_html_report(doc, profile="full", narrative=narrative)
        self.assertIn("Prioritized Fix Plan", html_out)
        self.assertIn("Positive Controls Checked", html_out)
        self.assertIn("iOS Runner enables PIE and stack canaries.", html_out)
        self.assertIn("Why it matters", html_out)
        self.assertIn("Attackers on public Wi-Fi could read login data.", html_out)
        self.assertIn("Fix example", html_out)
        self.assertIn("&lt;base-config cleartextTrafficPermitted=&quot;false&quot; /&gt;", html_out)
        self.assertIn("Detected By", html_out)

    def test_cve_table_attack_chains_and_nowrap_masvs_domain(self) -> None:
        doc = _make_document(
            [
                _make_finding(
                    "BLT-CHAIN1",
                    title="Attack chain: Exported component enables Intent redirection",
                    severity="critical",
                    rule_id="attack_chain_exported_intent_hijack",
                    source_tools=["bullet_correlator", "binary_inspect"],
                    evidence="Correlated BLT-0001 + BLT-0002",
                ),
                _make_finding(
                    "BLT-CVE1",
                    title="CVE-2023-4863 in libwebp 1.3.1",
                    severity="high",
                    layer="dependency",
                    rule_id="cve:CVE-2023-4863",
                    source_tools=["grype"],
                    component="libwebp",
                    remediation_summary="Upgrade libwebp to 1.3.2 or newer.",
                ),
            ]
        )
        html_out = self.mod.render_html_report(doc, profile="full")
        self.assertIn("Correlated Attack Chains", html_out)
        self.assertIn("Known CVEs and Vulnerable Libraries", html_out)
        self.assertIn("CVE-2023-4863", html_out)
        self.assertIn('<td class="nowrap">Authentication</td>', html_out)
        self.assertEqual(self.mod.lint_antislop_text("These issues combine two separate weaknesses (such as an exported entry point and an unsafe data flow) into a realistic attack path. Fix them first."), [])

    def test_consulting_report_structure_and_internal_links(self) -> None:
        doc = _make_document(target="/Users/alice/dev/ezurance-sandbox-2.1.19-201029.apk")
        narrative = {
            "executive_summary": ["The release scored 70/100. Fix one critical item before launch."],
            "key_decisions": ["Block release until cleartext HTTP is disabled."],
            "positive_controls": ["Android release build disables automatic backups."],
            "revision_history": [
                {
                    "version": "1.2",
                    "date": "2026-12-30",
                    "author": "Bullet AppSec",
                    "summary": "Initial deep assessment delivery.",
                }
            ],
            "finding_notes": {
                "BLT-0001": {
                    "what_is_wrong": "Cleartext HTTP traffic is allowed.",
                    "business_impact": "Attackers on public Wi-Fi could read login traffic.",
                    "how_it_fails": "Requests leave the phone without TLS encryption.",
                    "how_to_fix": "Disable cleartext traffic in network security config.",
                    "how_to_verify": "Confirm plain HTTP calls fail and HTTPS succeeds.",
                    "difficulty": "Low",
                    "likelihood": "High",
                    "cvss_score": "7.4",
                    "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    "reproduction_steps": [
                        "Inspect AndroidManifest.xml in the decoded APK.",
                        "Confirm usesCleartextTraffic is set to true.",
                    ],
                    "references": ["OWASP MASTG-TEST-0235"],
                }
            },
        }
        html_out = self.mod.render_html_report(
            doc,
            profile="full",
            branding={"client": "Acme", "app_name": "Demo", "report_version": "1.2"},
            narrative=narrative,
        )
        # Target home path sanitized to basename on archive files.
        self.assertNotIn("/Users/alice/dev/", html_out)
        self.assertIn("ezurance-sandbox-2.1.19-201029.apk", html_out)
        self.assertEqual(self.mod._display_target("/home/bob/projects/mobile-app"), "~/projects/mobile-app")
        self.assertEqual(
            self.mod._display_target("/Users/alice/<script>x</script>"),
            "/Users/alice/<script>x</script>",
        )

        # Consulting sections & polish checks.
        for marker in (
            "Document Control",
            "Revision History",
            "Initial deep assessment delivery.",
            "Table of Contents",
            "Hold Release",
            "Analysis Coverage",
            "Static code and config review",
            "Runtime analysis",
            "Summary of Findings",
            '<th class="nowrap">Domain</th>',
            "Reproduction Steps",
            "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            "Difficulty: Low | Likelihood: High",
            "Technical Evidence",
            "Appendix C: Severity and Exploit Difficulty Definitions",
            "Exploit Difficulty Definitions",
            "positive-section",
        ):
            self.assertIn(marker, html_out)

        # No external http(s) links and every internal href="#..." resolves to a real id="...".
        self.assertIsNone(re.search(r'\bhref\s*=\s*["\']https?://', html_out, re.I))
        ids = set(re.findall(r'\bid="([^"]+)"', html_out))
        hrefs = re.findall(r'\bhref="#([^"]+)"', html_out)
        self.assertTrue(hrefs)
        for target_id in hrefs:
            self.assertIn(target_id, ids, f"Broken internal anchor href='#{target_id}'")

        # Ensure consulting prose fields are linted while cvss_vector/references are skipped.
        bad_nar = self.mod._redact_narrative(
            {
                "revision_history": [
                    {"version": "1.0", "date": "2026-12-30", "author": "Team", "summary": "A seamless update."}
                ],
                "finding_notes": {
                    "BLT-0001": {
                        "reproduction_steps": ["Use a robust proxy check."],
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "references": ["TBD internal ref"],
                    }
                },
            }
        )
        violations = self.mod._lint_report_copy(bad_nar, {"client": "Acme"})
        sources = {v["source"] for v in violations}
        self.assertIn("revision_history[0].summary", sources)
        self.assertIn("finding_notes.BLT-0001.reproduction_steps[0]", sources)
        self.assertFalse(any("cvss_vector" in s or "references" in s for s in sources))

    def test_pentest_style_typography_and_assessment_overview(self) -> None:
        doc = _make_document(input_mode="binary")
        narrative = {
            "assessment_overview": ["The compiled app scored 70/100. Fix one critical issue before launch."],
            "key_decisions": ["Disable cleartext HTTP before shipping."],
        }
        html_out = self.mod.render_html_report(
            doc,
            profile="full",
            branding={"client": "Acme", "app_name": "Wallet"},
            narrative=narrative,
        )
        self.assertNotIn("Executive Summary", html_out)
        self.assertNotIn("Executive Security Brief", html_out)
        self.assertNotIn("-apple-system", html_out)
        self.assertNotIn("Proxima Nova", html_out)
        self.assertNotIn("Charter", html_out)
        self.assertNotIn("key-figures", html_out)
        self.assertNotIn("sev-dot", html_out)
        self.assertNotIn("inline-chart", html_out)
        self.assertNotIn("#F4F6FA", html_out)
        self.assertNotIn("triage", html_out.lower())
        self.assertNotIn("needs_manual_check", html_out)
        self.assertNotIn("#0F172A", html_out)
        self.assertNotIn("#F8FAFC", html_out)
        self.assertNotIn("#C2410C", html_out)
        self.assertNotIn("border-left: 4px", html_out)
        self.assertNotIn("border-left: 3px", html_out)
        for marker in (
            "Mobile Penetration Testing Report",
            "Assessment Overview",
            "Assessment Summary",
            "The compiled app scored 70/100. Fix one critical issue before launch.",
            "Black-Box (Compiled Binary)",
            "Findings by Security Domain and Severity",
            "Qualitative Risk Matrix (Likelihood vs. Impact)",
            "cover-spine",
            "data:image/png;base64,",
            "#0B0D11",
            "1.</span>Assessment Overview",
            "finding-entry",
            "finding-section",
            "finding-sev-critical",
            "finding-sev-high",
            "sev-group-heading",
            "#1D3557",
            "background: #F9FAFB;",
            "Helvetica Neue",
            "Menlo",
        ):
            self.assertIn(marker, html_out)

        # CamelCase soft-wrap preserves HTML entities.
        wrapped = self.mod._soft_wrap_title_html("ChromeCustomTabsActivitySingleInstance & aB")
        self.assertIn("Chrome<wbr>Custom<wbr>Tabs<wbr>Activity<wbr>Single<wbr>Instance", wrapped)
        self.assertIn("&amp;", wrapped)

        # Strict copy linter checks assessment_overview key cleanly.
        bad_ov = self.mod._redact_narrative({"assessment_overview": ["A seamless build check."]})
        ov_viols = self.mod._lint_report_copy(bad_ov, {"client": "Acme"})
        self.assertEqual({v["source"] for v in ov_viols}, {"assessment_overview[0]"})

        # Stdlib PDF also replaces Executive Summary with Assessment Overview.
        with tempfile.TemporaryDirectory() as tmp:
            out_pdf = Path(tmp) / "overview.pdf"
            self.mod.write_stdlib_pdf(doc, out_pdf, profile="executive", narrative=narrative)
            pdf_bytes = out_pdf.read_bytes()
            self.assertIn(b"Assessment Overview", pdf_bytes)
            self.assertIn(b"Security Assessment Brief", pdf_bytes)
            self.assertNotIn(b"Executive Summary", pdf_bytes)

    def test_phase3_two_track_scoring_verdict_and_cvss(self) -> None:
        # Pending findings must NOT penalize Track 1 confirmed score.
        findings = [
            _make_finding("BLT-PEND1", severity="critical", triage_status="needs_manual_check"),
            _make_finding("BLT-PEND2", severity="high", triage_status="untriaged"),
            _make_finding("BLT-CONF1", severity="medium", triage_status="confirmed", rule_id="r-dup", masvs="MASVS-CRYPTO-1"),
            _make_finding("BLT-CONF2", severity="medium", triage_status="confirmed", rule_id="r-dup", masvs="MASVS-CRYPTO-1"),
            _make_finding("BLT-CONF3", severity="medium", triage_status="confirmed", rule_id="r-dup", masvs="MASVS-CRYPTO-1"),
        ]
        doc = _make_document(findings)
        posture = self.mod.compute_risk_posture(doc)
        # Diminishing penalty for 3 identical medium findings: 5 * (1.0 + 0.5 + 0.25) = 8.75 -> round 9 -> score 91.
        self.assertEqual(posture["confirmed_counts"]["critical"], 0)
        self.assertEqual(posture["confirmed_counts"]["total"], 3)
        self.assertEqual(posture["pending_verification_count"], 2)
        self.assertEqual(posture["score"], 91)
        self.assertEqual(posture["grade"], "A")
        self.assertLess(posture["verification_coverage_pct"], 100.0)
        # Verdict warns on pending critical/high/medium (never false Ready for Release).
        verdict, _ = self.mod._release_verdict(posture)
        self.assertEqual(verdict, "Review Before Release")

        pend_med_doc = _make_document([
            _make_finding("BLT-PM1", severity="medium", triage_status="untriaged"),
        ])
        self.assertEqual(self.mod._release_verdict(self.mod.compute_risk_posture(pend_med_doc))[0], "Review Before Release")

        # Unified verdict must NEVER return Conditional Release on Grade F.
        f_doc = _make_document([
            _make_finding(f"BLT-H{i}", severity="high", triage_status="confirmed", rule_id=f"r-{i}", masvs="MASVS-NETWORK-1")
            for i in range(6)
        ])
        f_posture = self.mod.compute_risk_posture(f_doc)
        self.assertEqual(f_posture["grade"], "F")
        self.assertEqual(self.mod._release_verdict(f_posture)[0], "Hold Release")

        # Active waiver excluded from open penalty.
        w_finding = _make_finding("BLT-W1", severity="critical", triage_status="confirmed")
        w_finding["waiver"] = {"reason": "Accepted risk", "approved_by": "CISO", "expires_on": "2099-01-01", "active": True}
        w_posture = self.mod.compute_risk_posture(_make_document([w_finding]))
        self.assertEqual(w_posture["score"], 100)
        self.assertEqual(w_posture["resolved_counts"]["waived"], 1)

        # Deterministic CVSS precedence: explicit cvss -> cve -> estimated baseline.
        cvss_est = self.mod.compute_cvss(_make_finding("BLT-E1", maswe="MASWE-0026"))
        self.assertEqual(cvss_est["source"], "estimated")
        self.assertGreater(cvss_est["score"], 0.0)
        explicit = _make_finding("BLT-V1")
        explicit["cvss"] = {"version": "3.1", "score": 9.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "rating": "Critical"}
        self.assertEqual(self.mod.compute_cvss(explicit)["source"], "verified")
        self.assertEqual(self.mod.compute_cvss(explicit)["score"], 9.1)

    def test_phase3_cover_title_artifacts_matrix_chains_and_delta(self) -> None:
        doc = _make_document(
            [
                _make_finding("BLT-BH1", title="FORTIFY issue in liba.so", severity="low", layer="binary", maswe="MASWE-0045", triage_status="needs_manual_check", file_path="lib/arm64-v8a/liba.so"),
                _make_finding("BLT-BH2", title="FORTIFY issue in libb.so", severity="low", layer="binary", maswe="MASWE-0045", triage_status="needs_manual_check", file_path="lib/arm64-v8a/libb.so"),
                _make_finding("BLT-BH3", title="Missing stack canary", severity="low", layer="binary", maswe="MASWE-0045", triage_status="needs_manual_check", file_path="Frameworks/Foo.framework/Foo"),
                _make_finding("BLT-OPEN1", title="Cleartext traffic allowed", severity="high", triage_status="confirmed"),
            ],
            input_mode="binary",
        )
        doc["coverage"]["mobsf_dynamic"] = False
        doc["coverage"]["local_dynamic_tools"] = []
        doc["artifacts"] = [
            {
                "name": "app-release.apk",
                "platform": "android",
                "version": "1.2.3",
                "package_id": "com.example.app",
                "min_sdk": 24,
                "target_sdk": 35,
                "sha256": "a" * 64,
                "signing_cert_sha256": "b" * 64,
            }
        ]
        doc["attack_chains"] = [
            {
                "id": "CHAIN-001",
                "title": "Exported Activity to Cleartext API",
                "severity": "high",
                "steps": ["Launch activity", "Capture traffic"],
                "finding_ids": ["BLT-OPEN1"],
                "summary": "Combines unencrypted transport with exported entry point.",
            }
        ]
        baseline = _make_document(
            [_make_finding("BLT-OLD1", title="Removed legacy key", severity="medium", triage_status="confirmed")],
            input_mode="binary",
        )
        html_out = self.mod.render_html_report(doc, profile="full", baseline_doc=baseline)
        self.assertIn("Mobile Security Assessment Report", html_out)
        self.assertIn("Assessed Artifacts", html_out)
        self.assertIn("com.example.app", html_out)
        self.assertIn("Binary Hardening Matrix", html_out)
        self.assertIn("CHAIN-001", html_out)
        self.assertIn("Retest Delta and Attestation", html_out)
        self.assertIn("target-counter(attr(href), page)", html_out)
        self.assertIn("bookmark-level: 1;", html_out)
        self.assertIn("bookmark-level: 3;", html_out)
        self.assertIn("<h4 class=\"finding-title-line", html_out)
        # Collapsed anchor spans keep every internal href valid.
        ids = set(re.findall(r'\bid="([^"]+)"', html_out))
        for target_id in re.findall(r'\bhref="#([^"]+)"', html_out):
            self.assertIn(target_id, ids, f"Broken anchor after collapse: #{target_id}")

    def test_phase3_narrative_consistency_exports_and_stdlib_outlines(self) -> None:
        doc = _make_document()
        posture = self.mod.compute_risk_posture(doc)
        bad_nar = self.mod._redact_narrative({
            "assessment_overview": ["Score is 99/100 with zero critical findings."],
        })
        issues = self.mod.validate_narrative_consistency(doc, posture, bad_nar)
        codes = {i["code"] for i in issues}
        self.assertIn("score_mismatch", codes)
        self.assertIn("critical_count_mismatch", codes)

        # CSV formula injection neutralization + SARIF 2.1.0 + Markdown + stdlib /Outlines.
        formula_doc = _make_document([
            _make_finding("BLT-CSV1", title="=HYPERLINK(\"http://evil\",\"click\")", severity="high", evidence="token=ghp_1234567890abcdefghijklmnop"),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            csv_p = self.mod.export_csv(formula_doc, tpath / "out.csv")
            csv_text = csv_p.read_text(encoding="utf-8")
            self.assertIn("'=HYPERLINK", csv_text)
            self.assertNotIn("ghp_1234567890", csv_text)

            sarif_p = self.mod.export_sarif(formula_doc, tpath / "out.sarif")
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("security-severity", sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"])
            self.assertNotIn("ghp_1234567890", sarif_p.read_text(encoding="utf-8"))

            md_p = self.mod.export_markdown(formula_doc, tpath / "out.md", branding={"app_name": "Demo"})
            md_text = md_p.read_text(encoding="utf-8")
            self.assertIn("Track 1 (Confirmed Score)", md_text)
            self.assertIn("BLT-CSV1", md_text)

            pdf_p = tpath / "out.pdf"
            self.mod.write_stdlib_pdf(formula_doc, pdf_p, profile="full")
            pdf_bytes = pdf_p.read_bytes()
            _verify_pdf_xref_and_structure(pdf_bytes)
            self.assertIn(b"/Outlines", pdf_bytes)
            self.assertIn(b"/PageMode /UseOutlines", pdf_bytes)

    def test_prioritized_fix_plan_tiers_grouping_and_anchor_safety(self) -> None:
        findings = [
            _make_finding(
                "BLT-P1A",
                title="App Link assetlinks.json file not found [android:name=com.example.Main][android:host=https://example.com]",
                severity="high",
                platform="android",
                masvs="MASVS-CODE-1",
                triage_status="confirmed",
            ),
            _make_finding(
                "BLT-P1B",
                title="Wildcard keychain-access-groups entitlement",
                severity="medium",
                platform="ios",
                masvs="MASVS-STORAGE-1",
                triage_status="confirmed",
            ),
            _make_finding(
                "BLT-P2A",
                title="PendingIntent is created with FLAG_MUTABLE",
                severity="high",
                platform="android",
                masvs="MASVS-PLATFORM-1",
                triage_status="needs_manual_check",
            ),
            _make_finding(
                "BLT-F1",
                title="FORTIFY issue in libfoo.so",
                severity="medium",
                platform="android",
                masvs="MASVS-CODE-1",
                triage_status="needs_manual_check",
                file_path="lib/arm64-v8a/libfoo.so",
            ),
            _make_finding(
                "BLT-F2",
                title="FORTIFY issue in libfoo.so",
                severity="medium",
                platform="android",
                masvs="MASVS-CODE-1",
                triage_status="needs_manual_check",
                file_path="lib/armeabi-v7a/libfoo.so",
            ),
            _make_finding(
                "BLT-C1",
                title="Native MACHO binary missing stack canary",
                severity="low",
                platform="ios",
                masvs="MASVS-CODE-2",
                triage_status="needs_manual_check",
                file_path="App",
            ),
            _make_finding(
                "BLT-C2",
                title="Native MACHO binary missing stack canary",
                severity="low",
                platform="ios",
                masvs="MASVS-CODE-2",
                triage_status="needs_manual_check",
                file_path="OrderedSet",
            ),
            _make_finding(
                "BLT-S1",
                title="High-risk permission: WRITE_EXTERNAL_STORAGE",
                severity="low",
                platform="android",
                masvs="MASVS-PRIVACY-1",
                triage_status="confirmed",
            ),
            _make_finding(
                "BLT-S2",
                title="High-risk permission: READ_EXTERNAL_STORAGE",
                severity="low",
                platform="android",
                masvs="MASVS-PRIVACY-1",
                triage_status="confirmed",
            ),
            _make_finding(
                "BLT-BIN1",
                title="Binary Binary makes use of malloc function check",
                severity="medium",
                platform="ios",
                masvs="MASVS-CODE-1",
                triage_status="needs_manual_check",
            ),
            _make_finding(
                "BLT-BIN2",
                title="Binary Binary makes use of insecure API(s) check",
                severity="medium",
                platform="ios",
                masvs="MASVS-CODE-1",
                triage_status="needs_manual_check",
            ),
            _make_finding(
                "BLT-OBF1",
                title="Android Hardcoded",
                severity="medium",
                platform="android",
                masvs="MASVS-STORAGE-1",
                triage_status="needs_manual_check",
                file_path="T3/b.java",
            ),
            _make_finding(
                "BLT-OBF2",
                title="Android Sha1",
                severity="medium",
                platform="android",
                masvs="MASVS-CRYPTO-1",
                triage_status="needs_manual_check",
                file_path="u3/b.java",
            ),
        ]
        doc = _make_document(findings)
        narrative = {
            "roadmap": [
                {
                    "window": "Fix Before Release",
                    "owner": "Mobile + DevOps",
                    "finding_ids": "BLT-P1A, BLT-P1B",
                    "next_step": "Publish assetlinks.json and replace wildcard keychain entitlement.",
                },
                {
                    "window": "Next Sprint",
                    "owner": "Mobile Team",
                    "finding_ids": "BLT-P2A",
                    "next_step": "Check share_plus PendingIntent handling.",
                },
            ],
            "finding_notes": {
                "BLT-P1A": {
                    "what_is_wrong": "MainActivity declares an autoVerify App Link, but assetlinks.json could not be verified.",
                    "how_to_fix": "Publish /.well-known/assetlinks.json with the release SHA-256 fingerprint.",
                }
            },
        }

        # Check full profile with narrative roadmap (strip <wbr> soft-wrap hints for text checks).
        full_html = self.mod.render_html_report(doc, profile="full", narrative=narrative)
        full_text_view = full_html.replace("<wbr>", "")
        for marker in (
            "Priority 1: Fix Before Release",
            "Priority 2: Next Sprint",
            "Priority 3: Source Verification and Backlog (10)",
            "Ownership and Schedule",
            "Missing FORTIFY flags across third-party native .so libraries (libfoo.so).",
            "Mach-O binaries missing stack canary (App, OrderedSet).",
            "Legacy storage permissions (WRITE_EXTERNAL_STORAGE, READ_EXTERNAL_STORAGE).",
            "Compiled iOS binary API checks (malloc function, insecure API(s)).",
            "Obfuscated Java matches: hardcoded string (T3/b.java), SHA-1 (u3/b.java).",
        ):
            self.assertIn(marker, full_text_view)
        for fid in ("BLT-P1A", "BLT-P1B", "BLT-P2A", "BLT-F1", "BLT-F2", "BLT-C1", "BLT-C2", "BLT-S1", "BLT-S2", "BLT-BIN1", "BLT-BIN2", "BLT-OBF1", "BLT-OBF2"):
            self.assertIn(fid, full_html)
        self.assertNotIn("Binary Binary", full_html)
        self.assertNotIn("triage", full_html.lower())
        self.assertNotIn("\u2014", full_html)

        # Every internal anchor resolves in full, executive, and compliance profiles.
        for profile in ("full", "executive", "compliance"):
            rendered = self.mod.render_html_report(doc, profile=profile, narrative=narrative)
            ids = set(re.findall(r'\bid="([^"]+)"', rendered))
            hrefs = re.findall(r'\bhref="#([^"]+)"', rendered)
            for target_id in hrefs:
                self.assertIn(target_id, ids, f"{profile}: broken anchor #{target_id}")
            if profile == "executive":
                self.assertNotIn('href="#finding-', rendered)

        # Deterministic fallback without --narrative still creates all 3 priority tiers cleanly.
        no_nar_html = self.mod.render_html_report(doc, profile="full", narrative=None)
        self.assertIn("Priority 1: Fix Before Release", no_nar_html)
        self.assertIn("Priority 2: Next Sprint", no_nar_html)
        self.assertIn("Priority 3: Source Verification and Backlog", no_nar_html)
        self.assertNotIn("Ownership and Schedule", no_nar_html)

        # Stdlib PDF also includes prioritized plan summary.
        with tempfile.TemporaryDirectory() as tmp:
            out_pdf = Path(tmp) / "priority.pdf"
            self.mod.write_stdlib_pdf(doc, out_pdf, profile="full", narrative=narrative)
            pdf_bytes = out_pdf.read_bytes()
            self.assertIn(b"Prioritized Fix Plan", pdf_bytes)
            self.assertIn(b"Priority 1 \\(Fix Before Release\\)", pdf_bytes)


if __name__ == "__main__":
    unittest.main()
