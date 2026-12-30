from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "bullet-audit" / "scripts"
SCHEMA_PATH = REPO_ROOT / "skills" / "bullet-audit" / "assets" / "bullet-findings.schema.json"
SCRIPT_PATH = SCRIPTS_DIR / "normalize_findings.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import normalize_findings  # noqa: E402

SAMPLE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
SAMPLE_GOOGLE_KEY = "AIzaSyD" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ123456"
SAMPLE_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
SAMPLE_GH_PAT = "github_pat_" + "11ABCDEFG0123456789_abcdEFGH"
SAMPLE_STRIPE_LIVE = "sk_live_" + "51H2I3J4K5L6M7N8O9P0"
SAMPLE_STRIPE_TEST = "sk_test_" + "51A2B3C4D5E6F7G8H9I0"
SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiJ9."
    "eyJzdWIiOiJ1c2VyMTIzNCIsImFkbWluIjp0cnVlfQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
SAMPLE_BEARER = "opaque_bearer_tok_987654321"
SAMPLE_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0123456789abcdef\n"
    "-----END RSA PRIVATE KEY-----"
)
SAMPLE_PASSWORD = "SuperSecretPassword99!"

BANNED_BUZZWORDS = (
    "delve",
    "seamless",
    "robust",
    "holistic",
    "cutting-edge",
    "next-generation",
    "revolutionary",
    "game-changer",
    "testament",
    "tapestry",
    "rapidly evolving",
    "threat landscape",
    "peace of mind",
    "at its core",
    "let's dive in",
    "in conclusion",
)


def _write_json(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _sample_mobsf_payload(
    *,
    file_path: str = "app/src/main/AndroidManifest.xml",
    rule_id: str = "android_debuggable",
    title: str = "Debug mode is enabled in AndroidManifest.xml",
    severity: str = "high",
    evidence: str = 'android:debuggable="true"',
) -> dict:
    return {
        "tool": "mobsf",
        "mode": "static",
        "app_info": {"package_name": "com.example.app", "version_name": "1.0.0"},
        "scorecard": {"security_score": 45},
        "findings": [
            {
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "confidence": "high",
                "platform": "android",
                "layer": "config",
                "description": "Shipping a debuggable build exposes app internals.",
                "evidence": evidence,
                "location": {
                    "file": file_path,
                    "symbol": None,
                    "component": "application",
                },
                "source_tool": "mobsf",
            }
        ],
        "gaps": ["MobSF dynamic analysis was not run."],
    }


def _sample_semgrep_payload(
    *,
    file_path: str = "app/src/main/AndroidManifest.xml",
    start_line: int = 12,
    end_line: int = 12,
    rule_id: str = "bullet-android-manifest-debuggable",
    message: str = "AndroidManifest.xml sets android:debuggable=\"true\".",
    severity: str = "ERROR",
    lines: str = 'android:debuggable="true"',
    metadata: dict | None = None,
) -> dict:
    return {
        "results": [
            {
                "check_id": rule_id,
                "path": file_path,
                "start": {"line": start_line, "col": 5},
                "end": {"line": end_line, "col": 30},
                "extra": {
                    "message": message,
                    "severity": severity,
                    "lines": lines,
                    "metadata": metadata
                    if metadata is not None
                    else {
                        "masvs": "MASVS-RESILIENCE-4",
                        "maswe": "MASWE-0063",
                        "cwe": "CWE-489",
                        "fixability": "tier-1-auto",
                        "confidence": "HIGH",
                    },
                },
            }
        ],
        "errors": [],
    }


def _sample_binary_inspect_payload() -> dict:
    return {
        "tool": "binary_inspect",
        "artifact": "/tmp/app-release.apk",
        "platforms_detected": ["android"],
        "frameworks": ["native-android"],
        "findings": [
            {
                "rule_id": "native_elf_no_pie",
                "title": "Native library lacks PIE hardening",
                "severity": "medium",
                "confidence": "high",
                "platform": "android",
                "layer": "binary",
                "description": "libfoo.so is not compiled as position-independent executable.",
                "evidence": "ELF e_type=ET_EXEC",
                "location": {
                    "file": "lib/arm64-v8a/libfoo.so",
                    "symbol": None,
                    "component": None,
                    "artifact": "app-release.apk",
                },
                "source_tool": "binary_inspect",
            }
        ],
        "gaps": ["jadx not installed; skipped Java source decompilation."],
    }


def _sample_dynamic_probe_payload() -> dict:
    return {
        "tool": "dynamic_probe",
        "mode": "android-adb",
        "authorized": True,
        "findings": [
            {
                "rule_id": "dyn_android_shared_prefs_secret",
                "title": "Secret stored in Android SharedPreferences",
                "severity": "high",
                "confidence": "high",
                "platform": "android",
                "layer": "dynamic",
                "description": "Sensitive token found in plaintext SharedPreferences XML.",
                "evidence": f'api_key="{SAMPLE_STRIPE_LIVE}"',
                "location": {
                    "file": "shared_prefs/auth.xml",
                    "symbol": None,
                    "component": "auth.xml",
                    "artifact": None,
                },
                "source_tool": "dynamic_probe",
            }
        ],
        "gaps": [],
    }


def _sample_mobsfscan_payload() -> dict:
    return {
        "errors": [],
        "mobsfscan_version": "0.3.7",
        "results": {
            "android_sha1": {
                "files": [
                    {
                        "file_path": "app/src/main/java/com/example/Crypto.java",
                        "match_lines": [22, 22],
                        "match_string": 'MessageDigest.getInstance("SHA-1")',
                    }
                ],
                "metadata": {
                    "cwe": "CWE-327",
                    "description": "SHA-1 is a weak hash algorithm.",
                    "masvs": "MASVS-CRYPTO-1",
                    "severity": "WARNING",
                },
            }
        },
    }


def _sample_gitleaks_payload() -> list[dict]:
    return [
        {
            "RuleID": "aws-access-token",
            "Description": "Identified an AWS Access Key ID.",
            "File": "app/src/main/res/values/strings.xml",
            "StartLine": 14,
            "EndLine": 14,
            "Match": f"aws_key={SAMPLE_AWS_KEY}",
            "Secret": SAMPLE_AWS_KEY,
            "Fingerprint": "abc123",
        },
        {
            "RuleID": "generic-api-key",
            "Description": "Detected a generic API key.",
            "File": "app/src/main/res/values/strings.xml",
            "StartLine": 28,
            "EndLine": 28,
            "Match": "custom_entropy_key=Zx9Qw8Er7Ty6Ui5Op4As3Df2",
            "Secret": "Zx9Qw8Er7Ty6Ui5Op4As3Df2",
            "Fingerprint": "def456",
        },
    ]


def _sample_trivy_payload() -> dict:
    return {
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "Results": [
            {
                "Target": "app/build.gradle",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-9999",
                        "PkgName": "com.squareup.okhttp3:okhttp",
                        "InstalledVersion": "3.12.0",
                        "FixedVersion": "4.12.0",
                        "Title": "Outdated OkHttp with TLS issue",
                        "Description": "Upgrade OkHttp to fix certificate validation bypass.",
                        "Severity": "HIGH",
                        "CweIDs": ["CWE-295"],
                    }
                ],
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Cleartext endpoint in config",
                        "Description": "HTTP endpoint allows interception.",
                        "Severity": "MEDIUM",
                        "CauseMetadata": {"StartLine": 7, "EndLine": 7},
                    }
                ],
                "Secrets": [
                    {
                        "RuleID": "stripe-live-key",
                        "Title": "Stripe Live Secret Key",
                        "Severity": "CRITICAL",
                        "StartLine": 19,
                        "EndLine": 19,
                        "Match": f'key = "{SAMPLE_STRIPE_LIVE}"',
                    }
                ],
            }
        ],
    }


def _sample_osv_payload() -> dict:
    return {
        "results": [
            {
                "source": {"path": "pubspec.lock", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "http", "version": "0.13.0", "ecosystem": "Pub"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-1234-5678-90ab",
                                "summary": "Header injection vulnerability in http package",
                                "details": "Older versions allow CRLF header injection.",
                                "database_specific": {"severity": "MODERATE"},
                                "aliases": ["CVE-2023-5555"],
                            }
                        ],
                    }
                ],
            }
        ]
    }


class TestRedactionAndMapping(unittest.TestCase):
    def test_redact_secrets_masks_all_required_patterns_and_is_idempotent(self) -> None:
        raw = " | ".join(
            [
                f"aws={SAMPLE_AWS_KEY}",
                f"gcp={SAMPLE_GOOGLE_KEY}",
                f"gh={SAMPLE_GH_TOKEN}",
                f"pat={SAMPLE_GH_PAT}",
                f"stripe={SAMPLE_STRIPE_LIVE}",
                f"stripe_test={SAMPLE_STRIPE_TEST}",
                f"jwt={SAMPLE_JWT}",
                f"Authorization: Bearer {SAMPLE_BEARER}",
                SAMPLE_PEM,
                f"password={SAMPLE_PASSWORD}",
                'api_key: "mySecretApiKeyValue42"',
                "token=tok_value_998877",
                "secret='verySecretValue11'",
            ]
        )
        redacted = normalize_findings.redact_secrets(raw)
        for secret in (
            SAMPLE_AWS_KEY,
            SAMPLE_GOOGLE_KEY,
            SAMPLE_GH_TOKEN,
            SAMPLE_GH_PAT,
            SAMPLE_STRIPE_LIVE,
            SAMPLE_STRIPE_TEST,
            SAMPLE_JWT,
            SAMPLE_BEARER,
            "MIIEowIBAAKCAQEA0123456789abcdef",
            SAMPLE_PASSWORD,
            "mySecretApiKeyValue42",
            "tok_value_998877",
            "verySecretValue11",
        ):
            self.assertNotIn(secret, redacted)
        self.assertRegex(redacted, r"\(sha256:[0-9a-f]{12}\)")
        self.assertIn("-----BEGIN...KEY----- (sha256:", redacted)
        self.assertEqual(redacted, normalize_findings.redact_secrets(redacted))

    def test_map_to_masvs_maswe_covers_semgrep_binary_dynamic_and_deps(self) -> None:
        expected_keys = {"masvs", "maswe", "mastg", "cwe", "fixability", "reference_doc"}

        m_debug = normalize_findings.map_to_masvs_maswe(
            "bullet-android-manifest-debuggable",
            "Debuggable enabled",
            "config",
            "android",
        )
        self.assertEqual(set(m_debug.keys()), expected_keys)
        self.assertEqual(m_debug["masvs"], "MASVS-RESILIENCE-4")
        self.assertEqual(m_debug["maswe"], "MASWE-0063")
        self.assertEqual(m_debug["cwe"], "CWE-489")
        self.assertEqual(m_debug["fixability"], "tier-1-auto")

        m_binary = normalize_findings.map_to_masvs_maswe(
            "native_elf_no_pie",
            "Native library lacks PIE hardening",
            "binary",
            "android",
        )
        self.assertEqual(m_binary["fixability"], "binary-only-advisory")
        self.assertTrue(m_binary["masvs"].startswith("MASVS-CODE"))

        m_dyn = normalize_findings.map_to_masvs_maswe(
            "dyn_android_shared_prefs_secret",
            "Secret stored in SharedPreferences",
            "dynamic",
            "android",
        )
        self.assertEqual(m_dyn["masvs"], "MASVS-STORAGE-1")
        self.assertEqual(m_dyn["maswe"], "MASWE-0001")

        m_dep = normalize_findings.map_to_masvs_maswe(
            "CVE-2024-9999",
            "Outdated OkHttp dependency",
            "dependency",
            "android",
        )
        self.assertEqual(m_dep["masvs"], "MASVS-CODE-3")
        self.assertEqual(m_dep["cwe"], "CWE-1104")

        m_ios = normalize_findings.map_to_masvs_maswe(
            "bullet-ios-urlsession-trust-bypass",
            "URLSession trust bypass",
            "source",
            "ios",
        )
        self.assertEqual(m_ios["masvs"], "MASVS-NETWORK-1")
        self.assertEqual(m_ios["maswe"], "MASWE-0027")

    def test_map_to_masvs_maswe_word_boundaries_and_deserialization_order(self) -> None:
        m_deser = normalize_findings.map_to_masvs_maswe(
            "java_unsafe_deserialization",
            "Unsafe deserialization of untrusted input",
            "source",
            "android",
        )
        self.assertEqual(m_deser["masvs"], "MASVS-CODE-4")
        self.assertEqual(m_deser["maswe"], "MASWE-0050")

        for non_network_title in (
            "Improper response formats",
            "Unvalidated security threats",
            "Unsafe file modes",
            "Design flaw in retry codes",
        ):
            mapped = normalize_findings.map_to_masvs_maswe(
                "generic_rule", non_network_title, "source", "android"
            )
            self.assertNotEqual(
                (mapped["masvs"], mapped["maswe"]),
                ("MASVS-NETWORK-1", "MASWE-0026"),
                msg=f"False ATS/TLS match for {non_network_title}",
            )
            self.assertNotEqual(
                (mapped["masvs"], mapped["maswe"]),
                ("MASVS-CRYPTO-1", "MASWE-0009"),
                msg=f"False DES match for {non_network_title}",
            )

        m_des = normalize_findings.map_to_masvs_maswe(
            "weak_cipher", "DES cipher used for payload encryption", "source", "android"
        )
        self.assertEqual(m_des["masvs"], "MASVS-CRYPTO-1")
        self.assertEqual(m_des["maswe"], "MASWE-0009")

        m_ats = normalize_findings.map_to_masvs_maswe(
            "ios_ats_exception", "ATS exception configured broadly", "config", "ios"
        )
        self.assertEqual(m_ats["masvs"], "MASVS-NETWORK-1")
        self.assertEqual(m_ats["maswe"], "MASWE-0026")

        m_clipboard = normalize_findings.map_to_masvs_maswe(
            "android_clipboard_leak", "Sensitive value copied to clipboard", "source", "android"
        )
        self.assertEqual(m_clipboard["masvs"], "MASVS-PLATFORM-1")
        self.assertEqual(m_clipboard["maswe"], "MASWE-0030")
        self.assertEqual(m_clipboard["mastg"], [])

    def test_clean_text_redacts_multiline_pem_without_swallowing_trailing_text(self) -> None:
        raw = f"{SAMPLE_PEM}\nTrailing non-secret description."
        cleaned = normalize_findings._clean_text(raw)
        self.assertNotIn("MIIEowIBAAKCAQEA0123456789abcdef", cleaned)
        self.assertIn("-----BEGIN...KEY----- (sha256:", cleaned)
        self.assertIn("Trailing non-secret description.", cleaned)

    def test_trivy_secret_title_masked_and_binary_remediation_distinct(self) -> None:
        raw_secret = "sk_live_51H9xYzAbCdEfGhIjKlMnOp"
        trivy_payload = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "app/config.json",
                    "Secrets": [
                        {
                            "RuleID": "stripe-secret",
                            "Title": f"Exposed key {raw_secret}",
                            "Severity": "HIGH",
                            "Secret": raw_secret,
                            "Match": f'key="{raw_secret}"',
                            "StartLine": 4,
                            "EndLine": 4,
                        }
                    ],
                }
            ],
        }
        trivy_items = normalize_findings._ingest_trivy(trivy_payload)
        self.assertEqual(len(trivy_items), 1)
        self.assertNotIn(raw_secret, trivy_items[0]["title"])
        self.assertIn("(sha256:", trivy_items[0]["title"])

        binary_scripts = REPO_ROOT / "skills" / "bullet-audit" / "scripts"
        if str(binary_scripts) not in sys.path:
            sys.path.insert(0, str(binary_scripts))
        import binary_inspect  # noqa: E402

        manifest_findings = binary_inspect.analyze_android_manifest_xml(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application android:debuggable="true"/></manifest>'
        )
        normalized = normalize_findings._ingest_envelope_findings(
            {"tool": "binary_inspect", "findings": manifest_findings},
            "binary_inspect",
        )
        self.assertTrue(normalized)
        for raw_item, norm_item in zip(manifest_findings, normalized):
            self.assertTrue(norm_item["remediation"]["summary"])
            self.assertNotEqual(norm_item["remediation"]["summary"], raw_item["description"])

        raw_desc = "Something risky was observed in Main.kt."
        no_rem = normalize_findings._build_finding(
            rule_id="generic_custom",
            title="Generic issue",
            severity="low",
            confidence="medium",
            platform="android",
            layer="source",
            source_tools=["semgrep"],
            location={"file": "Main.kt"},
            evidence="line 1",
            description=raw_desc,
        )
        self.assertNotEqual(no_rem["remediation"]["summary"], raw_desc)


class TestIngestionAndDedup(unittest.TestCase):
    def test_ingest_all_supported_tool_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = [
                ("mobsf.json", _sample_mobsf_payload(), "mobsf"),
                ("binary.json", _sample_binary_inspect_payload(), "binary_inspect"),
                ("dynamic.json", _sample_dynamic_probe_payload(), "dynamic_probe"),
                ("semgrep.json", _sample_semgrep_payload(), "semgrep"),
                ("mobsfscan.json", _sample_mobsfscan_payload(), "mobsfscan"),
                ("gitleaks.json", _sample_gitleaks_payload(), "gitleaks"),
                ("trivy.json", _sample_trivy_payload(), "trivy"),
                ("osv.json", _sample_osv_payload(), "osv"),
            ]
            for filename, payload, expected_tool in cases:
                p = _write_json(root / filename, payload)
                items = normalize_findings.ingest_source_file(p)
                self.assertGreaterEqual(len(items), 1, msg=f"No findings ingested for {filename}")
                for item in items:
                    self.assertEqual(item["source_tools"], [expected_tool])
                    self.assertRegex(item["id"], r"^BLT-[A-Za-z0-9_-]{4,32}$")
                if expected_tool == "gitleaks":
                    serialized = json.dumps(items)
                    self.assertNotIn(SAMPLE_AWS_KEY, serialized)
                    self.assertNotIn("Zx9Qw8Er7Ty6Ui5Op4As3Df2", serialized)
                    self.assertEqual(len(items), 2)
                if expected_tool == "trivy":
                    self.assertEqual(len(items), 3)
                    self.assertNotIn(SAMPLE_STRIPE_LIVE, json.dumps(items))
                if expected_tool == "dynamic_probe":
                    self.assertNotIn(SAMPLE_STRIPE_LIVE, json.dumps(items))
                if expected_tool == "osv":
                    self.assertEqual(items[0]["platform"], "flutter")
                    self.assertEqual(items[0]["severity"], "medium")

            # Also test SARIF 2.1.0 ingestion
            sarif_doc = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "semgrep",
                                "rules": [
                                    {
                                        "id": "bullet-ios-ats-allows-arbitrary-loads",
                                        "shortDescription": {"text": "ATS allows arbitrary loads"},
                                    }
                                ],
                            }
                        },
                        "results": [
                            {
                                "ruleId": "bullet-ios-ats-allows-arbitrary-loads",
                                "level": "error",
                                "message": {"text": "NSAllowsArbitraryLoads is true."},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "ios/Runner/Info.plist"},
                                            "region": {
                                                "startLine": 18,
                                                "endLine": 18,
                                                "snippet": {"text": "<true/>"},
                                            },
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
            sarif_items = normalize_findings.ingest_source_file(_write_json(root / "scan.sarif", sarif_doc))
            self.assertEqual(len(sarif_items), 1)
            self.assertEqual(sarif_items[0]["source_tools"], ["semgrep"])
            self.assertEqual(sarif_items[0]["location"]["start_line"], 18)

    def test_deduplicate_merges_mobsf_and_semgrep_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mobsf_items = normalize_findings.ingest_source_file(
                _write_json(root / "mobsf.json", _sample_mobsf_payload())
            )
            semgrep_items = normalize_findings.ingest_source_file(
                _write_json(root / "semgrep.json", _sample_semgrep_payload(start_line=12, end_line=12))
            )
            merged = normalize_findings.deduplicate_findings(mobsf_items + semgrep_items)
            self.assertEqual(len(merged), 1)
            self.assertEqual(merged[0]["source_tools"], ["mobsf", "semgrep"])
            self.assertEqual(merged[0]["location"]["start_line"], 12)
            self.assertEqual(merged[0]["masvs"], "MASVS-RESILIENCE-4")
            self.assertEqual(merged[0]["maswe"], "MASWE-0063")
            merged_rev = normalize_findings.deduplicate_findings(semgrep_items + mobsf_items)
            self.assertEqual(merged_rev[0]["id"], merged[0]["id"])

    def test_deduplicate_keeps_distinct_lines_separate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            items = normalize_findings.ingest_source_file(
                _write_json(root / "gitleaks.json", _sample_gitleaks_payload())
            )
            merged = normalize_findings.deduplicate_findings(items)
            self.assertEqual(len(merged), 2)
            lines = [item["location"]["start_line"] for item in merged]
            self.assertEqual(sorted(lines), [14, 28])

    def test_deduplicate_merges_flutter_hardcoded_secret_with_gitleaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            semgrep_path = _write_json(
                root / "semgrep_flutter.json",
                _sample_semgrep_payload(
                    file_path="lib/config.dart",
                    start_line=10,
                    end_line=10,
                    rule_id="bullet-flutter-hardcoded-secret",
                    message="Potential hardcoded secret or cloud API credential found in Dart source.",
                    severity="ERROR",
                    lines=f'const awsKey = "{SAMPLE_AWS_KEY}";',
                    metadata={
                        "masvs": "MASVS-STORAGE-1",
                        "maswe": "MASWE-0004",
                        "cwe": "CWE-798",
                        "fixability": "tier-3-human",
                        "confidence": "HIGH",
                    },
                ),
            )
            gitleaks_path = _write_json(
                root / "gitleaks_flutter.json",
                [
                    {
                        "RuleID": "aws-access-token",
                        "Description": "Identified an AWS Access Key ID.",
                        "File": "lib/config.dart",
                        "StartLine": 10,
                        "EndLine": 10,
                        "Match": f'const awsKey = "{SAMPLE_AWS_KEY}";',
                        "Secret": SAMPLE_AWS_KEY,
                        "Fingerprint": "flutter-aws-1",
                    }
                ],
            )
            semgrep_items = normalize_findings.ingest_source_file(semgrep_path)
            gitleaks_items = normalize_findings.ingest_source_file(gitleaks_path)
            merged = normalize_findings.deduplicate_findings(semgrep_items + gitleaks_items)
            self.assertEqual(len(merged), 1)
            self.assertEqual(merged[0]["source_tools"], ["gitleaks", "semgrep"])
            self.assertEqual(merged[0]["masvs"], "MASVS-STORAGE-1")
            self.assertEqual(merged[0]["maswe"], "MASWE-0004")

    def test_empty_trivy_and_osv_scans_detect_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trivy_clean = _write_json(
                root / "trivy-clean.json",
                {"SchemaVersion": 2, "Results": None},
            )
            trivy_items, trivy_meta = normalize_findings._ingest_with_metadata(trivy_clean)
            self.assertEqual(trivy_items, [])
            self.assertEqual(trivy_meta["format"], "trivy")
            self.assertEqual(trivy_meta["local_static_tools"], ["trivy"])

            osv_clean = _write_json(
                root / "osv-clean.json",
                {"results": []},
            )
            osv_items, osv_meta = normalize_findings._ingest_with_metadata(osv_clean)
            self.assertEqual(osv_items, [])
            self.assertEqual(osv_meta["format"], "osv")
            self.assertEqual(osv_meta["local_static_tools"], ["osv"])

            semgrep_clean = _write_json(
                root / "semgrep-clean.json",
                {"results": [], "errors": []},
            )
            semgrep_items, semgrep_meta = normalize_findings._ingest_with_metadata(semgrep_clean)
            self.assertEqual(semgrep_items, [])
            self.assertEqual(semgrep_meta["format"], "semgrep")
            self.assertEqual(semgrep_meta["local_static_tools"], ["semgrep"])


class TestTriageValidationAndOutputs(unittest.TestCase):
    def _build_draft(self, root: Path) -> tuple[dict, list[str]]:
        mobsf_path = _write_json(root / "mobsf.json", _sample_mobsf_payload())
        bin_path = _write_json(root / "binary.json", _sample_binary_inspect_payload())
        dyn_path = _write_json(root / "dynamic.json", _sample_dynamic_probe_payload())
        draft_path = root / "bullet-findings.draft.json"
        doc = normalize_findings.build_draft(
            target=root / "app",
            input_paths=[mobsf_path, bin_path, dyn_path],
            out_path=draft_path,
        )
        ids = [item["id"] for item in doc["findings"]]
        return doc, ids

    def test_two_pass_triage_overlay_sarif_and_markdown_appendix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            draft, ids = self._build_draft(root)
            self.assertEqual(len(ids), 3)
            fp_id, confirmed_id, manual_id = ids[0], ids[1], ids[2]

            triage_overlay = {
                "findings": {
                    fp_id: {
                        "status": "false_positive",
                        "rationale": "Only enabled in debug flavor, stripped in release build.",
                    },
                    confirmed_id: {
                        "status": "confirmed",
                        "rationale": "Verified in release binary inspection.",
                    },
                    manual_id: {
                        "status": "needs_manual_check",
                        "rationale": "Requires checking whether token is ephemeral.",
                    },
                }
            }
            final_doc = normalize_findings.apply_triage_overlay(draft, triage_overlay)

            # Schema valid
            errors = normalize_findings.validate_document(final_doc, SCHEMA_PATH)
            self.assertEqual(errors, [])

            # False positive stays in findings[] and updates summary counts
            self.assertEqual(len(final_doc["findings"]), 3)
            self.assertEqual(final_doc["summary"]["false_positives"], 1)
            self.assertEqual(final_doc["summary"]["total_open"], 2)
            self.assertEqual(sum(final_doc["summary"]["by_severity"].values()), 2)

            fp_finding = next(f for f in final_doc["findings"] if f["id"] == fp_id)
            self.assertEqual(fp_finding["triage"]["status"], "false_positive")

            # SARIF suppressions
            sarif = normalize_findings.to_sarif(final_doc)
            self.assertEqual(sarif["version"], "2.1.0")
            results_by_id = {
                r["properties"]["bulletId"]: r for r in sarif["runs"][0]["results"]
            }
            self.assertIn("suppressions", results_by_id[fp_id])
            self.assertEqual(results_by_id[fp_id]["suppressions"][0]["status"], "accepted")
            self.assertNotIn("suppressions", results_by_id[confirmed_id])

            # Markdown report + appendix + antislop
            md = normalize_findings.to_markdown_report(final_doc)
            self.assertIn("## Coverage and Gaps", md)
            self.assertIn("<details>", md)
            self.assertIn("Dismissed / False Positives", md)
            details_idx = md.index("<details>")
            open_section = md[:details_idx]
            appendix_section = md[details_idx:]
            self.assertNotIn(fp_id, open_section)
            self.assertIn(fp_id, appendix_section)
            self.assertIn(confirmed_id, open_section)

            # Antislop checks
            self.assertNotIn("\u2014", md)
            self.assertNotIn(" -- ", md)
            lower_md = md.lower()
            for buzzword in BANNED_BUZZWORDS:
                self.assertNotIn(buzzword, lower_md, msg=f"Found banned buzzword: {buzzword}")
            for line in md.splitlines():
                if line.startswith("#"):
                    self.assertFalse(
                        re.search(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", line),
                        msg=f"Emoji in heading: {line}",
                    )

    def test_validate_document_catches_invalid_enum_and_missing_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            draft, _ = self._build_draft(root)
            self.assertEqual(normalize_findings.validate_document(draft, SCHEMA_PATH), [])

            broken = json.loads(json.dumps(draft))
            broken["input_mode"] = "invalid_mode"
            broken["extra_unexpected"] = True
            del broken["coverage"]
            broken["findings"][0]["id"] = "BAD-ID"
            broken["findings"][0]["severity"] = "extreme"
            errors = normalize_findings.validate_document(broken, SCHEMA_PATH)
            self.assertGreaterEqual(len(errors), 4)

    def test_finalize_redacts_secrets_and_cleans_raw(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = root / ".bullet"
            raw_dir = out_dir / "raw"
            work_dir = out_dir / "work"
            raw_dir.mkdir(parents=True)
            work_dir.mkdir(parents=True)
            (raw_dir / "mobsf.json").write_text(f'{{"key": "{SAMPLE_AWS_KEY}"}}', encoding="utf-8")
            (work_dir / "Secret.java").write_text(f'String s = "{SAMPLE_STRIPE_LIVE}";', encoding="utf-8")

            draft = {
                "schema_version": "1.0.0",
                "generated_at": "2026-12-29T12:00:00Z",
                "target": str(root / "sample-app"),
                "platforms_detected": ["android"],
                "input_mode": "source",
                "coverage": {
                    "mobsf_static": True,
                    "mobsf_dynamic": f"skipped: auth token={SAMPLE_BEARER}",
                    "local_static_tools": ["semgrep"],
                    "local_dynamic_tools": [],
                    "gaps": [f"Skipped host check with token={SAMPLE_GH_TOKEN}"],
                },
                "summary": {
                    "total_open": 1,
                    "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
                    "by_fixability": {
                        "tier-1-auto": 0,
                        "tier-2-guided": 0,
                        "tier-3-human": 1,
                        "binary-only-advisory": 0,
                    },
                    "false_positives": 0,
                    "verified_fixed": 0,
                    "escalated": 0,
                },
                "findings": [
                    {
                        "id": "BLT-ABCD1234",
                        "title": f"Hardcoded AWS key {SAMPLE_AWS_KEY}",
                        "severity": "critical",
                        "confidence": "high",
                        "platform": "android",
                        "layer": "source",
                        "masvs": "MASVS-CRYPTO-2",
                        "maswe": "MASWE-0004",
                        "mastg": ["MASTG-TEST-0209"],
                        "cwe": "CWE-798",
                        "rule_id": "hardcoded_secrets",
                        "source_tools": ["semgrep"],
                        "location": {
                            "file": "app/Config.kt",
                            "start_line": 10,
                            "end_line": 10,
                            "symbol": None,
                            "component": None,
                            "artifact": None,
                        },
                        "evidence": (
                            f"aws={SAMPLE_AWS_KEY} gcp={SAMPLE_GOOGLE_KEY} "
                            f"stripe={SAMPLE_STRIPE_LIVE} jwt={SAMPLE_JWT} "
                            f"Authorization: Bearer {SAMPLE_BEARER} "
                            f"password={SAMPLE_PASSWORD} {SAMPLE_PEM}"
                        ),
                        "triage": {
                            "status": "confirmed",
                            "rationale": f"Found live key {SAMPLE_GOOGLE_KEY} in source.",
                        },
                        "fixability": "tier-3-human",
                        "remediation": {
                            "summary": f"Rotate {SAMPLE_STRIPE_LIVE} and move to backend.",
                            "reference_doc": "references/owasp-masvs-maswe.md",
                            "verification_hint": "Rescan with gitleaks.",
                        },
                        "resolution": {
                            "status": "open",
                            "files_modified": [],
                            "verified_at": None,
                            "verification_evidence": None,
                        },
                    }
                ],
            }
            draft_path = _write_json(out_dir / "bullet-findings.draft.json", draft)

            # First run with keep_raw=True
            normalize_findings.finalize_audit(draft_path=draft_path, out_dir=out_dir, keep_raw=True)
            self.assertTrue(raw_dir.exists())
            self.assertTrue(work_dir.exists())
            self.assertTrue(draft_path.exists())

            # Now run with default keep_raw=False
            normalize_findings.finalize_audit(draft_path=draft_path, out_dir=out_dir, keep_raw=False)
            self.assertFalse(raw_dir.exists())
            self.assertFalse(work_dir.exists())
            self.assertFalse(draft_path.exists())

            for output_name in ("bullet-findings.json", "bullet-findings.sarif", "bullet-report.md"):
                content = (out_dir / output_name).read_text(encoding="utf-8")
                for secret in (
                    SAMPLE_AWS_KEY,
                    SAMPLE_GOOGLE_KEY,
                    SAMPLE_STRIPE_LIVE,
                    SAMPLE_JWT,
                    SAMPLE_BEARER,
                    SAMPLE_GH_TOKEN,
                    SAMPLE_PASSWORD,
                    "MIIEowIBAAKCAQEA0123456789abcdef",
                ):
                    self.assertNotIn(secret, content, msg=f"Leaked secret in {output_name}")
                self.assertIn("(sha256:", content)

    def test_finalize_rejects_symlink_escape_on_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            sentinel = outside / "keep.txt"
            sentinel.write_text("do not delete", encoding="utf-8")

            out_dir = root / ".bullet"
            out_dir.mkdir()
            (out_dir / "raw").symlink_to(outside)

            draft, _ = self._build_draft(root)
            draft_path = _write_json(out_dir / "bullet-findings.draft.json", draft)

            with self.assertRaises(ValueError):
                normalize_findings.finalize_audit(draft_path=draft_path, out_dir=out_dir, keep_raw=False)
            self.assertTrue(sentinel.exists())

    def test_cli_help_draft_and_finalize(self) -> None:
        help_res = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, msg=help_res.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = root / ".bullet"
            (out_dir / "raw").mkdir(parents=True)
            (out_dir / "work").mkdir(parents=True)
            mobsf_path = _write_json(out_dir / "raw" / "mobsf.json", _sample_mobsf_payload())
            semgrep_path = _write_json(out_dir / "raw" / "semgrep.json", _sample_semgrep_payload())
            coverage_path = _write_json(
                out_dir / "raw" / "coverage.json",
                {
                    "mobsf_static": True,
                    "mobsf_dynamic": False,
                    "local_static_tools": ["semgrep"],
                    "local_dynamic_tools": [],
                    "gaps": ["Dynamic probe skipped: no device attached."],
                },
            )
            draft_path = out_dir / "bullet-findings.draft.json"

            draft_res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--phase",
                    "draft",
                    "--target",
                    str(root / "app"),
                    "--inputs",
                    str(mobsf_path),
                    str(semgrep_path),
                    "--coverage",
                    str(coverage_path),
                    "--out",
                    str(draft_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(draft_res.returncode, 0, msg=draft_res.stderr)
            draft_doc = json.loads(draft_path.read_text(encoding="utf-8"))
            self.assertEqual(len(draft_doc["findings"]), 1)
            self.assertEqual(draft_doc["findings"][0]["source_tools"], ["mobsf", "semgrep"])

            triage_path = _write_json(
                out_dir / "raw" / "triage.json",
                {"findings": {draft_doc["findings"][0]["id"]: {"status": "confirmed", "rationale": "Real issue."}}},
            )
            fin_res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--phase",
                    "finalize",
                    "--draft",
                    str(draft_path),
                    "--triage",
                    str(triage_path),
                    "--out-dir",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fin_res.returncode, 0, msg=fin_res.stderr)
            self.assertTrue((out_dir / "bullet-findings.json").exists())
            self.assertTrue((out_dir / "bullet-findings.sarif").exists())
            self.assertTrue((out_dir / "bullet-report.md").exists())
            self.assertFalse((out_dir / "raw").exists())
            self.assertFalse((out_dir / "work").exists())
            self.assertFalse(draft_path.exists())

    def test_new_parsers_attack_chains_and_test_path_noise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            grype_file = _write_json(
                root / "grype.json",
                {
                    "descriptor": {"name": "grype"},
                    "matches": [
                        {
                            "vulnerability": {"id": "CVE-2023-4863", "severity": "Critical", "fix": {"versions": ["1.3.2"]}},
                            "artifact": {"name": "libwebp", "version": "1.3.1", "locations": [{"path": "lib/libwebp.so"}]},
                        }
                    ],
                },
            )
            cbt_file = _write_json(
                root / "cbt.json",
                [{"product": "openssl", "version": "1.1.1k", "cve_number": "CVE-2022-0778", "severity": "HIGH", "paths": "libcrypto.so"}],
            )
            quark_file = _write_json(
                root / "quark.json",
                {"crimes": [{"crime": "Dynamic code load", "confidence": "90%", "rule": "dex_load"}]},
            )
            mt_file = _write_json(
                root / "mt.json",
                [{"issue": {"code": 1001, "name": "Intent Redirection", "callable": "Lcom/acme/ProxyActivity;->onCreate()V", "position": {"path": "ProxyActivity.java", "line": 12}, "message": "Flow into startActivity"}}],
            )
            oxo_file = _write_json(
                root / "oxo.json",
                {"vulnerabilities": [{"title": "OXO Test Hit", "risk_rating": "medium", "technical_detail": "Detail"}]},
            )
            self.assertEqual(normalize_findings.ingest_source_file(grype_file)[0]["rule_id"], "cve:CVE-2023-4863")
            self.assertEqual(normalize_findings.ingest_source_file(cbt_file)[0]["layer"], "binary")
            self.assertEqual(normalize_findings.ingest_source_file(quark_file)[0]["source_tools"], ["quark"])
            self.assertEqual(normalize_findings.ingest_source_file(mt_file)[0]["source_tools"], ["mariana-trench"])
            self.assertEqual(normalize_findings.ingest_source_file(oxo_file)[0]["source_tools"], ["oxo"])

            # Test attack-chain correlation + test-path noise downgrade.
            env_file = _write_json(
                root / "env.json",
                {
                    "tool": "binary_inspect",
                    "platforms_detected": ["android"],
                    "findings": [
                        {
                            "rule_id": "android_manifest_exported_activity",
                            "title": "Exported ProxyActivity",
                            "severity": "medium",
                            "confidence": "high",
                            "platform": "android",
                            "layer": "config",
                            "location": {"file": "AndroidManifest.xml", "component": "com.acme.ProxyActivity"},
                            "evidence": "exported=true",
                        },
                        {
                            "rule_id": "bullet-android-intent-redirection-taint",
                            "title": "Intent redirection taint",
                            "severity": "high",
                            "confidence": "high",
                            "platform": "android",
                            "layer": "source",
                            "location": {"file": "src/main/java/com/acme/ProxyActivity.kt", "start_line": 22, "component": "ProxyActivity"},
                            "evidence": "startActivity(nested)",
                        },
                        {
                            "rule_id": "bullet-android-sensitive-log",
                            "title": "Sensitive log in unit test",
                            "severity": "low",
                            "confidence": "high",
                            "platform": "android",
                            "layer": "source",
                            "location": {"file": "app/src/test/java/AuthTest.kt", "start_line": 9},
                            "evidence": "Log.d(token)",
                        },
                    ],
                },
            )
            draft_path = root / "draft.json"
            doc = normalize_findings.build_draft(
                target=root,
                input_paths=[env_file],
                out_path=draft_path,
                schema_path=SCHEMA_PATH,
            )
            rule_ids = {f["rule_id"] for f in doc["findings"]}
            self.assertIn("attack_chain_exported_intent_hijack", rule_ids)
            test_hit = next(f for f in doc["findings"] if f["rule_id"] == "bullet-android-sensitive-log")
            self.assertEqual(test_hit["confidence"], "low")
            self.assertIn("Test or debug path", test_hit["triage"]["rationale"])

    def test_mobsf_distinct_binary_checks_stay_separate(self) -> None:
        raw_items = [
            {
                "rule_id": "mobsf_binary_encrypted",
                "title": "Mach-O encrypted check",
                "severity": "medium",
                "confidence": "high",
                "platform": "ios",
                "layer": "binary",
                "description": "This binary is not encrypted.",
                "evidence": "cryptid=0",
                "location": {"file": "app.ipa"},
                "source_tool": "mobsf",
            },
            {
                "rule_id": "mobsf_binary_rpath",
                "title": "Mach-O rpath check",
                "severity": "medium",
                "confidence": "high",
                "platform": "ios",
                "layer": "binary",
                "description": "Binary has @rpath set.",
                "evidence": "@rpath",
                "location": {"file": "app.ipa"},
                "source_tool": "mobsf",
            },
        ]
        deduped = normalize_findings.deduplicate_findings(
            [
                {
                    **item,
                    "masvs": "MASVS-CODE-2",
                    "maswe": "MASWE-0048",
                    "mastg": ["MASTG-TEST-0246"],
                    "cwe": "CWE-693",
                    "source_tools": ["mobsf"],
                    "triage": {"status": "untriaged", "rationale": ""},
                    "fixability": "binary-only-advisory",
                    "remediation": {"summary": "Check flag.", "reference_doc": "references/ios-audit.md", "verification_hint": "Verify."},
                    "resolution": {"status": "open", "files_modified": [], "verified_at": None, "verification_evidence": None},
                }
                for item in raw_items
            ]
        )
        self.assertEqual(len(deduped), 2)
        self.assertEqual({f["rule_id"] for f in deduped}, {"mobsf_binary_encrypted", "mobsf_binary_rpath"})

    def test_draft_depth_quick_records_coverage_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inp = _write_json(
                root / "binary.json",
                {
                    "tool": "binary_inspect",
                    "artifact": "demo.apk",
                    "platforms_detected": ["android"],
                    "frameworks": [],
                    "findings": [],
                    "gaps": [],
                },
            )
            out_draft = root / "draft.json"
            doc = normalize_findings.build_draft(
                target=root / "demo.apk",
                input_paths=[inp],
                out_path=out_draft,
                depth="quick",
            )
            self.assertTrue(any("depth=quick" in g for g in doc["coverage"]["gaps"]))


if __name__ == "__main__":
    unittest.main()
