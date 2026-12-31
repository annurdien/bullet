from __future__ import annotations

import json
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent

SKILLS = ("bullet-audit", "bullet-resolve", "bullet-report")
SEMGREP_SKILLS = ("bullet-audit", "bullet-resolve")
SEMGREP_FILES = ("android.yaml", "ios.yaml", "flutter.yaml", "react-native-capacitor.yaml")

EXPECTED_ENUMS = {
    "input_mode": ["source", "binary", "hybrid"],
    "severity": ["critical", "high", "medium", "low", "info"],
    "confidence": ["high", "medium", "low"],
    "platform": [
        "android",
        "ios",
        "flutter",
        "react-native",
        "capacitor",
        "cross-platform",
    ],
    "layer": ["source", "binary", "config", "dependency", "dynamic"],
    "triage.status": [
        "untriaged",
        "confirmed",
        "needs_manual_check",
        "false_positive",
    ],
    "fixability": [
        "tier-1-auto",
        "tier-2-guided",
        "tier-3-human",
        "binary-only-advisory",
    ],
    "resolution.status": [
        "open",
        "patched_unverified_toolchain",
        "patched_awaiting_dynamic_retest",
        "verified_fixed",
        "verification_failed",
        "escalated",
        "wont_fix",
    ],
}

EXPECTED_TOP_LEVEL_FIELDS = {
    "schema_version",
    "generated_at",
    "target",
    "platforms_detected",
    "input_mode",
    "coverage",
    "summary",
    "findings",
}

EXPECTED_FINDING_FIELDS = {
    "id",
    "title",
    "severity",
    "confidence",
    "platform",
    "layer",
    "masvs",
    "maswe",
    "mastg",
    "cwe",
    "rule_id",
    "source_tools",
    "location",
    "evidence",
    "triage",
    "fixability",
    "remediation",
    "resolution",
}


def _resolve_schema_node(schema: dict, node: dict) -> dict:
    ref = node.get("$ref")
    if not ref:
        return node
    if not ref.startswith("#/"):
        raise AssertionError(f"Unsupported external or relative schema ref: {ref}")
    current = schema
    for part in ref[2:].split("/"):
        current = current[part]
    return current


class TestSchemaAndAssetSync(unittest.TestCase):
    def test_license_exists_and_names_owner(self) -> None:
        license_path = REPO_ROOT / "LICENSE"
        self.assertTrue(license_path.is_file(), f"Missing {license_path}")
        content = license_path.read_text(encoding="utf-8")
        self.assertIn("MIT License", content)
        self.assertIn("Copyright (c) 2026 Annurdien Rasyid", content)

    def test_findings_schema_synced_and_valid(self) -> None:
        paths = [
            REPO_ROOT / "skills" / skill / "assets" / "bullet-findings.schema.json"
            for skill in SKILLS
        ]
        for path in paths:
            self.assertTrue(path.is_file(), f"Missing schema file: {path}")

        baseline = paths[0].read_bytes()
        for path in paths[1:]:
            self.assertEqual(
                baseline,
                path.read_bytes(),
                f"Schema copy out of sync: {path}",
            )

        schema = json.loads(baseline.decode("utf-8"))
        self.assertEqual(
            schema.get("$schema"),
            "https://json-schema.org/draft/2020-12/schema",
        )
        self.assertEqual(
            schema["properties"]["schema_version"].get("enum"),
            ["1.0.0", "1.1.0"],
        )
        self.assertTrue(
            EXPECTED_TOP_LEVEL_FIELDS.issubset(set(schema.get("required", []))),
            "Missing required top-level schema fields",
        )
        self.assertTrue(
            EXPECTED_TOP_LEVEL_FIELDS.issubset(set(schema["properties"].keys())),
            "Missing top-level schema properties",
        )

        self.assertEqual(
            schema["properties"]["input_mode"]["enum"],
            EXPECTED_ENUMS["input_mode"],
        )

        finding_def = schema["$defs"]["finding"]
        self.assertTrue(
            EXPECTED_FINDING_FIELDS.issubset(set(finding_def.get("required", []))),
            "Missing required finding fields",
        )
        fprops = finding_def["properties"]
        self.assertEqual(fprops["severity"]["enum"], EXPECTED_ENUMS["severity"])
        self.assertEqual(fprops["confidence"]["enum"], EXPECTED_ENUMS["confidence"])
        self.assertEqual(fprops["platform"]["enum"], EXPECTED_ENUMS["platform"])
        self.assertEqual(fprops["layer"]["enum"], EXPECTED_ENUMS["layer"])
        self.assertEqual(fprops["fixability"]["enum"], EXPECTED_ENUMS["fixability"])
        triage_node = _resolve_schema_node(schema, fprops["triage"])
        resolution_node = _resolve_schema_node(schema, fprops["resolution"])
        self.assertEqual(
            triage_node["properties"]["status"]["enum"],
            EXPECTED_ENUMS["triage.status"],
        )
        self.assertEqual(
            resolution_node["properties"]["status"]["enum"],
            EXPECTED_ENUMS["resolution.status"],
        )

        # Ensure key resolution statuses are present explicitly
        res_enum = resolution_node["properties"]["status"]["enum"]
        for required_status in (
            "patched_unverified_toolchain",
            "patched_awaiting_dynamic_retest",
            "verification_failed",
        ):
            self.assertIn(required_status, res_enum)

    def test_security_helper_synced(self) -> None:
        all_skills = ("bullet-audit", "bullet-resolve", "bullet-report", "bullet-setup")
        paths = [
            REPO_ROOT / "skills" / skill / "scripts" / "_bullet_security.py"
            for skill in all_skills
        ]
        for path in paths:
            self.assertTrue(path.is_file(), f"Missing {path}")
        baseline = paths[0].read_bytes()
        for path in paths[1:]:
            self.assertEqual(
                baseline,
                path.read_bytes(),
                f"_bullet_security.py out of sync: {path}",
            )

    def test_semgrep_rules_synced(self) -> None:
        for filename in SEMGREP_FILES:
            audit_path = (
                REPO_ROOT / "skills" / "bullet-audit" / "assets" / "semgrep" / filename
            )
            resolve_path = (
                REPO_ROOT
                / "skills"
                / "bullet-resolve"
                / "assets"
                / "semgrep"
                / filename
            )
            self.assertTrue(audit_path.is_file(), f"Missing {audit_path}")
            self.assertTrue(resolve_path.is_file(), f"Missing {resolve_path}")
            self.assertEqual(
                audit_path.read_bytes(),
                resolve_path.read_bytes(),
                f"Semgrep rules out of sync for {filename}",
            )

    def test_logo_svg_synced_and_self_contained(self) -> None:
        root_logo = REPO_ROOT / "assets" / "bullet-logo.svg"
        report_logo = (
            REPO_ROOT / "skills" / "bullet-report" / "assets" / "bullet-logo.svg"
        )
        self.assertTrue(root_logo.is_file(), f"Missing {root_logo}")
        self.assertTrue(report_logo.is_file(), f"Missing {report_logo}")

        raw = root_logo.read_bytes()
        self.assertEqual(raw, report_logo.read_bytes(), "Logo SVG copies out of sync")

        text = raw.decode("utf-8")
        self.assertIn("<svg", text)
        self.assertNotIn("<script", text.lower())
        self.assertNotIn("<foreignobject", text.lower())

        # Only allow the exact SVG XML namespace URI; forbid external fetches
        urls = re.findall(r"https?://[^\s\"'<>)]+", text, flags=re.IGNORECASE)
        unexpected_urls = [u for u in urls if u != "http://www.w3.org/2000/svg"]
        self.assertEqual(
            unexpected_urls,
            [],
            f"Logo SVG contains unexpected external URLs: {unexpected_urls}",
        )
        self.assertIsNone(
            re.search(r"\bon[a-z]+\s*=", text, flags=re.IGNORECASE),
            "Logo SVG must not contain inline event handlers",
        )

        root = ET.fromstring(text)
        self.assertTrue(root.tag.endswith("svg"), f"Unexpected SVG root: {root.tag}")
        self.assertTrue(root.attrib.get("viewBox"), "SVG missing viewBox")

        titles = [
            el.text.strip()
            for el in root.iter()
            if el.tag.endswith("title") and el.text
        ]
        self.assertIn("Bullet", titles, "SVG missing <title>Bullet</title>")

        text_nodes = " ".join(
            el.text.strip()
            for el in root.iter()
            if el.tag.endswith("text") and el.text
        )
        has_wordmark = "BULLET" in text_nodes.upper() or any(
            el.tag.endswith("path") for el in root.iter()
        )
        self.assertTrue(has_wordmark, "SVG missing BULLET wordmark or vector paths")

    def test_logo_png_assets_exist_and_report_mark_synced(self) -> None:
        png_magic = b"\x89PNG\r\n\x1a\n"
        readme_logo = REPO_ROOT / "assets" / "bullet-logo-with-word.png"
        root_mark = REPO_ROOT / "assets" / "bullet-logo-without-word.png"
        report_mark = (
            REPO_ROOT / "skills" / "bullet-report" / "assets" / "bullet-logo-without-word.png"
        )
        for path in (readme_logo, root_mark, report_mark):
            self.assertTrue(path.is_file(), f"Missing PNG asset: {path}")
            self.assertTrue(
                path.read_bytes().startswith(png_magic),
                f"Invalid PNG header: {path}",
            )
        self.assertEqual(
            root_mark.read_bytes(),
            report_mark.read_bytes(),
            "bullet-logo-without-word.png out of sync between root assets and bullet-report",
        )

    def test_mobsf_compose_and_env_example(self) -> None:
        compose_path = REPO_ROOT / "docker-compose.mobsf.yml"
        setup_compose_path = REPO_ROOT / "skills" / "bullet-setup" / "assets" / "docker-compose.mobsf.yml"
        env_example_path = REPO_ROOT / ".env.mobsf.example"
        self.assertTrue(compose_path.is_file(), f"Missing {compose_path}")
        self.assertTrue(setup_compose_path.is_file(), f"Missing {setup_compose_path}")
        self.assertEqual(
            compose_path.read_bytes(),
            setup_compose_path.read_bytes(),
            "MobSF compose file out of sync between root and bullet-setup",
        )
        self.assertTrue(env_example_path.is_file(), f"Missing {env_example_path}")

        compose_text = compose_path.read_text(encoding="utf-8")
        self.assertIn("opensecurity/mobile-security-framework-mobsf:", compose_text)
        self.assertNotIn("mobile-security-framework-mobsf:latest", compose_text)
        self.assertIn("127.0.0.1:8000:8000", compose_text)
        self.assertIn("${MOBSF_API_KEY", compose_text)
        self.assertIn("MOBSF_ANALYZER_IDENTIFIER", compose_text)
        self.assertIn("healthcheck:", compose_text)
        self.assertNotIn("0.0.0.0:8000:8000", compose_text)
        # Reject bare port mapping not prefixed by 127.0.0.1:
        bare_ports = re.findall(r"(?<!127\.0\.0\.1:)8000:8000", compose_text)
        self.assertEqual(
            bare_ports,
            [],
            f"Compose binds port 8000 outside 127.0.0.1: {compose_text}",
        )

        env_text = env_example_path.read_text(encoding="utf-8")
        self.assertIn("MOBSF_API_KEY=", env_text)


if __name__ == "__main__":
    unittest.main()
