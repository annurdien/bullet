"""Unit tests for skills/bullet-resolve/scripts/verify_fix.py."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFY_SCRIPT = REPO_ROOT / "skills" / "bullet-resolve" / "scripts" / "verify_fix.py"
ASSETS_DIR = REPO_ROOT / "skills" / "bullet-resolve" / "assets"
SCHEMA_PATH = ASSETS_DIR / "bullet-findings.schema.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("bullet_verify_fix", VERIFY_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {VERIFY_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_finding(
    finding_id: str = "BLT-0001",
    *,
    title: str = "Android app is debuggable",
    severity: str = "high",
    platform: str = "android",
    layer: str = "config",
    rule_id: str = "bullet-android-manifest-debuggable",
    source_tools: list[str] | None = None,
    file_path: str | None = "app/src/main/AndroidManifest.xml",
    triage_status: str = "confirmed",
    fixability: str = "tier-1-auto",
    resolution_status: str = "open",
    masvs: str = "MASVS-RESILIENCE-4",
    maswe: str = "MASWE-0063",
    cwe: str = "CWE-489",
    evidence: str = 'android:debuggable="true"',
) -> dict:
    return {
        "id": finding_id,
        "title": title,
        "severity": severity,
        "confidence": "high",
        "platform": platform,
        "layer": layer,
        "masvs": masvs,
        "maswe": maswe,
        "mastg": [],
        "cwe": cwe,
        "rule_id": rule_id,
        "source_tools": source_tools if source_tools is not None else ["semgrep"],
        "location": {
            "file": file_path,
            "start_line": 4 if file_path else None,
            "end_line": 4 if file_path else None,
            "symbol": None,
            "component": "application",
            "artifact": None,
        },
        "evidence": evidence,
        "triage": {
            "status": triage_status,
            "rationale": "Confirmed during review." if triage_status == "confirmed" else "",
        },
        "fixability": fixability,
        "remediation": {
            "summary": "Set android:debuggable to false for release builds.",
            "reference_doc": "MASVS-RESILIENCE-4",
            "verification_hint": "Verify AndroidManifest.xml and run unit tests.",
        },
        "resolution": {
            "status": resolution_status,
            "files_modified": [],
            "verified_at": None,
            "verification_evidence": None,
        },
    }


def _make_document(target: str, findings: list[dict], platforms: list[str] | None = None) -> dict:
    return {
        "schema_version": "1.0.0",
        "generated_at": "2026-12-29T12:00:00Z",
        "target": target,
        "platforms_detected": platforms if platforms is not None else ["android"],
        "input_mode": "source",
        "coverage": {
            "mobsf_static": False,
            "mobsf_dynamic": False,
            "local_static_tools": ["semgrep"],
            "local_dynamic_tools": [],
            "gaps": [],
        },
        "summary": {
            "total_open": 0,
            "by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
            },
            "by_fixability": {
                "tier-1-auto": 0,
                "tier-2-guided": 0,
                "tier-3-human": 0,
                "binary-only-advisory": 0,
            },
            "false_positives": 0,
            "verified_fixed": 0,
            "escalated": 0,
        },
        "findings": findings,
    }


def _make_sarif(doc: dict) -> dict:
    results = []
    for f in doc["findings"]:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": "error",
                "message": {"text": f["title"]},
                "partialFingerprints": {"bulletId": f["id"]},
                "properties": {
                    "bulletId": f["id"],
                    "resolutionStatus": f["resolution"]["status"],
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Bullet", "semanticVersion": "1.0.0", "rules": []}},
                "results": results,
                "properties": {"summary": doc["summary"]},
            }
        ],
    }


def _make_markdown(doc: dict) -> str:
    return (
        "# Bullet Mobile Security Audit Report\n\n"
        "## Summary\n\n"
        "| Metric | Count |\n"
        "| --- | ---: |\n"
        "| Open Findings | 2 |\n"
        "| Critical | 0 |\n"
        "| High | 1 |\n"
        "| Medium | 1 |\n"
        "| Low | 0 |\n"
        "| Info | 0 |\n"
        "| False Positives | 1 |\n"
        "| Verified Fixed | 0 |\n"
        "| Escalated | 0 |\n\n"
        "## Findings\n\n"
        "#### [HIGH] BLT-0001: Android app is debuggable\n\n"
        "| Field | Value |\n"
        "| --- | --- |\n"
        "| Resolution Status | `open` |\n\n"
        "## Dismissed / False Positives\n\n"
        "None.\n"
    )


def _init_git_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test User"], check=True)


def _commit_all(path: Path, message: str = "init") -> None:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", message], check=True)


def _write_manifest(project_dir: Path, debuggable: bool) -> Path:
    manifest = project_dir / "app" / "src" / "main" / "AndroidManifest.xml"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    val = "true" if debuggable else "false"
    manifest.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">\n'
        f'  <application android:debuggable="{val}" android:allowBackup="false" />\n'
        "</manifest>\n",
        encoding="utf-8",
    )
    return manifest


def _validate_against_schema(mod, doc: dict) -> list[str]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    errors: list[str] = []
    mod._validate_node(doc, schema, schema, "$", errors)
    return errors


class TestVerifyFix(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_module()

    def test_git_cleanliness_clean_dirty_and_non_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            non_git = Path(tmp) / "plain"
            non_git.mkdir()
            res = self.mod.check_git_cleanliness(non_git)
            self.assertFalse(res["is_git_repo"])
            self.assertFalse(res["clean"])
            self.assertEqual(res["dirty_files"], [])
            self.assertFalse(res["tier1_auto_allowed"])

            repo = Path(tmp) / "repo"
            repo.mkdir()
            _init_git_repo(repo)
            tracked = repo / "app.txt"
            tracked.write_text("v1\n", encoding="utf-8")
            _commit_all(repo)

            clean_res = self.mod.check_git_cleanliness(repo)
            self.assertTrue(clean_res["is_git_repo"])
            self.assertTrue(clean_res["clean"])
            self.assertEqual(clean_res["dirty_files"], [])
            self.assertTrue(clean_res["tier1_auto_allowed"])

            tracked.write_text("v2\n", encoding="utf-8")
            dirty_res = self.mod.check_git_cleanliness(repo)
            self.assertTrue(dirty_res["is_git_repo"])
            self.assertFalse(dirty_res["clean"])
            self.assertIn("app.txt", dirty_res["dirty_files"])
            self.assertFalse(dirty_res["tier1_auto_allowed"])

            subprocess.run(["git", "-C", str(repo), "checkout", "--", "app.txt"], check=True)
            (repo / "extra.txt").write_text("untracked\n", encoding="utf-8")
            untracked_res = self.mod.check_git_cleanliness(repo)
            self.assertFalse(untracked_res["clean"])
            self.assertIn("extra.txt", untracked_res["dirty_files"])
            self.assertFalse(untracked_res["tier1_auto_allowed"])

    def test_successful_tier1_android_debuggable_fix_syncs_all_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "android-app"
            manifest = _write_manifest(project, debuggable=True)
            snap_dir = Path(tmp) / "snapshot"
            self.mod.snapshot_files(project, [manifest], snap_dir)

            # Apply Tier 1 fix: android:debuggable="true" -> "false"
            _write_manifest(project, debuggable=False)

            bullet_dir = project / ".bullet"
            bullet_dir.mkdir(parents=True)
            f1 = _make_finding("BLT-0001")
            f2 = _make_finding(
                "BLT-0002",
                title="Backup enabled",
                severity="medium",
                rule_id="bullet-android-manifest-allow-backup",
                fixability="tier-2-guided",
            )
            f3 = _make_finding(
                "BLT-0003",
                title="Test only finding",
                severity="low",
                triage_status="false_positive",
            )
            doc = _make_document(str(project), [f1, f2, f3])
            findings_path = bullet_dir / "bullet-findings.json"
            sarif_path = bullet_dir / "bullet-findings.sarif"
            report_path = bullet_dir / "bullet-report.md"
            findings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            sarif_path.write_text(json.dumps(_make_sarif(doc), indent=2), encoding="utf-8")
            report_path.write_text(_make_markdown(doc), encoding="utf-8")

            build_cmd = f'{sys.executable} -c "import sys; sys.exit(0)"'
            with mock.patch("shutil.which", return_value=None):
                result = self.mod.verify_and_update(
                    findings_path=findings_path,
                    finding_id="BLT-0001",
                    project_dir=project,
                    modified_files=[manifest],
                    snapshot_dir=snap_dir,
                    build_cmd=build_cmd,
                )

            self.assertEqual(result["status"], "verified_fixed")
            self.assertFalse(result["reverted"])
            self.assertEqual(result["files_modified"], ["app/src/main/AndroidManifest.xml"])

            updated = json.loads(findings_path.read_text(encoding="utf-8"))
            self.assertEqual(_validate_against_schema(self.mod, updated), [])
            self.assertEqual(updated["findings"][0]["resolution"]["status"], "verified_fixed")
            self.assertEqual(
                updated["findings"][0]["resolution"]["files_modified"],
                ["app/src/main/AndroidManifest.xml"],
            )
            self.assertIsNotNone(updated["findings"][0]["resolution"]["verified_at"])
            self.assertEqual(updated["summary"]["verified_fixed"], 1)
            self.assertEqual(updated["summary"]["total_open"], 1)
            self.assertEqual(updated["summary"]["false_positives"], 1)
            self.assertEqual(updated["summary"]["by_severity"]["high"], 0)
            self.assertEqual(updated["summary"]["by_severity"]["medium"], 1)
            self.assertEqual(updated["summary"]["by_fixability"]["tier-1-auto"], 0)
            self.assertEqual(updated["summary"]["by_fixability"]["tier-2-guided"], 1)

            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            sarif_res = {r["properties"]["bulletId"]: r for r in sarif["runs"][0]["results"]}
            self.assertEqual(sarif_res["BLT-0001"]["properties"]["resolutionStatus"], "verified_fixed")
            self.assertEqual(sarif_res["BLT-0002"]["properties"]["resolutionStatus"], "open")
            self.assertEqual(sarif["runs"][0]["properties"]["summary"]["verified_fixed"], 1)

            md_text = report_path.read_text(encoding="utf-8")
            self.assertIn("## Resolution Status", md_text)
            self.assertIn("`verified_fixed`", md_text)
            self.assertIn("| Verified Fixed | 1 |", md_text)
            self.assertIn("| Open Findings | 1 |", md_text)

            # Re-running updates the Resolution Status section without duplicating it
            with mock.patch("shutil.which", return_value=None):
                self.mod.verify_and_update(
                    findings_path=findings_path,
                    finding_id="BLT-0001",
                    project_dir=project,
                    modified_files=[manifest],
                    snapshot_dir=snap_dir,
                    build_cmd=build_cmd,
                )
            md_text_2 = report_path.read_text(encoding="utf-8")
            self.assertEqual(md_text_2.count("## Resolution Status"), 1)

    def test_auto_revert_on_build_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "android-app"
            manifest = _write_manifest(project, debuggable=True)
            original_bytes = manifest.read_bytes()
            new_file = project / "app" / "src" / "main" / "res" / "xml" / "extra.xml"
            snap_dir = Path(tmp) / "snapshot"

            self.mod.snapshot_files(project, [manifest, new_file], snap_dir)

            # Simulate edits: modify manifest and create a brand-new file
            _write_manifest(project, debuggable=False)
            new_file.parent.mkdir(parents=True, exist_ok=True)
            new_file.write_text("<extra />\n", encoding="utf-8")

            bullet_dir = project / ".bullet"
            bullet_dir.mkdir(parents=True)
            doc = _make_document(str(project), [_make_finding("BLT-0001")])
            findings_path = bullet_dir / "bullet-findings.json"
            sarif_path = bullet_dir / "bullet-findings.sarif"
            report_path = bullet_dir / "bullet-report.md"
            findings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            sarif_path.write_text(json.dumps(_make_sarif(doc), indent=2), encoding="utf-8")
            report_path.write_text(_make_markdown(doc), encoding="utf-8")

            failing_cmd = f'{sys.executable} -c "import sys; sys.stderr.write(\'compile boom\\n\'); sys.exit(1)"'
            result = self.mod.verify_and_update(
                findings_path=findings_path,
                finding_id="BLT-0001",
                project_dir=project,
                modified_files=[manifest, new_file],
                snapshot_dir=snap_dir,
                build_cmd=failing_cmd,
            )

            self.assertEqual(result["status"], "verification_failed")
            self.assertTrue(result["reverted"])
            self.assertEqual(manifest.read_bytes(), original_bytes)
            self.assertFalse(new_file.exists())

            updated = json.loads(findings_path.read_text(encoding="utf-8"))
            self.assertEqual(_validate_against_schema(self.mod, updated), [])
            res = updated["findings"][0]["resolution"]
            self.assertEqual(res["status"], "verification_failed")
            self.assertEqual(res["files_modified"], [])
            self.assertIn("compile boom", res["verification_evidence"])
            self.assertEqual(updated["summary"]["verified_fixed"], 0)
            self.assertEqual(updated["summary"]["total_open"], 1)

            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(
                sarif["runs"][0]["results"][0]["properties"]["resolutionStatus"],
                "verification_failed",
            )
            self.assertIn("`verification_failed`", report_path.read_text(encoding="utf-8"))

    def test_security_rescan_failure_reverts_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "android-app"
            manifest = _write_manifest(project, debuggable=True)
            original_bytes = manifest.read_bytes()
            snap_dir = Path(tmp) / "snapshot"
            self.mod.snapshot_files(project, [manifest], snap_dir)

            # Edit file but leave android:debuggable="true" intact
            manifest.write_text(
                original_bytes.decode("utf-8").replace('android:allowBackup="false"', 'android:allowBackup="false" '),
                encoding="utf-8",
            )

            bullet_dir = project / ".bullet"
            bullet_dir.mkdir(parents=True)
            doc = _make_document(str(project), [_make_finding("BLT-0001")])
            findings_path = bullet_dir / "bullet-findings.json"
            findings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            build_cmd = f'{sys.executable} -c "import sys; sys.exit(0)"'
            with mock.patch("shutil.which", return_value=None):
                result = self.mod.verify_and_update(
                    findings_path=findings_path,
                    finding_id="BLT-0001",
                    project_dir=project,
                    modified_files=[manifest],
                    snapshot_dir=snap_dir,
                    build_cmd=build_cmd,
                )

            self.assertEqual(result["status"], "verification_failed")
            self.assertTrue(result["reverted"])
            self.assertEqual(manifest.read_bytes(), original_bytes)

    def test_missing_toolchain_marks_unverified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "ios-app"
            (project / "Demo.xcodeproj").mkdir(parents=True)
            plist_path = project / "Demo" / "Info.plist"
            plist_path.parent.mkdir(parents=True)
            plist_data = {
                "CFBundleIdentifier": "com.example.demo",
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
            }
            plist_path.write_bytes(plistlib.dumps(plist_data, fmt=plistlib.FMT_XML))
            patched_bytes = plist_path.read_bytes()

            bullet_dir = project / ".bullet"
            bullet_dir.mkdir(parents=True)
            finding = _make_finding(
                "BLT-IOS1",
                title="ATS allows arbitrary loads",
                platform="ios",
                layer="config",
                rule_id="bullet-ios-ats-allows-arbitrary-loads",
                file_path="Demo/Info.plist",
                masvs="MASVS-NETWORK-1",
                maswe="MASWE-0026",
                cwe="CWE-319",
                evidence="NSAllowsArbitraryLoads = true",
            )
            doc = _make_document(str(project), [finding], platforms=["ios"])
            findings_path = bullet_dir / "bullet-findings.json"
            findings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            with mock.patch("shutil.which", return_value=None):
                result = self.mod.verify_and_update(
                    findings_path=findings_path,
                    finding_id="BLT-IOS1",
                    project_dir=project,
                    modified_files=[plist_path],
                )

            self.assertEqual(result["status"], "patched_unverified_toolchain")
            self.assertFalse(result["reverted"])
            self.assertEqual(plist_path.read_bytes(), patched_bytes)
            self.assertIn("xcodebuild", result["verification_evidence"])
            self.assertEqual(result["build"]["available"], False)
            self.assertIn("xcodebuild", result["build"]["command"])

            updated = json.loads(findings_path.read_text(encoding="utf-8"))
            self.assertEqual(_validate_against_schema(self.mod, updated), [])
            self.assertEqual(updated["findings"][0]["resolution"]["status"], "patched_unverified_toolchain")
            self.assertEqual(updated["summary"]["verified_fixed"], 0)
            self.assertEqual(updated["summary"]["total_open"], 1)

            # Swift package detection when swift is missing
            swift_pkg = Path(tmp) / "swift-pkg"
            swift_pkg.mkdir()
            (swift_pkg / "Package.swift").write_text("// swift-tools-version:5.9\n", encoding="utf-8")
            with mock.patch("shutil.which", return_value=None):
                swift_cmd = self.mod.detect_build_command(swift_pkg, "ios")
            self.assertFalse(swift_cmd["available"])
            self.assertEqual(swift_cmd["command"], "swift test")

    def test_dynamic_finding_marks_awaiting_dynamic_retest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "android-app"
            src = project / "app" / "src" / "main" / "java" / "Net.kt"
            src.parent.mkdir(parents=True)
            src.write_text('val url = "https://api.example.com"\n', encoding="utf-8")

            bullet_dir = project / ".bullet"
            bullet_dir.mkdir(parents=True)
            finding = _make_finding(
                "BLT-DYN1",
                title="Cleartext HTTP observed at runtime",
                layer="dynamic",
                rule_id="bullet-dynamic-cleartext-http",
                source_tools=["har-probe"],
                file_path="app/src/main/java/Net.kt",
                masvs="MASVS-NETWORK-1",
                maswe="MASWE-0026",
                cwe="CWE-319",
                evidence="http://api.example.com/login",
            )
            doc = _make_document(str(project), [finding])
            findings_path = bullet_dir / "bullet-findings.json"
            findings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            build_cmd = f'{sys.executable} -c "import sys; sys.exit(0)"'
            with mock.patch("shutil.which", return_value=None):
                result = self.mod.verify_and_update(
                    findings_path=findings_path,
                    finding_id="BLT-DYN1",
                    project_dir=project,
                    modified_files=[src],
                    build_cmd=build_cmd,
                )

            self.assertEqual(result["status"], "patched_awaiting_dynamic_retest")
            self.assertFalse(result["reverted"])
            updated = json.loads(findings_path.read_text(encoding="utf-8"))
            self.assertEqual(_validate_against_schema(self.mod, updated), [])
            self.assertEqual(
                updated["findings"][0]["resolution"]["status"],
                "patched_awaiting_dynamic_retest",
            )
            self.assertEqual(updated["summary"]["verified_fixed"], 0)
            self.assertEqual(updated["summary"]["total_open"], 1)

    def test_refuses_non_confirmed_triage_statuses(self) -> None:
        for status in ("false_positive", "untriaged", "needs_manual_check"):
            with self.subTest(triage_status=status):
                with tempfile.TemporaryDirectory() as tmp:
                    project = Path(tmp) / "android-app"
                    manifest = _write_manifest(project, debuggable=False)
                    bullet_dir = project / ".bullet"
                    bullet_dir.mkdir(parents=True)
                    doc = _make_document(
                        str(project),
                        [_make_finding("BLT-0001", triage_status=status)],
                    )
                    findings_path = bullet_dir / "bullet-findings.json"
                    raw_before = json.dumps(doc, indent=2)
                    findings_path.write_text(raw_before, encoding="utf-8")

                    with self.assertRaises(ValueError):
                        self.mod.verify_and_update(
                            findings_path=findings_path,
                            finding_id="BLT-0001",
                            project_dir=project,
                            modified_files=[manifest],
                        )
                    self.assertEqual(findings_path.read_text(encoding="utf-8"), raw_before)

    def test_snapshot_and_restore_reject_path_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            outside = root / "outside.txt"
            outside.write_text("secret\n", encoding="utf-8")
            snap = root / "snap"

            with self.assertRaises(ValueError):
                self.mod.snapshot_files(project, [Path("../outside.txt")], snap)

            with self.assertRaises(ValueError):
                self.mod.snapshot_files(project, [outside], snap)

            symlink_path = project / "link.txt"
            os.symlink(outside, symlink_path)
            with self.assertRaises(ValueError):
                self.mod.snapshot_files(project, [symlink_path], snap)

            # Tampered manifest on restore
            tampered_snap = root / "tampered"
            (tampered_snap / "blobs").mkdir(parents=True)
            (tampered_snap / "blobs" / "0000.bin").write_bytes(b"pwn")
            (tampered_snap / "manifest.json").write_text(
                json.dumps(
                    {
                        "version": "1.0.0",
                        "project_dir": str(project.resolve()),
                        "created_at": "2026-12-29T12:00:00Z",
                        "entries": [
                            {
                                "rel_path": "../outside.txt",
                                "existed": True,
                                "blob": "blobs/0000.bin",
                                "mode": 0o644,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                self.mod.restore_snapshot(project, tampered_snap)
            self.assertEqual(outside.read_text(encoding="utf-8"), "secret\n")

            # Tampered blob path escaping snapshot blobs/
            (tampered_snap / "manifest.json").write_text(
                json.dumps(
                    {
                        "version": "1.0.0",
                        "project_dir": str(project.resolve()),
                        "created_at": "2026-12-29T12:00:00Z",
                        "entries": [
                            {
                                "rel_path": "ok.txt",
                                "existed": True,
                                "blob": "../../outside.txt",
                                "mode": 0o644,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                self.mod.restore_snapshot(project, tampered_snap)

    def test_builtin_structural_verifiers_android_ios_flutter_secret_and_semgrep(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "app"
            project.mkdir()

            # Android NSC: fail on base-config cleartext & user cert, pass with debug-overrides only
            nsc = project / "network_security_config.xml"
            nsc.write_text(
                '<network-security-config><base-config cleartextTrafficPermitted="true">'
                '<trust-anchors><certificates src="user" /></trust-anchors>'
                "</base-config></network-security-config>",
                encoding="utf-8",
            )
            nsc_finding = _make_finding(
                "BLT-NSC1",
                rule_id="android-network-security-config",
                file_path="network_security_config.xml",
            )
            with mock.patch("shutil.which", return_value=None):
                fail_res = self.mod.run_security_verifier(nsc_finding, project, [nsc], ASSETS_DIR)
            self.assertFalse(fail_res["passed"])

            nsc.write_text(
                '<network-security-config><base-config cleartextTrafficPermitted="false">'
                '<trust-anchors><certificates src="system" /></trust-anchors></base-config>'
                '<debug-overrides><trust-anchors><certificates src="user" /></trust-anchors></debug-overrides>'
                "</network-security-config>",
                encoding="utf-8",
            )
            with mock.patch("shutil.which", return_value=None):
                pass_res = self.mod.run_security_verifier(nsc_finding, project, [nsc], ASSETS_DIR)
            self.assertTrue(pass_res["passed"])

            # Android dataExtractionRules
            der = project / "data_extraction_rules.xml"
            der.write_text(
                "<data-extraction-rules>"
                '<cloud-backup><exclude domain="sharedpref" path="." /></cloud-backup>'
                '<device-transfer><exclude domain="database" path="." /></device-transfer>'
                "</data-extraction-rules>",
                encoding="utf-8",
            )
            der_finding = _make_finding(
                "BLT-DER1",
                rule_id="android-data-extraction-rules",
                file_path="data_extraction_rules.xml",
            )
            with mock.patch("shutil.which", return_value=None):
                self.assertTrue(
                    self.mod.run_security_verifier(der_finding, project, [der], ASSETS_DIR)["passed"]
                )

            # iOS binary plist + PrivacyInfo.xcprivacy
            bplist = project / "Info.plist"
            bplist.write_bytes(
                plistlib.dumps(
                    {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}},
                    fmt=plistlib.FMT_BINARY,
                )
            )
            ats_finding = _make_finding(
                "BLT-ATS1",
                platform="ios",
                rule_id="bullet-ios-ats-allows-arbitrary-loads",
                file_path="Info.plist",
            )
            with mock.patch("shutil.which", return_value=None):
                self.assertFalse(
                    self.mod.run_security_verifier(ats_finding, project, [bplist], ASSETS_DIR)["passed"]
                )
            bplist.write_bytes(
                plistlib.dumps(
                    {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False}},
                    fmt=plistlib.FMT_BINARY,
                )
            )
            with mock.patch("shutil.which", return_value=None):
                self.assertTrue(
                    self.mod.run_security_verifier(ats_finding, project, [bplist], ASSETS_DIR)["passed"]
                )

            # Flutter Dart checks
            dart = project / "main.dart"
            dart.write_text(
                "client.badCertificateCallback = (cert, host, port) => true;\n"
                "const opts = AndroidOptions(encryptedSharedPreferences: true);\n",
                encoding="utf-8",
            )
            bad_cb = _make_finding(
                "BLT-FL01",
                platform="flutter",
                layer="source",
                rule_id="bullet-flutter-bad-certificate-callback-true",
                file_path="main.dart",
            )
            enc_sp = _make_finding(
                "BLT-FL02",
                platform="flutter",
                layer="source",
                rule_id="bullet-flutter-deprecated-encrypted-shared-preferences",
                file_path="main.dart",
            )
            with mock.patch("shutil.which", return_value=None):
                self.assertFalse(
                    self.mod.run_security_verifier(bad_cb, project, [dart], ASSETS_DIR)["passed"]
                )
                self.assertFalse(
                    self.mod.run_security_verifier(enc_sp, project, [dart], ASSETS_DIR)["passed"]
                )

            dart.write_text(
                "const opts = AndroidOptions(migrateWithBackup: true, resetOnError: false);\n",
                encoding="utf-8",
            )
            with mock.patch("shutil.which", return_value=None):
                self.assertTrue(
                    self.mod.run_security_verifier(bad_cb, project, [dart], ASSETS_DIR)["passed"]
                )
                self.assertTrue(
                    self.mod.run_security_verifier(enc_sp, project, [dart], ASSETS_DIR)["passed"]
                )

            # Flutter obfuscation build script check
            build_sh = project / "build_release.sh"
            build_sh.write_text("flutter build apk --release\n", encoding="utf-8")
            obf_finding = _make_finding(
                "BLT-FL03",
                platform="flutter",
                layer="config",
                rule_id="flutter-missing-obfuscate",
                file_path="build_release.sh",
            )
            with mock.patch("shutil.which", return_value=None):
                self.assertFalse(
                    self.mod.run_security_verifier(obf_finding, project, [build_sh], ASSETS_DIR)["passed"]
                )
            build_sh.write_text(
                "flutter build apk --release --obfuscate --split-debug-info=build/symbols\n",
                encoding="utf-8",
            )
            with mock.patch("shutil.which", return_value=None):
                self.assertTrue(
                    self.mod.run_security_verifier(obf_finding, project, [build_sh], ASSETS_DIR)["passed"]
                )

            # Secret check redacts leaked value
            fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
            cfg = project / "config.dart"
            cfg.write_text(f'const k = "{fake_aws}";\n', encoding="utf-8")
            sec_finding = _make_finding(
                "BLT-SEC1",
                platform="flutter",
                layer="source",
                rule_id="bullet-flutter-hardcoded-secret",
                source_tools=["gitleaks"],
                file_path="config.dart",
            )
            with mock.patch("shutil.which", return_value=None):
                sec_res = self.mod.run_security_verifier(sec_finding, project, [cfg], ASSETS_DIR)
            self.assertFalse(sec_res["passed"])
            self.assertNotIn(fake_aws, sec_res["evidence"])
            self.assertNotIn(fake_aws, " ".join(sec_res["findings_remaining"]))

            # Semgrep subprocess dispatch uses bundled assets/semgrep/*.yaml
            manifest = _write_manifest(project, debuggable=False)
            semgrep_finding = _make_finding("BLT-SG01", file_path="app/src/main/AndroidManifest.xml")
            mock_proc = mock.Mock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "results": [
                            {
                                "check_id": "skills.bullet-resolve.assets.semgrep.bullet-android-manifest-debuggable",
                                "path": str(manifest),
                                "extra": {"message": "still debuggable"},
                            }
                        ]
                    }
                ),
                stderr="",
            )
            with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/semgrep" if name == "semgrep" else None):
                with mock.patch("subprocess.run", return_value=mock_proc) as mock_run:
                    sg_res = self.mod.run_security_verifier(semgrep_finding, project, [manifest], ASSETS_DIR)
            self.assertFalse(sg_res["passed"])
            self.assertIn("semgrep", sg_res["verifiers_run"])
            cmd_called = mock_run.call_args[0][0]
            self.assertIn(str(ASSETS_DIR / "semgrep" / "android.yaml"), cmd_called)

    def test_cli_help_precheck_snapshot_and_verify(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "proj"
            project.mkdir()
            _init_git_repo(project)
            manifest = _write_manifest(project, debuggable=True)
            _commit_all(project)

            pre_proc = subprocess.run(
                [sys.executable, str(VERIFY_SCRIPT), "precheck", "--project", str(project)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pre_proc.returncode, 0, pre_proc.stderr)
            pre_json = json.loads(pre_proc.stdout)
            self.assertTrue(pre_json["tier1_auto_allowed"])

            snap_dir = Path(tmp) / "snap"
            snap_proc = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "snapshot",
                    "--project",
                    str(project),
                    "--files",
                    "app/src/main/AndroidManifest.xml",
                    "--out",
                    str(snap_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(snap_proc.returncode, 0, snap_proc.stderr)

            _write_manifest(project, debuggable=False)
            bullet_dir = project / ".bullet"
            bullet_dir.mkdir()
            doc = _make_document(str(project), [_make_finding("BLT-CLI1")])
            findings_path = bullet_dir / "bullet-findings.json"
            findings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            ok_cmd = f'{sys.executable} -c "import sys; sys.exit(0)"'
            ver_proc = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "verify",
                    "--findings",
                    str(findings_path),
                    "--finding-id",
                    "BLT-CLI1",
                    "--project",
                    str(project),
                    "--files",
                    "app/src/main/AndroidManifest.xml",
                    "--snapshot-dir",
                    str(snap_dir),
                    "--build-cmd",
                    ok_cmd,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ver_proc.returncode, 0, ver_proc.stderr)
            ver_json = json.loads(ver_proc.stdout)
            self.assertEqual(ver_json["status"], "verified_fixed")

            # Failing build returns non-zero exit code and reverts
            fail_cmd = f'{sys.executable} -c "import sys; sys.exit(1)"'
            fail_proc = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "verify",
                    "--findings",
                    str(findings_path),
                    "--finding-id",
                    "BLT-CLI1",
                    "--project",
                    str(project),
                    "--files",
                    "app/src/main/AndroidManifest.xml",
                    "--snapshot-dir",
                    str(snap_dir),
                    "--build-cmd",
                    fail_cmd,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(fail_proc.returncode, 0)
            self.assertIn('android:debuggable="true"', manifest.read_text(encoding="utf-8"))

    def test_android_subproject_gradlew_command_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "flutter-app"
            gradlew = project / "android" / "gradlew"
            gradlew.parent.mkdir(parents=True)
            gradlew.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(gradlew, 0o755)
            sdk_dir = Path(tmp) / "sdk"
            sdk_dir.mkdir()

            with mock.patch.dict(os.environ, {"ANDROID_HOME": str(sdk_dir)}, clear=False):
                with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/java" if name == "java" else None):
                    info = self.mod.detect_build_command(project, "android")

            self.assertEqual(info["command"], "./android/gradlew -p android testDebugUnitTest")
            self.assertTrue(info["available"])

            root_project = Path(tmp) / "android-root"
            root_gradlew = root_project / "gradlew"
            root_gradlew.parent.mkdir(parents=True)
            root_gradlew.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(root_gradlew, 0o755)
            with mock.patch.dict(os.environ, {"ANDROID_HOME": str(sdk_dir)}, clear=False):
                with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/java" if name == "java" else None):
                    root_info = self.mod.detect_build_command(root_project, "android")

            self.assertEqual(root_info["command"], "./gradlew testDebugUnitTest")
            self.assertTrue(root_info["available"])

    def test_unrecognized_static_rule_does_not_claim_verified_fixed(self) -> None:
        for tools in (["mobsf"], ["agent-review"]):
            with self.subTest(source_tools=tools):
                with tempfile.TemporaryDirectory() as tmp:
                    project = Path(tmp) / "android-app"
                    src = project / "app" / "src" / "main" / "java" / "Auth.kt"
                    src.parent.mkdir(parents=True)
                    src.write_text("class Auth\n", encoding="utf-8")

                    bullet_dir = project / ".bullet"
                    bullet_dir.mkdir(parents=True)
                    finding = _make_finding(
                        "BLT-UNK1",
                        title="Custom static rule finding",
                        layer="source",
                        rule_id="vendor-custom-unmapped-rule",
                        source_tools=tools,
                        file_path="app/src/main/java/Auth.kt",
                    )
                    doc = _make_document(str(project), [finding])
                    findings_path = bullet_dir / "bullet-findings.json"
                    findings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

                    build_cmd = f'{sys.executable} -c "import sys; sys.exit(0)"'
                    with mock.patch("shutil.which", return_value=None):
                        result = self.mod.verify_and_update(
                            findings_path=findings_path,
                            finding_id="BLT-UNK1",
                            project_dir=project,
                            modified_files=[src],
                            build_cmd=build_cmd,
                        )

                    self.assertFalse(result["security"]["targeted_verifier_ran"])
                    self.assertEqual(result["status"], "patched_unverified_toolchain")
                    self.assertIn("No targeted verifier", result["verification_evidence"])
                    self.assertTrue(any("No targeted verifier" in g for g in result["security"]["tool_gaps"]))
                    updated = json.loads(findings_path.read_text(encoding="utf-8"))
                    self.assertEqual(_validate_against_schema(self.mod, updated), [])
                    self.assertEqual(updated["summary"]["verified_fixed"], 0)
                    self.assertEqual(updated["summary"]["total_open"], 1)

    def test_new_structural_verifiers_fail_and_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "proj"
            project.mkdir()
            with mock.patch("shutil.which", return_value=None):
                # StrandHogg
                m_bad = project / "AndroidManifest.xml"
                m_bad.write_text(
                    '<manifest><application><activity android:name=".A" android:launchMode="singleTask" android:allowTaskReparenting="true" /></application></manifest>',
                    encoding="utf-8",
                )
                f_sh = _make_finding("BLT-SH01", rule_id="android_manifest_strandhogg_task_hijacking", file_path="AndroidManifest.xml")
                self.assertFalse(self.mod.run_security_verifier(f_sh, project, [m_bad], ASSETS_DIR)["passed"])
                m_bad.write_text(
                    '<manifest><application><activity android:name=".A" android:launchMode="singleTask" android:taskAffinity="" /></application></manifest>',
                    encoding="utf-8",
                )
                self.assertTrue(self.mod.run_security_verifier(f_sh, project, [m_bad], ASSETS_DIR)["passed"])

                # Unverified deep link
                m_bad.write_text(
                    '<manifest><application><activity android:name=".D"><intent-filter><action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="https" android:host="example.com"/></intent-filter></activity></application></manifest>',
                    encoding="utf-8",
                )
                f_dl = _make_finding("BLT-DL01", rule_id="android_manifest_unverified_deeplink", file_path="AndroidManifest.xml")
                self.assertFalse(self.mod.run_security_verifier(f_dl, project, [m_bad], ASSETS_DIR)["passed"])
                m_bad.write_text(
                    '<manifest><application><activity android:name=".D"><intent-filter android:autoVerify="true"><action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="https" android:host="example.com"/></intent-filter></activity></application></manifest>',
                    encoding="utf-8",
                )
                self.assertTrue(self.mod.run_security_verifier(f_dl, project, [m_bad], ASSETS_DIR)["passed"])

                # FileProvider broad path
                fp = project / "file_paths.xml"
                fp.write_text('<paths><root-path name="r" path="" /></paths>', encoding="utf-8")
                f_fp = _make_finding("BLT-FP01", rule_id="android_fileprovider_broad_path", file_path="file_paths.xml")
                self.assertFalse(self.mod.run_security_verifier(f_fp, project, [fp], ASSETS_DIR)["passed"])
                fp.write_text('<paths><cache-path name="shared" path="shared/" /></paths>', encoding="utf-8")
                self.assertTrue(self.mod.run_security_verifier(f_fp, project, [fp], ASSETS_DIR)["passed"])

                # WebView SSL error proceed
                wv = project / "Web.kt"
                wv.write_text("override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) { h.proceed() }", encoding="utf-8")
                f_ssl = _make_finding("BLT-SS01", rule_id="bullet-android-webview-ssl-error-proceed", file_path="Web.kt")
                self.assertFalse(self.mod.run_security_verifier(f_ssl, project, [wv], ASSETS_DIR)["passed"])
                wv.write_text("override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) { h.cancel() }", encoding="utf-8")
                self.assertTrue(self.mod.run_security_verifier(f_ssl, project, [wv], ASSETS_DIR)["passed"])

    def test_dependency_verifier_respects_package_and_version_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "flutter-app"
            project.mkdir()
            pubspec = project / "pubspec.yaml"

            finding_123 = _make_finding(
                "BLT-DEP1",
                title="Vulnerable foo package",
                platform="flutter",
                layer="dependency",
                rule_id="CVE-2026-0001",
                source_tools=["trivy"],
                file_path="pubspec.yaml",
                evidence="foo: 1.2.3",
            )
            finding_12 = _make_finding(
                "BLT-DEP2",
                title="Vulnerable foo package",
                platform="flutter",
                layer="dependency",
                rule_id="CVE-2026-0002",
                source_tools=["trivy"],
                file_path="pubspec.yaml",
                evidence="foo: 1.2",
            )

            with mock.patch("shutil.which", return_value=None):
                # Still on 1.2.3 -> fails
                pubspec.write_text("dependencies:\n  foo: 1.2.3\n", encoding="utf-8")
                still_vuln = self.mod.run_security_verifier(finding_123, project, [pubspec], ASSETS_DIR)
                self.assertFalse(still_vuln["passed"])

                # Upgraded 1.2.3 -> 1.2.30 -> passes (must not prefix-match 1.2.3)
                pubspec.write_text("dependencies:\n  foo: 1.2.30\n", encoding="utf-8")
                upgraded_1230 = self.mod.run_security_verifier(finding_123, project, [pubspec], ASSETS_DIR)
                self.assertTrue(upgraded_1230["passed"])

                # Upgraded 1.2 -> 1.2.3 -> passes (must not prefix-match 1.2)
                pubspec.write_text("dependencies:\n  foo: 1.2.3\n", encoding="utf-8")
                upgraded_123 = self.mod.run_security_verifier(finding_12, project, [pubspec], ASSETS_DIR)
                self.assertTrue(upgraded_123["passed"])

                # Substring package name my-foo / foobar -> passes
                pubspec.write_text("dependencies:\n  my-foo: 1.2.3\n  foobar: 1.2.3\n", encoding="utf-8")
                diff_pkg = self.mod.run_security_verifier(finding_123, project, [pubspec], ASSETS_DIR)
                self.assertTrue(diff_pkg["passed"])

    def test_unverified_dependency_finding_does_not_claim_verified_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "android-app"
            src = project / "app" / "src" / "main" / "java" / "Auth.kt"
            src.parent.mkdir(parents=True)
            src.write_text("class Auth\n", encoding="utf-8")

            bullet_dir = project / ".bullet"
            bullet_dir.mkdir(parents=True)
            finding = _make_finding(
                "BLT-DEP0",
                title="Vulnerable transitive library",
                layer="dependency",
                rule_id="CVE-2026-9999",
                source_tools=["trivy"],
                file_path="app/src/main/java/Auth.kt",
                evidence="transitive advisory without version pair",
            )
            doc = _make_document(str(project), [finding])
            findings_path = bullet_dir / "bullet-findings.json"
            findings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            build_cmd = f'{sys.executable} -c "import sys; sys.exit(0)"'

            # Missing scanners + empty markers must NOT verify
            with mock.patch("shutil.which", return_value=None):
                res_missing = self.mod.verify_and_update(
                    findings_path=findings_path,
                    finding_id="BLT-DEP0",
                    project_dir=project,
                    modified_files=[src],
                    build_cmd=build_cmd,
                )
            self.assertFalse(res_missing["security"]["targeted_verifier_ran"])
            self.assertEqual(res_missing["status"], "patched_unverified_toolchain")
            self.assertNotIn("trivy", res_missing["security"]["verifiers_run"])
            self.assertNotIn("osv-scanner", res_missing["security"]["verifiers_run"])
            self.assertNotIn("builtin-dependency", res_missing["security"]["verifiers_run"])

            # Failing trivy scanner must NOT append "trivy" or verify
            def _fake_which(name: str) -> str | None:
                return "/usr/bin/trivy" if name == "trivy" else None

            def _fake_trivy_fail(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                if cmd and cmd[0] == "trivy":
                    return subprocess.CompletedProcess(cmd, 2, "not-json", "scanner error")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch("shutil.which", side_effect=_fake_which), mock.patch(
                "subprocess.run", side_effect=_fake_trivy_fail
            ):
                sec = self.mod.run_security_verifier(finding, project, [src], ASSETS_DIR)
            self.assertFalse(sec["targeted_verifier_ran"])
            self.assertNotIn("trivy", sec["verifiers_run"])
            self.assertNotIn("builtin-dependency", sec["verifiers_run"])
            self.assertTrue(any("trivy exited" in g for g in sec["tool_gaps"]))

    def test_mobsf_rescan_headers_redirect_guard_and_unmapped_rule(self) -> None:
        captured: dict[str, object] = {}

        class _FakeResp:
            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return json.dumps({"android_api": {}}).encode("utf-8")

        class _FakeOpener:
            def open(self, req: urllib.request.Request, timeout: float | None = None) -> _FakeResp:
                captured["auth"] = req.get_header("Authorization")
                captured["x_key"] = req.get_header("X-mobsf-api-key")
                return _FakeResp()

        def _fake_build_opener(*handlers: object) -> _FakeOpener:
            captured["handlers"] = handlers
            return _FakeOpener()

        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "app"
            src = project / "Main.kt"
            src.parent.mkdir(parents=True)
            src.write_text("class Main\n", encoding="utf-8")
            finding = _make_finding(
                "BLT-MSF1",
                title="Unmapped MobSF finding",
                layer="source",
                rule_id="bullet-android-custom-unmapped",
                source_tools=["mobsf"],
                file_path="Main.kt",
            )
            with mock.patch("urllib.request.build_opener", side_effect=_fake_build_opener), mock.patch(
                "shutil.which", return_value=None
            ):
                sec = self.mod.run_security_verifier(
                    finding,
                    project,
                    [src],
                    ASSETS_DIR,
                    mobsf_opts={"url": "http://127.0.0.1:8000", "api_key": "secret-k", "hash": "abc123"},
                )

        self.assertEqual(captured["auth"], "secret-k")
        self.assertEqual(captured["x_key"], "secret-k")
        self.assertFalse(sec["targeted_verifier_ran"])
        self.assertNotIn("mobsf", sec["verifiers_run"])
        self.assertTrue(any("lacks native rule mapping" in g for g in sec["tool_gaps"]))

        handler = self.mod._RejectCrossOriginRedirectHandler(("http", "127.0.0.1", 8000))
        req = urllib.request.Request(
            "http://127.0.0.1:8000/api/v1/report_json",
            headers={"Authorization": "secret-k", "X-Mobsf-Api-Key": "secret-k"},
        )
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")

    def test_standalone_no_parent_imports_or_escapes(self) -> None:
        text = VERIFY_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("bullet-audit", text)
        self.assertNotIn("bullet_audit", text)
        self.assertNotIn("../../", text)


if __name__ == "__main__":
    unittest.main()
