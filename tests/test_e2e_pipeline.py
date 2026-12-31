"""End-to-end synthetic pipeline test across Bullet skills."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
AUDIT = REPO_ROOT / "skills" / "bullet-audit" / "scripts"
RESOLVE = REPO_ROOT / "skills" / "bullet-resolve" / "scripts"
REPORT = REPO_ROOT / "skills" / "bullet-report" / "scripts"
SCHEMA = REPO_ROOT / "skills" / "bullet-audit" / "assets" / "bullet-findings.schema.json"


class TestEndToEndPipeline(unittest.TestCase):
    def test_full_synthetic_pipeline_waivers_delta_verify_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = root / ".bullet"
            raw_dir = out_dir / "raw"
            raw_dir.mkdir(parents=True)

            # Minimal synthetic APK archive for binary_inspect.
            apk_path = root / "sample.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr(
                    "AndroidManifest.xml",
                    '<?xml version="1.0" encoding="utf-8"?>'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">'
                    '<application android:debuggable="true" android:allowBackup="true" />'
                    "</manifest>",
                )

            bin_out = raw_dir / "binary.json"
            proc_bin = subprocess.run(
                [sys.executable, str(AUDIT / "binary_inspect.py"), "--file", str(apk_path), "--out", str(bin_out), "--work", str(out_dir / "work")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bin.returncode, 0, proc_bin.stderr)

            # Add synthetic findings envelope covering waiver active, waiver expired, and high confirmed.
            env_out = raw_dir / "synthetic.json"
            env_out.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "rule_id": "rule-active-waiver",
                                "title": "Accepted legacy flag",
                                "severity": "medium",
                                "confidence": "high",
                                "platform": "android",
                                "layer": "config",
                                "masvs": "MASVS-STORAGE-2",
                                "maswe": "MASWE-0006",
                                "cwe": "CWE-530",
                                "location": {"file": "AndroidManifest.xml", "start_line": 2},
                                "evidence": "allowBackup=true",
                                "triage": {"status": "confirmed", "rationale": "Confirmed"},
                                "remediation": {"summary": "Disable allowBackup."},
                            },
                            {
                                "rule_id": "rule-expired-waiver",
                                "title": "=CMD('calc') expired risk",
                                "severity": "high",
                                "confidence": "high",
                                "platform": "android",
                                "layer": "config",
                                "masvs": "MASVS-NETWORK-1",
                                "maswe": "MASWE-0026",
                                "cwe": "CWE-319",
                                "location": {"file": "AndroidManifest.xml", "start_line": 3},
                                "evidence": "token=ghp_1234567890abcdefghijklmnop",
                                "triage": {"status": "confirmed", "rationale": "Confirmed"},
                                "remediation": {"summary": "Disable cleartext."},
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )

            draft = out_dir / "bullet-findings.draft.json"
            proc_draft = subprocess.run(
                [
                    sys.executable,
                    str(AUDIT / "normalize_findings.py"),
                    "--phase",
                    "draft",
                    "--target",
                    str(apk_path),
                    "--inputs",
                    str(bin_out),
                    str(env_out),
                    "--out",
                    str(draft),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_draft.returncode, 0, proc_draft.stderr)

            # Confirm all draft findings via triage overlay.
            draft_doc = json.loads(draft.read_text(encoding="utf-8"))
            triage_map = {f["id"]: {"status": "confirmed", "rationale": "Confirmed in E2E"} for f in draft_doc["findings"]}
            triage_path = out_dir / "triage.json"
            triage_path.write_text(json.dumps(triage_map), encoding="utf-8")

            ignore_path = root / ".bulletignore"
            ignore_path.write_text(
                json.dumps(
                    {
                        "waivers": [
                            {"rule_id": "rule-active-waiver", "reason": "Tracked Q2", "approved_by": "Lead", "expires_on": "2099-01-01"},
                            {"rule_id": "rule-expired-waiver", "reason": "Expired test", "approved_by": "Lead", "expires_on": "2020-01-01"},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            baseline_path = root / "baseline.json"
            baseline_path.write_text(json.dumps({"schema_version": "1.1.0", "findings": []}), encoding="utf-8")

            # Finalize with --fail-on high should return exit code 2 (expired waiver remains active).
            proc_fin = subprocess.run(
                [
                    sys.executable,
                    str(AUDIT / "normalize_findings.py"),
                    "--phase",
                    "finalize",
                    "--draft",
                    str(draft),
                    "--triage",
                    str(triage_path),
                    "--out-dir",
                    str(out_dir),
                    "--schema",
                    str(SCHEMA),
                    "--ignore-file",
                    str(ignore_path),
                    "--baseline",
                    str(baseline_path),
                    "--fail-on",
                    "high",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_fin.returncode, 2, msg=proc_fin.stderr or proc_fin.stdout)
            findings_path = out_dir / "bullet-findings.json"
            final_doc = json.loads(findings_path.read_text(encoding="utf-8"))
            self.assertEqual(final_doc.get("waivers_applied"), 1)
            self.assertNotIn("ghp_1234567890", findings_path.read_text(encoding="utf-8"))

            # Test verify_fix escalate on a finding marked tier-3-human.
            esc_target = next(f for f in final_doc["findings"] if f["rule_id"] == "rule-expired-waiver")
            esc_target["fixability"] = "tier-3-human"
            findings_path.write_text(json.dumps(final_doc), encoding="utf-8")
            proc_esc = subprocess.run(
                [
                    sys.executable,
                    str(RESOLVE / "verify_fix.py"),
                    "escalate",
                    "--findings",
                    str(findings_path),
                    "--finding-id",
                    esc_target["id"],
                    "--reason",
                    "Needs backend rotation",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_esc.returncode, 0, proc_esc.stderr)

            # Generate full report + HTML + CSV + SARIF + Markdown with --strict-copy.
            pdf_out = out_dir / "report.pdf"
            csv_out = out_dir / "report.csv"
            sarif_out = out_dir / "report.sarif"
            md_out = out_dir / "report.md"
            proc_rep = subprocess.run(
                [
                    sys.executable,
                    str(REPORT / "generate_report.py"),
                    "--findings",
                    str(findings_path),
                    "--out",
                    str(pdf_out),
                    "--baseline",
                    str(baseline_path),
                    "--html",
                    "--export-csv",
                    str(csv_out),
                    "--export-sarif",
                    str(sarif_out),
                    "--export-md",
                    str(md_out),
                    "--engine",
                    "stdlib",
                    "--strict-copy",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_rep.returncode, 0, proc_rep.stderr)
            pdf_bytes = pdf_out.read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
            self.assertIn(b"/Outlines", pdf_bytes)
            self.assertIn("'=CMD", csv_out.read_text(encoding="utf-8"))
            sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertIn("Retest Delta", md_out.read_text(encoding="utf-8"))
            html_text = pdf_out.with_suffix(".html").read_text(encoding="utf-8")
            self.assertIn("Content-Security-Policy", html_text)
            self.assertIn("Retest Delta and Attestation", html_text)


if __name__ == "__main__":
    unittest.main()
