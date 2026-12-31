from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "bullet-audit" / "scripts" / "deep_engines.py"


def _load_deep_engines():
    spec = importlib.util.spec_from_file_location("bullet_deep_engines", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


deep_engines = _load_deep_engines()


class TestDeepEngines(unittest.TestCase):
    def test_collect_jadx_app_targets_skips_libraries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sources"
            (root / "androidx" / "core").mkdir(parents=True)
            (root / "androidx" / "core" / "Foo.java").write_text("class Foo {}", encoding="utf-8")
            (root / "com" / "google" / "firebase").mkdir(parents=True)
            (root / "com" / "google" / "firebase" / "Bar.java").write_text("class Bar {}", encoding="utf-8")
            (root / "com" / "acme" / "banking").mkdir(parents=True)
            (root / "com" / "acme" / "banking" / "MainActivity.java").write_text("class MainActivity {}", encoding="utf-8")
            targets = deep_engines.collect_jadx_app_targets(root)
            rel_targets = [t.relative_to(root).as_posix() for t in targets]
            self.assertEqual(rel_targets, ["com/acme"])

    def test_parse_semgrep_jadx_replaces_requires_login_with_source_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sources"
            java_file = root / "com" / "acme" / "ZipHelper.java"
            java_file.parent.mkdir(parents=True)
            java_file.write_text(
                "class ZipHelper {\n  void u(ZipEntry e) {\n    new File(dir, e.getName());\n  }\n}\n",
                encoding="utf-8",
            )
            sg_data = {
                "results": [
                    {
                        "check_id": "bullet-android-zip-slip-taint",
                        "path": str(java_file),
                        "start": {"line": 3},
                        "end": {"line": 3},
                        "extra": {
                            "severity": "ERROR",
                            "lines": "requires login",
                            "message": "Archive entry name flows into a File without checking getCanonicalPath. Fix it.",
                            "metadata": {"masvs": "MASVS-CODE-4", "maswe": "MASWE-0032", "cwe": "CWE-22"},
                        },
                    }
                ]
            }
            findings = deep_engines.parse_semgrep_jadx_json(sg_data, root, "demo.apk")
            self.assertEqual(len(findings), 1)
            self.assertNotIn("requires login", findings[0]["evidence"])
            self.assertIn("new File(dir, e.getName());", findings[0]["evidence"])
            self.assertEqual(
                findings[0]["title"],
                "Archive entry name flows into a File without checking getCanonicalPath (decompiled APK)",
            )

    def test_parse_mariana_trench_jsonl(self) -> None:
        payload = json.dumps(
            {
                "issue": {
                    "code": 1001,
                    "name": "Intent Redirection / Hijacking",
                    "callable": "Lcom/acme/ProxyActivity;->onCreate(Landroid/os/Bundle;)V",
                    "position": {"path": "ProxyActivity.java", "line": 42},
                    "message": "Untrusted intent flows into startActivity.",
                }
            }
        )
        findings = deep_engines.parse_mariana_trench_issues(payload, "demo.apk")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source_tool"], "mariana-trench")
        self.assertEqual(findings[0]["location"]["component"], "com.acme.ProxyActivity")
        self.assertEqual(findings[0]["masvs"], "MASVS-PLATFORM-1")

    def test_parse_quark_and_oxo_json(self) -> None:
        quark_data = {
            "crimes": [
                {"crime": "High confidence dynamic dex load", "confidence": "85%", "rule": "0001_dex"},
                {"crime": "Low confidence noise", "confidence": "20%", "rule": "0002_noise"},
            ]
        }
        q_findings = deep_engines.parse_quark_json(quark_data, "demo.apk")
        self.assertEqual(len(q_findings), 1)
        self.assertEqual(q_findings[0]["severity"], "medium")

        oxo_data = {
            "vulnerabilities": [
                {
                    "title": "Exported Activity Hijack",
                    "risk_rating": "high",
                    "technical_detail": "Activity accepts external intents.",
                    "recommendation": "Set exported=false.",
                }
            ]
        }
        o_findings = deep_engines.parse_oxo_json(oxo_data, "demo.apk")
        self.assertEqual(len(o_findings), 1)
        self.assertEqual(o_findings[0]["source_tool"], "oxo")

    def test_missing_tools_degrade_to_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "sample.apk"
            apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            with mock.patch.object(deep_engines.shutil, "which", return_value=None):
                res = deep_engines.run_deep_engines(binary_path=apk, depth="deep", enable_oxo=True)
            self.assertEqual(res["engines_run"], [])
            self.assertEqual(res["findings"], [])
            self.assertTrue(any("jadx" in g for g in res["gaps"]))
            self.assertTrue(any("mariana-trench" in g for g in res["gaps"]))
            self.assertTrue(any("quark" in g for g in res["gaps"]))
            self.assertTrue(any("oxo" in g for g in res["gaps"]))

    def test_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--enable-oxo", proc.stdout)


if __name__ == "__main__":
    unittest.main()
