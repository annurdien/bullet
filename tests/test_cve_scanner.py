from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
import zlib

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "bullet-audit" / "scripts" / "cve_scanner.py"


def _load_cve_scanner():
    spec = importlib.util.spec_from_file_location("bullet_cve_scanner", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cve_scanner = _load_cve_scanner()


class TestCveScanner(unittest.TestCase):
    def test_extract_android_apk_sbom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "sample.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("META-INF/androidx.webkit_webkit.version", "1.8.0\n")
                zf.writestr(
                    "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties",
                    "groupId=com.squareup.okhttp3\nartifactId=okhttp\nversion=4.11.0\n",
                )
                zf.writestr("lib/arm64-v8a/libcrypto.so", b"\x7fELF\x00\x00OpenSSL 1.1.1k  25 Mar 2021\x00")
                zf.writestr(
                    "assets/flutter_assets/NOTICES.Z",
                    zlib.compress(b"dio 5.3.2\n--------------------------------------------------------------------------------\n"),
                )
            bom, native_files, gaps = cve_scanner.extract_binary_sbom(apk, Path(tmp) / "work", extract_native=True)
            self.assertEqual(bom["bomFormat"], "CycloneDX")
            self.assertEqual(bom["specVersion"], "1.5")
            purls = {c["purl"] for c in bom["components"]}
            self.assertIn("pkg:maven/androidx.webkit/webkit@1.8.0", purls)
            self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp@4.11.0", purls)
            self.assertIn("pkg:generic/openssl@1.1.1k", purls)
            self.assertIn("pkg:pub/dio@5.3.2", purls)
            self.assertEqual(len(native_files), 1)
            self.assertEqual(gaps, [])

    def test_extract_ios_ipa_sbom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ipa = Path(tmp) / "sample.ipa"
            plist_bytes = plistlib.dumps(
                {
                    "CFBundleIdentifier": "org.alamofire.Alamofire",
                    "CFBundleName": "Alamofire",
                    "CFBundleShortVersionString": "5.6.4",
                },
                fmt=plistlib.FMT_BINARY,
            )
            with zipfile.ZipFile(ipa, "w") as zf:
                zf.writestr("Payload/Demo.app/Frameworks/Alamofire.framework/Info.plist", plist_bytes)
                zf.writestr("Payload/Demo.app/Frameworks/Alamofire.framework/Alamofire", b"\xfe\xed\xfa\xcf")
            bom, _native, gaps = cve_scanner.extract_binary_sbom(ipa, Path(tmp) / "work")
            purls = {c["purl"] for c in bom["components"]}
            self.assertIn("pkg:cocoapods/org.alamofire.Alamofire@5.6.4", purls)
            self.assertEqual(gaps, [])

    def test_parse_and_deduplicate_cves(self) -> None:
        grype_payload = {
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2023-4863",
                        "severity": "Critical",
                        "description": "Heap buffer overflow in libwebp.",
                        "cvss": [{"metrics": {"baseScore": 8.8}}],
                        "fix": {"versions": ["1.3.2"]},
                    },
                    "artifact": {
                        "name": "libwebp",
                        "version": "1.3.1",
                        "locations": [{"path": "lib/arm64-v8a/libwebp.so"}],
                    },
                }
            ]
        }
        trivy_payload = {
            "Results": [
                {
                    "Target": "sbom.cdx.json",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2023-4863",
                            "PkgName": "libwebp",
                            "InstalledVersion": "1.3.1",
                            "FixedVersion": "1.3.2",
                            "Severity": "HIGH",
                            "CVSS": {"nvd": {"V3Score": 8.8}},
                            "Title": "libwebp heap buffer overflow",
                        }
                    ],
                }
            ]
        }
        osv_payload = {
            "results": [
                {
                    "source": {"path": "pubspec.lock"},
                    "packages": [
                        {
                            "package": {"name": "http", "version": "0.13.0"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-aaaa-bbbb-cccc",
                                    "aliases": ["CVE-2024-0001"],
                                    "summary": "Header injection",
                                    "affected": [{"ranges": [{"events": [{"fixed": "1.1.0"}]}]}],
                                    "database_specific": {"severity": "MEDIUM"},
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        cbt_payload = [
            {
                "product": "openssl",
                "version": "1.1.1k",
                "cve_number": "CVE-2022-0778",
                "severity": "HIGH",
                "score": "7.5",
                "paths": "/tmp/libcrypto.so",
            }
        ]

        combined = (
            cve_scanner.parse_grype_json(grype_payload, artifact="app.apk")
            + cve_scanner.parse_trivy_json(trivy_payload, artifact="app.apk")
            + cve_scanner.parse_osv_json(osv_payload)
            + cve_scanner.parse_cve_bin_tool_json(cbt_payload, artifact="app.apk")
        )
        deduped = cve_scanner.deduplicate_cve_findings(combined)
        self.assertEqual(len(deduped), 3)
        webp = next(f for f in deduped if f["rule_id"] == "cve:CVE-2023-4863")
        self.assertEqual(webp["source_tools"], ["grype", "trivy"])
        self.assertEqual(webp["severity"], "critical")
        osv_item = next(f for f in deduped if f["rule_id"] == "cve:CVE-2024-0001")
        self.assertIn("1.1.0", osv_item["remediation"])
        cbt_item = next(f for f in deduped if f["rule_id"] == "cve:CVE-2022-0778")
        self.assertEqual(cbt_item["layer"], "binary")

    def test_missing_tools_record_gaps_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "empty.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("META-INF/androidx.core_core.version", "1.10.0\n")
                zf.writestr("lib/arm64-v8a/libsample.so", b"\x7fELF\x00\x00sample\x00")
            with mock.patch.object(cve_scanner.shutil, "which", return_value=None):
                res = cve_scanner.run_cve_scan(
                    binaries=[apk],
                    depth="deep",
                    sbom_out=Path(tmp) / "sbom.cdx.json",
                    work_dir=Path(tmp) / "work",
                )
            self.assertEqual(res["tool"], "cve_scanner")
            self.assertEqual(res["components_count"], 1)
            self.assertTrue((Path(tmp) / "sbom.cdx.json").is_file())
            self.assertTrue(any("grype" in g for g in res["gaps"]))
            self.assertTrue(any("cve-bin-tool" in g for g in res["gaps"]))

    def test_quick_depth_skips_cve_scan(self) -> None:
        res = cve_scanner.run_cve_scan(binaries=[], depth="quick")
        self.assertEqual(res["findings"], [])
        self.assertTrue(any("depth=quick" in g for g in res["gaps"]))

    def test_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--sbom-out", proc.stdout)

    def test_syft_merges_once_no_third_scan_and_timeout_skips_retries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk1 = Path(tmp) / "one.apk"
            apk2 = Path(tmp) / "two.apk"
            for p, ver in ((apk1, "1.0.0"), (apk2, "2.0.0")):
                with zipfile.ZipFile(p, "w") as zf:
                    zf.writestr("META-INF/androidx.core_core.version", f"{ver}\n")
            src_dir = Path(tmp) / "src"
            src_dir.mkdir()

            seen_cmds: list[list[str]] = []

            def fake_run(cmd, capture_output=True, text=True, timeout=180, check=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                tool = cmd_list[0]
                if tool == "syft":
                    return subprocess.CompletedProcess(
                        cmd_list,
                        0,
                        stdout=json.dumps(
                            {
                                "bomFormat": "CycloneDX",
                                "specVersion": "1.5",
                                "components": [
                                    {
                                        "type": "library",
                                        "name": "syft-lib",
                                        "version": "0.1.0",
                                        "purl": "pkg:generic/syft-lib@0.1.0",
                                    }
                                ],
                            }
                        ),
                        stderr="",
                    )
                if tool == "grype":
                    raise subprocess.TimeoutExpired(cmd_list, timeout)
                if tool == "trivy":
                    return subprocess.CompletedProcess(cmd_list, 0, stdout=json.dumps({"Results": []}), stderr="")
                if tool == "osv-scanner":
                    return subprocess.CompletedProcess(cmd_list, 0, stdout=json.dumps({"results": []}), stderr="")
                return subprocess.CompletedProcess(cmd_list, 0, stdout="", stderr="")

            with mock.patch.object(cve_scanner.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"):
                with mock.patch.object(cve_scanner.subprocess, "run", side_effect=fake_run):
                    res = cve_scanner.run_cve_scan(
                        target=src_dir,
                        binaries=[apk1, apk2],
                        depth="standard",
                        sbom_out=Path(tmp) / "sbom.cdx.json",
                        work_dir=Path(tmp) / "work",
                    )

            # grype timed out on apk1, so it must NOT be retried on apk2 or source.
            grype_calls = [c for c in seen_cmds if c[0] == "grype"]
            self.assertEqual(len(grype_calls), 1)
            self.assertTrue(any("grype db update" in g for g in res["gaps"]))

            # trivy must run once per binary + once for source (NO redundant combined-binaries scan).
            trivy_sbom_calls = [c for c in seen_cmds if c[:2] == ["trivy", "sbom"]]
            self.assertEqual(len(trivy_sbom_calls), 2)

            # osv-scanner source scan must use v2 `scan source` subcommand.
            osv_src_calls = [c for c in seen_cmds if c[:3] == ["osv-scanner", "scan", "source"] and "-r" in c]
            self.assertEqual(len(osv_src_calls), 1)

            # syft component was merged into the per-binary SBOM before scanning.
            sbom_0 = json.loads((Path(tmp) / "work" / "sbom_0.cdx.json").read_text(encoding="utf-8"))
            self.assertIn("pkg:generic/syft-lib@0.1.0", {c["purl"] for c in sbom_0["components"]})


if __name__ == "__main__":
    unittest.main()
