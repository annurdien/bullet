from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "bullet-audit" / "scripts"
BINARY_INSPECT_PATH = SCRIPTS_DIR / "binary_inspect.py"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

for _p in (str(SCRIPTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import binary_inspect  # noqa: E402
from tests.fixtures.synthetic_builders import (  # noqa: E402
    build_android_manifest_xml,
    build_ios_info_plist,
    build_mobileprovision_bytes,
    build_network_security_config_xml,
    build_synthetic_aab,
    build_synthetic_apk,
    build_synthetic_apks,
    build_synthetic_ipa,
    build_synthetic_xapk,
    make_zip_bytes,
)


def _assert_finding_shape(tc: unittest.TestCase, finding: dict) -> None:
    for key in (
        "rule_id",
        "title",
        "severity",
        "confidence",
        "platform",
        "layer",
        "description",
        "evidence",
        "location",
        "source_tool",
    ):
        tc.assertIn(key, finding, f"missing key {key} in finding {finding}")
    tc.assertEqual(finding["source_tool"], "binary_inspect")
    loc = finding["location"]
    for loc_key in ("file", "symbol", "component", "artifact"):
        tc.assertIn(loc_key, loc, f"missing location.{loc_key} in finding {finding}")


class TestAndroidManifestAndNSC(unittest.TestCase):
    def test_vulnerable_manifest_skips_launcher_activity(self) -> None:
        xml_text = build_android_manifest_xml(
            debuggable=True,
            allow_backup=True,
            uses_cleartext=True,
            include_launcher=True,
            launcher_exported=True,
            exported_components=[
                {"tag": "activity", "name": ".DeepLinkActivity", "exported": True},
                {"tag": "service", "name": ".SyncService", "exported": True},
                {"tag": "receiver", "name": ".AlarmReceiver", "exported": True},
                {
                    "tag": "provider",
                    "name": ".DataProvider",
                    "exported": True,
                    "authorities": "com.example.demo.provider",
                },
                {
                    "tag": "service",
                    "name": ".ProtectedService",
                    "exported": True,
                    "permission": "com.example.demo.BIND",
                },
                {
                    "tag": "activity",
                    "name": ".InternalActivity",
                    "exported": False,
                },
                {
                    "tag": "provider",
                    "name": ".ReadOnlyProtectedProvider",
                    "exported": True,
                    "readPermission": "com.example.demo.READ",
                },
                {
                    "tag": "provider",
                    "name": ".FullyProtectedProvider",
                    "exported": True,
                    "readPermission": "com.example.demo.READ",
                    "writePermission": "com.example.demo.WRITE",
                },
            ],
        )

        findings = binary_inspect.analyze_android_manifest_xml(xml_text)
        for item in findings:
            _assert_finding_shape(self, item)

        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("android_manifest_debuggable", rule_ids)
        self.assertIn("android_manifest_allow_backup", rule_ids)
        self.assertIn("android_manifest_missing_data_extraction_rules", rule_ids)
        self.assertIn("android_manifest_cleartext_traffic", rule_ids)

        exported_components = {
            f["location"]["component"]
            for f in findings
            if f["rule_id"].startswith("android_manifest_exported_")
        }
        self.assertIn(".DeepLinkActivity", exported_components)
        self.assertIn(".SyncService", exported_components)
        self.assertIn(".AlarmReceiver", exported_components)
        self.assertIn(".DataProvider", exported_components)
        self.assertIn(".ReadOnlyProtectedProvider", exported_components)
        self.assertNotIn(".MainActivity", exported_components)
        self.assertNotIn(".ProtectedService", exported_components)
        self.assertNotIn(".InternalActivity", exported_components)
        self.assertNotIn(".FullyProtectedProvider", exported_components)

    def test_safe_manifest_has_no_findings(self) -> None:
        xml_text = build_android_manifest_xml(
            debuggable=False,
            allow_backup=False,
            uses_cleartext=False,
            include_launcher=True,
            launcher_exported=True,
            exported_components=[
                {"tag": "service", "name": ".PrivateService", "exported": False},
            ],
        )
        findings = binary_inspect.analyze_android_manifest_xml(xml_text)
        self.assertEqual(findings, [])

    def test_network_security_config_findings_and_debug_override_ignored(self) -> None:
        xml_text = build_network_security_config_xml(
            cleartext_base=True,
            trust_user_certs=True,
            domain_cleartext=["api.example.com", "localhost"],
            pin_set=["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
            pin_expiration=None,
            debug_override_user_certs=True,
        )
        findings = binary_inspect.analyze_network_security_config(xml_text)
        for item in findings:
            _assert_finding_shape(self, item)

        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("android_nsc_base_cleartext_permitted", rule_ids)
        self.assertIn("android_nsc_base_trust_user_certs", rule_ids)
        self.assertIn("android_nsc_domain_cleartext_permitted", rule_ids)
        self.assertIn("android_nsc_pin_set_no_expiration", rule_ids)

        domain_findings = [
            f for f in findings if f["rule_id"] == "android_nsc_domain_cleartext_permitted"
        ]
        self.assertEqual(len(domain_findings), 1)
        self.assertIn("api.example.com", domain_findings[0]["evidence"])
        self.assertNotIn("localhost", domain_findings[0]["evidence"])

        # Debug override alone should not produce a finding.
        debug_only = build_network_security_config_xml(
            cleartext_base=False,
            trust_user_certs=False,
            debug_override_user_certs=True,
        )
        self.assertEqual(binary_inspect.analyze_network_security_config(debug_only), [])


class TestIOSPlistAndEntitlements(unittest.TestCase):
    def test_ios_info_plist_findings(self) -> None:
        plist_data = build_ios_info_plist(
            allows_arbitrary_loads=True,
            allows_arbitrary_loads_in_web_content=True,
            exception_domains={
                "insecure.example.com": {
                    "NSIncludesSubdomains": True,
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                    "NSExceptionMinimumTLSVersion": "TLSv1.0",
                },
                "strict.example.com": {
                    "NSExceptionMinimumTLSVersion": "TLSv1.2",
                    "NSExceptionRequiresForwardSecrecy": True,
                },
            },
            url_schemes=["myapp", "myapp-auth"],
            file_sharing_enabled=True,
        )
        findings = binary_inspect.analyze_ios_info_plist(
            plist_data,
            bundle_files=["Payload/Demo.app/Info.plist", "Payload/Demo.app/Demo"],
        )
        for item in findings:
            _assert_finding_shape(self, item)

        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("ios_ats_allows_arbitrary_loads", rule_ids)
        self.assertIn("ios_ats_allows_arbitrary_loads_web_content", rule_ids)
        self.assertIn("ios_ats_broad_exception_domain", rule_ids)
        self.assertIn("ios_custom_url_schemes", rule_ids)
        self.assertIn("ios_missing_privacy_manifest", rule_ids)
        self.assertIn("ios_ui_file_sharing_enabled", rule_ids)

        domain_comps = {
            f["location"]["component"]
            for f in findings
            if f["rule_id"] == "ios_ats_broad_exception_domain"
        }
        self.assertEqual(domain_comps, {"insecure.example.com"})

    def test_ios_info_plist_with_privacy_manifest(self) -> None:
        plist_data = build_ios_info_plist(
            allows_arbitrary_loads=False,
            allows_arbitrary_loads_in_web_content=False,
            url_schemes=[],
            file_sharing_enabled=False,
        )
        findings = binary_inspect.analyze_ios_info_plist(
            plist_data,
            bundle_files=["Payload/Demo.app/Info.plist", "Payload/Demo.app/PrivacyInfo.xcprivacy"],
        )
        self.assertEqual(findings, [])

    def test_entitlements_and_mobileprovision_extraction(self) -> None:
        raw_entitlements = {
            "get-task-allow": True,
            "com.apple.security.get-task-allow": True,
            "keychain-access-groups": ["ABCDE12345.*", "ABCDE12345.com.example.demo"],
            "com.apple.developer.associated-domains": [
                "applinks:*.example.com",
                "applinks:app.example.com",
            ],
        }
        mp_bytes = build_mobileprovision_bytes(raw_entitlements)
        extracted = binary_inspect.extract_embedded_mobileprovision_entitlements(mp_bytes)
        self.assertEqual(extracted, raw_entitlements)

        self.assertIsNone(binary_inspect.extract_embedded_mobileprovision_entitlements(b"not a profile"))
        self.assertIsNone(
            binary_inspect.extract_embedded_mobileprovision_entitlements(b"<?xml><broken</plist>")
        )

        findings = binary_inspect.analyze_entitlements_plist(extracted)
        for item in findings:
            _assert_finding_shape(self, item)
        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("ios_entitlement_get_task_allow", rule_ids)
        self.assertIn("ios_entitlement_security_get_task_allow", rule_ids)
        self.assertIn("ios_entitlement_broad_keychain_access", rule_ids)
        self.assertIn("ios_entitlement_wildcard_associated_domains", rule_ids)


class TestInspectBinary(unittest.TestCase):
    def test_inspect_flutter_apk_with_manifest_and_nsc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = build_android_manifest_xml(
                debuggable=True,
                allow_backup=True,
                uses_cleartext=True,
                network_security_config="@xml/network_security_config",
                exported_components=[
                    {"tag": "activity", "name": ".ExportedView", "exported": True},
                    {"tag": "service", "name": ".ExportedWorker", "exported": True},
                ],
            )
            nsc = build_network_security_config_xml(trust_user_certs=True)
            apk = build_synthetic_apk(
                root / "flutter-demo.apk",
                manifest_xml=manifest,
                network_security_xml=nsc,
                flutter=True,
            )
            report = binary_inspect.inspect_binary(apk, root / "work")

            self.assertEqual(report["tool"], "binary_inspect")
            self.assertIn("android", report["platforms_detected"])
            self.assertIn("flutter", report["platforms_detected"])
            self.assertIn("flutter", report["frameworks"])
            self.assertFalse(report["hermes_bytecode"])
            self.assertIsInstance(report["gaps"], list)

            rule_ids = {f["rule_id"] for f in report["findings"]}
            self.assertIn("android_manifest_debuggable", rule_ids)
            self.assertIn("android_manifest_allow_backup", rule_ids)
            self.assertIn("android_manifest_cleartext_traffic", rule_ids)
            self.assertIn("android_nsc_base_trust_user_certs", rule_ids)
            for item in report["findings"]:
                _assert_finding_shape(self, item)
                self.assertEqual(item["location"]["artifact"], "flutter-demo.apk")

    def test_inspect_react_native_hermes_apk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = build_synthetic_apk(root / "rn-demo.apk", react_native_hermes=True)
            report = binary_inspect.inspect_binary(apk, root / "work")

            self.assertIn("android", report["platforms_detected"])
            self.assertIn("react-native", report["platforms_detected"])
            self.assertIn("react-native", report["frameworks"])
            self.assertTrue(report["hermes_bytecode"])
            self.assertTrue(report["metadata"]["hermes_bytecode"])

    def test_inspect_capacitor_apk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = build_synthetic_apk(root / "cap-demo.apk", capacitor=True)
            report = binary_inspect.inspect_binary(apk, root / "work")

            self.assertIn("android", report["platforms_detected"])
            self.assertIn("capacitor", report["platforms_detected"])
            self.assertIn("capacitor", report["frameworks"])

    def test_inspect_ipa_with_xml_and_binary_plist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plist = build_ios_info_plist(
                allows_arbitrary_loads=True,
                url_schemes=["demopay"],
            )
            for fmt in ("xml", "binary"):
                with self.subTest(plist_format=fmt):
                    ipa = build_synthetic_ipa(
                        root / f"demo-{fmt}.ipa",
                        info_plist=plist,
                        plist_format=fmt,
                        include_privacy_manifest=False,
                        entitlements={"get-task-allow": True},
                        include_mobileprovision=True,
                    )
                    report = binary_inspect.inspect_binary(ipa, root / f"work-{fmt}")

                    self.assertEqual(report["tool"], "binary_inspect")
                    self.assertIn("ios", report["platforms_detected"])
                    self.assertEqual(report["metadata"]["bundle_id"], "com.example.demo")
                    rule_ids = {f["rule_id"] for f in report["findings"]}
                    self.assertIn("ios_ats_allows_arbitrary_loads", rule_ids)
                    self.assertIn("ios_custom_url_schemes", rule_ids)
                    self.assertIn("ios_missing_privacy_manifest", rule_ids)
                    self.assertIn("ios_entitlement_get_task_allow", rule_ids)
                    for item in report["findings"]:
                        _assert_finding_shape(self, item)
                        self.assertEqual(item["location"]["artifact"], f"demo-{fmt}.ipa")

    def test_inspect_aab_degrades_cleanly_without_bundletool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            aab = build_synthetic_aab(root / "demo.aab", flutter=True)
            with mock.patch("binary_inspect.shutil.which", return_value=None):
                report = binary_inspect.inspect_binary(aab, root / "work")

            self.assertEqual(report["tool"], "binary_inspect")
            self.assertIn("android", report["platforms_detected"])
            self.assertIn("flutter", report["platforms_detected"])
            self.assertTrue(report["metadata"]["degraded_mode"])
            self.assertTrue(any("bundletool" in gap.lower() for gap in report["gaps"]))
            rule_ids = {f["rule_id"] for f in report["findings"]}
            self.assertIn("android_manifest_cleartext_traffic", rule_ids)

    def test_inspect_xapk_and_apks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xapk = build_synthetic_xapk(root / "demo.xapk")
            xapk_report = binary_inspect.inspect_binary(xapk, root / "work-xapk")
            self.assertIn("android", xapk_report["platforms_detected"])
            self.assertEqual(xapk_report["metadata"]["package_name"], "com.example.demo")
            self.assertTrue(any(f["rule_id"] == "android_manifest_debuggable" for f in xapk_report["findings"]))

            apks = build_synthetic_apks(root / "demo.apks")
            apks_report = binary_inspect.inspect_binary(apks, root / "work-apks")
            self.assertIn("android", apks_report["platforms_detected"])
            self.assertTrue(any(f["rule_id"] == "android_manifest_debuggable" for f in apks_report["findings"]))

    def test_zip_slip_members_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            escaped = root / "pwned.txt"
            bad_apk = root / "evil.apk"
            with zipfile.ZipFile(bad_apk, "w") as zf:
                zf.writestr("../pwned.txt", b"escape")
                zf.writestr("..\\pwned2.txt", b"escape2")
                zf.writestr("/tmp/abs_pwned.txt", b"escape3")
                zf.writestr("lib/arm64-v8a/../../evil.so", b"\x7fELF")
                zf.writestr("AndroidManifest.xml", build_android_manifest_xml(debuggable=False, allow_backup=False, uses_cleartext=False))

            work_dir = root / "work"
            report = binary_inspect.inspect_binary(bad_apk, work_dir)
            self.assertFalse(escaped.exists())
            self.assertFalse((root / "pwned2.txt").exists())
            self.assertTrue(any("unsafe" in gap.lower() or "zip slip" in gap.lower() for gap in report["gaps"]))

    def test_native_hardening_records_gap_when_tools_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "libapp.so"
            bin_path.write_bytes(b"\x7fELFstub")
            with mock.patch("binary_inspect.shutil.which", return_value=None), mock.patch.dict(
                sys.modules, {"lief": None}
            ):
                result = binary_inspect.check_native_binary_hardening(bin_path, "elf")
            self.assertEqual(result["kind"], "elf")
            self.assertIsNone(result["tool_used"])
            self.assertTrue(len(result["gaps"]) >= 1)

    def test_native_hardening_readelf_detects_executable_stack_and_missing_relro(self) -> None:
        readelf_out = (
            "ELF Header:\n"
            "  Type:                              EXEC (Executable file)\n"
            "Program Headers:\n"
            "  Type           Offset   VirtAddr   PhysAddr   FileSiz MemSiz  Flg Align\n"
            "  GNU_STACK      0x000000 0x00000000 0x00000000 0x00000 0x00000 RE  0x10\n"
        )
        fake_proc = subprocess.CompletedProcess(
            args=["readelf"], returncode=0, stdout=readelf_out, stderr=""
        )
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "libvuln.so"
            bin_path.write_bytes(b"\x7fELFstub")
            with mock.patch.dict(sys.modules, {"lief": None}), mock.patch(
                "binary_inspect.shutil.which",
                side_effect=lambda name: "/usr/bin/readelf" if name == "readelf" else None,
            ), mock.patch("binary_inspect._run_tool", return_value=fake_proc):
                result = binary_inspect.check_native_binary_hardening(bin_path, "elf")

        self.assertEqual(result["tool_used"], "readelf")
        self.assertFalse(result["checks"]["pie"])
        self.assertFalse(result["checks"]["nx"])
        self.assertEqual(result["checks"]["relro"], "none")
        self.assertFalse(result["checks"]["stack_canary"])
        rule_ids = {f["rule_id"] for f in result["findings"]}
        self.assertEqual(
            rule_ids,
            {
                "native_elf_no_pie",
                "native_elf_executable_stack",
                "native_elf_no_relro",
                "native_elf_no_stack_canary",
            },
        )

    def test_native_hardening_readelf_uses_wide_flag_and_handles_wrapped_gnu_stack(self) -> None:
        cases = [
            (
                "wide_rwe",
                (
                    "ELF Header:\n"
                    "  Type:                              DYN (Shared object file)\n"
                    "Program Headers:\n"
                    "  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align\n"
                    "  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RWE 0x10\n"
                    "  GNU_RELRO      0x001000 0x0000000000001000 0x0000000000001000 0x001000 0x001000 R   0x1\n"
                ),
                False,
            ),
            (
                "wrapped_two_line_rwe",
                (
                    "ELF Header:\n"
                    "  Type:                              DYN (Shared object file)\n"
                    "Program Headers:\n"
                    "  Type           Offset             VirtAddr           PhysAddr\n"
                    "                 FileSiz            MemSiz              Flags  Align\n"
                    "  GNU_STACK      0x0000000000000000 0x0000000000000000 0x0000000000000000\n"
                    "                 0x0000000000000000 0x0000000000000000  RWE    0x10\n"
                    "  GNU_RELRO      0x0000000000001000 0x0000000000001000 0x0000000000001000\n"
                    "                 0x0000000000001000 0x0000000000001000  R      0x1\n"
                ),
                False,
            ),
            (
                "wide_rw_followed_by_relro",
                (
                    "ELF Header:\n"
                    "  Type:                              DYN (Shared object file)\n"
                    "Program Headers:\n"
                    "  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align\n"
                    "  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RW  0x10\n"
                    "  GNU_RELRO      0x001000 0x0000000000001000 0x0000000000001000 0x001000 0x001000 R   0x1\n"
                ),
                True,
            ),
        ]
        for label, readelf_out, expected_nx in cases:
            with self.subTest(case=label):
                captured_cmds: list[list[str]] = []

                def fake_run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
                    captured_cmds.append(list(cmd))
                    return subprocess.CompletedProcess(
                        args=cmd, returncode=0, stdout=readelf_out, stderr=""
                    )

                with tempfile.TemporaryDirectory() as tmp:
                    bin_path = Path(tmp) / "lib64.so"
                    bin_path.write_bytes(b"\x7fELFstub")
                    with mock.patch.dict(sys.modules, {"lief": None}), mock.patch(
                        "binary_inspect.shutil.which",
                        side_effect=lambda name: "/usr/bin/readelf" if name == "readelf" else None,
                    ), mock.patch("binary_inspect._run_tool", side_effect=fake_run):
                        result = binary_inspect.check_native_binary_hardening(bin_path, "elf")

                self.assertEqual(len(captured_cmds), 1)
                self.assertIn("-W", captured_cmds[0])
                self.assertEqual(result["checks"]["nx"], expected_nx)
                has_exec_finding = any(
                    f["rule_id"] == "native_elf_executable_stack" for f in result["findings"]
                )
                self.assertEqual(has_exec_finding, not expected_nx)

    def test_apktool_decoded_custom_nsc_and_binary_nsc_gap(self) -> None:
        decoded_manifest = build_android_manifest_xml(
            debuggable=False,
            allow_backup=False,
            uses_cleartext=False,
            network_security_config="@xml/custom_nsc",
        )
        decoded_nsc = build_network_security_config_xml(trust_user_certs=True)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = build_synthetic_apk(
                root / "compiled.apk",
                manifest_xml=b"\x03\x00\x08\x00binary_manifest",  # type: ignore[arg-type]
                extra_entries={"res/xml/custom_nsc.xml": b"\x03\x00\x08\x00binary_nsc"},
            )
            work_dir = root / "work-decoded"

            def fake_apktool(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
                if cmd[0] == "apktool":
                    out_dir = Path(cmd[cmd.index("-o") + 1])
                    (out_dir / "res" / "xml").mkdir(parents=True, exist_ok=True)
                    (out_dir / "AndroidManifest.xml").write_text(decoded_manifest, encoding="utf-8")
                    (out_dir / "res" / "xml" / "custom_nsc.xml").write_text(decoded_nsc, encoding="utf-8")
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

            with mock.patch(
                "binary_inspect.shutil.which",
                side_effect=lambda name: "/usr/bin/apktool" if name == "apktool" else None,
            ), mock.patch("binary_inspect._run_tool", side_effect=fake_apktool):
                report = binary_inspect.inspect_binary(apk, work_dir)

            nsc_findings = [
                f for f in report["findings"] if f["rule_id"] == "android_nsc_base_trust_user_certs"
            ]
            self.assertEqual(len(nsc_findings), 1)
            self.assertEqual(nsc_findings[0]["location"]["file"], "res/xml/custom_nsc.xml")
            self.assertFalse(
                any("binary network security config" in gap.lower() for gap in report["gaps"])
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = build_synthetic_apk(
                root / "undecoded-nsc.apk",
                manifest_xml=decoded_manifest,
                extra_entries={"res/xml/custom_nsc.xml": b"\x03\x00\x08\x00binary_nsc"},
            )
            with mock.patch("binary_inspect.shutil.which", return_value=None):
                report = binary_inspect.inspect_binary(apk, root / "work-gap")

            self.assertTrue(
                any(
                    "binary network security config" in gap.lower() and "custom_nsc.xml" in gap
                    for gap in report["gaps"]
                )
            )

    def test_aab_bundletool_passes_overwrite_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            aab = build_synthetic_aab(root / "demo.aab")
            work_dir = root / "work"
            captured_cmds: list[list[str]] = []
            inner_apk = make_zip_bytes(
                {
                    "AndroidManifest.xml": build_android_manifest_xml(
                        debuggable=False, allow_backup=False, uses_cleartext=True
                    ),
                    "classes.dex": b"dex\n035\x00",
                }
            )
            universal_apks_bytes = make_zip_bytes({"universal.apk": inner_apk})

            def fake_run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
                captured_cmds.append(list(cmd))
                if cmd[0] == "bundletool":
                    out_arg = next(arg for arg in cmd if arg.startswith("--output="))
                    out_path = Path(out_arg.split("=", 1)[1])
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_bytes(universal_apks_bytes)
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

            with mock.patch(
                "binary_inspect.shutil.which",
                side_effect=lambda name: "/usr/bin/bundletool" if name == "bundletool" else None,
            ), mock.patch("binary_inspect._run_tool", side_effect=fake_run):
                first = binary_inspect.inspect_binary(aab, work_dir)
                second = binary_inspect.inspect_binary(aab, work_dir)

            self.assertEqual(len(captured_cmds), 2)
            for cmd in captured_cmds:
                self.assertEqual(cmd[:2], ["bundletool", "build-apks"])
                self.assertIn("--overwrite", cmd)
            self.assertFalse(first["metadata"]["degraded_mode"])
            self.assertFalse(second["metadata"]["degraded_mode"])
            self.assertTrue(
                any(f["rule_id"] == "android_manifest_cleartext_traffic" for f in second["findings"])
            )

    def test_cli_help_and_run(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(BINARY_INSPECT_PATH), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("--file", help_proc.stdout)
        self.assertIn("--out", help_proc.stdout)
        self.assertIn("--work", help_proc.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = build_synthetic_apk(root / "cli.apk", flutter=True)
            out_json = root / "out" / "binary-findings.json"
            work_dir = root / "work"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(BINARY_INSPECT_PATH),
                    "--file",
                    str(apk),
                    "--out",
                    str(out_json),
                    "--work",
                    str(work_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_json.is_file())
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["tool"], "binary_inspect")
            self.assertIn("flutter", payload["platforms_detected"])

    def test_axml_decoder_and_flutter_asset_checks(self) -> None:
        import struct
        import zipfile

        # Build a minimal valid UTF-16LE AXML manifest with debuggable="true" and minSdkVersion="24".
        strings = [
            "android",
            "http://schemas.android.com/apk/res/android",
            "manifest",
            "package",
            "com.example.axml",
            "uses-sdk",
            "minSdkVersion",
            "application",
            "debuggable",
            "usesCleartextTraffic",
        ]
        str_blobs = bytearray()
        offsets = []
        for s in strings:
            offsets.append(len(str_blobs))
            enc = s.encode("utf-16-le")
            str_blobs += struct.pack("<H", len(s)) + enc + b"\x00\x00"
        pool_hdr_size = 28
        strings_start = pool_hdr_size + len(offsets) * 4
        pool_size = strings_start + len(str_blobs)
        pool = struct.pack(
            "<HHI IIIII",
            0x0001, pool_hdr_size, pool_size,
            len(strings), 0, 0, strings_start, 0,
        ) + b"".join(struct.pack("<I", o) for o in offsets) + bytes(str_blobs)

        def _attr(ns_i: int, name_i: int, raw_i: int, vtype: int, vdata: int) -> bytes:
            return struct.pack("<IIIHBBI", ns_i, name_i, raw_i, 8, 0, vtype, vdata)

        def _start(ns_i: int, name_i: int, attrs: list[bytes]) -> bytes:
            body = struct.pack("<IIHHH", ns_i, name_i, 20, 20, len(attrs)) + struct.pack("<HHH", 0, 0, 0) + b"".join(attrs)
            return struct.pack("<HHII I", 0x0102, 16, 16 + len(body), 1, 0xFFFFFFFF) + body

        def _end(ns_i: int, name_i: int) -> bytes:
            return struct.pack("<HHII III", 0x0103, 16, 24, 1, 0xFFFFFFFF, ns_i, name_i)

        ns_start = struct.pack("<HHII III", 0x0100, 16, 24, 1, 0xFFFFFFFF, 0, 1)
        body = (
            pool
            + ns_start
            + _start(0xFFFFFFFF, 2, [_attr(0xFFFFFFFF, 3, 4, 0x03, 4)])
            + _start(0xFFFFFFFF, 5, [_attr(1, 6, 0xFFFFFFFF, 0x10, 24)])
            + _end(0xFFFFFFFF, 5)
            + _start(
                0xFFFFFFFF,
                7,
                [
                    _attr(1, 8, 0xFFFFFFFF, 0x12, 0xFFFFFFFF),
                    _attr(1, 9, 0xFFFFFFFF, 0x12, 0xFFFFFFFF),
                ],
            )
            + _end(0xFFFFFFFF, 7)
            + _end(0xFFFFFFFF, 2)
        )
        axml = struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body
        decoded = binary_inspect.decode_axml_to_xml(axml)
        self.assertIsNotNone(decoded)
        self.assertIn('package="com.example.axml"', decoded)
        self.assertIn('android:debuggable="true"', decoded)
        self.assertIn('android:usesCleartextTraffic="true"', decoded)
        self.assertIn('android:minSdkVersion="24"', decoded)

        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "flutter-assets.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", axml)
                zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF")
                zf.writestr("assets/flutter_assets/.env", "API_URL=http://insecure.example.com/v1\n")
                zf.writestr("assets/flutter_assets/service-account.json", "{}")
                zf.writestr("assets/flutter_assets/app.js.map", "{}")
                zf.writestr("assets/flutter_assets/kernel_blob.bin", b"JIT")
            res = binary_inspect.inspect_binary(apk, Path(tmp) / "work")
            rules = {f["rule_id"] for f in res["findings"]}
            self.assertIn("android_manifest_debuggable", rules)
            self.assertIn("flutter_bundled_env_file", rules)
            self.assertIn("flutter_bundled_secret_file", rules)
            self.assertIn("flutter_bundled_source_map", rules)
            self.assertIn("flutter_asset_cleartext_url", rules)

    def test_depth_modes_and_dylib_pie_skip(self) -> None:
        import subprocess as _sp
        import zipfile

        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "depth.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", '<manifest package="com.example.depth"><application/></manifest>')
                zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF")
                zf.writestr("assets/flutter_assets/cfg.json", '{"api":"http://dev.example.com/api"}')
            quick_res = binary_inspect.inspect_binary(apk, Path(tmp) / "wq", depth="quick")
            self.assertEqual(quick_res["metadata"]["depth"], "quick")
            self.assertEqual(quick_res["metadata"]["native_hardening"], [])
            self.assertTrue(any("depth=quick" in g for g in quick_res["gaps"]))
            self.assertNotIn("flutter_asset_cleartext_url", {f["rule_id"] for f in quick_res["findings"]})

            std_res = binary_inspect.inspect_binary(apk, Path(tmp) / "ws", depth="standard")
            self.assertEqual(std_res["metadata"]["depth"], "standard")
            self.assertIn("flutter_asset_cleartext_url", {f["rule_id"] for f in std_res["findings"]})

            # Verify otool MH_DYLIB sets pie=None so embedded frameworks do not trigger native_macho_no_pie.
            fake_bin = Path(tmp) / "FakeFramework"
            fake_bin.write_bytes(b"\xcf\xfa\xed\xfe")

            def _fake_otool(cmd, timeout=30):
                if "-hv" in cmd:
                    return _sp.CompletedProcess(cmd, 0, stdout="Mach header\nMAGIC CPUTYPE SUBTYPE CAPS FILETYPE\nMH_MAGIC_64 ARM64 ALL 0x00 DYLIB 10 0x00100085\n", stderr="")
                if "-Iv" in cmd:
                    return _sp.CompletedProcess(cmd, 0, stdout="___stack_chk_fail\n_objc_release\n", stderr="")
                return _sp.CompletedProcess(cmd, 0, stdout="", stderr="")

            with unittest.mock.patch.object(binary_inspect, "_run_tool", side_effect=_fake_otool):
                checks = binary_inspect._check_macho_with_otool(fake_bin)
            self.assertIsNone(checks["pie"])
            self.assertTrue(checks["stack_canary"])
            self.assertEqual(binary_inspect._native_hardening_findings(fake_bin, "macho", checks), [])

            def _fake_exec_no_pie(cmd, timeout=30):
                if "-hv" in cmd:
                    return _sp.CompletedProcess(cmd, 0, stdout="MH_MAGIC_64 ARM64 ALL 0x00 EXECUTE 10 0x00000000\n", stderr="")
                return _sp.CompletedProcess(cmd, 0, stdout="", stderr="")

            with unittest.mock.patch.object(binary_inspect, "_run_tool", side_effect=_fake_exec_no_pie):
                exec_checks = binary_inspect._check_macho_with_otool(fake_bin)
            self.assertFalse(exec_checks["pie"])
            self.assertIn("native_macho_no_pie", {f["rule_id"] for f in binary_inspect._native_hardening_findings(fake_bin, "macho", exec_checks)})

    def test_strandhogg_deeplink_weak_perm_fileprovider_and_ios_privacy(self) -> None:
        manifest_xml = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">
  <permission android:name="com.example.demo.INTERNAL" android:protectionLevel="normal" />
  <application android:allowBackup="false">
    <activity android:name=".MainActivity" android:launchMode="singleTask" android:exported="true" android:allowTaskReparenting="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="https" android:host="example.com" />
      </intent-filter>
    </activity>
  </application>
</manifest>"""
        m_rules = {f["rule_id"] for f in binary_inspect.analyze_android_manifest_xml(manifest_xml)}
        self.assertIn("android_manifest_strandhogg_task_hijacking", m_rules)
        self.assertIn("android_manifest_unverified_deeplink", m_rules)
        self.assertIn("android_manifest_weak_custom_permission", m_rules)

        fp_xml = '<?xml version="1.0"?><paths><root-path name="root" path="." /><root-path name="emptyroot" path="" /><files-path name="allfiles" path="" /><cache-path name="c" path="shared/" /></paths>'
        fp_findings = binary_inspect.analyze_file_provider_paths(fp_xml, "res/xml/file_paths.xml")
        self.assertEqual(len(fp_findings), 3)
        self.assertTrue(all(f["rule_id"] == "android_fileprovider_broad_path" for f in fp_findings))

        with tempfile.TemporaryDirectory() as tmp:
            import subprocess as _sp
            apk = Path(tmp) / "deep.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00bad")
            seen_apktool: list[list[str]] = []

            def _fake_run_tool(cmd, timeout=30):
                if cmd and cmd[0] == "apktool":
                    seen_apktool.append(list(cmd))
                return _sp.CompletedProcess(cmd, 1, stdout="", stderr="")

            with unittest.mock.patch.object(
                binary_inspect.shutil,
                "which",
                side_effect=lambda name: "/usr/bin/apktool" if name == "apktool" else None,
            ):
                with unittest.mock.patch.object(binary_inspect, "_run_tool", side_effect=_fake_run_tool):
                    binary_inspect._inspect_android_archive(
                        apk,
                        Path(tmp) / "work",
                        artifact_label="deep.apk",
                        depth="deep",
                    )
            self.assertTrue(seen_apktool)
            self.assertIn("-p", seen_apktool[0])
            p_idx = seen_apktool[0].index("-p")
            self.assertTrue(seen_apktool[0][p_idx + 1].endswith("apktool-framework"))

        with tempfile.TemporaryDirectory() as tmp:
            import plistlib as _pl
            ipa = Path(tmp) / "privacy.ipa"
            info_bytes = _pl.dumps(
                {
                    "CFBundleIdentifier": "com.example.ios",
                    "CFBundleExecutable": "Runner",
                    "CFBundleURLTypes": [{"CFBundleURLSchemes": ["myapp"]}],
                }
            )
            empty_priv = _pl.dumps({"NSPrivacyTracking": False, "NSPrivacyAccessedAPITypes": []})
            mp_xml = _pl.dumps({"Entitlements": {"application-identifier": "TEAM.com.example.ios"}})
            with zipfile.ZipFile(ipa, "w") as zf:
                zf.writestr("Payload/Runner.app/Info.plist", info_bytes)
                zf.writestr("Payload/Runner.app/PrivacyInfo.xcprivacy", empty_priv)
                zf.writestr("Payload/Runner.app/embedded.mobileprovision", b"CMS" + mp_xml + b"END")
            with unittest.mock.patch.object(binary_inspect.shutil, "which", return_value=None):
                res = binary_inspect._inspect_ipa_archive(ipa, Path(tmp) / "w", artifact_label="privacy.ipa")
            ios_rules = {f["rule_id"] for f in res["findings"]}
            self.assertIn("ios_privacy_manifest_empty", ios_rules)
            self.assertIn("ios_url_scheme_without_universal_links", ios_rules)


if __name__ == "__main__":
    unittest.main()
