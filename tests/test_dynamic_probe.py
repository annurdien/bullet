from __future__ import annotations

import json
from pathlib import Path
import plistlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "bullet-audit" / "scripts"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
SCRIPT_PATH = SCRIPTS_DIR / "dynamic_probe.py"

for path_entry in (str(SCRIPTS_DIR), str(FIXTURES_DIR)):
    if path_entry not in sys.path:
        sys.path.insert(0, path_entry)

import dynamic_probe  # noqa: E402
import mobsf_client  # noqa: E402
from synthetic_builders import build_synthetic_har  # noqa: E402

SAMPLE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
SAMPLE_GOOGLE_KEY = "AIzaSyD" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ123456"
SAMPLE_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
SAMPLE_STRIPE_LIVE = "sk_live_" + "51H2I3J4K5L6M7N8O9P0"
SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiJ9."
    "eyJzdWIiOiJ1c2VyMTIzNCIsImFkbWluIjp0cnVlfQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
SAMPLE_BEARER = "opaque_bearer_tok_987654321"
SAMPLE_PASSWORD = "SuperSecretLoginPass!99"
SAMPLE_ACCESS_TOKEN = "raw_android_access_token_value_42"
SAMPLE_REFRESH_TOKEN = "raw_ios_refresh_token_value_77"
SAMPLE_AUTH_TOKEN = "raw_ios_auth_token_value_55"
SAMPLE_COOKIE_VAL = "sess_raw_cookie_secret_123456"
SAMPLE_EMAIL = "alice.security@corp.example.org"
SAMPLE_CC = "4111-1111-1111-1111"
SAMPLE_CC_DIGITS = "4111111111111111"
SAMPLE_PEM_HEADER = "-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn"
PNG_MAGIC_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"


def _assert_envelope(tc: unittest.TestCase, result: dict, expected_mode: str) -> None:
    tc.assertEqual(result["tool"], "dynamic_probe")
    tc.assertEqual(result["mode"], expected_mode)
    tc.assertIs(result["authorized"], True)
    tc.assertIsInstance(result["findings"], list)
    tc.assertIsInstance(result["gaps"], list)
    for finding in result["findings"]:
        tc.assertEqual(finding["layer"], "dynamic")
        tc.assertEqual(finding["source_tool"], "dynamic_probe")
        for key in ("rule_id", "title", "severity", "confidence", "platform", "description", "evidence", "location"):
            tc.assertIn(key, finding)
        loc = finding["location"]
        for loc_key in ("file", "symbol", "component", "artifact"):
            tc.assertIn(loc_key, loc)


def _assert_no_raw_secrets(tc: unittest.TestCase, payload: object, secrets: list[str]) -> None:
    blob = json.dumps(payload)
    for secret in secrets:
        tc.assertNotIn(secret, blob, f"Raw secret leaked into output: {secret!r}")


class TestAuthorizationGate(unittest.TestCase):
    def test_require_authorization_allows_true_and_rejects_falsy_or_non_bool(self) -> None:
        dynamic_probe.require_authorization(True)
        for bad_value in (False, None, 0, "true", 1):
            with self.assertRaises(PermissionError):
                dynamic_probe.require_authorization(bad_value)  # type: ignore[arg-type]

    def test_run_dynamic_probe_refuses_unauthorized_for_all_modes(self) -> None:
        for mode in ("mobsf", "android-adb", "ios-simctl", "proxy-check"):
            with self.assertRaises(PermissionError):
                dynamic_probe.run_dynamic_probe(mode, authorized=False)

    def test_cli_without_authorized_exits_nonzero_with_ethics_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            har_path = Path(tmp) / "traffic.har"
            out_path = Path(tmp) / "out.json"
            har_path.write_text(json.dumps(build_synthetic_har()), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--mode",
                    "proxy-check",
                    "--har",
                    str(har_path),
                    "--out",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(out_path.exists())
            combined = (proc.stderr + proc.stdout).lower()
            self.assertIn("authoriz", combined)


class TestAnalyzeLogLines(unittest.TestCase):
    def test_detects_bearer_jwt_aws_keys_kv_and_pii_with_redaction(self) -> None:
        lines = [
            "I/Demo: app initialized successfully",
            f"D/Auth: Authorization: Bearer {SAMPLE_JWT}",
            f"W/Cloud: aws_key={SAMPLE_AWS_KEY}",
            f"D/API: google={SAMPLE_GOOGLE_KEY} gh={SAMPLE_GH_TOKEN} stripe={SAMPLE_STRIPE_LIVE}",
            f"E/Key: {SAMPLE_PEM_HEADER}",
            f"D/Login: password={SAMPLE_PASSWORD} refresh_token={SAMPLE_REFRESH_TOKEN}",
            f"I/Profile: user email={SAMPLE_EMAIL}",
            f"I/Pay: card={SAMPLE_CC}",
            f"D/OAuth: Authorization: Bearer {SAMPLE_BEARER}",
            "D/Config: password=false token=null api_key=${API_KEY}",
            "I/Metrics: request_id=1234567890123456 latency_ms=42",
        ]

        findings = dynamic_probe.analyze_log_lines(lines, platform="android")
        rule_ids = {item["rule_id"] for item in findings}

        self.assertIn("dyn_log_jwt_token", rule_ids)
        self.assertIn("dyn_log_api_key", rule_ids)
        self.assertIn("dyn_log_private_key", rule_ids)
        self.assertIn("dyn_log_secret_kv", rule_ids)
        self.assertIn("dyn_log_bearer_token", rule_ids)
        self.assertIn("dyn_log_pii_email", rule_ids)
        self.assertIn("dyn_log_pii_card", rule_ids)

        for item in findings:
            self.assertEqual(item["layer"], "dynamic")
            self.assertEqual(item["source_tool"], "dynamic_probe")
            self.assertEqual(item["platform"], "android")
            self.assertIn("(sha256:", item["evidence"])

        _assert_no_raw_secrets(
            self,
            findings,
            [
                SAMPLE_JWT,
                SAMPLE_AWS_KEY,
                SAMPLE_GOOGLE_KEY,
                SAMPLE_GH_TOKEN,
                SAMPLE_STRIPE_LIVE,
                SAMPLE_BEARER,
                SAMPLE_PASSWORD,
                SAMPLE_REFRESH_TOKEN,
                SAMPLE_EMAIL,
                SAMPLE_CC,
                SAMPLE_CC_DIGITS,
                "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn",
            ],
        )
        # Ensure benign config/id lines did not produce findings.
        self.assertFalse(any("latency_ms" in f["evidence"] for f in findings))
        self.assertFalse(any("${API_KEY}" in f["evidence"] for f in findings))

    def test_long_log_line_centers_redacted_token_in_evidence(self) -> None:
        prefix = "I/Verbose: " + ("x" * 500)
        line = f"{prefix} Authorization: Bearer {SAMPLE_JWT} trailing"
        findings = dynamic_probe.analyze_log_lines([line], platform="ios")
        self.assertEqual(len(findings), 1)
        self.assertIn("(sha256:", findings[0]["evidence"])
        self.assertEqual(findings[0]["location"]["component"], "unified_log")
        _assert_no_raw_secrets(self, findings, [SAMPLE_JWT])


class TestAnalyzeSandboxDirectory(unittest.TestCase):
    def test_android_shared_prefs_and_sqlite_detected_and_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            container = Path(tmp) / "android_data"
            prefs_dir = container / "shared_prefs"
            db_dir = container / "databases"
            prefs_dir.mkdir(parents=True)
            db_dir.mkdir(parents=True)

            (prefs_dir / "auth.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                "<map>\n"
                f'  <string name="access_token">{SAMPLE_ACCESS_TOKEN}</string>\n'
                f'  <string name="aws_ref">{SAMPLE_AWS_KEY}</string>\n'
                '  <string name="theme">dark</string>\n'
                '  <string name="password">null</string>\n'
                '  <boolean name="onboarding_done" value="true" />\n'
                "</map>\n",
                encoding="utf-8",
            )

            db_path = db_dir / "app.db"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, auth_token TEXT)")
                conn.execute(
                    "INSERT INTO users (email, auth_token) VALUES (?, ?)",
                    (SAMPLE_EMAIL, SAMPLE_AUTH_TOKEN),
                )
                conn.execute("CREATE TABLE notes (body TEXT)")
                conn.execute("INSERT INTO notes (body) VALUES (?)", (f"backup key {SAMPLE_STRIPE_LIVE}",))
                conn.commit()
            finally:
                conn.close()

            # Outside symlink must be ignored.
            outside_file = Path(tmp) / "outside.xml"
            outside_file.write_text(f'<map><string name="api_key">{SAMPLE_GOOGLE_KEY}</string></map>', encoding="utf-8")
            (prefs_dir / "linked.xml").symlink_to(outside_file)

            findings = dynamic_probe.analyze_sandbox_directory(container, platform="android")
            rule_ids = {f["rule_id"] for f in findings}
            self.assertIn("dyn_android_shared_prefs_secret", rule_ids)
            self.assertIn("dyn_android_sqlite_secret", rule_ids)

            prefs_files = {f["location"]["file"] for f in findings if f["rule_id"] == "dyn_android_shared_prefs_secret"}
            self.assertEqual(prefs_files, {"shared_prefs/auth.xml"})
            self.assertTrue(any(f["location"]["symbol"] == "access_token" for f in findings))

            _assert_no_raw_secrets(
                self,
                findings,
                [SAMPLE_ACCESS_TOKEN, SAMPLE_AWS_KEY, SAMPLE_AUTH_TOKEN, SAMPLE_STRIPE_LIVE, SAMPLE_EMAIL, SAMPLE_GOOGLE_KEY],
            )

    def test_ios_simulator_plist_caches_documents_and_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            container = Path(tmp) / "ios_container"
            prefs_dir = container / "Library" / "Preferences"
            caches_dir = container / "Library" / "Caches"
            docs_dir = container / "Documents"
            snap_dir = container / "Library" / "SplashBoard" / "Snapshots" / "sceneID-main"
            for directory in (prefs_dir, caches_dir, docs_dir, snap_dir):
                directory.mkdir(parents=True)

            plist_payload = {
                "auth_token": SAMPLE_AUTH_TOKEN,
                "nested": {"refresh_token": SAMPLE_REFRESH_TOKEN},
                "is_dark_mode": True,
                "locale": "en_US",
            }
            (prefs_dir / "com.demo.app.plist").write_bytes(plistlib.dumps(plist_payload, fmt=plistlib.FMT_XML))
            (prefs_dir / "com.demo.binary.plist").write_bytes(
                plistlib.dumps({"api_key": SAMPLE_GOOGLE_KEY}, fmt=plistlib.FMT_BINARY)
            )
            (caches_dir / "session.json").write_text(json.dumps({"jwt": SAMPLE_JWT}), encoding="utf-8")
            (docs_dir / "export.txt").write_text(
                f"contact={SAMPLE_EMAIL}\npassword={SAMPLE_PASSWORD}\n", encoding="utf-8"
            )
            (snap_dir / "downscaled.png").write_bytes(PNG_MAGIC_BYTES)
            (snap_dir / "empty.png").write_bytes(b"")

            findings = dynamic_probe.analyze_sandbox_directory(container, platform="ios")
            rule_ids = {f["rule_id"] for f in findings}
            self.assertIn("dyn_ios_plist_secret", rule_ids)
            self.assertIn("dyn_ios_cache_secret", rule_ids)
            self.assertIn("dyn_ios_documents_secret", rule_ids)
            self.assertIn("dyn_ios_unmasked_snapshot", rule_ids)

            snap_findings = [f for f in findings if f["rule_id"] == "dyn_ios_unmasked_snapshot"]
            self.assertEqual(len(snap_findings), 1)
            self.assertTrue(snap_findings[0]["location"]["file"].endswith("downscaled.png"))

            _assert_no_raw_secrets(
                self,
                findings,
                [SAMPLE_AUTH_TOKEN, SAMPLE_REFRESH_TOKEN, SAMPLE_GOOGLE_KEY, SAMPLE_JWT, SAMPLE_EMAIL, SAMPLE_PASSWORD],
            )

    def test_ios_caches_do_not_starve_documents_or_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            container = Path(tmp) / "ios_container"
            caches_dir = container / "Library" / "Caches"
            docs_dir = container / "Documents"
            snap_dir = container / "Library" / "SplashBoard" / "Snapshots" / "sceneID-main"
            for directory in (caches_dir, docs_dir, snap_dir):
                directory.mkdir(parents=True)

            for idx in range(550):
                (caches_dir / f"cache_{idx:04d}.txt").write_text("benign cached entry", encoding="utf-8")

            (docs_dir / "export.txt").write_text(f"password={SAMPLE_PASSWORD}\n", encoding="utf-8")
            (snap_dir / "downscaled.png").write_bytes(PNG_MAGIC_BYTES)

            findings = dynamic_probe.analyze_sandbox_directory(container, platform="ios")
            rule_ids = {f["rule_id"] for f in findings}
            self.assertIn("dyn_ios_documents_secret", rule_ids)
            self.assertIn("dyn_ios_unmasked_snapshot", rule_ids)
            _assert_no_raw_secrets(self, findings, [SAMPLE_PASSWORD])

    def test_sandbox_missing_directory_raises_file_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                dynamic_probe.analyze_sandbox_directory(Path(tmp) / "does_not_exist", platform="android")


class TestAnalyzeHarFile(unittest.TestCase):
    def test_har_flags_cleartext_query_secret_cookies_and_body_while_ignoring_loopback(self) -> None:
        har = build_synthetic_har(
            entries=[
                {
                    "startedDateTime": "2026-12-29T12:00:00Z",
                    "request": {
                        "method": "POST",
                        "url": f"http://api.example.com/login?api_key={SAMPLE_STRIPE_LIVE}",
                        "headers": [{"name": "Authorization", "value": f"Bearer {SAMPLE_BEARER}"}],
                        "queryString": [{"name": "api_key", "value": SAMPLE_STRIPE_LIVE}],
                        "postData": {
                            "mimeType": "application/json",
                            "text": json.dumps({"password": SAMPLE_PASSWORD, "token": SAMPLE_AUTH_TOKEN}),
                        },
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Set-Cookie", "value": f"sessionid={SAMPLE_COOKIE_VAL}; Path=/"},
                            {"name": "Set-Cookie", "value": "prefs=compact; Path=/"},
                        ],
                        "cookies": [
                            {
                                "name": "sessionid",
                                "value": SAMPLE_COOKIE_VAL,
                                "secure": False,
                                "httpOnly": False,
                            }
                        ],
                        "content": {"size": 2, "mimeType": "application/json", "text": "{}"},
                    },
                },
                {
                    "startedDateTime": "2026-12-29T12:01:00Z",
                    "request": {
                        "method": "GET",
                        "url": f"https://api.example.com/profile?access_token={SAMPLE_ACCESS_TOKEN}",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "{}"}},
                },
                {
                    "startedDateTime": "2026-12-29T12:02:00Z",
                    "request": {
                        "method": "GET",
                        "url": f"http://localhost:8000/health?api_key={SAMPLE_STRIPE_LIVE}",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "{}"}},
                },
                {
                    "startedDateTime": "2026-12-29T12:03:00Z",
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:8000/debug",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "{}"}},
                },
                {
                    "startedDateTime": "2026-12-29T12:04:00Z",
                    "request": {
                        "method": "GET",
                        "url": "http://[::1]:8000/ping",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "{}"}},
                },
                {
                    "startedDateTime": "2026-12-29T12:05:00Z",
                    "request": {
                        "method": "GET",
                        "url": "http://10.0.2.2:8000/dev",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "{}"}},
                },
                {
                    "startedDateTime": "2026-12-29T12:06:00Z",
                    "request": {
                        "method": "GET",
                        "url": "http://localhost.evil.com/steal",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {"status": 200, "headers": [], "cookies": [], "content": {"text": "{}"}},
                },
                {
                    "startedDateTime": "2026-12-29T12:07:00Z",
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1.evil.com/steal",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Set-Cookie", "value": "v=2; Path=/"}],
                        "cookies": [],
                        "content": {"mimeType": "image/png", "encoding": "base64", "text": "iVBORw0KGgo="},
                    },
                },
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            har_path = Path(tmp) / "capture.har"
            har_path.write_text(json.dumps(har), encoding="utf-8")

            findings = dynamic_probe.analyze_har_file(har_path)

        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("dyn_har_cleartext_http", rule_ids)
        self.assertIn("dyn_har_query_secret", rule_ids)
        self.assertIn("dyn_har_insecure_cookie", rule_ids)
        self.assertIn("dyn_har_http_body_secret", rule_ids)
        self.assertIn("dyn_har_http_header_secret", rule_ids)

        cleartext_hosts = {f["location"]["component"] for f in findings if f["rule_id"] == "dyn_har_cleartext_http"}
        self.assertIn("api.example.com/login", cleartext_hosts)
        self.assertIn("localhost.evil.com/steal", cleartext_hosts)
        self.assertIn("127.0.0.1.evil.com/steal", cleartext_hosts)
        for dev_host in ("localhost", "127.0.0.1", "::1", "10.0.2.2"):
            self.assertFalse(
                any(f["location"]["component"].startswith(dev_host + "/") for f in findings),
                f"Loopback host should be ignored: {dev_host}",
            )

        # Confirm exact query-secret coverage across both http and https non-loopback entries.
        query_hosts = {f["location"]["component"] for f in findings if f["rule_id"] == "dyn_har_query_secret"}
        self.assertEqual(query_hosts, {"api.example.com/login", "api.example.com/profile"})

        # Short cookie values must not corrupt sha256 redaction markers.
        short_cookie_findings = [
            f for f in findings if f["rule_id"] == "dyn_har_insecure_cookie" and f["location"]["symbol"] == "v"
        ]
        self.assertEqual(len(short_cookie_findings), 1)
        self.assertRegex(short_cookie_findings[0]["evidence"], r"\(sha256:[0-9a-f]{12}\)")

        _assert_no_raw_secrets(
            self,
            findings,
            [SAMPLE_STRIPE_LIVE, SAMPLE_BEARER, SAMPLE_PASSWORD, SAMPLE_AUTH_TOKEN, SAMPLE_COOKIE_VAL, SAMPLE_ACCESS_TOKEN],
        )

    def test_invalid_har_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "bad.har"
            bad_path.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                dynamic_probe.analyze_har_file(bad_path)

            missing_entries = Path(tmp) / "empty.har"
            missing_entries.write_text(json.dumps({"log": {}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                dynamic_probe.analyze_har_file(missing_entries)


class TestRunDynamicProbeModes(unittest.TestCase):
    def test_mobsf_mode_uses_client_and_normalizes_envelope(self) -> None:
        fake_client = mock.Mock()
        fake_client.dynamic_start.return_value = {"status": "ok"}
        fake_client.dynamic_tls_tests.return_value = {"has_cleartext": True, "tls_misconfiguration": True}
        fake_client.dynamic_stop.return_value = {"status": "stopped"}
        fake_client.dynamic_report_json.return_value = {
            "app_name": "Demo",
            "package": "com.example.demo",
            "logs": [f"D/Auth: Authorization: Bearer {SAMPLE_JWT}"],
        }

        result = dynamic_probe.run_dynamic_probe(
            "mobsf",
            authorized=True,
            file_hash="abc123def456",
            client=fake_client,
        )
        _assert_envelope(self, result, "mobsf")
        fake_client.dynamic_start.assert_called_once_with("abc123def456")
        fake_client.dynamic_tls_tests.assert_called_once_with("abc123def456")
        fake_client.dynamic_stop.assert_called_once_with("abc123def456")
        fake_client.dynamic_report_json.assert_called_once_with("abc123def456")
        self.assertGreaterEqual(len(result["findings"]), 2)
        _assert_no_raw_secrets(self, result, [SAMPLE_JWT])

    def test_mobsf_mode_records_gap_on_client_error_without_leaking_key(self) -> None:
        fake_client = mock.Mock()
        fake_client._api_key = "super-secret-mobsf-key"
        fake_client.dynamic_start.side_effect = mobsf_client.MobSFError("MobSF unreachable")

        result = dynamic_probe.run_dynamic_probe(
            "mobsf",
            authorized=True,
            file_hash="abc123def456",
            client=fake_client,
        )
        _assert_envelope(self, result, "mobsf")
        self.assertEqual(result["findings"], [])
        self.assertTrue(any("unreachable" in g.lower() for g in result["gaps"]))
        _assert_no_raw_secrets(self, result, ["super-secret-mobsf-key"])

    def test_android_adb_missing_binary_records_gap(self) -> None:
        with mock.patch.object(dynamic_probe.shutil, "which", return_value=None):
            result = dynamic_probe.run_dynamic_probe("android-adb", authorized=True, package="com.example.demo")
        _assert_envelope(self, result, "android-adb")
        self.assertEqual(result["findings"], [])
        self.assertTrue(any("adb" in g.lower() for g in result["gaps"]))

    def test_android_adb_collects_logs_and_debuggable_shared_prefs(self) -> None:
        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            joined = " ".join(cmd)
            if "devices" in joined:
                return subprocess.CompletedProcess(cmd, 0, b"List of devices attached\nemulator-5554\tdevice\n", b"")
            if "pidof" in joined:
                return subprocess.CompletedProcess(cmd, 0, b"4242\n", b"")
            if "logcat" in joined:
                return subprocess.CompletedProcess(
                    cmd, 0, f"D/Auth: aws={SAMPLE_AWS_KEY}\n".encode("utf-8"), b""
                )
            if "run-as com.example.demo ls shared_prefs" in joined:
                return subprocess.CompletedProcess(cmd, 0, b"auth.xml\n", b"")
            if "run-as com.example.demo cat shared_prefs/auth.xml" in joined:
                return subprocess.CompletedProcess(
                    cmd, 0, f'<map><string name="access_token">{SAMPLE_ACCESS_TOKEN}</string></map>'.encode("utf-8"), b""
                )
            return subprocess.CompletedProcess(cmd, 1, b"", b"not found")

        with mock.patch.object(dynamic_probe.shutil, "which", return_value="/usr/bin/adb"), mock.patch.object(
            dynamic_probe.subprocess, "run", side_effect=fake_run
        ):
            result = dynamic_probe.run_dynamic_probe("android-adb", authorized=True, package="com.example.demo")

        _assert_envelope(self, result, "android-adb")
        rule_ids = {f["rule_id"] for f in result["findings"]}
        self.assertIn("dyn_log_api_key", rule_ids)
        self.assertIn("dyn_android_shared_prefs_secret", rule_ids)
        _assert_no_raw_secrets(self, result, [SAMPLE_AWS_KEY, SAMPLE_ACCESS_TOKEN])

    def test_android_adb_rejects_shell_injection_package_name(self) -> None:
        with self.assertRaises(ValueError):
            dynamic_probe.run_dynamic_probe("android-adb", authorized=True, package="com.example.demo;rm -rf /")

    def test_rejects_leading_dash_serial_and_device(self) -> None:
        with self.assertRaises(ValueError):
            dynamic_probe.run_dynamic_probe("android-adb", authorized=True, package="com.example.demo", serial="--help")
        with self.assertRaises(ValueError):
            dynamic_probe.run_dynamic_probe("ios-simctl", authorized=True, bundle_id="com.example.demo", device="-booted")

    def test_android_adb_requires_exact_device_state(self) -> None:
        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            if cmd[1:] == ["devices"]:
                out = (
                    "List of devices attached\n"
                    "emulator-9999\tdevice2\n"
                    "emulator-8888\tdevice offline\n"
                    "emulator-5554\tunauthorized\n"
                )
                return subprocess.CompletedProcess(cmd, 0, out.encode("utf-8"), b"")
            return subprocess.CompletedProcess(cmd, 1, b"", b"unexpected")

        with mock.patch.object(dynamic_probe.shutil, "which", return_value="/usr/bin/adb"), mock.patch.object(
            dynamic_probe.subprocess, "run", side_effect=fake_run
        ):
            result = dynamic_probe.run_dynamic_probe(
                "android-adb", authorized=True, package="com.example.demo"
            )
        self.assertTrue(any("No authorized Android device" in g for g in result["gaps"]))

    def test_redact_text_handles_spaced_quoted_and_truncated_secrets(self) -> None:
        raw_spaced = "my secret phrase value"
        raw_trunc = "supersecretvalue"
        raw_refresh = "rft_9876543210abcdefSECRET"
        text = f'refresh_token={raw_refresh} password="{raw_spaced}" pwd="{raw_trunc}'
        redacted = dynamic_probe._redact_text(text)
        for secret in (raw_spaced, raw_trunc, raw_refresh):
            self.assertNotIn(secret, redacted)
        self.assertEqual(dynamic_probe._redact_text(redacted), redacted)

    def test_ios_simctl_missing_xcrun_records_gap(self) -> None:
        with mock.patch.object(dynamic_probe.shutil, "which", return_value=None):
            result = dynamic_probe.run_dynamic_probe("ios-simctl", authorized=True, bundle_id="com.example.demo")
        _assert_envelope(self, result, "ios-simctl")
        self.assertEqual(result["findings"], [])
        self.assertTrue(any("xcrun" in g.lower() for g in result["gaps"]))

    def test_ios_simctl_inspects_container_and_unified_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            container = Path(tmp) / "sim_data"
            prefs = container / "Library" / "Preferences"
            prefs.mkdir(parents=True)
            (prefs / "com.example.demo.plist").write_bytes(
                plistlib.dumps({"auth_token": SAMPLE_AUTH_TOKEN}, fmt=plistlib.FMT_XML)
            )

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                if "get_app_container" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, f"{container}\n".encode("utf-8"), b"")
                if "log" in cmd and "show" in cmd:
                    return subprocess.CompletedProcess(
                        cmd, 0, f"Demo[123]: Authorization: Bearer {SAMPLE_BEARER}\n".encode("utf-8"), b""
                    )
                return subprocess.CompletedProcess(cmd, 1, b"", b"unexpected")

            with mock.patch.object(dynamic_probe.shutil, "which", return_value="/usr/bin/xcrun"), mock.patch.object(
                dynamic_probe.subprocess, "run", side_effect=fake_run
            ):
                result = dynamic_probe.run_dynamic_probe(
                    "ios-simctl", authorized=True, bundle_id="com.example.demo"
                )

            _assert_envelope(self, result, "ios-simctl")
            rule_ids = {f["rule_id"] for f in result["findings"]}
            self.assertIn("dyn_ios_plist_secret", rule_ids)
            self.assertIn("dyn_log_bearer_token", rule_ids)
            _assert_no_raw_secrets(self, result, [SAMPLE_AUTH_TOKEN, SAMPLE_BEARER])

    def test_ios_simctl_keeps_newest_log_lines_past_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            container = Path(tmp) / "sim_data"
            container.mkdir(parents=True)
            older_lines = [f"Demo[100]: heartbeat {idx}" for idx in range(15)]
            newest_line = f"Demo[100]: Authorization: Bearer {SAMPLE_BEARER}"
            log_blob = "\n".join(older_lines + [newest_line]) + "\n"

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                if "get_app_container" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, f"{container}\n".encode("utf-8"), b"")
                if "log" in cmd and "show" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, log_blob.encode("utf-8"), b"")
                return subprocess.CompletedProcess(cmd, 1, b"", b"unexpected")

            with mock.patch.object(dynamic_probe.shutil, "which", return_value="/usr/bin/xcrun"), mock.patch.object(
                dynamic_probe.subprocess, "run", side_effect=fake_run
            ):
                result = dynamic_probe.run_dynamic_probe(
                    "ios-simctl",
                    authorized=True,
                    bundle_id="com.example.demo",
                    max_log_lines=5,
                )

            _assert_envelope(self, result, "ios-simctl")
            rule_ids = {f["rule_id"] for f in result["findings"]}
            self.assertIn("dyn_log_bearer_token", rule_ids)
            _assert_no_raw_secrets(self, result, [SAMPLE_BEARER])

    def test_ios_simctl_rejects_invalid_bundle_id(self) -> None:
        with self.assertRaises(ValueError):
            dynamic_probe.run_dynamic_probe("ios-simctl", authorized=True, bundle_id="com.demo;id")

    def test_unknown_mode_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            dynamic_probe.run_dynamic_probe("exploit-mode", authorized=True)


class TestDynamicProbeCLI(unittest.TestCase):
    def test_cli_help_lists_modes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        for mode in ("mobsf", "android-adb", "ios-simctl", "proxy-check"):
            self.assertIn(mode, proc.stdout)

    def test_cli_proxy_check_writes_redacted_envelope_json(self) -> None:
        har = build_synthetic_har(
            url=f"http://api.example.com/v1/login?api_key={SAMPLE_STRIPE_LIVE}",
            post_text=json.dumps({"password": SAMPLE_PASSWORD}),
        )
        with tempfile.TemporaryDirectory() as tmp:
            har_path = Path(tmp) / "demo.har"
            out_path = Path(tmp) / "dynamic.json"
            har_path.write_text(json.dumps(har), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--mode",
                    "proxy-check",
                    "--authorized",
                    "--har",
                    str(har_path),
                    "--out",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(out_path.exists())
            payload = json.loads(out_path.read_text(encoding="utf-8"))
            _assert_envelope(self, payload, "proxy-check")
            self.assertGreaterEqual(len(payload["findings"]), 3)
            _assert_no_raw_secrets(self, payload, [SAMPLE_STRIPE_LIVE, SAMPLE_PASSWORD])


if __name__ == "__main__":
    unittest.main()
