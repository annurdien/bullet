from __future__ import annotations

import contextlib
import email.parser
import email.policy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
MOBSF_CLIENT_PATH = REPO_ROOT / "skills" / "bullet-audit" / "scripts" / "mobsf_client.py"
SCRIPTS_DIR = MOBSF_CLIENT_PATH.parent

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import mobsf_client  # noqa: E402

TEST_API_KEY = "unit-test-mobsf-key-999"
BASE_URL = "http://mobsf.local:8000"

SAMPLE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
SAMPLE_GOOGLE_KEY = "AIzaSyD" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ123456"
SAMPLE_GH_CLASSIC = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
SAMPLE_GH_OAUTH = "gho_" + "Z9y8X7w6V5u4T3s2R1q0P9o8"
SAMPLE_GH_PAT = "github_pat_" + "11ABCDEFG_0123456789abcdef"
SAMPLE_STRIPE_LIVE = "sk_live_" + "51H2I3J4K5L6M7N8O9P0"
SAMPLE_STRIPE_TEST = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"
SAMPLE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzNCIsImFkbWluIjp0cnVlfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
SAMPLE_BEARER = "tok_bearer_super_secret_value_888"
SAMPLE_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I\n"
    "-----END RSA PRIVATE KEY-----"
)
SAMPLE_KV_PASSWORD = "MyUltraSecretPassword!42"
SAMPLE_KV_API_KEY = "raw-api-key-value-7777"
SAMPLE_RAW_SECRET = "UnpatternedSuperSecretBlob4242"

SAMPLE_STATIC_RAW = {
    "app_name": "DemoBank",
    "package_name": "com.example.demobank",
    "file_name": "demobank.apk",
    "version_name": "2.4.1",
    "version_code": "241",
    "min_sdk": "24",
    "target_sdk": "34",
    "md5": "0123456789abcdef0123456789abcdef",
    "sha1": "0123456789abcdef0123456789abcdef01234567",
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "size": "14.2MB",
    "security_score": 48,
    "average_cvss": 6.4,
    "manifest_analysis": {
        "manifest_findings": [
            {
                "rule": "app_debuggable",
                "title": "Debug Enabled For App",
                "severity": "high",
                "description": "<b>android:debuggable=true</b> lets attackers attach debuggers.",
                "component": ["com.example.demobank.App"],
            },
            {
                "rule": "exported_activity",
                "title": "Activity Is Exported",
                "severity": "warning",
                "description": "Activity lacks permission guard.",
                "component": ["com.example.demobank.DeepLinkActivity"],
            },
            {
                "rule": "allow_backup_false",
                "title": "Backup Disabled",
                "severity": "secure",
                "description": "Backup is properly disabled.",
                "component": [],
            },
        ]
    },
    "network_security": {
        "network_findings": [
            {
                "scope": ["*"],
                "description": "Base config permits cleartext traffic to api.example.com.",
                "severity": "high",
            }
        ]
    },
    "code_analysis": {
        "findings": {
            "android_hardcoded_secret": {
                "files": {f"com/example/Class{i}.java": "10,20" for i in range(15)},
                "metadata": {
                    "cvss": 7.5,
                    "cwe": "CWE-798",
                    "description": (
                        f"Hardcoded key {SAMPLE_AWS_KEY} and token {SAMPLE_RAW_SECRET} "
                        f"with Bearer {SAMPLE_BEARER}"
                    ),
                    "severity": "high",
                },
            },
            "android_logging": {
                "files": {"com/example/Logger.java": "42"},
                "metadata": {
                    "cvss": 3.0,
                    "description": "Application logs sensitive diagnostic output.",
                    "severity": "info",
                },
            },
            "android_good_crypto": {
                "files": {"com/example/Crypto.java": "8"},
                "metadata": {
                    "cvss": 0.0,
                    "description": "Uses AES-GCM securely.",
                    "severity": "secure",
                },
            },
        }
    },
    "binary_analysis": [
        {
            "name": "lib/arm64-v8a/libnative.so",
            "nx": {"is_nx": False, "severity": "high", "description": "NX bit disabled."},
            "stack_canary": {
                "has_canary": False,
                "severity": "high",
                "description": "Stack canary missing.",
            },
            "relro": {"relro": "Full RELRO", "severity": "secure", "description": "Full RELRO enabled."},
        }
    ],
    "ats_analysis": {
        "ats_findings": [
            {
                "issue": "NSAllowsArbitraryLoads is enabled",
                "severity": "high",
                "description": "App Transport Security allows cleartext HTTP loads.",
            }
        ]
    },
    "plist_analysis": {
        "plist_findings": [
            {
                "issue": "Insecure URL scheme",
                "severity": "warning",
                "description": "Custom scheme allows hijack risk.",
            }
        ]
    },
    "certificate_analysis": {
        "certificate_findings": [
            ["high", "Application is signed with debug certificate.", "Debug Certificate"],
            ["info", "Signed with v1 and v2 scheme.", "APK Signature Scheme"],
        ]
    },
    "secrets": [
        SAMPLE_AWS_KEY,
        SAMPLE_GOOGLE_KEY,
        SAMPLE_GH_CLASSIC,
        SAMPLE_STRIPE_LIVE,
        SAMPLE_JWT,
        SAMPLE_PEM,
        SAMPLE_RAW_SECRET,
        {"value": SAMPLE_GH_PAT, "file": "assets/config.json", "rule": "github_pat"},
    ],
    "permissions": {
        "android.permission.CAMERA": {"status": "dangerous", "info": "take pictures"},
        "android.permission.READ_SMS": {"status": "dangerous", "info": "read SMS"},
        "android.permission.INTERNET": {"status": "normal", "info": "network access"},
    },
    "domains": {
        "evil.example.net": {"bad": "yes"},
        "api.example.com": {"bad": "no"},
    },
}

SAMPLE_SCORECARD = {
    "security_score": 48,
    "average_cvss": 6.4,
    "high": [{"title": "Debug Enabled"}],
    "warning": [{"title": "Exported Activity"}],
    "info": [{"title": "Logging"}],
    "secure": [{"title": "Full RELRO"}],
    "hotspot": [],
    "trackers": {"detected_trackers": 3, "total_trackers": 400},
}

SAMPLE_DYNAMIC_RAW = {
    "app_name": "DemoBank",
    "package": "com.example.demobank",
    "md5": "0123456789abcdef0123456789abcdef",
    "logs": [
        "I/DemoBank: app started normally",
        f"D/Auth: Authorization: Bearer {SAMPLE_BEARER}",
        f"E/Crash: password={SAMPLE_KV_PASSWORD} api_key={SAMPLE_KV_API_KEY}",
        f"W/Cloud: using {SAMPLE_AWS_KEY}",
    ],
    "file_analysis": [
        {
            "issue": "Hardcoded Secrets Found",
            "files": [
                {
                    "file": "shared_prefs/auth.xml",
                    "type": "xml",
                    "evidence": f'token="{SAMPLE_STRIPE_TEST}" jwt="{SAMPLE_JWT}"',
                }
            ],
        }
    ],
    "shared_prefs": {
        "auth.xml": f'<string name="api_key">{SAMPLE_GOOGLE_KEY}</string>',
    },
    "clipboard": [f"copied secret {SAMPLE_GH_OAUTH}"],
    "urls": [
        "http://api.insecure.example.com/login?token=" + SAMPLE_BEARER,
        {"path": "classes.dex", "urls": ["http://dict.insecure.example.com/ping?api_key=" + SAMPLE_KV_API_KEY]},
        "http://schemas.android.com/apk/res/android",
        "http://127.0.0.1:8000/health",
        "https://api.secure.example.com/v1/profile",
    ],
    "droidmon": {
        "crypto": [f"Cipher.init(secret={SAMPLE_KV_PASSWORD})"],
    },
    "domains": {
        "tracker.bad.example": {"bad": "yes"},
        "api.secure.example.com": {"bad": "no"},
    },
    "exported_activity_tester": {
        "com.example.demobank.AdminActivity": "launched",
    },
}

SAMPLE_TLS_TESTS = {
    "tls_misconfiguration": True,
    "no_tls_pin_or_transparency": True,
    "pin_or_transparency_bypassed": False,
    "has_cleartext": True,
}


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200, content_type: str = "application/json") -> None:
        self._body = body
        self.status = status
        self.headers = {"Content-Type": content_type}

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        return False


class _MockMobSFState:
    def __init__(self, expected_api_key: str = TEST_API_KEY) -> None:
        self.expected_api_key = expected_api_key
        self.requests: list[dict[str, object]] = []
        self.last_upload_bytes: bytes = b""
        self.last_upload_filename: str = ""
        self.scorecard_error: int | None = None
        self.stop_called: bool = False

    def handle(self, req: urllib.request.Request, timeout: float | None = None) -> _FakeHTTPResponse:
        parsed = urllib.parse.urlparse(req.full_url)
        path = parsed.path
        method = req.get_method()
        headers = {k.lower(): v for k, v in req.header_items()}
        body = req.data or b""
        if isinstance(body, str):
            body = body.encode("utf-8")

        self.requests.append(
            {
                "method": method,
                "path": path,
                "headers": headers,
                "body": body,
                "timeout": timeout,
            }
        )

        auth = headers.get("authorization")
        x_key = headers.get("x-mobsf-api-key")
        if auth != self.expected_api_key or x_key != self.expected_api_key:
            return self._error(req.full_url, 401, {"error": f"Invalid API key {auth or ''}"})

        if method == "GET" and path == "/api/v1/scans":
            return self._json({"content": [{"MD5": "abc123"}], "count": 1, "num_pages": 1})

        if method == "POST" and path == "/api/v1/upload":
            ct = headers.get("content-type", "")
            raw_msg = f"Content-Type: {ct}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + body
            parsed_msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_msg)
            parts = list(parsed_msg.iter_parts())
            if not parts:
                return self._error(req.full_url, 400, {"error": "Missing multipart part"})
            part = parts[0]
            if part.get_param("name", header="content-disposition") != "file":
                return self._error(req.full_url, 400, {"error": "Expected field name 'file'"})
            self.last_upload_filename = part.get_filename() or ""
            payload = part.get_payload(decode=True) or b""
            self.last_upload_bytes = payload
            return self._json(
                {
                    "analyzer": "static_analyzer",
                    "status": "success",
                    "hash": "0123456789abcdef0123456789abcdef",
                    "scan_type": "apk" if self.last_upload_filename.endswith(".apk") else "zip",
                    "file_name": self.last_upload_filename,
                }
            )

        if method == "POST" and path == "/api/v1/scan":
            form = urllib.parse.parse_qs(body.decode("utf-8"))
            if "hash" not in form:
                return self._error(req.full_url, 400, {"error": "Missing hash"})
            return self._json({"scan_status": "completed", "hash": form["hash"][0]})

        if method == "POST" and path == "/api/v1/report_json":
            return self._json(SAMPLE_STATIC_RAW)

        if method == "POST" and path == "/api/v1/scorecard":
            if self.scorecard_error is not None:
                return self._error(req.full_url, self.scorecard_error, {"error": "scorecard failed"})
            return self._json(SAMPLE_SCORECARD)

        if method == "POST" and path == "/api/v1/delete_scan":
            form = urllib.parse.parse_qs(body.decode("utf-8"))
            return self._json({"deleted": "yes", "hash": form.get("hash", [""])[0]})

        if method == "GET" and path == "/api/v1/dynamic/get_apps":
            return self._json({"apps": [{"MD5": "0123456789abcdef0123456789abcdef", "APP_NAME": "DemoBank"}]})

        if method == "POST" and path == "/api/v1/dynamic/start_analysis":
            return self._json({"status": "ok"})

        if method == "POST" and path == "/api/v1/android/tls_tests":
            return self._json(SAMPLE_TLS_TESTS)

        if method == "POST" and path == "/api/v1/dynamic/stop_analysis":
            self.stop_called = True
            return self._json({"status": "stopped"})

        if method == "POST" and path == "/api/v1/dynamic/report_json":
            return self._json(SAMPLE_DYNAMIC_RAW)

        return self._error(req.full_url, 404, {"error": f"Unknown path: {path}"})

    @staticmethod
    def _json(data: dict, status: int = 200) -> _FakeHTTPResponse:
        return _FakeHTTPResponse(json.dumps(data).encode("utf-8"), status=status)

    @staticmethod
    def _error(url: str, status: int, data: dict) -> _FakeHTTPResponse:
        fp = io.BytesIO(json.dumps(data).encode("utf-8"))
        raise urllib.error.HTTPError(url, status, f"HTTP {status}", hdrs={}, fp=fp)  # type: ignore[arg-type]


def _make_handler(state: _MockMobSFState) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length) if length > 0 else b""
            req = urllib.request.Request(
                url=f"http://127.0.0.1{self.path}",
                data=data if method == "POST" else None,
                headers=dict(self.headers.items()),
                method=method,
            )
            try:
                resp = state.handle(req)
                raw = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                self.send_response(exc.code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return _Handler


def _expected_digest12(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


class _FakeOpener:
    def __init__(self, handler: object) -> None:
        self._handler = handler

    def open(self, req: urllib.request.Request, timeout: float | None = None) -> _FakeHTTPResponse:
        return self._handler(req, timeout=timeout)  # type: ignore[operator,return-value]


class TestMobSFClient(unittest.TestCase):
    def test_rejects_invalid_url_scheme_and_hides_api_key_in_repr(self) -> None:
        for bad_url in (
            "ftp://127.0.0.1:8000",
            "file:///etc/passwd",
            "http://",
            "not-a-url",
            "http://127.0.0.1:8000?foo=bar",
            "http://127.0.0.1:8000#frag",
        ):
            with self.assertRaises(ValueError):
                mobsf_client.MobSFClient(bad_url, TEST_API_KEY)

        client = mobsf_client.MobSFClient(BASE_URL, TEST_API_KEY, timeout=15.0)
        self.assertNotIn(TEST_API_KEY, repr(client))

    def test_rejects_cross_origin_redirect(self) -> None:
        handler = mobsf_client._RejectCrossOriginRedirectHandler(
            mobsf_client._origin_tuple(BASE_URL)
        )
        req = urllib.request.Request(
            f"{BASE_URL}/api/v1/scans",
            headers={"Authorization": TEST_API_KEY, "X-Mobsf-Api-Key": TEST_API_KEY},
        )
        for target in (
            "https://mobsf.local:8000/api/v1/scans",
            "http://evil.example:8000/api/v1/scans",
            "http://mobsf.local:9000/api/v1/scans",
        ):
            with self.assertRaises(urllib.error.HTTPError):
                handler.redirect_request(req, None, 302, "Found", {}, target)
        same_origin = handler.redirect_request(req, None, 302, "Found", {}, "/api/v1/scans?page=1")
        self.assertIsNotNone(same_origin)

    def test_static_and_dynamic_endpoints_and_multipart_upload(self) -> None:
        state = _MockMobSFState()
        client = mobsf_client.MobSFClient(BASE_URL, TEST_API_KEY, timeout=45.0)
        apk_bytes = b"PK\x03\x04fake-apk-payload-\x00\xff"

        with mock.patch("mobsf_client.urllib.request.build_opener", return_value=_FakeOpener(state.handle)):
            health = client.health()
            self.assertEqual(health["count"], 1)

            with tempfile.TemporaryDirectory() as tmp:
                apk_path = Path(tmp) / "sample.apk"
                apk_path.write_bytes(apk_bytes)
                uploaded = client.upload(apk_path)
                self.assertEqual(uploaded["hash"], "0123456789abcdef0123456789abcdef")
                self.assertEqual(state.last_upload_filename, "sample.apk")
                self.assertEqual(state.last_upload_bytes, apk_bytes)

            scanned = client.scan(
                "0123456789abcdef0123456789abcdef",
                scan_type="apk",
                file_name="sample.apk",
                re_scan=True,
            )
            self.assertEqual(scanned["scan_status"], "completed")
            scan_req = [r for r in state.requests if r["path"] == "/api/v1/scan"][0]
            scan_form = urllib.parse.parse_qs(scan_req["body"].decode("utf-8"))  # type: ignore[union-attr]
            self.assertEqual(scan_form["hash"], ["0123456789abcdef0123456789abcdef"])
            self.assertEqual(scan_form["scan_type"], ["apk"])
            self.assertEqual(scan_form["file_name"], ["sample.apk"])
            self.assertEqual(scan_form["re_scan"], ["1"])

            report = client.report_json("0123456789abcdef0123456789abcdef")
            self.assertEqual(report["package_name"], "com.example.demobank")

            scorecard = client.scorecard("0123456789abcdef0123456789abcdef")
            self.assertEqual(scorecard["security_score"], 48)

            apps = client.dynamic_get_apps()
            self.assertEqual(len(apps["apps"]), 1)

            start = client.dynamic_start("0123456789abcdef0123456789abcdef")
            self.assertEqual(start["status"], "ok")

            tls = client.dynamic_tls_tests("0123456789abcdef0123456789abcdef")
            self.assertTrue(tls["tls_misconfiguration"])

            dyn_report = client.dynamic_report_json("0123456789abcdef0123456789abcdef")
            self.assertEqual(dyn_report["package"], "com.example.demobank")

            stopped = client.dynamic_stop("0123456789abcdef0123456789abcdef")
            self.assertEqual(stopped["status"], "stopped")

            deleted = client.delete_scan("0123456789abcdef0123456789abcdef")
            self.assertEqual(deleted["deleted"], "yes")

        # Verify v3 and v4 auth headers on every request.
        expected_paths = [
            ("GET", "/api/v1/scans"),
            ("POST", "/api/v1/upload"),
            ("POST", "/api/v1/scan"),
            ("POST", "/api/v1/report_json"),
            ("POST", "/api/v1/scorecard"),
            ("GET", "/api/v1/dynamic/get_apps"),
            ("POST", "/api/v1/dynamic/start_analysis"),
            ("POST", "/api/v1/android/tls_tests"),
            ("POST", "/api/v1/dynamic/report_json"),
            ("POST", "/api/v1/dynamic/stop_analysis"),
            ("POST", "/api/v1/delete_scan"),
        ]
        self.assertEqual([(r["method"], r["path"]) for r in state.requests], expected_paths)
        for req in state.requests:
            headers = req["headers"]
            self.assertEqual(headers["authorization"], TEST_API_KEY)  # type: ignore[index]
            self.assertEqual(headers["x-mobsf-api-key"], TEST_API_KEY)  # type: ignore[index]
            self.assertEqual(req["timeout"], 45.0)

    def test_upload_validation_and_error_redaction(self) -> None:
        client = mobsf_client.MobSFClient(BASE_URL, TEST_API_KEY)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                client.upload(root / "missing.apk")
            with self.assertRaises(ValueError):
                client.upload(root)

        state = _MockMobSFState(expected_api_key="other-key")
        with mock.patch("mobsf_client.urllib.request.build_opener", return_value=_FakeOpener(state.handle)):
            with self.assertRaises(mobsf_client.MobSFError) as ctx:
                client.health()
        msg = str(ctx.exception)
        self.assertIn("401", msg)
        self.assertNotIn(TEST_API_KEY, msg)

        def _non_json(req: urllib.request.Request, timeout: float | None = None) -> _FakeHTTPResponse:
            return _FakeHTTPResponse(b"<html>502 bad gateway</html>", content_type="text/html")

        with mock.patch("mobsf_client.urllib.request.build_opener", return_value=_FakeOpener(_non_json)):
            with self.assertRaises(mobsf_client.MobSFError) as ctx2:
                client.health()
        self.assertIn("non-JSON", str(ctx2.exception))

        def _url_err(req: urllib.request.Request, timeout: float | None = None) -> _FakeHTTPResponse:
            raise urllib.error.URLError(f"boom {TEST_API_KEY}")

        with mock.patch("mobsf_client.urllib.request.build_opener", return_value=_FakeOpener(_url_err)):
            with self.assertRaises(mobsf_client.MobSFError) as ctx3:
                client.health()
        self.assertNotIn(TEST_API_KEY, str(ctx3.exception))


class TestZipSourceDirectory(unittest.TestCase):
    def test_excludes_ignored_dirs_and_prevents_self_inclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "app"
            outside_secret = root / "outside.txt"
            outside_secret.write_text("do-not-include", encoding="utf-8")

            included = [
                "AndroidManifest.xml",
                "src/main/MainActivity.kt",
                "pubspec.yaml",
            ]
            for rel in included:
                p = src / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(f"content:{rel}", encoding="utf-8")

            excluded_dirs = [
                ".git",
                ".bullet",
                "build",
                "node_modules",
                ".dart_tool",
                "Pods",
                "DerivedData",
                ".gradle",
                "__pycache__",
            ]
            for dname in excluded_dirs:
                p = src / dname / "ignored.txt"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("skip", encoding="utf-8")

            # Symlink pointing outside source_dir should be skipped.
            (src / "escape_link.txt").symlink_to(outside_secret)

            # Put out_zip inside source_dir and pre-create it to verify self-inclusion prevention.
            out_zip = src / "archive.zip"
            out_zip.write_bytes(b"preexisting-zip-bytes")

            result = mobsf_client.zip_source_directory(src, out_zip)
            self.assertEqual(result, out_zip.resolve())
            self.assertTrue(out_zip.is_file())

            with zipfile.ZipFile(out_zip, "r") as zf:
                names = sorted(zf.namelist())

            self.assertEqual(names, sorted(included))
            self.assertNotIn("archive.zip", names)
            self.assertNotIn("escape_link.txt", names)


class TestSecretRedactionAndDistillers(unittest.TestCase):
    def test_redact_secrets_masks_all_required_patterns(self) -> None:
        samples = [
            SAMPLE_AWS_KEY,
            SAMPLE_GOOGLE_KEY,
            SAMPLE_GH_CLASSIC,
            SAMPLE_GH_OAUTH,
            SAMPLE_GH_PAT,
            SAMPLE_STRIPE_LIVE,
            SAMPLE_STRIPE_TEST,
            SAMPLE_JWT,
            SAMPLE_BEARER,
            SAMPLE_KV_PASSWORD,
            SAMPLE_KV_API_KEY,
        ]
        blob = "\n".join(
            [
                f"aws={SAMPLE_AWS_KEY}",
                f"gcp={SAMPLE_GOOGLE_KEY}",
                f"gh={SAMPLE_GH_CLASSIC} {SAMPLE_GH_OAUTH} {SAMPLE_GH_PAT}",
                f"stripe={SAMPLE_STRIPE_LIVE} {SAMPLE_STRIPE_TEST}",
                f"jwt={SAMPLE_JWT}",
                f"Authorization: Bearer {SAMPLE_BEARER}",
                f"password={SAMPLE_KV_PASSWORD}",
                f'"api_key": "{SAMPLE_KV_API_KEY}"',
                SAMPLE_PEM,
                "normal_hash=0123456789abcdef0123456789abcdef",
            ]
        )

        redacted = mobsf_client.redact_secrets(blob)
        for secret in samples:
            self.assertNotIn(secret, redacted, f"Secret leaked: {secret}")
            self.assertIn(f"(sha256:{_expected_digest12(secret)})", redacted)

        self.assertNotIn("MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn", redacted)
        self.assertIn(f"(sha256:{_expected_digest12(SAMPLE_PEM)})", redacted)
        self.assertIn("normal_hash=0123456789abcdef0123456789abcdef", redacted)
        self.assertRegex(redacted, r"\S+\.\.\.\S+ \(sha256:[0-9a-f]{12}\)")

        # Calling redact_secrets twice is idempotent.
        self.assertEqual(mobsf_client.redact_secrets(redacted), redacted)

    def test_redact_secrets_handles_refresh_quoted_spaces_truncated_and_composite(self) -> None:
        raw_refresh = "rft_9876543210abcdefSECRET"
        raw_spaced = "my secret phrase value"
        raw_trunc = "supersecretvalue"
        composite = 'password="prefix_leak abcd...efgh (sha256:0123456789ab)"'
        blob = (
            f"refresh_token={raw_refresh} "
            f'password="{raw_spaced}" '
            f'passwd="{raw_trunc}'
        )
        redacted = mobsf_client.redact_secrets(blob)
        for secret in (raw_refresh, raw_spaced, raw_trunc):
            self.assertNotIn(secret, redacted)
            self.assertIn(f"(sha256:{_expected_digest12(secret)})", redacted)
        self.assertEqual(mobsf_client.redact_secrets(redacted), redacted)

        redacted_comp = mobsf_client.redact_secrets(composite)
        self.assertNotIn("prefix_leak", redacted_comp)
        self.assertEqual(mobsf_client.redact_secrets(redacted_comp), redacted_comp)

    def test_static_scan_cleanup_runs_on_scan_and_report_failure(self) -> None:
        for fail_target in ("scan", "report_json"):
            with self.subTest(fail_target=fail_target):
                with tempfile.TemporaryDirectory() as tmp:
                    target = Path(tmp) / "app.apk"
                    target.write_bytes(b"PK\x03\x04apk")
                    out_dir = Path(tmp) / "out"
                    fake_client = mock.Mock()
                    fake_client._api_key = TEST_API_KEY
                    fake_client.upload.return_value = {"hash": "deadbeef1234", "scan_type": "apk", "file_name": "app.apk"}
                    if fail_target == "scan":
                        fake_client.scan.side_effect = mobsf_client.MobSFError("scan boom")
                    else:
                        fake_client.scan.return_value = {"scan_status": "ok"}
                        fake_client.report_json.side_effect = mobsf_client.MobSFError("report boom")
                    fake_client.delete_scan.side_effect = mobsf_client.MobSFError(f"cleanup fail {TEST_API_KEY}")
                    stderr_buf = io.StringIO()
                    with mock.patch("mobsf_client._build_client", return_value=fake_client), contextlib.redirect_stderr(stderr_buf):
                        rc = mobsf_client.main(
                            [
                                "static-scan",
                                "--file",
                                str(target),
                                "--out",
                                str(out_dir),
                                "--cleanup",
                            ]
                        )
                    self.assertEqual(rc, 1)
                    self.assertIn(f"{fail_target.split('_')[0]} boom", stderr_buf.getvalue())
                    fake_client.delete_scan.assert_called_once_with("deadbeef1234")
                    self.assertIn("cleanup failed", stderr_buf.getvalue())
                    self.assertNotIn(TEST_API_KEY, stderr_buf.getvalue())

    def test_distill_dynamic_report_records_tls_error_payload_gap(self) -> None:
        for payload in (
            {"error": "TLS test runner crashed", "has_cleartext": True},
            {"status": "error", "message": "Frida unavailable", "no_tls_pin_or_transparency": True},
        ):
            with self.subTest(payload=payload):
                distilled = mobsf_client.distill_dynamic_report({"package_name": "com.demo"}, tls_tests=payload)
                self.assertTrue(any("error payload" in g for g in distilled["gaps"]))
                self.assertEqual([f for f in distilled["findings"] if f["rule_id"].startswith("mobsf_tls_")], [])

    def test_distill_static_report_envelope_redaction_and_cap(self) -> None:
        distilled = mobsf_client.distill_static_report(
            SAMPLE_STATIC_RAW,
            scorecard=SAMPLE_SCORECARD,
            max_findings=200,
        )

        self.assertEqual(distilled["tool"], "mobsf")
        self.assertEqual(distilled["mode"], "static")
        self.assertEqual(distilled["app_info"]["package_name"], "com.example.demobank")
        self.assertEqual(distilled["scorecard"]["security_score"], 48)
        self.assertEqual(distilled["scorecard"]["trackers_detected"], 3)
        self.assertFalse(distilled["truncated"])
        self.assertEqual(distilled["total_raw_findings"], len(distilled["findings"]))

        # Verify standardized finding shape and omission of secure/passing items.
        required_keys = {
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
        }
        layers = set()
        titles = set()
        for item in distilled["findings"]:
            self.assertEqual(set(item.keys()), required_keys)
            self.assertEqual(item["source_tool"], "mobsf")
            self.assertEqual(set(item["location"].keys()), {"file", "symbol", "component", "artifact"})
            self.assertIn(item["severity"], {"critical", "high", "medium", "low", "info"})
            layers.add(item["layer"])
            titles.add(item["title"])

        self.assertTrue({"config", "source", "binary"}.issubset(layers))
        self.assertNotIn("Backup Disabled", titles)
        self.assertNotIn("android_good_crypto", {f["rule_id"] for f in distilled["findings"]})

        # Ensure file list truncation for noisy code analysis rules.
        code_hit = [f for f in distilled["findings"] if f["rule_id"] == "android_hardcoded_secret"][0]
        self.assertIn("+5 more files", code_hit["evidence"])

        # Ensure permissions and domains summaries are present and bounded.
        self.assertEqual(distilled["permissions_summary"]["dangerous_count"], 2)
        self.assertEqual(distilled["domains_summary"]["malicious_count"], 1)
        self.assertIn("evil.example.net", distilled["domains_summary"]["malicious"])

        # Ensure zero raw secrets leak anywhere in the serialized output.
        serialized = json.dumps(distilled)
        for secret in (
            SAMPLE_AWS_KEY,
            SAMPLE_GOOGLE_KEY,
            SAMPLE_GH_CLASSIC,
            SAMPLE_GH_PAT,
            SAMPLE_STRIPE_LIVE,
            SAMPLE_JWT,
            SAMPLE_BEARER,
            SAMPLE_RAW_SECRET,
            "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn",
        ):
            self.assertNotIn(secret, serialized)
        self.assertIn(f"(sha256:{_expected_digest12(SAMPLE_RAW_SECRET)})", serialized)

        # Verify max_findings cap prioritizes highest severities and records gap.
        capped = mobsf_client.distill_static_report(
            SAMPLE_STATIC_RAW,
            scorecard=SAMPLE_SCORECARD,
            max_findings=3,
        )
        self.assertTrue(capped["truncated"])
        self.assertEqual(capped["total_raw_findings"], distilled["total_raw_findings"])
        self.assertEqual(len(capped["findings"]), 3)
        self.assertTrue(all(f["severity"] == "high" for f in capped["findings"]))
        self.assertTrue(any("capped at 3" in gap for gap in capped["gaps"]))

    def test_distill_static_report_supports_ios_macho_shape(self) -> None:
        ios_raw = {
            "app_name": "IOSDemo",
            "bundle_id": "com.example.iosdemo",
            "file_name": "IOSDemo.ipa",
            "min_os_version": "15.0",
            "binary_analysis": {
                "pie": {"has_pie": False, "severity": "high", "description": "PIE flag missing."},
                "arc": {"has_arc": True, "severity": "secure", "description": "ARC enabled."},
            },
            "ats_analysis": {
                "ats_findings": [
                    {"issue": "Allows arbitrary loads", "severity": "high", "description": "HTTP allowed."}
                ]
            },
        }
        distilled = mobsf_client.distill_static_report(ios_raw)
        self.assertEqual(distilled["app_info"]["platform"], "ios")
        self.assertEqual(distilled["app_info"]["bundle_id"], "com.example.iosdemo")
        self.assertEqual(len(distilled["findings"]), 2)
        self.assertTrue(all(f["platform"] == "ios" for f in distilled["findings"]))

    def test_distill_dynamic_report_envelope_and_redaction(self) -> None:
        distilled = mobsf_client.distill_dynamic_report(SAMPLE_DYNAMIC_RAW, tls_tests=SAMPLE_TLS_TESTS)
        self.assertEqual(distilled["tool"], "mobsf")
        self.assertEqual(distilled["mode"], "dynamic")
        self.assertEqual(distilled["app_info"]["package_name"], "com.example.demobank")

        rule_ids = {f["rule_id"] for f in distilled["findings"]}
        self.assertIn("mobsf_tls_misconfiguration", rule_ids)
        self.assertIn("mobsf_tls_no_pinning", rule_ids)
        self.assertIn("mobsf_tls_cleartext", rule_ids)
        self.assertNotIn("mobsf_tls_pin_bypassed", rule_ids)
        self.assertIn("mobsf_dynamic_cleartext_url", rule_ids)
        self.assertIn("mobsf_dynamic_malicious_domain", rule_ids)
        self.assertIn("mobsf_dynamic_clipboard_secret", rule_ids)
        self.assertIn("mobsf_dynamic_api_crypto", rule_ids)

        serialized = json.dumps(distilled)
        for secret in (
            SAMPLE_BEARER,
            SAMPLE_KV_PASSWORD,
            SAMPLE_KV_API_KEY,
            SAMPLE_AWS_KEY,
            SAMPLE_STRIPE_TEST,
            SAMPLE_JWT,
            SAMPLE_GOOGLE_KEY,
            SAMPLE_GH_OAUTH,
        ):
            self.assertNotIn(secret, serialized)
        self.assertNotIn("schemas.android.com", serialized)
        self.assertNotIn("127.0.0.1:8000", serialized)

        # Missing tls_tests adds an explicit gap.
        no_tls = mobsf_client.distill_dynamic_report(SAMPLE_DYNAMIC_RAW, tls_tests=None)
        self.assertTrue(any("TLS tests" in gap for gap in no_tls["gaps"]))

    def test_clipboard_unpatterned_values_are_always_masked(self) -> None:
        raw_dynamic = {
            "app_name": "DemoBank",
            "package": "com.example.demobank",
            "clipboard": ["482910", "my plain bank password"],
        }
        distilled = mobsf_client.distill_dynamic_report(raw_dynamic, tls_tests={})
        clip_findings = [
            f for f in distilled["findings"] if f["rule_id"] == "mobsf_dynamic_clipboard_secret"
        ]
        self.assertEqual(len(clip_findings), 2)
        serialized = json.dumps(distilled)
        self.assertNotIn("482910", serialized)
        self.assertNotIn("my plain bank password", serialized)
        self.assertIn(f"[redacted] (sha256:{_expected_digest12('482910')})", serialized)
        self.assertIn(f"(sha256:{_expected_digest12('my plain bank password')})", serialized)

    def test_dynamic_log_secrets_do_not_crowd_out_tls_or_domain_findings(self) -> None:
        raw_dynamic = {
            "app_name": "DemoBank",
            "package": "com.example.demobank",
            "logs": [f"E/Leak{i}: password=LogSecretPass{i:03d}!" for i in range(250)],
            "domains": {"evil.tracker.example": {"bad": "yes"}},
        }
        tls_tests = {"tls_misconfiguration": True}
        distilled = mobsf_client.distill_dynamic_report(
            raw_dynamic,
            tls_tests=tls_tests,
            max_findings=200,
        )
        by_rule = {f["rule_id"]: f for f in distilled["findings"]}
        self.assertIn("mobsf_tls_misconfiguration", by_rule)
        self.assertIn("mobsf_dynamic_malicious_domain", by_rule)
        self.assertIn("mobsf_dynamic_log_secret", by_rule)
        log_finding = by_rule["mobsf_dynamic_log_secret"]
        self.assertIn("250", log_finding["title"])
        self.assertIn("+247 more lines", log_finding["evidence"])
        self.assertNotIn("LogSecretPass000!", json.dumps(distilled))
        self.assertNotIn("LogSecretPass249!", json.dumps(distilled))

    def test_finalize_envelope_round_robins_distinct_rules_before_duplicates(self) -> None:
        raw_findings = [
            mobsf_client._make_finding(
                rule_id="rule_a_dup",
                title=f"Dup {i}",
                severity="high",
                confidence="high",
                platform="android",
                layer="dynamic",
                description="dup",
                evidence="dup",
            )
            for i in range(5)
        ] + [
            mobsf_client._make_finding(
                rule_id="rule_z_unique",
                title="Unique",
                severity="high",
                confidence="high",
                platform="android",
                layer="dynamic",
                description="unique",
                evidence="unique",
            )
        ]
        envelope = mobsf_client._finalize_envelope(
            mode="dynamic",
            app_info={},
            scorecard={},
            raw_findings=raw_findings,
            gaps=[],
            max_findings=2,
        )
        self.assertTrue(envelope["truncated"])
        self.assertEqual(
            {f["rule_id"] for f in envelope["findings"]},
            {"rule_a_dup", "rule_z_unique"},
        )

    def test_generic_secret_noise_filtered_capped_and_cannot_starve_lower_tiers(self) -> None:
        raw_secrets = (
            ["000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"]
            + ["0123456789abcdef"]
            + [SAMPLE_AWS_KEY, SAMPLE_STRIPE_LIVE]
            + [f"opaqueRandomEntropyTokenValue{i:03d}" for i in range(120)]
        )
        raw_report = {
            "app_name": "NoisyApp",
            "package_name": "com.example.noisy",
            "file_name": "noisy.apk",
            "secrets": raw_secrets,
            "manifest_analysis": {
                "manifest_findings": [
                    {
                        "rule": "allow_backup",
                        "severity": "warning",
                        "title": "Backup enabled",
                        "description": "allowBackup is true",
                    },
                    {
                        "rule": "info_note",
                        "severity": "info",
                        "title": "Manifest info",
                        "description": "Info check",
                    },
                ]
            },
        }
        distilled = mobsf_client.distill_static_report(raw_report, max_findings=10)
        rule_ids = {f["rule_id"] for f in distilled["findings"]}
        self.assertIn("mobsf_manifest_allow_backup", rule_ids)
        self.assertIn("mobsf_manifest_info_note", rule_ids)
        self.assertIn("mobsf_secret", rule_ids)
        serialized = json.dumps(distilled)
        self.assertNotIn(SAMPLE_AWS_KEY, serialized)
        self.assertNotIn(SAMPLE_STRIPE_LIVE, serialized)
        self.assertIn(f"(sha256:{_expected_digest12(SAMPLE_AWS_KEY)})", serialized)
        self.assertIn(f"(sha256:{_expected_digest12(SAMPLE_STRIPE_LIVE)})", serialized)
        self.assertTrue(any("Filtered 2 trivial" in g for g in distilled["gaps"]))
        self.assertTrue(any("capped at 20 of 120" in g for g in distilled["gaps"]))

    def test_clean_mobsf_title_deduplicates_leading_word(self) -> None:
        self.assertEqual(mobsf_client._clean_mobsf_title("Binary Binary uses malloc"), "Binary uses malloc")
        self.assertEqual(mobsf_client._clean_mobsf_title("found[android:name=foo]"), "found [android:name=foo]")

    def test_distill_static_report_extracts_v4_macho_analysis_and_nested_binary_findings(self) -> None:
        ios_raw = {
            "app_name": "MachOV4Demo",
            "bundle_id": "com.example.machov4",
            "file_name": "MachOV4Demo.ipa",
            "binary_analysis": {
                "findings": {
                    "rpath": {"severity": "warning", "description": "Binary sets LC_RPATH."},
                }
            },
            "macho_analysis": {
                "pie": {"severity": "high", "description": "PIE flag missing."},
                "stack_canary": {"severity": "secure", "description": "Canary enabled."},
            },
        }
        distilled = mobsf_client.distill_static_report(ios_raw)
        rule_ids = {f["rule_id"] for f in distilled["findings"]}
        self.assertEqual(rule_ids, {"mobsf_binary_rpath", "mobsf_binary_pie"})
        self.assertTrue(all(f["platform"] == "ios" for f in distilled["findings"]))

    def test_xml_shared_prefs_unpatterned_secret_past_400_chars(self) -> None:
        xml_secret = "PlainXmlSecretValue987654"
        padding = '<string name="pad_entry">' + ("p" * 60) + "</string>"
        prefs_xml = (
            "<map>"
            + (padding * 9)
            + f'<string name="user_password">{xml_secret}</string>'
            + "</map>"
        )
        raw_dynamic = {
            "app_name": "DemoBank",
            "package": "com.example.demobank",
            "shared_prefs": {"auth_prefs.xml": prefs_xml},
        }
        distilled = mobsf_client.distill_dynamic_report(raw_dynamic, tls_tests={})
        prefs_findings = [
            f for f in distilled["findings"] if f["rule_id"] == "mobsf_dynamic_shared_prefs_secret"
        ]
        self.assertEqual(len(prefs_findings), 1)
        evidence = prefs_findings[0]["evidence"]
        self.assertLessEqual(len(evidence), mobsf_client.MAX_EVIDENCE_CHARS)
        self.assertNotIn(xml_secret, json.dumps(distilled))
        self.assertIn(f"(sha256:{_expected_digest12(xml_secret)})", evidence)
        self.assertIn("Plai...7654", evidence)
        self.assertTrue(evidence.startswith("..."))


class TestMobSFCLI(unittest.TestCase):
    def test_cli_help_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(MOBSF_CLIENT_PATH), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for cmd in ("health", "static-scan", "dynamic-status", "dynamic-run", "cleanup"):
            self.assertIn(cmd, proc.stdout)

    def test_cli_subcommands_end_to_end_with_mock_transport(self) -> None:
        state = _MockMobSFState()
        with mock.patch("mobsf_client.urllib.request.build_opener", return_value=_FakeOpener(state.handle)):
            # health
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = mobsf_client.main(["health", "--mobsf-url", BASE_URL, "--api-key", TEST_API_KEY])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["authenticated"])

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                src = root / "src"
                src.mkdir()
                (src / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
                (src / "node_modules").mkdir()
                (src / "node_modules" / "skip.js").write_text("ignored", encoding="utf-8")
                raw_out = root / "raw"

                # static-scan on source directory with cleanup
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mobsf_client.main(
                        [
                            "static-scan",
                            "--file",
                            str(src),
                            "--out",
                            str(raw_out),
                            "--mobsf-url",
                            BASE_URL,
                            "--api-key",
                            TEST_API_KEY,
                            "--max-findings",
                            "5",
                            "--cleanup",
                        ]
                    )
                self.assertEqual(rc, 0)
                summary = json.loads(buf.getvalue())
                self.assertTrue(summary["truncated"])
                distilled_path = raw_out / "mobsf-distilled.json"
                self.assertTrue(distilled_path.is_file())
                distilled = json.loads(distilled_path.read_text(encoding="utf-8"))
                self.assertEqual(distilled["mode"], "static")
                self.assertEqual(len(distilled["findings"]), 5)

                # dynamic-status
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mobsf_client.main(
                        ["dynamic-status", "--mobsf-url", BASE_URL, "--api-key", TEST_API_KEY]
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(len(json.loads(buf.getvalue())["apps"]), 1)

                # dynamic-run
                dyn_out = root / "dyn"
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mobsf_client.main(
                        [
                            "dynamic-run",
                            "--hash",
                            "0123456789abcdef0123456789abcdef",
                            "--out",
                            str(dyn_out),
                            "--mobsf-url",
                            BASE_URL,
                            "--api-key",
                            TEST_API_KEY,
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertTrue(state.stop_called)
                dyn_path = dyn_out / "mobsf-dynamic-distilled.json"
                self.assertTrue(dyn_path.is_file())
                dyn_data = json.loads(dyn_path.read_text(encoding="utf-8"))
                self.assertEqual(dyn_data["mode"], "dynamic")

                # cleanup
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mobsf_client.main(
                        [
                            "cleanup",
                            "--hash",
                            "0123456789abcdef0123456789abcdef",
                            "--mobsf-url",
                            BASE_URL,
                            "--api-key",
                            TEST_API_KEY,
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(buf.getvalue())["deleted"], "yes")

    def test_deep_mobsf_extraction_and_passing_hardening_separated(self) -> None:
        raw = {
            "app_name": "DeepApp",
            "package_name": "com.example.deep",
            "file_name": "deep.apk",
            "permissions": {
                "android.permission.READ_SMS": {"status": "dangerous"},
                "android.permission.INTERNET": {"status": "normal"},
            },
            "trackers": {"detected_trackers": 1, "total_trackers": 400, "trackers": [{"name": "Firebase Analytics"}]},
            "urls": [{"urls": ["http://api.example.com/v1/login", "http://127.0.0.1:8080/health"]}],
            "firebase_urls": [{"url": "https://demo-app.firebaseio.com", "open": True}],
            "browsable_activities": {"com.example.AuthActivity": {"schemes": ["myapp", "https"]}},
            "manifest_analysis": {
                "manifest_findings": [
                    {
                        "rule": "well_known_assetlinks",
                        "severity": "high",
                        "title": "App Link assetlinks.json file not found[android:name=MainActivity]",
                        "description": "Missing assetlinks",
                    }
                ]
            },
            "binary_analysis": [
                {
                    "name": "lib/arm64-v8a/libapp.so",
                    "nx": {"severity": "info", "description": "The binary has NX bit set."},
                    "pie": {"severity": "info", "description": "The shared object is build with -fPIC."},
                }
            ],
            "certificate_analysis": {
                "certificate_findings": [
                    ["info", "Application is signed with a code signing certificate", "Signed Application"]
                ]
            },
        }
        distilled = mobsf_client.distill_static_report(raw)
        rules = {f["rule_id"]: f for f in distilled["findings"]}
        self.assertIn("mobsf_permission_read_sms", rules)
        self.assertNotIn("mobsf_permission_internet", rules)
        self.assertIn("mobsf_privacy_trackers", rules)
        self.assertIn("mobsf_cleartext_http_urls", rules)
        self.assertNotIn("127.0.0.1", rules["mobsf_cleartext_http_urls"]["evidence"])
        self.assertIn("mobsf_firebase_open_db", rules)
        self.assertIn("mobsf_browsable_custom_scheme", rules)
        self.assertIn("not found [android:name=", rules["mobsf_manifest_well_known_assetlinks"]["title"])
        # Positive hardening checks moved to hardening_passed instead of noisy findings.
        self.assertNotIn("mobsf_binary_nx", rules)
        self.assertNotIn("mobsf_binary_pie", rules)
        self.assertNotIn("mobsf_cert_0", rules)
        self.assertGreaterEqual(len(distilled["hardening_passed"]), 3)


class TestMobSFLoopbackIntegration(unittest.TestCase):
    def test_real_threading_http_server_if_loopback_allowed(self) -> None:
        state = _MockMobSFState()
        server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}"
            client = mobsf_client.MobSFClient(url, TEST_API_KEY, timeout=5.0)
            try:
                health = client.health()
            except mobsf_client.MobSFError as exc:
                if "Operation not permitted" in str(exc) or "Permission denied" in str(exc):
                    self.skipTest("Loopback TCP blocked by sandbox")
                raise
            self.assertEqual(health["count"], 1)
            with tempfile.TemporaryDirectory() as tmp:
                apk = Path(tmp) / "loopback.apk"
                apk.write_bytes(b"PK\x03\x04loopback")
                up = client.upload(apk)
                self.assertEqual(up["file_name"], "loopback.apk")
                self.assertEqual(state.last_upload_bytes, b"PK\x03\x04loopback")
        finally:
            server.shutdown()
            server.server_close()


class TestMobSFDepthLevels(unittest.TestCase):
    def test_depth_caps_and_explicit_override(self) -> None:
        raw_report = {
            "app_name": "DepthDemo",
            "package_name": "com.example.depth",
            "file_name": "depth.apk",
            "secrets": [f"opaqueRandomEntropyTokenValue{i:03d}" for i in range(60)],
        }
        q = mobsf_client.distill_static_report(
            raw_report,
            max_findings=mobsf_client.DEPTH_DEFAULTS["quick"][0],
            max_generic_secrets=mobsf_client.DEPTH_DEFAULTS["quick"][1],
            scan_depth="quick",
        )
        self.assertEqual(q["scan_depth"], "quick")
        self.assertEqual(len(q["findings"]), 5)
        self.assertTrue(any("capped at 5 of 60" in g for g in q["gaps"]))

        d = mobsf_client.distill_static_report(
            raw_report,
            max_findings=mobsf_client.DEPTH_DEFAULTS["deep"][0],
            max_generic_secrets=mobsf_client.DEPTH_DEFAULTS["deep"][1],
            scan_depth="deep",
        )
        self.assertEqual(d["scan_depth"], "deep")
        self.assertEqual(len(d["findings"]), 50)

        args = mobsf_client._parse_args(["static-scan", "--file", "a.apk", "--out", "out", "--depth", "deep", "--max-findings", "77"])
        depth, mf, mgs, timeout = mobsf_client._resolve_depth_params(args)
        self.assertEqual((depth, mf, mgs, timeout), ("deep", 77, 50, 300.0))

    def test_binary_analysis_avoids_duplicate_prefix_and_check_suffix(self) -> None:
        raw_report = {
            "app_name": "TitleDemo",
            "file_name": "titledemo.ipa",
            "binary_analysis": {
                "findings": {
                    "Binary uses weak encryption": {
                        "severity": "high",
                        "description": "Weak cipher usage detected.",
                    },
                    "nx": {
                        "severity": "high",
                        "description": "NX bit missing.",
                    },
                }
            },
        }
        findings = mobsf_client._extract_binary_analysis_findings(raw_report, "ios", ())
        titles = {f["rule_id"]: f["title"] for f in findings}
        self.assertEqual(titles["mobsf_binary_binary_uses_weak_encryption"], "Binary uses weak encryption")
        self.assertEqual(titles["mobsf_binary_nx"], "Binary nx check")


if __name__ == "__main__":
    unittest.main()
