from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
PREFLIGHT_PATH = REPO_ROOT / "skills" / "bullet-audit" / "scripts" / "preflight.py"
SCRIPTS_DIR = PREFLIGHT_PATH.parent

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import preflight  # noqa: E402


EXPECTED_CLI_TOOLS = {
    "kiri",
    "docker",
    "jadx",
    "apktool",
    "bundletool",
    "apkid",
    "apksigner",
    "semgrep",
    "mobsfscan",
    "gitleaks",
    "trufflehog",
    "trivy",
    "osv-scanner",
    "otool",
    "codesign",
    "plutil",
    "rabin2",
    "readelf",
    "syft",
    "grype",
    "cve-bin-tool",
    "mariana-trench",
    "quark",
    "oxo",
    "blutter",
    "hermes-dec",
    "adb",
    "xcrun",
    "mitmproxy",
    "flutter",
    "swiftlint",
    "lief",
}


class _MobSFHandler(BaseHTTPRequestHandler):
    expected_api_key = "test-secret-key"

    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/api/v1/scans":
            self.send_response(404)
            self.end_headers()
            return

        auth = self.headers.get("Authorization")
        x_key = self.headers.get("X-Mobsf-Api-Key")
        if auth == self.expected_api_key and x_key == self.expected_api_key:
            payload = json.dumps({"content": [], "count": 0, "num_pages": 1}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        payload = json.dumps({"error": "Invalid API Key"}).encode("utf-8")
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _write_file(path: Path, content: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _make_zip(path: Path, entries: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def _is_loopback_blocked(text: str | None) -> bool:
    if not text:
        return False
    return "Operation not permitted" in text or "Permission denied" in text


def _unused_port() -> int:
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _MobSFHandler)
    except OSError as exc:
        if _is_loopback_blocked(str(exc)):
            raise unittest.SkipTest("Loopback TCP blocked by sandbox") from exc
        raise
    port = server.server_address[1]
    server.server_close()
    return port


class TestPreflightDetection(unittest.TestCase):
    def test_pure_android_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(root / "app" / "build.gradle.kts", "plugins { id(\"com.android.application\") }\n")
            _write_file(root / "app" / "src" / "main" / "AndroidManifest.xml", "<manifest/>\n")

            result = preflight.detect_target(root)
            self.assertEqual(result["input_mode"], "source")
            self.assertEqual(result["platforms_detected"], ["android"])
            self.assertEqual(result["native_wrappers"], [])
            self.assertEqual(result["detected_artifacts"], [])
            self.assertTrue(any("AndroidManifest.xml" in m for m in result["project_markers"]))
            self.assertTrue(any("build.gradle.kts" in m for m in result["project_markers"]))

            report = preflight.run_preflight(root, mobsf_url=f"http://127.0.0.1:{_unused_port()}", api_key="")
            self.assertIn("android-audit.md", report["recommended_references"])
            self.assertIn("owasp-masvs-maswe.md", report["recommended_references"])
            self.assertNotIn("ios-audit.md", report["recommended_references"])
            self.assertNotIn("flutter-crossplatform-audit.md", report["recommended_references"])

    def test_pure_ios_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "App.xcodeproj").mkdir()
            _write_file(root / "App" / "Info.plist", "<plist/>\n")

            result = preflight.detect_target(root)
            self.assertEqual(result["input_mode"], "source")
            self.assertEqual(result["platforms_detected"], ["ios"])
            self.assertEqual(result["native_wrappers"], [])
            self.assertEqual(result["detected_artifacts"], [])
            self.assertTrue(any("App.xcodeproj" in m for m in result["project_markers"]))
            self.assertTrue(any("Info.plist" in m for m in result["project_markers"]))

            report = preflight.run_preflight(root, mobsf_url=f"http://127.0.0.1:{_unused_port()}", api_key="")
            self.assertIn("ios-audit.md", report["recommended_references"])
            self.assertIn("owasp-masvs-maswe.md", report["recommended_references"])
            self.assertNotIn("android-audit.md", report["recommended_references"])
            self.assertNotIn("flutter-crossplatform-audit.md", report["recommended_references"])

    def test_flutter_multi_surface_recommends_all_three(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(
                root / "pubspec.yaml",
                "name: sample\ndependencies:\n  flutter:\n    sdk: flutter\n",
            )
            _write_file(root / "android" / "app" / "build.gradle", "android {}\n")
            _write_file(root / "ios" / "Runner" / "Info.plist", "<plist/>\n")

            result = preflight.detect_target(root)
            self.assertEqual(result["input_mode"], "source")
            self.assertIn("flutter", result["platforms_detected"])
            self.assertIn("android", result["platforms_detected"])
            self.assertIn("ios", result["platforms_detected"])
            self.assertEqual(sorted(result["native_wrappers"]), ["android", "ios"])

            report = preflight.run_preflight(root, mobsf_url=f"http://127.0.0.1:{_unused_port()}", api_key="")
            refs = report["recommended_references"]
            self.assertIn("flutter-crossplatform-audit.md", refs)
            self.assertIn("android-audit.md", refs)
            self.assertIn("ios-audit.md", refs)
            self.assertIn("owasp-masvs-maswe.md", refs)

    def test_react_native_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(
                root / "package.json",
                json.dumps({"name": "rn-app", "dependencies": {"react-native": "0.76.0"}}),
            )

            result = preflight.detect_target(root)
            self.assertEqual(result["input_mode"], "source")
            self.assertIn("react-native", result["platforms_detected"])
            self.assertEqual(result["native_wrappers"], [])

    def test_capacitor_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(root / "capacitor.config.ts", "export default { appId: 'com.example.app' };\n")

            result = preflight.detect_target(root)
            self.assertEqual(result["input_mode"], "source")
            self.assertIn("capacitor", result["platforms_detected"])
            self.assertEqual(result["native_wrappers"], [])

    def test_binary_only_apk_ipa_aab(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = _make_zip(
                root / "sample.apk",
                {"AndroidManifest.xml": b"xml", "lib/arm64-v8a/libflutter.so": b"elf"},
            )
            aab = _make_zip(root / "sample.aab", {"base/manifest/AndroidManifest.xml": b"xml"})
            ipa = _make_zip(
                root / "sample.ipa",
                {"Payload/App.app/Info.plist": b"plist"},
            )

            apk_res = preflight.detect_target(apk)
            self.assertEqual(apk_res["input_mode"], "binary")
            self.assertIn("android", apk_res["platforms_detected"])
            self.assertIn("flutter", apk_res["platforms_detected"])
            self.assertEqual(len(apk_res["detected_artifacts"]), 1)

            aab_res = preflight.detect_target(aab)
            self.assertEqual(aab_res["input_mode"], "binary")
            self.assertEqual(aab_res["platforms_detected"], ["android"])

            ipa_res = preflight.detect_target(ipa)
            self.assertEqual(ipa_res["input_mode"], "binary")
            self.assertEqual(ipa_res["platforms_detected"], ["ios"])

    def test_hybrid_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            _write_file(src / "app" / "build.gradle.kts", "android {}\n")
            _write_file(src / "app" / "src" / "main" / "AndroidManifest.xml", "<manifest/>\n")
            apk = _make_zip(root / "app-release.apk", {"AndroidManifest.xml": b"xml"})

            result = preflight.detect_target(src, binary_path=apk)
            self.assertEqual(result["input_mode"], "hybrid")
            self.assertIn("android", result["platforms_detected"])
            self.assertEqual(len(result["detected_artifacts"]), 1)
            self.assertEqual(result["detected_artifacts"][0]["path"], str(apk.resolve()))

    def test_large_build_dir_does_not_starve_source_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir = root / "build"
            build_dir.mkdir()
            for idx in range(preflight.MAX_VISITED_DIRS + 50):
                (build_dir / f"d{idx:04d}").mkdir()
            _write_file(root / "pubspec.yaml", "name: sample\n")
            _write_file(root / "lib" / "main.dart", "void main() {}\n")
            _write_file(root / "ios" / "Info.plist", "<plist/>\n")

            result = preflight.detect_target(root)
            self.assertEqual(result["input_mode"], "source")
            self.assertIn("flutter", result["platforms_detected"])
            self.assertIn("ios", result["platforms_detected"])
            self.assertIn("ios/Info.plist", result["project_markers"])
            self.assertIn("pubspec.yaml", result["project_markers"])
            self.assertEqual(result["native_wrappers"], ["ios"])
            self.assertTrue(result["walk_truncated"])
            self.assertTrue(any("build/" in w for w in result["warnings"]))


class TestPreflightGitignoreAndSafety(unittest.TestCase):
    def test_gitignore_missing_bullet_warns_without_modifying(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            gitignore = _write_file(root / ".gitignore", "node_modules/\n*.log\n")
            before = gitignore.read_text(encoding="utf-8")

            info = preflight.check_gitignore_for_bullet(root)
            self.assertTrue(info["is_git_repo"])
            self.assertTrue(info["gitignore_exists"])
            self.assertFalse(info["bullet_ignored"])
            self.assertTrue(info["warning"])
            self.assertEqual(info["recommended_entry"], ".bullet/")
            self.assertEqual(gitignore.read_text(encoding="utf-8"), before)

    def test_gitignore_absent_in_git_repo_warns_without_creating(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()

            info = preflight.check_gitignore_for_bullet(root)
            self.assertTrue(info["is_git_repo"])
            self.assertFalse(info["gitignore_exists"])
            self.assertFalse(info["bullet_ignored"])
            self.assertTrue(info["warning"])
            self.assertFalse((root / ".gitignore").exists())

    def test_gitignore_present_with_bullet_entry_is_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            gitignore = _write_file(root / ".gitignore", "node_modules/\n.bullet/\n")

            info = preflight.check_gitignore_for_bullet(root)
            self.assertTrue(info["is_git_repo"])
            self.assertTrue(info["gitignore_exists"])
            self.assertTrue(info["bullet_ignored"])
            self.assertIsNone(info["warning"])
            self.assertEqual(gitignore.read_text(encoding="utf-8"), "node_modules/\n.bullet/\n")

    def test_subdir_gitignore_negation_anchored_root_and_subdir_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_proc = subprocess.run(
                ["git", "init", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(init_proc.returncode, 0, init_proc.stderr)
            mobile = root / "mobile"
            mobile.mkdir()

            # Subdirectory negation overrides root .bullet/ rule.
            _write_file(root / ".gitignore", ".bullet/\n")
            _write_file(mobile / ".gitignore", "!.bullet/\n")
            neg_info = preflight.check_gitignore_for_bullet(mobile)
            self.assertTrue(neg_info["is_git_repo"])
            self.assertFalse(neg_info["bullet_ignored"])
            self.assertTrue(neg_info["warning"])
            with mock.patch("preflight.subprocess.run", side_effect=OSError("no git")):
                fb_neg = preflight.check_gitignore_for_bullet(mobile)
                self.assertFalse(fb_neg["bullet_ignored"])

            # Anchored root /.bullet/ ignores root only, not mobile/.bullet/.
            (mobile / ".gitignore").unlink()
            _write_file(root / ".gitignore", "/.bullet/\n")
            root_info = preflight.check_gitignore_for_bullet(root)
            sub_info = preflight.check_gitignore_for_bullet(mobile)
            self.assertTrue(root_info["bullet_ignored"])
            self.assertIsNone(root_info["warning"])
            self.assertFalse(sub_info["bullet_ignored"])
            self.assertTrue(sub_info["warning"])
            with mock.patch("preflight.subprocess.run", side_effect=OSError("no git")):
                self.assertTrue(preflight.check_gitignore_for_bullet(root)["bullet_ignored"])
                self.assertFalse(preflight.check_gitignore_for_bullet(mobile)["bullet_ignored"])

            # Explicit mobile/.bullet/ rule ignores mobile target only.
            _write_file(root / ".gitignore", "mobile/.bullet/\n")
            sub_match = preflight.check_gitignore_for_bullet(mobile)
            root_miss = preflight.check_gitignore_for_bullet(root)
            self.assertTrue(sub_match["bullet_ignored"])
            self.assertIsNone(sub_match["warning"])
            self.assertFalse(root_miss["bullet_ignored"])
            self.assertTrue(root_miss["warning"])
            with mock.patch("preflight.subprocess.run", side_effect=OSError("no git")):
                self.assertTrue(preflight.check_gitignore_for_bullet(mobile)["bullet_ignored"])
                self.assertFalse(preflight.check_gitignore_for_bullet(root)["bullet_ignored"])


class TestPreflightMobSFAndTools(unittest.TestCase):
    def test_mobsf_health_ok_and_unauthorized(self) -> None:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", 0), _MobSFHandler)
        except OSError as exc:
            if _is_loopback_blocked(str(exc)):
                self.skipTest("Loopback TCP blocked by sandbox")
            raise
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}"
            ok = preflight.check_mobsf_health(url, api_key="test-secret-key")
            if ok["status"] == "unreachable" and _is_loopback_blocked(ok["error"]):
                self.skipTest("Loopback TCP blocked by sandbox")
            self.assertEqual(ok["url"], url)
            self.assertTrue(ok["reachable"])
            self.assertTrue(ok["authenticated"])
            self.assertTrue(ok["api_key_configured"])
            self.assertEqual(ok["status"], "ok")
            self.assertIsNone(ok["error"])

            unauth = preflight.check_mobsf_health(url, api_key="wrong-key")
            self.assertTrue(unauth["reachable"])
            self.assertFalse(unauth["authenticated"])
            self.assertTrue(unauth["api_key_configured"])
            self.assertEqual(unauth["status"], "unauthorized")
            self.assertTrue(unauth["error"])
            self.assertNotIn("wrong-key", unauth["error"])

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _write_file(root / "app" / "build.gradle.kts", "android {}\n")
                _write_file(root / "app" / "src" / "main" / "AndroidManifest.xml", "<manifest/>\n")
                report = preflight.run_preflight(root, mobsf_url=url, api_key="test-secret-key")
                self.assertEqual(report["recommended_engine"], "mobsf")
        finally:
            server.shutdown()
            server.server_close()

    def test_mobsf_unreachable_returns_local_cli_fallback(self) -> None:
        url = f"http://127.0.0.1:{_unused_port()}"
        health = preflight.check_mobsf_health(url, api_key=None, timeout=1.0)
        if _is_loopback_blocked(health["error"]):
            self.skipTest("Loopback TCP blocked by sandbox")
        self.assertFalse(health["reachable"])
        self.assertFalse(health["authenticated"])
        self.assertFalse(health["api_key_configured"])
        self.assertEqual(health["status"], "unreachable")
        self.assertTrue(health["error"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(root / "app" / "build.gradle.kts", "android {}\n")
            _write_file(root / "app" / "src" / "main" / "AndroidManifest.xml", "<manifest/>\n")
            report = preflight.run_preflight(root, mobsf_url=url, api_key="")
            self.assertEqual(report["recommended_engine"], "local_cli_fallback")
            self.assertIn("mobsf-setup.md", report["mobsf_recommendation"])
            self.assertIn("docker-compose.mobsf.yml", report["mobsf_recommendation"])
            self.assertIn("mobsf-setup.md", report["recommended_references"])

    def test_detect_cli_tools_shape_and_lief(self) -> None:
        tools = preflight.detect_cli_tools()
        self.assertEqual(set(tools.keys()), EXPECTED_CLI_TOOLS)
        for name, present in tools.items():
            self.assertIsInstance(present, bool, f"{name} value must be bool")
        self.assertEqual(tools["lief"], importlib.util.find_spec("lief") is not None)

        with mock.patch("preflight.importlib.util.find_spec", return_value=object()):
            mocked_tools = preflight.detect_cli_tools()
            self.assertTrue(mocked_tools["lief"])

    def test_gitignore_check_uses_double_dash_separator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if "rev-parse" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, f"{root}\n", "")
                return subprocess.CompletedProcess(cmd, 1, "", "")

            with mock.patch("preflight.subprocess.run", side_effect=fake_run):
                preflight.check_gitignore_for_bullet(root)
            ci_calls = [c for c in calls if "check-ignore" in c]
            self.assertTrue(ci_calls)
            self.assertIn("--", ci_calls[0])
            self.assertGreater(ci_calls[0].index(".bullet/"), ci_calls[0].index("--"))

    def test_cli_stdout_out_file_and_help(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(PREFLIGHT_PATH), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("--target", help_proc.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(root / "app" / "build.gradle.kts", "android {}\n")
            _write_file(root / "app" / "src" / "main" / "AndroidManifest.xml", "<manifest/>\n")
            out_file = root / "report" / "preflight.json"
            url = f"http://127.0.0.1:{_unused_port()}"

            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = preflight.main(["--target", str(root), "--mobsf-url", url])
            self.assertEqual(rc, 0)
            stdout_data = json.loads(stdout_buf.getvalue())
            self.assertEqual(stdout_data["platforms_detected"], ["android"])
            self.assertEqual(stdout_data["recommended_engine"], "local_cli_fallback")

            rc_out = preflight.main(["--target", str(root), "--mobsf-url", url, "--out", str(out_file)])
            self.assertEqual(rc_out, 0)
            self.assertTrue(out_file.is_file())
            file_data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(file_data["input_mode"], "source")
            self.assertEqual(file_data["platforms_detected"], ["android"])
            self.assertIsNone(file_data["selected_depth"])
            self.assertEqual(set(file_data["depth_profiles"].keys()), {"quick", "standard", "deep"})
            self.assertIn("scan-levels.md", file_data["recommended_references"])

            quick_buf = io.StringIO()
            with contextlib.redirect_stdout(quick_buf):
                rc_quick = preflight.main(["--target", str(root), "--mobsf-url", url, "--depth", "quick"])
            self.assertEqual(rc_quick, 0)
            quick_data = json.loads(quick_buf.getvalue())
            self.assertEqual(quick_data["selected_depth"], "quick")
            self.assertEqual(quick_data["recommended_engine"], "local_cli_fallback")
            self.assertIn("Quick scan mode", quick_data["mobsf_recommendation"])
            self.assertFalse(quick_data["depth_profiles"]["quick"]["uses_mobsf"])
            self.assertTrue(quick_data["depth_profiles"]["deep"]["uses_mobsf"])


if __name__ == "__main__":
    unittest.main()
