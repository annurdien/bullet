"""Unit tests for skills/bullet-setup/scripts/setup_env.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "bullet-setup" / "scripts" / "setup_env.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("bullet_setup_env", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSetupEnv(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_module()

    def test_recommend_kiri_when_docker_missing_on_macos(self) -> None:
        tools = {"kiri": False, "docker": False, "podman": False, "container_runtime": False}
        rec = self.mod._recommend_container_runtime("macos", tools)
        self.assertEqual(rec["recommended"], "kiri")
        self.assertFalse(rec["installed"])
        self.assertEqual(rec["install_command"], ["brew", "install", "--cask", "libracoder/kiri/kiri"])

    def test_recommend_docker_when_present_or_on_linux(self) -> None:
        rec_mac_docker = self.mod._recommend_container_runtime(
            "macos", {"kiri": False, "docker": True, "container_runtime": True}
        )
        self.assertEqual(rec_mac_docker["selected"], "docker")
        rec_linux = self.mod._recommend_container_runtime(
            "linux", {"kiri": False, "docker": False, "container_runtime": False}
        )
        self.assertEqual(rec_linux["recommended"], "docker")

    def test_install_dry_run_makes_zero_subprocess_calls(self) -> None:
        fake_tools = {k: False for k in ("brew", "kiri", "docker", "podman", "container_runtime", "semgrep", "gitleaks", "apktool")}
        fake_tools["brew"] = True
        with mock.patch.object(self.mod, "detect_os", return_value="macos"):
            with mock.patch.object(self.mod, "_detect_tools", return_value=fake_tools):
                with mock.patch.object(self.mod, "_run_cmd") as mock_run:
                    from io import StringIO
                    import contextlib

                    buf = StringIO()
                    with contextlib.redirect_stdout(buf):
                        code = self.mod.main(["install", "--profile", "minimal", "--dry-run"])
                    self.assertEqual(code, 0)
                    mock_run.assert_not_called()
                    payload = json.loads(buf.getvalue())
                    self.assertEqual(payload["mode"], "dry-run")
                    tools_planned = {a["tool"] for a in payload["actions"]}
                    self.assertIn("kiri", tools_planned)
                    self.assertIn("semgrep", tools_planned)

    def test_install_apply_runs_safe_list_commands(self) -> None:
        fake_tools = {
            "brew": True,
            "kiri": False,
            "docker": False,
            "podman": False,
            "container_runtime": False,
            "semgrep": True,
            "gitleaks": False,
            "apktool": True,
        }
        calls: list[list[str]] = []

        def fake_run(cmd, timeout=600, env=None):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(self.mod, "detect_os", return_value="macos"):
            with mock.patch.object(self.mod, "_detect_tools", return_value=fake_tools):
                with mock.patch.object(self.mod, "_run_cmd", side_effect=fake_run):
                    from io import StringIO
                    import contextlib

                    buf = StringIO()
                    with contextlib.redirect_stdout(buf):
                        code = self.mod.main(["install", "--profile", "minimal", "--apply"])
                    self.assertEqual(code, 0)
                    self.assertEqual(
                        calls,
                        [["brew", "install", "--cask", "libracoder/kiri/kiri"], ["brew", "install", "gitleaks"]],
                    )
                    payload = json.loads(buf.getvalue())
                    self.assertEqual(payload["mode"], "apply")

    def test_mobsf_up_picks_kiri_creates_0600_env_without_leaking_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            compose_path = Path(tmp) / "docker-compose.mobsf.yml"
            compose_path.write_text("services:\n  mobsf:\n    image: test\n", encoding="utf-8")
            fake_tools = {"kiri": True, "docker": False, "container_runtime": True}
            seen_cmds: list[list[str]] = []

            def fake_run(cmd, timeout=60, env=None):
                seen_cmds.append(list(cmd))
                if cmd[:3] == ["kiri", "engine", "status"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="Kiri engine: running\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="Started\n", stderr="")

            with mock.patch.object(self.mod, "_detect_tools", return_value=fake_tools):
                with mock.patch.object(self.mod, "_run_cmd", side_effect=fake_run):
                    with mock.patch.object(
                        self.mod,
                        "_check_mobsf_health",
                        return_value={"url": "http://127.0.0.1:8000", "reachable": True, "authenticated": True, "status": "ok"},
                    ):
                        from io import StringIO
                        import contextlib

                        buf = StringIO()
                        with contextlib.redirect_stdout(buf):
                            code = self.mod.main(
                                ["mobsf-up", "--env-file", str(env_path), "--compose", str(compose_path), "--wait-seconds", "5"]
                            )
                        self.assertEqual(code, 0)
                        out = buf.getvalue()
                        env_text = env_path.read_text(encoding="utf-8")
                        key = [ln.split("=", 1)[1] for ln in env_text.splitlines() if ln.startswith("MOBSF_API_KEY=")][0]
                        self.assertGreaterEqual(len(key), 32)
                        self.assertNotIn(key, out)
                        mode = stat.S_IMODE(os.stat(env_path).st_mode)
                        self.assertEqual(mode, 0o600)
                        self.assertIn(
                ["kiri", "compose", "-f", str(compose_path), "--env-file", str(env_path), "up", "-d"],
                seen_cmds,
            )

    def test_cli_help_and_standalone_isolation(self) -> None:
        proc = subprocess.run([sys.executable, str(SCRIPT_PATH), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("mobsf-up", proc.stdout)
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertNotIn("../..", source)
        self.assertNotIn("shell=True", source)
        tree = ast.parse(source)
        forbidden = {"preflight", "mobsf_client", "binary_inspect", "dynamic_probe", "normalize_findings", "verify_fix", "generate_report"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)

    def test_profiles_and_keg_only_readelf_detection(self) -> None:
        self.assertIn("syft", self.mod.PROFILE_TOOLS["standard"])
        self.assertIn("grype", self.mod.PROFILE_TOOLS["standard"])
        for tool in ("cve-bin-tool", "quark", "oxo"):
            self.assertIn(tool, self.mod.PROFILE_TOOLS["full"])

        orig_is_file = Path.is_file

        def fake_is_file(path_obj: Path) -> bool:
            if str(path_obj) == "/opt/homebrew/opt/binutils/bin/readelf":
                return True
            return orig_is_file(path_obj)

        with mock.patch.object(self.mod.shutil, "which", return_value=None):
            with mock.patch.object(Path, "is_file", autospec=True, side_effect=fake_is_file):
                found = self.mod._detect_tools()
        self.assertTrue(found["readelf"])


if __name__ == "__main__":
    unittest.main()
