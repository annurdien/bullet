#!/usr/bin/env python3
"""Environment checker, tool installer, and MobSF launcher for bullet-setup."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import sys
import time
from typing import Any, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import _bullet_security as _bsec  # noqa: E402

DEFAULT_MOBSF_URL = "http://127.0.0.1:8000"
DEFAULT_COMPOSE_PATH = Path(__file__).resolve().parents[1] / "assets" / "docker-compose.mobsf.yml"
COMMAND_TIMEOUT = 15
INSTALL_TIMEOUT = 600

MACOS_CHROMIUM_PATHS = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
)

CHROMIUM_BINARIES = (
    "google-chrome",
    "chromium",
    "chromium-browser",
    "msedge",
    "brave-browser",
)

PROFILE_TOOLS: dict[str, tuple[str, ...]] = {
    "minimal": ("container_runtime", "semgrep", "gitleaks", "apktool"),
    "standard": (
        "container_runtime",
        "semgrep",
        "gitleaks",
        "apktool",
        "jadx",
        "syft",
        "grype",
        "trivy",
        "osv-scanner",
        "bundletool",
        "rabin2",
        "readelf",
        "lief",
        "pdf_engine",
    ),
    "full": (
        "container_runtime",
        "semgrep",
        "gitleaks",
        "apktool",
        "jadx",
        "syft",
        "grype",
        "trivy",
        "osv-scanner",
        "cve-bin-tool",
        "quark",
        "oxo",
        "bundletool",
        "rabin2",
        "readelf",
        "lief",
        "pdf_engine",
        "trufflehog",
        "mitmproxy",
        "adb",
    ),
}

# Homebrew formulas and casks on macOS.
BREW_SPECS: dict[str, tuple[list[str], str]] = {
    "kiri": (["brew", "install", "--cask", "libracoder/kiri/kiri"], "Lightweight Docker-compatible container runtime (https://runkiri.com/)"),
    "semgrep": (["brew", "install", "semgrep"], "Static code analysis with Bullet Semgrep rules"),
    "gitleaks": (["brew", "install", "gitleaks"], "Offline secret scanning across source code and git history"),
    "apktool": (["brew", "install", "apktool"], "Decode Android binary manifests and resource XML"),
    "jadx": (["brew", "install", "jadx"], "Decompile Android APK/DEX bytecode for deeper review"),
    "syft": (["brew", "install", "syft"], "Generate CycloneDX SBOMs from mobile binaries and folders"),
    "grype": (["brew", "install", "grype"], "Scan SBOMs and projects for known CVEs"),
    "cve-bin-tool": (["brew", "install", "cve-bin-tool"], "Detect CVEs inside compiled .so and Mach-O native binaries"),
    "trivy": (["brew", "install", "trivy"], "Scan lockfiles and dependencies for known CVEs"),
    "osv-scanner": (["brew", "install", "osv-scanner"], "Match dependencies against the OSV vulnerability database"),
    "bundletool": (["brew", "install", "bundletool"], "Inspect Android App Bundles (.aab)"),
    "rabin2": (["brew", "install", "radare2"], "Inspect ELF and Mach-O binary headers and flags"),
    "readelf": (["brew", "install", "binutils"], "Check ELF hardening flags (PIE, NX, RELRO, canary)"),
    "trufflehog": (["brew", "install", "trufflehog"], "Extra secret scanning (run with --no-verification)"),
    "mitmproxy": (["brew", "install", "mitmproxy"], "Capture authorized runtime HTTPS traffic as HAR"),
    "adb": (["brew", "install", "--cask", "android-platform-tools"], "Collect authorized Android device logs and app info"),
    "weasyprint": (["brew", "install", "weasyprint"], "HTML-to-PDF renderer with full CSS paged media support"),
}

LINUX_HINTS: dict[str, list[str]] = {
    "docker": ["Install Docker Engine using your distro package manager or https://docs.docker.com/engine/install/"],
    "semgrep": ["pip3 install --user semgrep"],
    "gitleaks": ["Download gitleaks release binary from https://github.com/gitleaks/gitleaks/releases"],
    "apktool": ["sudo apt-get install -y apktool"],
    "jadx": ["Download jadx release zip from https://github.com/skylot/jadx/releases"],
    "syft": ["curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin"],
    "grype": ["curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin"],
    "cve-bin-tool": ["pip3 install --user cve-bin-tool"],
    "quark": ["pip3 install --user quark-engine"],
    "oxo": ["pip3 install --user ostorlab"],
    "trivy": ["Follow https://aquasecurity.github.io/trivy/ for apt/rpm install"],
    "osv-scanner": ["Download osv-scanner binary from https://github.com/google/osv-scanner/releases"],
    "bundletool": ["Download bundletool.jar from https://github.com/google/bundletool/releases"],
    "rabin2": ["sudo apt-get install -y radare2"],
    "readelf": ["sudo apt-get install -y binutils"],
    "lief": ["pip3 install --user lief"],
    "trufflehog": ["Download trufflehog release from https://github.com/trufflesecurity/trufflehog/releases"],
    "mitmproxy": ["pip3 install --user mitmproxy"],
    "adb": ["sudo apt-get install -y android-tools-adb"],
    "weasyprint": ["sudo apt-get install -y libpango-1.0-0 libpangoft2-1.0-0 libcairo2 && pip3 install --user weasyprint"],
}


def detect_os() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "linux":
        return "linux"
    return "other"


def _has_python_module(name: str) -> bool:
    try:
        __import__(name)
        return True
    except (ImportError, OSError):
        return False


def _find_chromium() -> Optional[str]:
    for name in CHROMIUM_BINARIES:
        found = shutil.which(name)
        if found:
            return found
    for path in MACOS_CHROMIUM_PATHS:
        if Path(path).is_file():
            return path
    return None


def _run_cmd(cmd: Sequence[str], timeout: int = COMMAND_TIMEOUT, env: Optional[dict[str, str]] = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )


def _load_env_file(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.is_file():
        return values
    for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            values[key] = val
    return values


def _ensure_env_file(env_path: Path, mobsf_url: str = DEFAULT_MOBSF_URL) -> dict[str, Any]:
    """Create or update .env with a strong MOBSF_API_KEY without printing the key."""
    existing = _load_env_file(env_path)
    created = False
    updated = False
    if "MOBSF_URL" not in existing or not existing["MOBSF_URL"]:
        existing["MOBSF_URL"] = mobsf_url
        updated = True
    if "MOBSF_API_KEY" not in existing or not existing["MOBSF_API_KEY"]:
        existing["MOBSF_API_KEY"] = secrets.token_hex(32)
        updated = True

    if not env_path.exists():
        created = True
    if created or updated:
        lines = [f"{k}={v}" for k, v in existing.items()]
        _bsec.atomic_write_secret_file(env_path, "\n".join(lines) + "\n")
    return {
        "env_file": str(env_path),
        "created": created,
        "updated": updated,
        "api_key_configured": bool(existing.get("MOBSF_API_KEY")),
        "mobsf_url": existing.get("MOBSF_URL", mobsf_url),
    }


def _check_mobsf_health(url: str, api_key: Optional[str], timeout: float = 5.0) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {"url": url, "reachable": False, "authenticated": False, "status": "invalid_url", "error": "Invalid MobSF URL"}
    endpoint = f"{url.rstrip('/')}/api/v1/scans"
    headers = {}
    if api_key:
        headers["Authorization"] = api_key
        headers["X-Mobsf-Api-Key"] = api_key
    req = urllib.request.Request(endpoint, headers=headers, method="GET")
    try:
        opener = _bsec.build_safe_opener(url, respect_proxy=False)
        with opener.open(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", 200)
            body = _bsec.read_capped_response(resp, max_bytes=4 * 1024 * 1024).decode("utf-8", errors="replace")
            if 200 <= status_code < 300:
                try:
                    data = json.loads(body)
                except json.JSONDecodeError:
                    return {
                        "url": url,
                        "reachable": True,
                        "authenticated": False,
                        "status": "unexpected_response",
                    }
                if not isinstance(data, dict):
                    return {
                        "url": url,
                        "reachable": True,
                        "authenticated": False,
                        "status": "unexpected_response",
                    }
                content = data.get("content")
                return {
                    "url": url,
                    "reachable": True,
                    "authenticated": True,
                    "status": "ok",
                    "scan_count": len(content) if isinstance(content, list) else 0,
                }
            return {"url": url, "reachable": True, "authenticated": False, "status": f"http_{status_code}"}
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except Exception:
            pass
        if code in (401, 403):
            return {"url": url, "reachable": True, "authenticated": False, "status": "unauthorized", "http_status": code}
        return {"url": url, "reachable": True, "authenticated": False, "status": f"http_{code}", "http_status": code}
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        return {"url": url, "reachable": False, "authenticated": False, "status": "unreachable", "error": str(reason)}


def _detect_tools() -> dict[str, bool]:
    bin_names = (
        "brew",
        "apt-get",
        "dnf",
        "pip3",
        "python3",
        "kiri",
        "docker",
        "orbstack",
        "colima",
        "podman",
        "semgrep",
        "gitleaks",
        "trufflehog",
        "trivy",
        "osv-scanner",
        "syft",
        "grype",
        "cve-bin-tool",
        "quark",
        "oxo",
        "mariana-trench",
        "apktool",
        "jadx",
        "bundletool",
        "apksigner",
        "rabin2",
        "otool",
        "codesign",
        "plutil",
        "xcrun",
        "adb",
        "mitmproxy",
        "wkhtmltopdf",
    )
    found: dict[str, bool] = {name: shutil.which(name) is not None for name in bin_names}
    found["readelf"] = shutil.which("readelf") is not None or shutil.which("llvm-readelf") is not None
    if not found["readelf"]:
        for cand in (
            "/opt/homebrew/opt/binutils/bin/readelf",
            "/usr/local/opt/binutils/bin/readelf",
        ):
            if Path(cand).is_file():
                found["readelf"] = True
                break
    found["lief"] = _has_python_module("lief")
    found["weasyprint"] = _has_python_module("weasyprint") or shutil.which("weasyprint") is not None
    found["chromium"] = _find_chromium() is not None
    found["pdf_engine"] = found["weasyprint"] or found["chromium"] or found["wkhtmltopdf"]
    found["container_runtime"] = found["kiri"] or found["docker"] or found["podman"]
    return found


def _compose_cmd(runtime: str, compose_path: Path, *args: str) -> list[str]:
    if runtime == "podman" and shutil.which("podman-compose"):
        return ["podman-compose", "-f", str(compose_path), *args]
    return [runtime, "compose", "-f", str(compose_path), *args]


def _recommend_container_runtime(os_name: str, tools: dict[str, bool]) -> dict[str, Any]:
    if tools.get("kiri"):
        return {
            "selected": "kiri",
            "installed": True,
            "recommended": "kiri",
            "message": "Kiri is installed. Use `kiri compose -f docker-compose.mobsf.yml up -d` to run MobSF.",
        }
    if tools.get("docker"):
        return {
            "selected": "docker",
            "installed": True,
            "recommended": "docker",
            "message": "Docker is installed. Use `docker compose -f docker-compose.mobsf.yml up -d` to run MobSF.",
        }
    if tools.get("podman"):
        return {
            "selected": "podman",
            "installed": True,
            "recommended": "podman",
            "message": "Podman is installed. Use `podman compose -f docker-compose.mobsf.yml up -d` to run MobSF.",
        }
    if os_name == "macos":
        return {
            "selected": None,
            "installed": False,
            "recommended": "kiri",
            "install_command": ["brew", "install", "--cask", "libracoder/kiri/kiri"],
            "message": (
                "Neither Docker nor Kiri is installed. On macOS, Kiri (https://runkiri.com/) is recommended "
                "as a lightweight Docker-compatible runtime: brew install --cask libracoder/kiri/kiri"
            ),
        }
    return {
        "selected": None,
        "installed": False,
        "recommended": "docker",
        "install_command": [],
        "message": (
            "No container runtime found. Install Docker Engine on Linux "
            "(https://docs.docker.com/engine/install/) to run MobSF locally."
        ),
    }


def _plan_tool_install(tool: str, os_name: str, tools: dict[str, bool]) -> dict[str, Any]:
    if tool == "container_runtime":
        if tools.get("container_runtime"):
            return {"tool": tool, "status": "already_present", "command": None, "manual": None}
        if os_name == "macos" and tools.get("brew"):
            cmd, why = BREW_SPECS["kiri"]
            return {"tool": "kiri", "status": "install", "command": cmd, "reason": why, "manual": None}
        if os_name == "macos":
            return {
                "tool": "kiri",
                "status": "manual_step_required",
                "command": None,
                "reason": "Homebrew is missing. Install Homebrew or download Kiri from https://runkiri.com/.",
                "manual": "https://runkiri.com/",
            }
        return {
            "tool": "docker",
            "status": "manual_step_required",
            "command": None,
            "reason": "Install Docker Engine to run MobSF locally.",
            "manual": LINUX_HINTS["docker"][0],
        }

    if tool == "pdf_engine":
        if tools.get("pdf_engine"):
            return {"tool": tool, "status": "already_present", "command": None, "manual": None}
        if os_name == "macos" and tools.get("brew"):
            cmd, why = BREW_SPECS["weasyprint"]
            return {"tool": "weasyprint", "status": "install", "command": cmd, "reason": why, "manual": None}
        return {
            "tool": "weasyprint",
            "status": "manual_step_required",
            "command": None,
            "reason": "No PDF renderer (Chrome, Chromium, WeasyPrint, or wkhtmltopdf) detected.",
            "manual": LINUX_HINTS["weasyprint"][0],
        }

    if tools.get(tool):
        return {"tool": tool, "status": "already_present", "command": None, "manual": None}

    if tool == "lief":
        return {
            "tool": "lief",
            "status": "install",
            "command": [sys.executable, "-m", "pip", "install", "--break-system-packages", "--user", "lief"],
            "reason": "Cross-platform ELF and Mach-O hardening parser",
            "manual": None,
        }
    if tool == "quark":
        if shutil.which("pipx"):
            cmd = ["pipx", "install", "quark-engine"]
        else:
            cmd = [sys.executable, "-m", "pip", "install", "--break-system-packages", "--user", "quark-engine"]
        return {
            "tool": "quark",
            "status": "install",
            "command": cmd,
            "reason": "Android Dalvik behavior-graph analysis engine",
            "manual": None,
        }
    if tool == "oxo":
        if shutil.which("pipx"):
            cmd = ["pipx", "install", "ostorlab"]
        else:
            cmd = [sys.executable, "-m", "pip", "install", "--break-system-packages", "--user", "ostorlab"]
        return {
            "tool": "oxo",
            "status": "install",
            "command": cmd,
            "reason": "Ostorlab OXO open-source multi-agent container scanner",
            "manual": None,
        }

    if os_name == "macos" and tools.get("brew") and tool in BREW_SPECS:
        cmd, why = BREW_SPECS[tool]
        return {"tool": tool, "status": "install", "command": cmd, "reason": why, "manual": None}

    hints = LINUX_HINTS.get(tool)
    if hints:
        return {
            "tool": tool,
            "status": "manual_step_required",
            "command": None,
            "reason": f"Automatic install unavailable for {tool} on {os_name}.",
            "manual": hints[0],
        }

    return {
        "tool": tool,
        "status": "manual_step_required",
        "command": None,
        "reason": f"Unknown tool identifier: {tool}",
        "manual": None,
    }


def _missing_by_profile(tools: dict[str, bool]) -> dict[str, list[str]]:
    return {
        profile: [name for name in names if not tools.get(name)]
        for profile, names in PROFILE_TOOLS.items()
    }


def _build_check_report(mobsf_url: Optional[str] = None, env_file: Optional[Path] = None) -> dict[str, Any]:
    os_name = detect_os()
    tools = _detect_tools()
    env_vars = _load_env_file(env_file) if env_file else {}
    resolved_url = mobsf_url or os.environ.get("MOBSF_URL") or env_vars.get("MOBSF_URL") or DEFAULT_MOBSF_URL
    resolved_key = os.environ.get("MOBSF_API_KEY") or env_vars.get("MOBSF_API_KEY")
    mobsf = _check_mobsf_health(resolved_url, resolved_key)
    runtime_rec = _recommend_container_runtime(os_name, tools)
    missing = _missing_by_profile(tools)
    planned = [
        _plan_tool_install(tool, os_name, tools)
        for tool in PROFILE_TOOLS["standard"]
        if not tools.get(tool)
    ]

    ready_minimal = len(missing["minimal"]) == 0
    ready_standard = len(missing["standard"]) == 0
    ready_full = len(missing["full"]) == 0
    return {
        "os": os_name,
        "python": platform.python_version(),
        "tools": tools,
        "container_runtime": runtime_rec,
        "mobsf": mobsf,
        "pdf_engine": {
            "weasyprint": tools["weasyprint"],
            "chromium": tools["chromium"],
            "chromium_path": _find_chromium(),
            "wkhtmltopdf": tools["wkhtmltopdf"],
            "ready": tools["pdf_engine"],
        },
        "missing_by_profile": missing,
        "readiness": {
            "minimal": ready_minimal,
            "standard": ready_standard,
            "full": ready_full,
            "mobsf_ready": bool(mobsf.get("reachable") and mobsf.get("authenticated")),
        },
        "planned_commands_standard": planned,
    }


def _pick_runtime(requested: str, tools: dict[str, bool]) -> Optional[str]:
    if requested != "auto":
        return requested if tools.get(requested) else None
    if tools.get("kiri"):
        return "kiri"
    if tools.get("docker"):
        return "docker"
    if tools.get("podman"):
        return "podman"
    return None


def _cmd_check(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).expanduser() if args.env_file else Path(".env")
    report = _build_check_report(mobsf_url=args.mobsf_url, env_file=env_path)
    print(json.dumps(report, indent=2))
    return 0


def _cmd_install(args: argparse.Namespace) -> int:
    os_name = detect_os()
    tools = _detect_tools()
    requested: list[str]
    if args.tools:
        requested = list(dict.fromkeys(args.tools))
    else:
        requested = list(PROFILE_TOOLS[args.profile])

    actions = [_plan_tool_install(tool, os_name, tools) for tool in requested]
    if not args.apply:
        print(
            json.dumps(
                {
                    "mode": "dry-run",
                    "os": os_name,
                    "profile": None if args.tools else args.profile,
                    "actions": actions,
                    "note": "No changes made. Re-run with --apply after user confirmation.",
                },
                indent=2,
            )
        )
        return 0

    results: list[dict[str, Any]] = []
    exit_code = 0
    for act in actions:
        if act["status"] != "install" or not act.get("command"):
            results.append(act)
            continue
        cmd = act["command"]
        try:
            proc = _run_cmd(cmd, timeout=INSTALL_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as exc:
            exit_code = 1
            results.append(
                {
                    "tool": act["tool"],
                    "status": "failed",
                    "command": cmd,
                    "error": str(exc),
                }
            )
            continue
        if proc.returncode == 0:
            results.append({"tool": act["tool"], "status": "installed", "command": cmd})
        else:
            exit_code = 1
            results.append(
                {
                    "tool": act["tool"],
                    "status": "failed",
                    "command": cmd,
                    "returncode": proc.returncode,
                    "stderr_tail": (proc.stderr or "")[-400:],
                }
            )

    print(json.dumps({"mode": "apply", "os": os_name, "results": results}, indent=2))
    return exit_code


def _cmd_mobsf_up(args: argparse.Namespace) -> int:
    os_name = detect_os()
    tools = _detect_tools()
    runtime = _pick_runtime(args.runtime, tools)
    if runtime is None:
        rec = _recommend_container_runtime(os_name, tools)
        print(
            json.dumps(
                {
                    "status": "runtime_missing",
                    "container_runtime": rec,
                    "next_step": "Run `python3 scripts/setup_env.py install --profile minimal --apply` after user confirmation.",
                },
                indent=2,
            )
        )
        return 2

    compose_path = Path(args.compose).expanduser() if args.compose else DEFAULT_COMPOSE_PATH
    if not compose_path.is_file():
        print(json.dumps({"status": "error", "error": f"Compose file not found: {compose_path}"}, indent=2))
        return 2

    env_path = Path(args.env_file).expanduser()
    env_info = _ensure_env_file(env_path, mobsf_url=args.mobsf_url or DEFAULT_MOBSF_URL)
    file_env = _load_env_file(env_path)
    # Match check/verify precedence: explicit os.environ overrides .env defaults.
    child_env = dict(file_env)
    child_env.update(os.environ)
    for k, v in file_env.items():
        if not child_env.get(k):
            child_env[k] = v

    # Start Kiri engine if stopped.
    if runtime == "kiri":
        status_proc = _run_cmd(["kiri", "engine", "status"], timeout=15)
        if status_proc.returncode != 0 or "running" not in (status_proc.stdout or "").lower():
            start_proc = _run_cmd(["kiri", "start"], timeout=60)
            if start_proc.returncode != 0:
                print(
                    json.dumps(
                        {
                            "status": "runtime_start_failed",
                            "runtime": runtime,
                            "stderr_tail": (start_proc.stderr or "")[-400:],
                        },
                        indent=2,
                    )
                )
                return 1

    up_proc = _run_cmd(
        _compose_cmd(runtime, compose_path, "--env-file", str(env_path), "up", "-d"),
        timeout=600,
        env=child_env,
    )
    if up_proc.returncode != 0:
        print(
            json.dumps(
                {
                    "status": "compose_failed",
                    "runtime": runtime,
                    "compose_file": str(compose_path),
                    "stderr_tail": (up_proc.stderr or "")[-400:],
                },
                indent=2,
            )
        )
        return 1

    mobsf_url = child_env.get("MOBSF_URL", DEFAULT_MOBSF_URL)
    mobsf_key = child_env.get("MOBSF_API_KEY")
    deadline = time.monotonic() + max(1, int(args.wait_seconds))
    health: dict[str, Any] = {}
    while True:
        health = _check_mobsf_health(mobsf_url, mobsf_key)
        if health.get("reachable") and health.get("authenticated"):
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)

    ready = bool(health.get("reachable") and health.get("authenticated"))
    print(
        json.dumps(
            {
                "status": "ready" if ready else "started_not_ready",
                "runtime": runtime,
                "compose_file": str(compose_path),
                "env_file": env_info["env_file"],
                "env_created": env_info["created"],
                "mobsf": health,
            },
            indent=2,
        )
    )
    return 0 if ready else 1


def _cmd_mobsf_down(args: argparse.Namespace) -> int:
    tools = _detect_tools()
    runtime = _pick_runtime(args.runtime, tools)
    if runtime is None:
        print(json.dumps({"status": "runtime_missing", "message": "Neither Kiri nor Docker is installed."}, indent=2))
        return 2
    compose_path = Path(args.compose).expanduser() if args.compose else DEFAULT_COMPOSE_PATH
    if not compose_path.is_file():
        print(json.dumps({"status": "error", "error": f"Compose file not found: {compose_path}"}, indent=2))
        return 2
    env_path = Path(args.env_file).expanduser() if getattr(args, "env_file", None) else Path(".env")
    child_env = _load_env_file(env_path) if env_path.is_file() else {}
    child_env.update({k: v for k, v in os.environ.items() if v})
    down_args = ["down"]
    if env_path.is_file():
        down_args = ["--env-file", str(env_path), "down"]
    proc = _run_cmd(_compose_cmd(runtime, compose_path, *down_args), timeout=60, env=child_env)
    print(
        json.dumps(
            {
                "status": "stopped" if proc.returncode == 0 else "failed",
                "runtime": runtime,
                "compose_file": str(compose_path),
                "stderr_tail": (proc.stderr or "")[-400:] if proc.returncode != 0 else "",
            },
            indent=2,
        )
    )
    return 0 if proc.returncode == 0 else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).expanduser() if args.env_file else Path(".env")
    report = _build_check_report(mobsf_url=args.mobsf_url, env_file=env_path)
    summary = {
        "os": report["os"],
        "ready_for_minimal_audit": report["readiness"]["minimal"],
        "ready_for_standard_audit": report["readiness"]["standard"],
        "ready_for_deep_audit": report["readiness"]["full"],
        "mobsf_ready": report["readiness"]["mobsf_ready"],
        "pdf_ready": report["pdf_engine"]["ready"],
        "container_runtime": report["container_runtime"]["selected"] or "missing",
        "missing_standard": report["missing_by_profile"]["standard"],
        "missing_full": report["missing_by_profile"]["full"],
    }
    print(json.dumps(summary, indent=2))
    return 0 if (summary["ready_for_minimal_audit"] and summary["pdf_ready"] and summary["mobsf_ready"]) else 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check, install, and start Bullet mobile security tools (recommends Kiri when Docker is absent on macOS)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check installed tools, container runtime, MobSF health, and PDF renderer.")
    p_check.add_argument("--json", action="store_true", help="Output JSON (default).")
    p_check.add_argument("--mobsf-url", default=None, help=f"MobSF URL (default: {DEFAULT_MOBSF_URL}).")
    p_check.add_argument("--env-file", default=".env", help="Path to .env file holding MOBSF_URL/MOBSF_API_KEY.")
    p_check.set_defaults(func=_cmd_check)

    p_inst = sub.add_parser("install", help="Plan or install missing tools (defaults to --dry-run).")
    p_inst.add_argument("--profile", choices=("minimal", "standard", "full"), default="standard")
    p_inst.add_argument("--tools", nargs="*", default=None, help="Explicit tool names to install.")
    mode = p_inst.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Show planned commands without running them.")
    mode.add_argument("--apply", action="store_true", help="Run planned install commands after user approval.")
    p_inst.set_defaults(func=_cmd_install)

    p_up = sub.add_parser("mobsf-up", help="Create .env if missing and start MobSF with Kiri or Docker.")
    p_up.add_argument("--env-file", default=".env", help="Path to .env file (chmod 600).")
    p_up.add_argument("--compose", default=None, help="Path to docker-compose.mobsf.yml.")
    p_up.add_argument("--runtime", choices=("auto", "kiri", "docker", "podman"), default="auto")
    p_up.add_argument("--mobsf-url", default=DEFAULT_MOBSF_URL)
    p_up.add_argument("--wait-seconds", type=int, default=90)
    p_up.set_defaults(func=_cmd_mobsf_up)

    p_down = sub.add_parser("mobsf-down", help="Stop the local MobSF container.")
    p_down.add_argument("--env-file", default=".env", help="Path to .env file holding MOBSF_API_KEY.")
    p_down.add_argument("--compose", default=None, help="Path to docker-compose.mobsf.yml.")
    p_down.add_argument("--runtime", choices=("auto", "kiri", "docker", "podman"), default="auto")
    p_down.set_defaults(func=_cmd_mobsf_down)

    p_ver = sub.add_parser("verify", help="Print a short readiness summary after setup.")
    p_ver.add_argument("--mobsf-url", default=None)
    p_ver.add_argument("--env-file", default=".env")
    p_ver.set_defaults(func=_cmd_verify)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
