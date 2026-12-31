#!/usr/bin/env python3
"""Open-source multi-framework deep analysis runners for bullet-audit.

Coordinates decompiled-APK SAST (jadx + semgrep), Meta Mariana Trench
cross-function Android taint analysis, Quark-Engine Dalvik behavior graphs,
and optional Ostorlab OXO container scans. Every external tool runs with
shell=False and strict timeouts, degrading cleanly into coverage.gaps.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Optional, Sequence

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import _bullet_security as _bsec  # noqa: E402

DEFAULT_TIMEOUT = 300
SEMGREP_DIR = Path(__file__).resolve().parents[1] / "assets" / "semgrep"
ANDROID_EXTS = {".apk", ".aab"}
IOS_EXTS = {".ipa"}

# Library subtrees skipped during jadx + semgrep scans so rules focus on app code.
_JADX_LIBRARY_PREFIXES: tuple[str, ...] = (
    "android",
    "androidx",
    "kotlin",
    "kotlinx",
    "java",
    "javax",
    "org/intellij",
    "org/jetbrains",
    "org/apache",
    "org/json",
    "com/google/android",
    "com/google/firebase",
    "com/google/gson",
    "com/google/protobuf",
    "com/android",
    "io/flutter/embedding",
    "io/flutter/plugin",
    "okhttp3",
    "okio",
    "retrofit2",
    "com/squareup",
    "com/facebook/react",
)

# High-signal Mariana Trench Android taint rules for Intent hijacking, WebView, and providers.
DEFAULT_MARIANA_RULES: list[dict[str, Any]] = [
    {
        "name": "Intent Redirection / Hijacking",
        "code": 1001,
        "description": "Incoming Intent data or nested Parcelable Intent flows into an outgoing component launch or result call.",
        "sources": ["Intent-Extra", "Intent-Data"],
        "sinks": ["Intent-Launch", "LaunchingComponent"],
    },
    {
        "name": "Deep Link / Intent Data to WebView Load",
        "code": 1002,
        "description": "Untrusted Intent URI or extra flows into WebView.loadUrl/loadData without validation.",
        "sources": ["Intent-Extra", "Intent-Data", "ActivityUserInput"],
        "sinks": ["WebView-Load", "WebViewLoadContent"],
    },
    {
        "name": "ContentProvider SQL Injection",
        "code": 1003,
        "description": "External caller input reaches rawQuery or execSQL without parameterized binding.",
        "sources": ["Intent-Extra", "ContentProviderInput", "Intent-Data"],
        "sinks": ["SQLQuery", "DatabaseQuery"],
    },
    {
        "name": "FileProvider / OpenFile Path Traversal",
        "code": 1004,
        "description": "External URI path flows into file access APIs without canonical prefix checks.",
        "sources": ["Intent-Data", "ContentProviderInput"],
        "sinks": ["FileSystemWrite", "FileSystemRead"],
    },
]


def _run_cmd(
    cmd: Sequence[str],
    timeout: int = DEFAULT_TIMEOUT,
    env: Optional[dict[str, str]] = None,
) -> Optional[subprocess.CompletedProcess[str]]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        return subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=merged_env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _is_library_source_dir(sources_root: Path, rel_path: Path) -> bool:
    posix = rel_path.as_posix().strip("/")
    for prefix in _JADX_LIBRARY_PREFIXES:
        if posix == prefix or posix.startswith(f"{prefix}/"):
            return True
    return False


def collect_jadx_app_targets(sources_root: Path) -> list[Path]:
    """Return top app-level Java/Kotlin directories under jadx output, skipping noisy libs."""
    if not sources_root.is_dir():
        return []
    targets: list[Path] = []
    seen: set[Path] = set()

    def _walk(dir_path: Path, depth: int) -> None:
        if depth > 4:
            if dir_path not in seen:
                seen.add(dir_path)
                targets.append(dir_path)
            return
        try:
            children = sorted(dir_path.iterdir())
        except OSError:
            return
        subdirs = [c for c in children if c.is_dir()]
        direct_src = [c for c in children if c.is_file() and c.suffix.lower() in (".java", ".kt")]
        rel = dir_path.relative_to(sources_root)
        if rel.parts and _is_library_source_dir(sources_root, rel):
            return
        if direct_src:
            if dir_path not in seen:
                seen.add(dir_path)
                targets.append(dir_path)
            return
        for sub in subdirs:
            sub_rel = sub.relative_to(sources_root)
            if _is_library_source_dir(sources_root, sub_rel):
                continue
            # If any known library prefix is deeper inside this folder, recurse to skip it.
            sub_posix = sub_rel.as_posix()
            has_nested_lib = any(
                pref.startswith(f"{sub_posix}/") for pref in _JADX_LIBRARY_PREFIXES
            )
            if has_nested_lib:
                _walk(sub, depth + 1)
            else:
                if sub not in seen:
                    seen.add(sub)
                    targets.append(sub)

    _walk(sources_root, 0)
    return targets


def parse_semgrep_jadx_json(
    data: dict[str, Any],
    sources_root: Path,
    artifact_name: str,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return findings
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        raw_path = str(item.get("path") or "")
        try:
            rel_path = Path(raw_path).resolve().relative_to(sources_root.resolve()).as_posix()
        except ValueError:
            rel_path = raw_path
        sev_raw = str(extra.get("severity") or "WARNING").upper()
        sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(sev_raw, "medium")
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        end = item.get("end") if isinstance(item.get("end"), dict) else {}
        line_no = start.get("line") if isinstance(start.get("line"), int) and start.get("line") >= 1 else None
        end_line = end.get("line") if isinstance(end.get("line"), int) and end.get("line") >= 1 else line_no
        rule_id = str(item.get("check_id") or "jadx_semgrep_finding").split(".")[-1]
        raw_msg = str(extra.get("message") or "").strip()
        first_sentence = raw_msg.split(". ", 1)[0].rstrip(".")
        title_base = first_sentence[:120].strip() if first_sentence else rule_id.replace("-", " ")
        lines_txt = str(extra.get("lines") or "").strip()
        if (not lines_txt or lines_txt.lower() == "requires login") and raw_path and line_no is not None:
            src_file = Path(raw_path)
            if not src_file.is_file():
                src_file = sources_root / rel_path
            if src_file.is_file():
                try:
                    file_lines = src_file.read_text(encoding="utf-8", errors="replace").splitlines()
                    lo = max(0, line_no - 1)
                    hi = min(len(file_lines), max(lo + 1, min(end_line or line_no, lo + 5)))
                    snippet = "\n".join(file_lines[lo:hi]).strip()
                    if snippet:
                        lines_txt = snippet
                except OSError:
                    pass
        if lines_txt.lower() == "requires login":
            lines_txt = ""
        lines_txt = lines_txt[:300]
        findings.append(
            {
                "rule_id": rule_id,
                "title": f"{title_base} (decompiled APK)",
                "severity": sev,
                "confidence": "medium",
                "platform": "android",
                "layer": "binary",
                "masvs": meta.get("masvs") or "MASVS-CODE-4",
                "maswe": meta.get("maswe") or "",
                "cwe": meta.get("cwe") or "",
                "source_tool": "jadx+semgrep",
                "location": {
                    "file": rel_path,
                    "start_line": line_no,
                    "end_line": end_line,
                    "symbol": None,
                    "component": Path(rel_path).stem if rel_path else None,
                    "artifact": artifact_name,
                },
                "evidence": lines_txt or raw_msg[:300],
                "description": raw_msg[:400],
                "fixability": "binary-only-advisory",
                "remediation": raw_msg or "Review the decompiled code and patch the corresponding source file.",
            }
        )
    return findings


def run_jadx_semgrep(
    apk_path: Path,
    work_dir: Path,
    semgrep_dir: Path = SEMGREP_DIR,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[list[dict[str, Any]], list[str], bool]:
    """Decompile an APK with jadx and run Bullet Android Semgrep + taint rules."""
    gaps: list[str] = []
    if not shutil.which("jadx"):
        return [], ["jadx not installed: decompiled APK SAST skipped."], False
    if not shutil.which("semgrep"):
        return [], ["semgrep not installed: decompiled APK SAST skipped."], False
    android_rules = semgrep_dir / "android.yaml"
    if not android_rules.is_file():
        return [], [f"Bundled Semgrep rule file missing: {android_rules.name}"], False

    jadx_out = work_dir / "jadx_src"
    jadx_out.mkdir(parents=True, exist_ok=True)
    proc = _run_cmd(
        ["jadx", "--no-res", "--threads-count", "2", "-d", str(jadx_out), str(apk_path)],
        timeout=timeout,
    )
    sources_root = jadx_out / "sources"
    if not sources_root.is_dir():
        msg = "jadx produced no sources/ directory"
        if proc is not None and proc.returncode != 0:
            msg += f" (exit {proc.returncode})"
        return [], [f"{msg}; decompiled SAST skipped."], False

    targets = collect_jadx_app_targets(sources_root)
    if not targets:
        return [], ["jadx output contained only skipped library packages; zero app targets scanned."], True

    # Cap target directories passed on one command line to stay well under ARG_MAX.
    scan_targets = [str(p) for p in targets[:80]]
    sg_proc = _run_cmd(
        [
            "semgrep",
            "--config",
            str(android_rules),
            "--json",
            "--metrics=off",
            "--no-git-ignore",
            *scan_targets,
        ],
        timeout=timeout,
        env={"SEMGREP_SEND_METRICS": "off"},
    )
    if sg_proc is None or not sg_proc.stdout.strip():
        return [], ["semgrep failed or produced empty output on decompiled APK sources."], True

    try:
        sg_data = json.loads(sg_proc.stdout)
    except json.JSONDecodeError:
        return [], ["semgrep returned non-JSON output on decompiled APK sources."], True

    findings = parse_semgrep_jadx_json(sg_data, sources_root, apk_path.name)
    return findings, gaps, True


def parse_mariana_trench_issues(
    raw_text: str,
    artifact_name: str,
) -> list[dict[str, Any]]:
    """Parse Mariana Trench issues output (JSON array or JSONL) into findings."""
    records: list[dict[str, Any]] = []
    stripped = raw_text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                records = [r for r in loaded if isinstance(r, dict)]
        except json.JSONDecodeError:
            return []
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue

    findings: list[dict[str, Any]] = []
    for rec in records:
        issue = rec.get("issue") if isinstance(rec.get("issue"), dict) else rec
        code = issue.get("code")
        name = str(issue.get("name") or f"Mariana Trench taint issue {code or ''}").strip()
        callable_name = str(issue.get("callable") or "").strip()
        pos = issue.get("position") if isinstance(issue.get("position"), dict) else {}
        file_path = str(pos.get("path") or "").strip() or None
        line_no = pos.get("line") if isinstance(pos.get("line"), int) and pos.get("line") >= 1 else None
        msg = str(issue.get("message") or name).strip()
        name_low = name.lower()
        masvs = "MASVS-PLATFORM-1"
        maswe = "MASWE-0032"
        cwe = "CWE-926"
        if "webview" in name_low:
            masvs = "MASVS-PLATFORM-2"
            maswe = "MASWE-0031"
            cwe = "CWE-79"
        elif "sql" in name_low:
            cwe = "CWE-89"
        elif "path" in name_low or "file" in name_low:
            cwe = "CWE-22"

        findings.append(
            {
                "rule_id": f"mariana_trench_{code or 'taint'}",
                "title": name,
                "severity": "high",
                "confidence": "high",
                "platform": "android",
                "layer": "binary",
                "masvs": masvs,
                "maswe": maswe,
                "cwe": cwe,
                "source_tool": "mariana-trench",
                "location": {
                    "file": file_path,
                    "start_line": line_no,
                    "end_line": line_no,
                    "symbol": callable_name or None,
                    "component": callable_name.split(";->")[0].lstrip("L").replace("/", ".") if ";->" in callable_name else None,
                    "artifact": artifact_name,
                },
                "evidence": f"{callable_name}: {msg}"[:400] if callable_name else msg[:400],
                "description": msg[:400],
                "fixability": "binary-only-advisory",
                "remediation": "Trace the reported source-to-sink path in source code, validate untrusted input against an allowlist, and re-run Mariana Trench.",
            }
        )
    return findings


def _find_container_runtime() -> Optional[str]:
    for cand in ("kiri", "docker"):
        if shutil.which(cand):
            return cand
    return None


def run_mariana_trench(
    apk_path: Path,
    work_dir: Path,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[list[dict[str, Any]], list[str], bool]:
    """Run Meta Mariana Trench natively or via BULLET_MARIANA_TRENCH_IMAGE container."""
    mt_out = work_dir / "mariana_trench"
    mt_out.mkdir(parents=True, exist_ok=True)
    rules_path = mt_out / "mt_rules.json"
    rules_path.write_text(json.dumps(DEFAULT_MARIANA_RULES, indent=2), encoding="utf-8")

    mt_bin = shutil.which("mariana-trench")
    container_image = os.environ.get("BULLET_MARIANA_TRENCH_IMAGE", "").strip()
    runtime = _find_container_runtime()

    if mt_bin:
        cmd = [
            mt_bin,
            f"--apk-path={apk_path}",
            f"--rules-paths={rules_path}",
            f"--output-directory={mt_out}",
        ]
        android_jar = os.environ.get("ANDROID_JAR_PATH", "").strip()
        if android_jar:
            cmd.append(f"--system-jar-configuration-path={android_jar}")
        proc = _run_cmd(cmd, timeout=timeout)
    elif container_image and runtime:
        input_stage = mt_out / "_input_stage"
        input_stage.mkdir(parents=True, exist_ok=True)
        staged_apk = input_stage / apk_path.name
        shutil.copy2(apk_path, staged_apk)
        cmd = [
            runtime,
            "run",
            "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "-v",
            f"{input_stage.resolve()}:/input:ro",
            "-v",
            f"{mt_out.resolve()}:/output",
            container_image,
            f"--apk-path=/input/{apk_path.name}",
            "--rules-paths=/output/mt_rules.json",
            "--output-directory=/output",
        ]
        try:
            proc = _run_cmd(cmd, timeout=timeout)
        finally:
            shutil.rmtree(input_stage, ignore_errors=True)
    else:
        return (
            [],
            [
                "mariana-trench not installed (and BULLET_MARIANA_TRENCH_IMAGE unset): "
                "cross-function Android taint analysis skipped."
            ],
            False,
        )

    issue_files = sorted(mt_out.glob("issues*.json"))
    if not issue_files:
        rc = proc.returncode if proc is not None else "error"
        return [], [f"mariana-trench produced no issues*.json output (exit {rc})."], True

    findings: list[dict[str, Any]] = []
    for path in issue_files:
        findings.extend(parse_mariana_trench_issues(path.read_text(encoding="utf-8", errors="replace"), apk_path.name))
    return findings, [], True


def parse_quark_json(data: dict[str, Any], artifact_name: str, min_confidence: int = 60) -> list[dict[str, Any]]:
    """Parse Quark-Engine JSON report keeping high-confidence Dalvik behavior hits."""
    findings: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return findings
    for crime in data.get("crimes") or []:
        if not isinstance(crime, dict):
            continue
        raw_conf = str(crime.get("confidence") or "0").strip().rstrip("%")
        try:
            conf_pct = int(float(raw_conf))
        except ValueError:
            conf_pct = 0
        if conf_pct < min_confidence:
            continue
        desc = str(crime.get("crime") or "Suspicious Dalvik behavior").strip()
        sev = "high" if conf_pct >= 80 else "medium"
        conf_label = "high" if conf_pct >= 80 else "medium"
        rule_name = str(crime.get("rule") or desc[:40]).strip()
        safe_rule = "".join(ch if ch.isalnum() else "_" for ch in rule_name.lower()).strip("_")[:48]
        findings.append(
            {
                "rule_id": f"quark_{safe_rule or 'behavior'}",
                "title": desc[:140],
                "severity": sev,
                "confidence": conf_label,
                "platform": "android",
                "layer": "binary",
                "masvs": "MASVS-CODE-4",
                "maswe": "MASWE-0032",
                "cwe": "CWE-506",
                "source_tool": "quark",
                "location": {
                    "file": None,
                    "start_line": None,
                    "end_line": None,
                    "symbol": None,
                    "component": None,
                    "artifact": artifact_name,
                },
                "evidence": f"Quark behavior match ({conf_pct}% confidence): {desc}",
                "description": desc,
                "fixability": "binary-only-advisory",
                "remediation": "Inspect the flagged API combination in decompiled code (jadx) and confirm it is intentional and protected.",
            }
        )
    return findings


def run_quark_engine(
    apk_path: Path,
    work_dir: Path,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[list[dict[str, Any]], list[str], bool]:
    if not shutil.which("quark"):
        return [], ["quark not installed: Quark-Engine behavior analysis skipped."], False
    quark_out = work_dir / "quark.json"
    proc = _run_cmd(["quark", "-a", str(apk_path), "-o", str(quark_out)], timeout=timeout)
    if not quark_out.is_file():
        rc = proc.returncode if proc is not None else "error"
        return [], [f"quark failed to write report JSON (exit {rc})."], True
    try:
        data = json.loads(quark_out.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return [], ["quark produced invalid JSON output."], True
    return parse_quark_json(data, apk_path.name), [], True


def parse_oxo_json(data: Any, artifact_name: str) -> list[dict[str, Any]]:
    """Parse Ostorlab OXO JSON output into normalized Bullet findings."""
    records: list[dict[str, Any]] = []
    if isinstance(data, list):
        records = [r for r in data if isinstance(r, dict)]
    elif isinstance(data, dict):
        for key in ("vulnerabilities", "findings", "issues"):
            if isinstance(data.get(key), list):
                records = [r for r in data[key] if isinstance(r, dict)]
                break

    findings: list[dict[str, Any]] = []
    for entry in records:
        title = str(entry.get("title") or entry.get("name") or "OXO vulnerability").strip()
        sev_raw = str(entry.get("risk_rating") or entry.get("severity") or "medium").lower()
        sev = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info", "potentially": "low"}.get(
            sev_raw, "medium"
        )
        text = str(entry.get("technical_detail") or entry.get("description") or title).strip()
        safe_id = "".join(ch if ch.isalnum() else "_" for ch in title.lower()).strip("_")[:48]
        findings.append(
            {
                "rule_id": f"oxo_{safe_id or 'finding'}",
                "title": title[:160],
                "severity": sev,
                "confidence": "medium",
                "platform": "ios" if artifact_name.lower().endswith(".ipa") else "android",
                "layer": "binary",
                "masvs": "MASVS-CODE-4",
                "maswe": "",
                "cwe": "",
                "source_tool": "oxo",
                "location": {
                    "file": None,
                    "start_line": None,
                    "end_line": None,
                    "symbol": None,
                    "component": None,
                    "artifact": artifact_name,
                },
                "evidence": text[:400],
                "description": text[:400],
                "fixability": "binary-only-advisory",
                "remediation": str(entry.get("recommendation") or "Review the OXO finding details and fix the issue in source code."),
            }
        )
    return findings


def run_ostorlab_oxo(
    binary_path: Path,
    work_dir: Path,
    timeout: int = DEFAULT_TIMEOUT,
    enabled: bool = False,
) -> tuple[list[dict[str, Any]], list[str], bool]:
    if not enabled:
        return [], ["Ostorlab OXO not enabled (pass --enable-oxo or --engines oxo)."], False
    oxo_bin = shutil.which("oxo") or shutil.which("ostorlab")
    if not oxo_bin:
        return [], ["oxo not installed: Ostorlab OXO container scan skipped."], False
    if not _find_container_runtime():
        return [], ["No container runtime (kiri or docker) found: Ostorlab OXO skipped."], False

    suffix = binary_path.suffix.lower()
    asset_type = "ios-ipa" if suffix == ".ipa" else ("android-aab" if suffix == ".aab" else "android-apk")
    oxo_out = work_dir / "oxo_report.json"
    proc = _run_cmd(
        [oxo_bin, "scan", "run", "--install", "--format", "json", "--output", str(oxo_out), asset_type, str(binary_path)],
        timeout=timeout,
    )
    if not oxo_out.is_file():
        rc = proc.returncode if proc is not None else "error"
        return [], [f"oxo scan did not write JSON report (exit {rc})."], True
    try:
        data = json.loads(oxo_out.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return [], ["oxo returned invalid JSON output."], True
    return parse_oxo_json(data, binary_path.name), [], True


def run_deep_engines(
    *,
    binary_path: Path,
    depth: str = "deep",
    engines: Sequence[str] = ("auto",),
    work_dir: Optional[Path] = None,
    timeout: int = DEFAULT_TIMEOUT,
    enable_oxo: bool = False,
) -> dict[str, Any]:
    if not binary_path.is_file():
        return {
            "tool": "deep_engines",
            "depth": depth,
            "engines_run": [],
            "gaps": [f"Binary not found: {binary_path}"],
            "findings": [],
        }

    req = {e.strip().lower() for e in engines if e.strip()}
    want_auto = "auto" in req or not req
    want_jadx = want_auto or "jadx-semgrep" in req or "jadx" in req
    want_mt = (depth == "deep" and want_auto) or "mariana-trench" in req or "mt" in req
    want_quark = (depth == "deep" and want_auto) or "quark" in req
    want_oxo = enable_oxo or "oxo" in req

    suffix = binary_path.suffix.lower()
    is_android = suffix in ANDROID_EXTS
    engines_run: list[str] = []
    gaps: list[str] = []
    findings: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="bullet-deep-") as tmp:
        active_work = work_dir if work_dir is not None else Path(tmp)
        active_work.mkdir(parents=True, exist_ok=True)

        if is_android and want_jadx:
            f_list, g_list, ran = run_jadx_semgrep(binary_path, active_work, timeout=timeout)
            findings.extend(f_list)
            gaps.extend(g_list)
            if ran:
                engines_run.append("jadx+semgrep")

        if is_android and want_mt:
            f_list, g_list, ran = run_mariana_trench(binary_path, active_work, timeout=timeout)
            findings.extend(f_list)
            gaps.extend(g_list)
            if ran:
                engines_run.append("mariana-trench")

        if is_android and want_quark:
            f_list, g_list, ran = run_quark_engine(binary_path, active_work, timeout=timeout)
            findings.extend(f_list)
            gaps.extend(g_list)
            if ran:
                engines_run.append("quark")

        if (is_android or suffix in IOS_EXTS) and want_oxo:
            f_list, g_list, ran = run_ostorlab_oxo(binary_path, active_work, timeout=timeout, enabled=True)
            findings.extend(f_list)
            gaps.extend(g_list)
            if ran:
                engines_run.append("oxo")

    return {
        "tool": "deep_engines",
        "depth": depth,
        "engines_run": engines_run,
        "gaps": [_bsec.clean_and_redact(g) for g in gaps],
        "findings": _bsec.redact_recursive(findings),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run open-source deep mobile analysis engines (jadx+semgrep, Mariana Trench, Quark, OXO)."
    )
    parser.add_argument("--binary", required=True, help="Path to target APK, AAB, or IPA.")
    parser.add_argument("--depth", choices=("standard", "deep"), default="deep", help="Analysis depth.")
    parser.add_argument(
        "--engines",
        default="auto",
        help="Comma-separated engines: auto, jadx-semgrep, mariana-trench, quark, oxo.",
    )
    parser.add_argument("--enable-oxo", action="store_true", help="Enable Ostorlab OXO container scan.")
    parser.add_argument("--work", help="Working directory for decompiled output and reports.")
    parser.add_argument("--out", help="Output path for envelope JSON.")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-engine timeout in seconds.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    engines = [item.strip() for item in args.engines.split(",") if item.strip()]
    result = run_deep_engines(
        binary_path=Path(args.binary),
        depth=args.depth,
        engines=engines,
        work_dir=Path(args.work) if args.work else None,
        timeout=args.timeout,
        enable_oxo=args.enable_oxo,
    )
    payload = json.dumps(result, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
