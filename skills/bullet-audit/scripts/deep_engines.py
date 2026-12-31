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
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Optional, Sequence
import zipfile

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
    "com/facebook/fresco",
    "com/facebook/soloader",
    "com/amazonaws",
    "io/reactivex",
    "io/grpc",
    "io/netty",
    "org/bouncycastle",
    "org/conscrypt",
    "com/bumptech",
    "com/airbnb",
    "com/appsflyer",
    "com/adjust",
    "com/braze",
    "io/sentry",
    "com/datadog",
    "com/fasterxml",
    "dagger",
)

# High-signal Mariana Trench Android taint rules using upstream MT kind names.
DEFAULT_MARIANA_RULES: list[dict[str, Any]] = [
    {
        "name": "Intent Redirection / Hijacking",
        "code": 1001,
        "description": "Incoming Intent data or nested Parcelable Intent flows into an outgoing component launch or result call.",
        "sources": ["ActivityUserInput", "ReceiverUserInput", "ServiceUserInput"],
        "sinks": ["LaunchingComponent"],
    },
    {
        "name": "Deep Link / Intent Data to WebView Load",
        "code": 1002,
        "description": "Untrusted Intent URI or extra flows into WebView.loadUrl/loadData without validation.",
        "sources": ["ActivityUserInput", "ReceiverUserInput"],
        "sinks": ["WebViewLoadContent"],
    },
    {
        "name": "ContentProvider SQL Injection",
        "code": 1003,
        "description": "External caller input reaches rawQuery or execSQL without parameterized binding.",
        "sources": ["ActivityUserInput", "ProviderUserInput"],
        "sinks": ["SqlQuery"],
    },
    {
        "name": "FileProvider / OpenFile Path Traversal",
        "code": 1004,
        "description": "External URI path flows into file access APIs without canonical prefix checks.",
        "sources": ["ActivityUserInput", "ProviderUserInput"],
        "sinks": ["FileResolver"],
    },
]

_HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"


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


def _run_cmd_detail(
    cmd: Sequence[str],
    timeout: int = DEFAULT_TIMEOUT,
    env: Optional[dict[str, str]] = None,
) -> tuple[Optional[subprocess.CompletedProcess[str]], bool, str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=merged_env,
            check=False,
        )
        stderr_tail = " ".join((proc.stderr or "").split())[-240:]
        return proc, False, stderr_tail
    except subprocess.TimeoutExpired:
        return None, True, f"timed out after {timeout}s"
    except (OSError, subprocess.SubprocessError) as exc:
        return None, False, str(exc)[:240]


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
            if depth == 0:
                for src_file in direct_src:
                    if src_file not in seen:
                        seen.add(src_file)
                        targets.append(src_file)
            else:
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
        df_trace = extra.get("dataflow_trace")
        trace_note = ""
        if isinstance(df_trace, dict):
            src_node = df_trace.get("taint_source")
            if isinstance(src_node, list) and len(src_node) >= 2 and isinstance(src_node[1], list):
                trace_note = f" [taint_source: {src_node[1][0]}]"
        evidence_text = (lines_txt or raw_msg)[:300]
        if trace_note and len(evidence_text) + len(trace_note) <= 380:
            evidence_text += trace_note
        conf = "high" if (df_trace or "taint" in rule_id.lower() or "manifest" in rule_id.lower()) else "medium"
        findings.append(
            {
                "rule_id": rule_id,
                "title": f"{title_base} (decompiled APK)",
                "severity": sev,
                "confidence": conf,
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
                "evidence": evidence_text,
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
    threads = str(min(4, max(2, os.cpu_count() or 2)))
    proc, timed_out, err_tail = _run_cmd_detail(
        ["jadx", "--threads-count", threads, "-d", str(jadx_out), str(apk_path)],
        timeout=timeout,
    )
    sources_root = jadx_out / "sources"
    if not sources_root.is_dir():
        msg = "jadx produced no sources/ directory"
        if timed_out:
            msg += f" ({err_tail})"
        elif proc is not None and proc.returncode != 0:
            msg += f" (exit {proc.returncode}: {err_tail})"
        return [], [f"{msg}; decompiled SAST skipped."], False

    targets = collect_jadx_app_targets(sources_root)
    res_root = jadx_out / "resources"
    xml_targets: list[Path] = []
    if res_root.is_dir():
        manifest = res_root / "AndroidManifest.xml"
        if manifest.is_file():
            xml_targets.append(manifest)
        res_xml = res_root / "res" / "xml"
        if res_xml.is_dir():
            xml_targets.append(res_xml)

    all_targets = targets + xml_targets
    if not all_targets:
        return [], ["jadx output contained only skipped library packages; zero app targets scanned."], False

    findings: list[dict[str, Any]] = []
    any_succeeded = False
    chunk_size = 60
    for idx in range(0, len(all_targets), chunk_size):
        chunk = [str(p) for p in all_targets[idx : idx + chunk_size]]
        sg_proc, sg_timeout, sg_err = _run_cmd_detail(
            [
                "semgrep",
                "--config",
                str(android_rules),
                "--json",
                "--metrics=off",
                "--no-git-ignore",
                "--",
                *chunk,
            ],
            timeout=timeout,
            env={"SEMGREP_SEND_METRICS": "off"},
        )
        if sg_timeout or sg_proc is None or not sg_proc.stdout.strip():
            gaps.append(f"semgrep chunk {idx // chunk_size + 1} failed ({sg_err or 'empty output'}).")
            continue
        try:
            sg_data = json.loads(sg_proc.stdout)
        except json.JSONDecodeError:
            gaps.append(f"semgrep chunk {idx // chunk_size + 1} returned non-JSON output.")
            continue
        any_succeeded = True
        findings.extend(parse_semgrep_jadx_json(sg_data, jadx_out, apk_path.name))

    return findings, gaps, any_succeeded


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
            maswe = "MASWE-0029"
            cwe = "CWE-79"
        elif "sql" in name_low:
            masvs = "MASVS-CODE-4"
            maswe = "MASWE-0050"
            cwe = "CWE-89"
        elif "path" in name_low or "file" in name_low:
            masvs = "MASVS-CODE-4"
            maswe = "MASWE-0050"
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
    if apk_path.suffix.lower() != ".apk":
        return [], [f"mariana-trench requires .apk input (got {apk_path.suffix}); skipped."], False

    mt_out = work_dir / "mariana_trench"
    mt_out.mkdir(parents=True, exist_ok=True)
    rules_path = mt_out / "mt_rules.json"
    rules_path.write_text(json.dumps(DEFAULT_MARIANA_RULES, indent=2), encoding="utf-8")

    mt_bin = shutil.which("mariana-trench")
    container_image = os.environ.get("BULLET_MARIANA_TRENCH_IMAGE", "").strip()
    runtime = _find_container_runtime()
    android_jar = os.environ.get("ANDROID_JAR_PATH", "").strip()
    model_gen_dir = os.environ.get("MARIANA_TRENCH_MODEL_GENERATORS", "").strip()

    sys_jar_cfg_path: Optional[Path] = None
    if android_jar:
        sys_jar_cfg_path = mt_out / "system_jar_config.json"
        sys_jar_cfg_path.write_text(json.dumps([android_jar]), encoding="utf-8")

    model_cfg_args: list[str] = []
    if model_gen_dir and Path(model_gen_dir).is_dir():
        model_cfg_args.extend(
            [
                f"--model-generator-search-paths={model_gen_dir}",
                f"--model-generator-configuration-paths={Path(model_gen_dir) / 'default_generator_config.json'}",
            ]
        )

    if mt_bin:
        cmd = [
            mt_bin,
            f"--apk-path={apk_path}",
            f"--rules-paths={rules_path}",
            f"--output-directory={mt_out}",
            *model_cfg_args,
        ]
        if sys_jar_cfg_path is not None:
            cmd.append(f"--system-jar-configuration-path={sys_jar_cfg_path}")
        proc, _timed_out, err_tail = _run_cmd_detail(cmd, timeout=timeout)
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
        if sys_jar_cfg_path is not None:
            cmd.append("--system-jar-configuration-path=/output/system_jar_config.json")
        try:
            proc, _timed_out, err_tail = _run_cmd_detail(cmd, timeout=timeout)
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
        return [], [f"mariana-trench produced no issues*.json output (exit {rc}: {err_tail})."], False

    findings: list[dict[str, Any]] = []
    for path in issue_files:
        findings.extend(parse_mariana_trench_issues(path.read_text(encoding="utf-8", errors="replace"), apk_path.name))
    return findings, [], True


def parse_quark_json(data: dict[str, Any], artifact_name: str, min_confidence: int = 70) -> list[dict[str, Any]]:
    """Parse Quark-Engine JSON report preserving call-site context with realistic severities."""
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
        sev = "medium" if conf_pct >= 80 else "low"
        conf_label = "medium" if conf_pct >= 80 else "low"
        rule_name = str(crime.get("rule") or desc[:40]).strip()
        safe_rule = "".join(ch if ch.isalnum() else "_" for ch in rule_name.lower()).strip("_")[:48]
        call_site: Optional[str] = None
        reg_list = crime.get("register")
        if isinstance(reg_list, list) and reg_list and isinstance(reg_list[0], dict):
            call_site = str(reg_list[0].get("method") or reg_list[0].get("class") or "").strip() or None
        if not call_site:
            seq = crime.get("sequence")
            if isinstance(seq, list) and seq and isinstance(seq[0], dict):
                call_site = str(seq[0].get("method") or "").strip() or None
        findings.append(
            {
                "rule_id": f"quark_{safe_rule or 'behavior'}",
                "title": desc[:140],
                "severity": sev,
                "confidence": conf_label,
                "platform": "android",
                "layer": "binary",
                "masvs": "MASVS-CODE-4",
                "maswe": "MASWE-0050",
                "cwe": "CWE-710",
                "source_tool": "quark",
                "location": {
                    "file": None,
                    "start_line": None,
                    "end_line": None,
                    "symbol": call_site,
                    "component": call_site.split(";->")[0].lstrip("L").replace("/", ".") if (call_site and ";->" in call_site) else None,
                    "artifact": artifact_name,
                },
                "evidence": f"Quark behavior match ({conf_pct}% confidence): {desc}" + (f" [{call_site}]" if call_site else ""),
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
    if apk_path.suffix.lower() != ".apk":
        return [], [f"quark requires .apk input (got {apk_path.suffix}); skipped."], False
    if not shutil.which("quark"):
        return [], ["quark not installed: Quark-Engine behavior analysis skipped."], False
    quark_out = work_dir / "quark.json"
    proc, _timed_out, err_tail = _run_cmd_detail(["quark", "-a", str(apk_path), "-o", str(quark_out)], timeout=timeout)
    if not quark_out.is_file():
        rc = proc.returncode if proc is not None else "error"
        return [], [f"quark failed to write report JSON (exit {rc}: {err_tail})."], False
    try:
        data = json.loads(quark_out.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return [], ["quark produced invalid JSON output."], False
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
    if not shutil.which("docker"):
        return [], ["Docker is required for Ostorlab OXO (kiri is not supported by OXO Swarm mode)."], False

    agent_def = os.environ.get("BULLET_OXO_AGENT_GROUP", "").strip()
    if not agent_def:
        return [], ["BULLET_OXO_AGENT_GROUP not set; configure an OXO agent group definition before running --enable-oxo."], False

    suffix = binary_path.suffix.lower()
    asset_type = "ios-ipa" if suffix == ".ipa" else ("android-aab" if suffix == ".aab" else "android-apk")
    proc, _timed_out, err_tail = _run_cmd_detail(
        [oxo_bin, "scan", "run", "--agent-group-definition", agent_def, asset_type, str(binary_path)],
        timeout=timeout,
    )
    if proc is None or proc.returncode != 0:
        rc = proc.returncode if proc is not None else "error"
        return [], [f"oxo scan run failed (exit {rc}: {err_tail})."], False

    m_scan = re.search(r"scan\s+id[:\s]+(\d+)", f"{proc.stdout}\n{proc.stderr}", re.IGNORECASE)
    if not m_scan:
        return [], ["oxo scan run did not emit a scan ID to export vulnerabilities."], False
    scan_id = m_scan.group(1)
    oxo_out = work_dir / "oxo_report.json"
    dump_proc, _dt, dump_err = _run_cmd_detail(
        [oxo_bin, "vulnz", "dump", "--scan-id", scan_id, "--format", "json", "--output", str(oxo_out)],
        timeout=timeout,
    )
    if dump_proc is None or not oxo_out.is_file():
        return [], [f"oxo vulnz dump failed for scan {scan_id} ({dump_err})."], False
    try:
        data = json.loads(oxo_out.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return [], ["oxo returned invalid JSON output."], False
    return parse_oxo_json(data, binary_path.name), [], True


def _extract_matching_members(archive_path: Path, predicate: Any, dest_dir: Path, max_files: int = 80) -> list[Path]:
    extracted: list[Path] = []
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir() or len(extracted) >= max_files:
                    continue
                name = info.filename.replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/"):
                    continue
                if not predicate(name):
                    continue
                try:
                    raw = _bsec.safe_read_zip_member(zf, info, max_bytes=48 * 1024 * 1024)
                except (ValueError, OSError, RuntimeError, zipfile.BadZipFile):
                    continue
                out_path = dest_dir / name
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(raw)
                extracted.append(out_path)
    except (zipfile.BadZipFile, OSError):
        pass
    return extracted


def run_flutter_blutter(
    binary_path: Path,
    work_dir: Path,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[list[dict[str, Any]], list[str], bool]:
    """Run blutter on Flutter libapp.so (Android) when installed."""
    blutter_bin = shutil.which("blutter")
    if binary_path.suffix.lower() != ".apk":
        return [], [], False
    lib_dir = work_dir / "flutter_lib"
    extracted = _extract_matching_members(
        binary_path,
        lambda n: n.lower().endswith("arm64-v8a/libapp.so") or n.lower().endswith("arm64-v8a/libflutter.so"),
        lib_dir,
        max_files=4,
    )
    if not any(p.name == "libapp.so" for p in extracted):
        return [], [], False
    if not blutter_bin:
        return [], ["blutter not installed: Flutter Dart AOT (libapp.so) analysis skipped."], False
    so_parent = next(p.parent for p in extracted if p.name == "libapp.so")
    out_dir = work_dir / "blutter_out"
    out_dir.mkdir(parents=True, exist_ok=True)
    proc, _to, err = _run_cmd_detail([blutter_bin, str(so_parent), str(out_dir)], timeout=timeout)
    pp_file = out_dir / "pp.txt"
    if proc is None or proc.returncode != 0 or not pp_file.is_file():
        return [], [f"blutter failed ({err or 'no pp.txt emitted'})."], False
    text = pp_file.read_text(encoding="utf-8", errors="replace")
    findings: list[dict[str, Any]] = []
    if re.search(r"http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|schemas\.android\.com|www\.w3\.org)[A-Za-z0-9.-]+", text):
        findings.append(
            {
                "rule_id": "flutter_aot_cleartext_url",
                "title": "Cleartext http:// URL found in Dart AOT object pool",
                "severity": "medium",
                "confidence": "medium",
                "platform": "flutter",
                "layer": "binary",
                "masvs": "MASVS-NETWORK-1",
                "maswe": "MASWE-0026",
                "cwe": "CWE-319",
                "source_tool": "blutter",
                "location": {"file": "libapp.so", "start_line": None, "end_line": None, "symbol": "pp.txt", "component": "dart_aot", "artifact": binary_path.name},
                "evidence": "Non-local http:// URL extracted from Dart AOT object pool (pp.txt).",
                "description": "Compiled Flutter Dart code embeds plaintext HTTP endpoint references.",
                "fixability": "binary-only-advisory",
                "remediation": "Switch embedded endpoints to HTTPS and verify network traffic rules.",
            }
        )
    return findings, [], True


def run_hermes_dec_scan(
    binary_path: Path,
    work_dir: Path,
    semgrep_dir: Path = SEMGREP_DIR,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[list[dict[str, Any]], list[str], bool]:
    """Disassemble React Native Hermes bytecode and scan with Semgrep RN rules when installed."""
    stage = work_dir / "hermes_stage"
    bundles = _extract_matching_members(
        binary_path,
        lambda n: n.lower().endswith(("index.android.bundle", "main.jsbundle", ".hbc")),
        stage,
        max_files=4,
    )
    hermes_files = []
    for b in bundles:
        try:
            with b.open("rb") as fh:
                if fh.read(8) == _HERMES_MAGIC:
                    hermes_files.append(b)
        except OSError:
            continue
    if not hermes_files:
        return [], [], False
    dec_bin = shutil.which("hermes-dec") or shutil.which("hbc-decompiler")
    if not dec_bin:
        return [], ["hermes-dec not installed: React Native Hermes bytecode analysis skipped."], False
    out_js = work_dir / "hermes_decompiled.js"
    proc, _to, err = _run_cmd_detail([dec_bin, str(hermes_files[0]), "-o", str(out_js)], timeout=timeout)
    if proc is None or proc.returncode != 0 or not out_js.is_file():
        return [], [f"hermes-dec failed ({err or 'no output written'})."], False
    if not shutil.which("semgrep"):
        return [], ["semgrep not installed: decompiled Hermes JS scan skipped."], False
    rn_rules = semgrep_dir / "react-native-capacitor.yaml"
    if not rn_rules.is_file():
        return [], [], False
    sg_proc, _st, sg_err = _run_cmd_detail(
        ["semgrep", "--config", str(rn_rules), "--json", "--metrics=off", "--no-git-ignore", "--", str(out_js)],
        timeout=timeout,
        env={"SEMGREP_SEND_METRICS": "off"},
    )
    if sg_proc is None or not sg_proc.stdout.strip():
        return [], [f"semgrep on Hermes JS failed ({sg_err})."], False
    try:
        return parse_semgrep_jadx_json(json.loads(sg_proc.stdout), work_dir, binary_path.name), [], True
    except json.JSONDecodeError:
        return [], ["semgrep returned non-JSON output for Hermes bundle."], False


def run_capacitor_bundle_scan(
    binary_path: Path,
    work_dir: Path,
    semgrep_dir: Path = SEMGREP_DIR,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[list[dict[str, Any]], list[str], bool]:
    """Scan unpacked Capacitor/Cordova web assets (assets/public/ or www/) with Semgrep."""
    stage = work_dir / "web_bundle"
    assets = _extract_matching_members(
        binary_path,
        lambda n: ("assets/public/" in n.lower() or "/www/" in n.lower() or n.lower().startswith("www/"))
        and n.lower().endswith((".js", ".json", ".html")),
        stage,
        max_files=80,
    )
    if not assets:
        return [], [], False
    if not shutil.which("semgrep"):
        return [], ["semgrep not installed: Capacitor/Cordova web bundle scan skipped."], False
    rn_rules = semgrep_dir / "react-native-capacitor.yaml"
    if not rn_rules.is_file():
        return [], [], False
    sg_proc, _st, sg_err = _run_cmd_detail(
        ["semgrep", "--config", str(rn_rules), "--json", "--metrics=off", "--no-git-ignore", "--", str(stage)],
        timeout=timeout,
        env={"SEMGREP_SEND_METRICS": "off"},
    )
    if sg_proc is None or not sg_proc.stdout.strip():
        return [], [f"semgrep on web bundle failed ({sg_err})."], False
    try:
        return parse_semgrep_jadx_json(json.loads(sg_proc.stdout), stage, binary_path.name), [], True
    except json.JSONDecodeError:
        return [], ["semgrep returned non-JSON output for web bundle."], False


_IOS_SELECTOR_SIGNATURES: tuple[tuple[str, str, str, str, str, str, bytes], ...] = (
    ("ios_macho_uiwebview_ref", "Legacy UIWebView reference in iOS binary", "medium", "MASVS-PLATFORM-2", "MASWE-0033", "CWE-477", rb"UIWebView"),
    ("ios_macho_keychain_always_ref", "Deprecated kSecAttrAccessibleAlways symbol in iOS binary", "high", "MASVS-STORAGE-1", "MASWE-0001", "CWE-311", rb"kSecAttrAccessibleAlways"),
    ("ios_macho_weak_hash_md5", "Weak hash API (CC_MD5) referenced in iOS binary", "low", "MASVS-CRYPTO-1", "MASWE-0008", "CWE-328", rb"CC_MD5"),
    ("ios_macho_weak_cipher_des", "Weak cipher constant (kCCAlgorithmDES) referenced in iOS binary", "medium", "MASVS-CRYPTO-1", "MASWE-0007", "CWE-327", rb"kCCAlgorithmDES"),
    ("ios_macho_wkwebview_js_bridge", "WKWebView script message handler symbol in iOS binary", "info", "MASVS-PLATFORM-2", "MASWE-0033", "CWE-749", rb"addScriptMessageHandler:"),
)


def run_ios_macho_selector_scan(
    ipa_path: Path,
    work_dir: Path,
) -> tuple[list[dict[str, Any]], list[str], bool]:
    """Built-in pure-Python Mach-O selector and risky API scan for .ipa deep audits."""
    if ipa_path.suffix.lower() != ".ipa":
        return [], [], False
    stage = work_dir / "ios_macho_stage"
    bins = _extract_matching_members(
        ipa_path,
        lambda n: bool(re.match(r"^Payload/([^/]+)\.app/\1$", n)),
        stage,
        max_files=2,
    )
    if not bins:
        return [], ["Could not locate main Mach-O executable inside .ipa for selector scan."], False
    findings: list[dict[str, Any]] = []
    for bin_path in bins:
        try:
            raw = bin_path.read_bytes()
        except OSError:
            continue
        sample = raw if len(raw) <= 24 * 1024 * 1024 else raw[: 12 * 1024 * 1024] + raw[-12 * 1024 * 1024 :]
        for rid, title, sev, masvs, maswe, cwe, needle in _IOS_SELECTOR_SIGNATURES:
            if needle in sample:
                findings.append(
                    {
                        "rule_id": rid,
                        "title": title,
                        "severity": sev,
                        "confidence": "medium",
                        "platform": "ios",
                        "layer": "binary",
                        "masvs": masvs,
                        "maswe": maswe,
                        "cwe": cwe,
                        "source_tool": "ios-macho-selectors",
                        "location": {
                            "file": bin_path.name,
                            "start_line": None,
                            "end_line": None,
                            "symbol": needle.decode("ascii", errors="ignore"),
                            "component": bin_path.name,
                            "artifact": ipa_path.name,
                        },
                        "evidence": f"Symbol/string '{needle.decode('ascii', errors='ignore')}' found in {bin_path.name}.",
                        "description": f"Static Mach-O scan detected {needle.decode('ascii', errors='ignore')} in the compiled app binary. Confirm usage context in source.",
                        "fixability": "binary-only-advisory",
                        "remediation": "Verify whether the referenced API is used in first-party code or a third-party SDK and migrate to modern secure alternatives.",
                    }
                )
    return findings, [], True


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

        if is_android and want_auto:
            for label, fn in (
                ("blutter", run_flutter_blutter),
                ("hermes-dec", run_hermes_dec_scan),
                ("capacitor-web", run_capacitor_bundle_scan),
            ):
                f_list, g_list, ran = fn(binary_path, active_work, timeout=timeout)
                findings.extend(f_list)
                gaps.extend(g_list)
                if ran:
                    engines_run.append(label)

        if suffix in IOS_EXTS and want_auto:
            f_list, g_list, ran = run_ios_macho_selector_scan(binary_path, active_work)
            findings.extend(f_list)
            gaps.extend(g_list)
            if ran:
                engines_run.append("ios-macho-selectors")
            f_list, g_list, ran = run_capacitor_bundle_scan(binary_path, active_work, timeout=timeout)
            findings.extend(f_list)
            gaps.extend(g_list)
            if ran:
                engines_run.append("capacitor-web")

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
