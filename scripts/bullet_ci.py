#!/usr/bin/env python3
"""Headless CI orchestrator for Bullet mobile security assessments."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
from typing import Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
AUDIT_SCRIPTS = REPO_ROOT / "skills" / "bullet-audit" / "scripts"
REPORT_SCRIPTS = REPO_ROOT / "skills" / "bullet-report" / "scripts"
BINARY_SUFFIXES = frozenset({".apk", ".aab", ".xapk", ".apks", ".ipa"})


def _run_step(cmd: list[str], *, label: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode not in (0, 2):
        raise RuntimeError(
            f"{label} failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:800]}"
        )
    return proc


def run_ci(
    target: Path,
    out_dir: Path,
    *,
    level: str = "standard",
    fail_on: str = "high",
    ignore_file: Optional[Path] = None,
    baseline: Optional[Path] = None,
    sarif: Optional[Path] = None,
    pdf: Optional[Path] = None,
    csv_out: Optional[Path] = None,
    md_out: Optional[Path] = None,
    mobsf_url: Optional[str] = None,
    keep_raw: bool = False,
) -> int:
    target_path = Path(target).resolve()
    if not target_path.exists():
        print(f"ERROR: Target does not exist: {target_path}", file=sys.stderr)
        return 1

    out_path = Path(out_dir).resolve()
    raw_dir = out_path / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    input_files: list[str] = []
    coverage: dict[str, object] = {
        "mobsf_static": False,
        "mobsf_dynamic": False,
        "local_static_tools": [],
        "local_dynamic_tools": [],
        "gaps": [],
    }
    local_static: list[str] = []

    try:
        if target_path.is_file() and target_path.suffix.lower() in BINARY_SUFFIXES:
            bin_out = raw_dir / "binary-inspect.json"
            _run_step(
                [
                    sys.executable,
                    str(AUDIT_SCRIPTS / "binary_inspect.py"),
                    "--file",
                    str(target_path),
                    "--out",
                    str(bin_out),
                    "--work",
                    str(out_path / "work"),
                    "--depth",
                    level,
                ],
                label="binary_inspect",
            )
            input_files.append(str(bin_out))
            local_static.append("binary_inspect")

            if level in ("standard", "deep"):
                cve_out = raw_dir / "cve-findings.json"
                cve_proc = subprocess.run(
                    [
                        sys.executable,
                        str(AUDIT_SCRIPTS / "cve_scanner.py"),
                        "--binary",
                        str(target_path),
                        "--depth",
                        level,
                        "--sbom-out",
                        str(raw_dir / "sbom.cdx.json"),
                        "--work",
                        str(out_path / "work" / "cve"),
                        "--out",
                        str(cve_out),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if cve_proc.returncode == 0 and cve_out.is_file():
                    input_files.append(str(cve_out))
                    local_static.append("cve_scanner")
                else:
                    gaps = coverage["gaps"]
                    assert isinstance(gaps, list)
                    gaps.append("CVE scanner did not complete in headless CI environment.")
        elif target_path.is_dir() and level in ("standard", "deep"):
            cve_out = raw_dir / "cve-findings.json"
            cve_proc = subprocess.run(
                [
                    sys.executable,
                    str(AUDIT_SCRIPTS / "cve_scanner.py"),
                    "--target",
                    str(target_path),
                    "--depth",
                    level,
                    "--sbom-out",
                    str(raw_dir / "sbom.cdx.json"),
                    "--work",
                    str(out_path / "work" / "cve"),
                    "--out",
                    str(cve_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if cve_proc.returncode == 0 and cve_out.is_file():
                input_files.append(str(cve_out))
                local_static.append("cve_scanner")

        if mobsf_url:
            mobsf_out = raw_dir / "mobsf-static.json"
            m_proc = subprocess.run(
                [
                    sys.executable,
                    str(AUDIT_SCRIPTS / "mobsf_client.py"),
                    "scan-static",
                    "--url",
                    mobsf_url,
                    "--target",
                    str(target_path),
                    "--out",
                    str(mobsf_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if m_proc.returncode == 0 and mobsf_out.is_file():
                input_files.append(str(mobsf_out))
                coverage["mobsf_static"] = True
            else:
                gaps = coverage["gaps"]
                assert isinstance(gaps, list)
                gaps.append("MobSF scan requested via --mobsf-url did not complete.")

        coverage["local_static_tools"] = local_static
        if not input_files:
            empty_env = raw_dir / "empty-findings.json"
            empty_env.write_text(json.dumps({"findings": []}), encoding="utf-8")
            input_files.append(str(empty_env))

        draft_path = out_path / "bullet-findings.draft.json"
        _run_step(
            [
                sys.executable,
                str(AUDIT_SCRIPTS / "normalize_findings.py"),
                "--phase",
                "draft",
                "--target",
                str(target_path),
                "--inputs",
                *input_files,
                "--out",
                str(draft_path),
                "--coverage",
                json.dumps(coverage),
                "--depth",
                level,
            ],
            label="normalize_draft",
        )

        finalize_cmd = [
            sys.executable,
            str(AUDIT_SCRIPTS / "normalize_findings.py"),
            "--phase",
            "finalize",
            "--draft",
            str(draft_path),
            "--out-dir",
            str(out_path),
        ]
        if keep_raw:
            finalize_cmd.append("--keep-raw")
        if ignore_file:
            finalize_cmd.extend(["--ignore-file", str(Path(ignore_file).resolve())])
        if baseline:
            finalize_cmd.extend(["--baseline", str(Path(baseline).resolve())])
        if fail_on != "none":
            finalize_cmd.extend(["--fail-on", fail_on])

        fin_proc = _run_step(finalize_cmd, label="normalize_finalize")
        threshold_exceeded = fin_proc.returncode == 2
        findings_json = out_path / "bullet-findings.json"

        if pdf or csv_out or sarif or md_out:
            report_pdf = Path(pdf).resolve() if pdf else (out_path / "bullet-security-report.pdf")
            rep_cmd = [
                sys.executable,
                str(REPORT_SCRIPTS / "generate_report.py"),
                "--findings",
                str(findings_json),
                "--out",
                str(report_pdf),
                "--profile",
                "full",
                "--strict-copy",
            ]
            if baseline:
                rep_cmd.extend(["--baseline", str(Path(baseline).resolve())])
            if csv_out:
                rep_cmd.extend(["--export-csv", str(Path(csv_out).resolve())])
            if sarif:
                rep_cmd.extend(["--export-sarif", str(Path(sarif).resolve())])
            if md_out:
                rep_cmd.extend(["--export-md", str(Path(md_out).resolve())])
            _run_step(rep_cmd, label="generate_report")

        summary = {
            "target": str(target_path),
            "out_dir": str(out_path),
            "findings": str(findings_json),
            "level": level,
            "fail_on": fail_on,
            "threshold_exceeded": threshold_exceeded,
        }
        print(json.dumps(summary, indent=2))
        return 2 if threshold_exceeded else 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bullet_ci.py",
        description="Run Bullet headless security checks and emit CI artifacts.",
    )
    parser.add_argument("--target", required=True, help="Mobile binary (.apk/.ipa/.aab/.xapk/.apks) or source dir.")
    parser.add_argument("--out-dir", required=True, help="Output directory for Bullet artifacts.")
    parser.add_argument("--level", choices=("quick", "standard", "deep"), default="standard")
    parser.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="high")
    parser.add_argument("--ignore-file", default=None, help="Optional .bulletignore JSON waiver file.")
    parser.add_argument("--baseline", default=None, help="Optional baseline bullet-findings.json.")
    parser.add_argument("--sarif", default=None, help="Optional SARIF 2.1.0 output path.")
    parser.add_argument("--pdf", default=None, help="Optional PDF report output path.")
    parser.add_argument("--csv", default=None, help="Optional CSV export output path.")
    parser.add_argument("--md", default=None, help="Optional Markdown summary output path.")
    parser.add_argument("--mobsf-url", default=None, help="Optional running MobSF server URL.")
    parser.add_argument("--keep-raw", action="store_true", help="Keep raw intermediate files.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return run_ci(
        target=Path(args.target),
        out_dir=Path(args.out_dir),
        level=args.level,
        fail_on=args.fail_on,
        ignore_file=Path(args.ignore_file) if args.ignore_file else None,
        baseline=Path(args.baseline) if args.baseline else None,
        sarif=Path(args.sarif) if args.sarif else None,
        pdf=Path(args.pdf) if args.pdf else None,
        csv_out=Path(args.csv) if args.csv else None,
        md_out=Path(args.md) if args.md else None,
        mobsf_url=args.mobsf_url,
        keep_raw=bool(args.keep_raw),
    )


if __name__ == "__main__":
    raise SystemExit(main())
