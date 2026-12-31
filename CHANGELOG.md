# Changelog

All notable changes to Bullet are documented in this file.

## [1.0.0] - 2026-12-31

### Added
- Shared `_bullet_security.py` module synced into all four skills: idempotent secret redaction, ANSI/bidi text sanitization, DTD-blocking bounded XML parsing, streaming ZIP size caps, bounded zlib decompression, cross-origin redirect rejection, capped HTTP reads, and atomic `0600` secret file writes.
- Backwards-compatible findings schema `1.1.0` (`artifacts`, `attack_chains`, `waivers_applied`, `fingerprint`, `affected_abis`, `cve`, `cvss`, `waiver`, `baseline_status`).
- Expanded Semgrep coverage to 90 validated rules across Android, iOS, Flutter, and React Native/Capacitor, plus live fixture suites in `tests/semgrep_fixtures/`.
- Deep engine additions for Flutter Blutter, Hermes bytecode, Capacitor bundles, and iOS Mach-O selectors, plus hardened offline container flags (`--network=none`, `--cap-drop=ALL`, `--read-only`).
- Two-Track Risk Model with diminishing-return `(rule_id, masvs)` scoring, unified release verdict, deterministic CVSS v3.1 base scoring, Binary Hardening Matrix, root `attack_chains` table, `--baseline` retest delta, narrative consistency validation, blocking WeasyPrint `url_fetcher`, CSS `target-counter` TOC page numbers, PDF `/Outlines` (both WeasyPrint and stdlib fallback), and formula-safe CSV, SARIF 2.1.0, and Markdown exports.
- Headless CI runner `scripts/bullet_ci.py`, GitHub Actions matrix workflow (`.github/workflows/ci.yml`), adversarial security test suite (`tests/test_security_hardening.py`), end-to-end synthetic pipeline test (`tests/test_e2e_pipeline.py`), `bullet-setup` pressure scenarios, `SECURITY.md`, and `CONTRIBUTING.md`.

### Changed
- `bullet-setup` now installs Kiri via `brew install --cask libracoder/kiri/kiri`, supports Podman Compose, detects Homebrew WeasyPrint, handles PEP 668 environments, and pins MobSF to `${MOBSF_IMAGE_TAG:-v4.4.6}` with healthchecks.
- Static-only `full` reports now use `"Mobile Security Assessment Report"` on the cover while dynamic runs use `"Mobile Penetration Testing Report"`.
- `normalize_findings.py` adds `.bulletignore` waivers, `--baseline` diff tagging, `--fail-on` thresholds, GitHub Code Scanning SARIF fields, and canonical OWASP MASWE v1.0.0 mappings.
- `verify_fix.py` validates `--build-cmd` safely, blocks `tier-3-human`/`binary-only-advisory` auto-verify, and adds the `escalate` subcommand.

### Fixed
- CocoaPods PURL extraction, Maven underscore `.version` parsing, ABI dedup before CVE cap, AAB protobuf decoding, iOS Flutter `kernel_blob.bin` detection, 16 KB ELF `PT_LOAD` alignment checks, APK Signature Block v2/v3/v3.1 parsing, FairPlay `cryptid=0` checks, DOMPurify regex backtracking in React Native Semgrep rule, and CSS string escaping inside `@page` margin boxes.
