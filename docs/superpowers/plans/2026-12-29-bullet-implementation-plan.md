# Bullet Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build **Bullet**, a GitHub-shareable, cross-agent mobile security Agent Skills repository (`bullet-audit`, `bullet-resolve`, `bullet-report`) covering Android, iOS, and Flutter (plus React Native/Capacitor detection) across source code, compiled binaries, defensive dynamic telemetry, verified remediation, and consultancy-grade antislop PDF reporting.

**Architecture:** Three standalone-installable `agentskills.io` skills (`skills/bullet-audit`, `skills/bullet-resolve`, `skills/bullet-report`) sharing a canonical OWASP MASVS v2.1.0 / MASWE v1.0.0 JSON Schema contract (`bullet-findings.schema.json`), backed by seven pure Python 3.9+ standard-library CLI scripts, curated Semgrep rules, twelve progressive-disclosure references, and an offline `unittest` + TDD skill compliance suite.

**Tech Stack:** Python 3.9+ stdlib (`urllib.request`, `zipfile`, `xml.etree.ElementTree`, `plistlib`, `json`, `subprocess`, `pathlib`, `re`, `hashlib`, `shutil`, `http.server`, `unittest`), Semgrep YAML rules, JSON Schema Draft 2020-12, SARIF 2.1.0, HTML5/CSS3 Paged Media + inline SVG, pure-Python PDF 1.4 writer fallback, MobSF REST API v1 (Docker Compose).

**Spec:** `docs/superpowers/specs/2026-12-29-bullet-design.md`

## Global Constraints

- **Python 3.9+ stdlib only** for all scripts under `skills/*/scripts/` (must run cleanly on Python 3.9.6 without `pip install`; use `from __future__ import annotations`, no Python 3.10+ runtime union syntax or `match`/`case`).
- **100% standalone skill installability:** Every skill directory (`skills/bullet-audit/`, `skills/bullet-resolve/`, `skills/bullet-report/`) must work when copied in isolation via `npx skills add <owner>/bullet@<skill>` with zero `../../` path escapes.
- **Explicit interpreter invocation:** All `SKILL.md` commands invoke `python3 scripts/<name>.py ...` (never bare `./scripts/...`).
- **MobSF-first, graceful fallback:** Strongly encourage MobSF REST API v1 (static + dynamic) and bind `docker-compose.mobsf.yml` strictly to `127.0.0.1:8000:8000` with required `MOBSF_API_KEY` env var; degrade transparently to local CLI tools with explicit `coverage.gaps[]`.
- **Defensive ethics & authorization:** `dynamic_probe.py` requires `--authorized`; no offensive exploit/bypass payloads; `trufflehog --verify` never enabled by default; `bullet-audit` stays strictly read-only outside `<target>/.bullet/`.
- **Secret redaction & raw cleanup:** Mask secrets to `prefix...suffix (sha256:<first12>)` in all persisted outputs (`bullet-findings.json`, `.sarif`, `.md`, `.pdf`); auto-delete `.bullet/raw/`, `.bullet/work/`, and `.bullet/bullet-findings.draft.json` on finalize unless `--keep-raw` is passed.
- **2025-2026 mobile security accuracy:** OWASP MASVS v2.1.0, MASWE v1.0.0, MASTG v2.0.0; Android `EncryptedSharedPreferences` deprecated -> Jetpack DataStore + Google Tink (`androidx.datastore:datastore-tink`); `flutter_secure_storage` v10+ (`encryptedSharedPreferences` deprecated/removed in v11, `migrateWithBackup: true`, `resetOnError: true` warning); Apple `PrivacyInfo.xcprivacy` and App Attest; Google Play Integrity API.
- **Antislop copy & dual-audience voice:** Zero em dashes (`—` or spaced ` -- `), zero banned AI buzzwords, zero decorative emoji headings, zero fabricated metrics/claims across all generated reports, `README.md`, `SKILL.md`, and `references/*.md`; corporate executive voice for executive sections and plain-spoken 4-part engineering voice for technical findings.
- **Strict verification truthfulness:** `bullet-resolve` edits working tree only (never auto-commits), asks before editing Tier 2, auto-reverts failed patches to `verification_failed`, and marks `patched_unverified_toolchain` when native build tools are unavailable.
- **Git identity:** Commits use configured local author `Annurdien Rasyid <annurdien.dev@gmail.com>`.

## Review Focus

1. **Hostile strings inside audited APK/IPA artifacts reaching PDF rendering:** Malicious app names, manifest labels, or evidence containing `<script>`, `onerror=`, `file://`, or external URLs must be HTML-escaped, blocked by strict CSP (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`), and never trigger external fetches or JS execution -> pinned by `tests/test_generate_report.py::TestGenerateReport::test_hostile_strings_escaped_and_csp_enforced`.
2. **Python 3.9 syntax & stock-stdlib execution on all 7 scripts:** Every script must parse cleanly under Python 3.9 AST rules and exit 0 on `--help` with zero third-party packages -> pinned by `tests/test_skill_lint.py::TestSkillLint::test_all_scripts_python39_compatible_and_help_works`.
3. **Standalone single-skill install isolation (`npx skills add`):** Copying each skill folder alone into a temp directory with no parent repo files must still locate synced assets (schema, Semgrep rules, SVG logo) and pass CLI checks -> pinned by `tests/test_skill_lint.py::TestSkillLint::test_standalone_skill_isolation`.
4. **Patch regression rollback & unavailable native toolchain truthfulness:** `verify_fix.py` must auto-revert modified files when a build/test fails (`verification_failed`) and refuse to mark `verified_fixed` when the native toolchain is absent (`patched_unverified_toolchain` with exact local command) -> pinned by `tests/test_verify_fix.py::TestVerifyFix::test_auto_revert_on_build_failure` and `test_missing_toolchain_marks_unverified`.
5. **Secret leakage & raw artifact cleanup across JSON, SARIF, Markdown, and PDF:** Raw credentials (`AKIA...`, `AIza...`, `ghp_...`, `sk_live_...`, JWTs, PEM keys) must be redacted everywhere and `.bullet/raw/`, `.bullet/work/`, and `.bullet/bullet-findings.draft.json` must be deleted on finalize unless `--keep-raw` is set -> pinned by `tests/test_normalize_findings.py::TestNormalizeFindings::test_finalize_redacts_secrets_and_cleans_raw` and `tests/test_generate_report.py::TestGenerateReport::test_pdf_redacts_raw_secrets`.

---

### Task 1: Brand Assets, Canonical Schema, Curated Semgrep Rules, MobSF Compose & Sync Tests

**Files:**
- Create: `LICENSE`
- Create: `assets/bullet-logo.svg`
- Create: `skills/bullet-report/assets/bullet-logo.svg`
- Create: `skills/bullet-audit/assets/bullet-findings.schema.json`
- Create: `skills/bullet-resolve/assets/bullet-findings.schema.json`
- Create: `skills/bullet-report/assets/bullet-findings.schema.json`
- Create: `skills/bullet-audit/assets/semgrep/android.yaml`
- Create: `skills/bullet-audit/assets/semgrep/ios.yaml`
- Create: `skills/bullet-audit/assets/semgrep/flutter.yaml`
- Create: `skills/bullet-resolve/assets/semgrep/android.yaml`
- Create: `skills/bullet-resolve/assets/semgrep/ios.yaml`
- Create: `skills/bullet-resolve/assets/semgrep/flutter.yaml`
- Create: `docker-compose.mobsf.yml`
- Create: `.env.mobsf.example`
- Test: `tests/test_schema_sync.py`
- Test: `tests/test_semgrep_rules.py`

**Interfaces:**
- Produces:
  - Canonical JSON Schema at `skills/<skill>/assets/bullet-findings.schema.json` with `schema_version = "1.0.0"`, top-level fields (`schema_version`, `generated_at`, `target`, `platforms_detected`, `input_mode`, `coverage`, `summary`, `findings`), and per-finding fields (`id`, `title`, `severity`, `confidence`, `platform`, `layer`, `masvs`, `maswe`, `mastg`, `cwe`, `rule_id`, `source_tools`, `location`, `evidence`, `triage`, `fixability`, `remediation`, `resolution`) matching spec Section 5.4 exact enums.
  - Vector SVG logo at `assets/bullet-logo.svg` and synced at `skills/bullet-report/assets/bullet-logo.svg`: "BULLET" wordmark with a crisp metallic bullet piercing horizontally through the typography, contrast-safe on both GitHub light and dark themes, self-contained XML with zero external links or scripts.
  - Curated 2025-2026 Semgrep YAML rulesets (`android.yaml`, `ios.yaml`, `flutter.yaml`) mirrored identically in `bullet-audit/assets/semgrep/` and `bullet-resolve/assets/semgrep/`, each rule carrying `metadata.masvs`, `metadata.maswe`, `metadata.cwe`, and `metadata.fixability`.

- [ ] **Step 1: Write failing sync and Semgrep rule validation tests**
  - Create `tests/test_schema_sync.py` asserting:
    - `bullet-findings.schema.json` exists in all 3 skills and is byte-for-byte identical, valid JSON, and defines required enums (`triage.status`, `fixability`, `resolution.status` including `patched_unverified_toolchain`, `patched_awaiting_dynamic_retest`, `verification_failed`).
    - `android.yaml`, `ios.yaml`, and `flutter.yaml` exist in both `bullet-audit/assets/semgrep/` and `bullet-resolve/assets/semgrep/` and are byte-for-byte identical.
    - `assets/bullet-logo.svg` and `skills/bullet-report/assets/bullet-logo.svg` exist, are byte-for-byte identical, parse via `xml.etree.ElementTree`, contain `<svg`, `"BULLET"` (or vector paths with `<title>Bullet</title>`), and contain zero `<script` or `http://`/`https://` external asset fetches.
    - `docker-compose.mobsf.yml` binds strictly to `127.0.0.1:8000:8000` and references `${MOBSF_API_KEY`.
  - Create `tests/test_semgrep_rules.py` asserting each Semgrep YAML file parses structurally (contains `rules:`, at least 6 rules per platform, each rule has `id`, `severity`, `languages`, `message`, `metadata.masvs`, `metadata.maswe`, `metadata.fixability`) and runs `semgrep --validate --config <file>` when `shutil.which("semgrep")` is available (clean `skipTest` otherwise).

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `python3 -m unittest tests/test_schema_sync.py tests/test_semgrep_rules.py -v`
  - Expected: FAIL (files missing).

- [ ] **Step 3: Create `LICENSE`, `assets/bullet-logo.svg`, `bullet-findings.schema.json`, curated Semgrep YAML rules, `docker-compose.mobsf.yml`, `.env.mobsf.example`, and mirrored asset copies**
  - `LICENSE`: MIT License, `Copyright (c) 2026 Annurdien Rasyid`.
  - `assets/bullet-logo.svg`: Deliberate, bespoke geometric SVG (`viewBox="0 0 640 160"`): dark slate badge/backdrop or contrast-safe wordmark (`#0F172A` card with `#F8FAFC` bold `BULLET` lettering, copper/amber metallic bullet `#D97706`/`#F59E0B` with crimson accent `#DC2626` entry-exit piercing streak cutting horizontally through the letters), accessible `<title>Bullet</title>`, zero external resources. Mirror to `skills/bullet-report/assets/bullet-logo.svg`.
  - `bullet-findings.schema.json`: Full JSON Schema Draft 2020-12 matching spec Section 5.4. Mirror to all 3 skills' `assets/`.
  - Curated Semgrep rules (2025-2026 high-signal checks, mirrored to `bullet-audit` and `bullet-resolve`):
    - `android.yaml`: deprecated `EncryptedSharedPreferences`, mutable/unflagged `PendingIntent`, `WebView` `setAllowFileAccess(true)` / `setAllowUniversalAccessFromFileURLs(true)`, `WebView` `addJavascriptInterface`, `BiometricPrompt.authenticate` without `CryptoObject`, permissive `X509TrustManager` / `ALLOW_ALL_HOSTNAME_VERIFIER`, `android:debuggable="true"` / `android:allowBackup="true"` / `usesCleartextTraffic="true"` XML rules.
    - `ios.yaml`: `kSecAttrAccessibleAlways` / `kSecAttrAccessibleAlwaysThisDeviceOnly`, `UserDefaults` storing token/password/secret keys, `NSAllowsArbitraryLoads`, deprecated `UIWebView`, permissive `URLSession` `URLCredential(trust:)` without validation, `LAContext().evaluatePolicy` boolean-only auth gate.
    - `flutter.yaml`: `badCertificateCallback` returning `true`, deprecated `flutter_secure_storage` `encryptedSharedPreferences: true`, `SharedPreferences` storing auth tokens/passwords/secrets, hardcoded API keys/secrets in Dart, `http://` cleartext endpoints in Dart code, `flutter_secure_storage` missing `migrateWithBackup` warning when `AndroidOptions` configured.
  - `docker-compose.mobsf.yml` + `.env.mobsf.example`: official `opensecurity/mobile-security-framework-mobsf:latest`, bound to `127.0.0.1:8000:8000`, `MOBSF_API_KEY=${MOBSF_API_KEY:?Set MOBSF_API_KEY in environment or .env}`.

- [ ] **Step 4: Run tests to verify they pass**
  - Run: `python3 -m unittest tests/test_schema_sync.py tests/test_semgrep_rules.py -v`
  - Expected: PASS (all sync, schema, SVG, Docker compose, and Semgrep structural assertions green).

- [ ] **Step 5: Commit**
  - `git add LICENSE assets/ docker-compose.mobsf.yml .env.mobsf.example skills/bullet-audit/assets/ skills/bullet-resolve/assets/ skills/bullet-report/assets/ tests/test_schema_sync.py tests/test_semgrep_rules.py`
  - `git commit -m "feat: add Bullet brand SVG, canonical findings schema, Semgrep rules, and MobSF compose"`

---

### Task 2: `bullet-audit` Preflight & Capability Detector (`preflight.py`)

**Files:**
- Create: `skills/bullet-audit/scripts/preflight.py`
- Test: `tests/test_preflight.py`

**Interfaces:**
- Consumes: none (Python 3.9 stdlib only).
- Produces (in `skills/bullet-audit/scripts/preflight.py`):
  - `detect_target(target_path: Path, binary_path: Optional[Path] = None) -> dict` returning `{input_mode, platforms_detected, native_wrappers, detected_artifacts, project_markers}`.
  - `check_mobsf_health(mobsf_url: str, api_key: Optional[str] = None, timeout: float = 3.0) -> dict` returning `{url, reachable, authenticated, api_key_configured, status, error}`.
  - `detect_cli_tools() -> dict` returning tool presence map for `docker`, `jadx`, `apktool`, `bundletool`, `apkid`, `apksigner`, `semgrep`, `mobsfscan`, `gitleaks`, `trufflehog`, `trivy`, `osv-scanner`, `otool`, `codesign`, `plutil`, `rabin2`, `readelf`, `blutter`, `hermes-dec`, `adb`, `xcrun`, `mitmproxy`, `flutter`, `swiftlint`, plus Python module `lief`.
  - `check_gitignore_for_bullet(target_path: Path) -> dict` returning `{is_git_repo, gitignore_exists, bullet_ignored, warning, recommended_entry}`.
  - `run_preflight(target: Path, binary: Optional[Path] = None, mobsf_url: Optional[str] = None, api_key: Optional[str] = None) -> dict` returning complete JSON report including `recommended_references[]`, `recommended_engine` (`"mobsf"` | `"local_cli_fallback"`), and `mobsf_recommendation`.
  - CLI: `python3 scripts/preflight.py --target <path> [--binary <path>] [--mobsf-url <url>] [--out <file>]`

- [ ] **Step 1: Write failing tests in `tests/test_preflight.py`**
  - Test detection of: pure Android source (`app/build.gradle.kts` + `AndroidManifest.xml`), pure iOS source (`App.xcodeproj` + `Info.plist`), Flutter multi-surface (`pubspec.yaml` + `android/` + `ios/` -> recommends `flutter-crossplatform-audit.md`, `android-audit.md`, `ios-audit.md`), React Native (`package.json` with `react-native`), Capacitor (`capacitor.config.ts`), binary-only (`.apk`, `.ipa`, `.aab`), and hybrid (`--target <dir> --binary <apk>`).
  - Test `.gitignore` warning when `.bullet/` is missing vs. clean when `.bullet/` is present, verifying `preflight.py` never creates or modifies `.gitignore`.
  - Test `check_mobsf_health` against a local `ThreadingHTTPServer` mock (both 200 OK with valid API key and unreachable port fallback returning `recommended_engine = "local_cli_fallback"` with explicit MobSF setup recommendation).

- [ ] **Step 2: Run test to verify it fails**
  - Run: `python3 -m unittest tests/test_preflight.py -v`
  - Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Implement `skills/bullet-audit/scripts/preflight.py`**
  - Pure Python 3.9 stdlib; clean argparse CLI with `--help`; never mutates target repo files.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `python3 -m unittest tests/test_preflight.py -v`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add skills/bullet-audit/scripts/preflight.py tests/test_preflight.py`
  - `git commit -m "feat(audit): add preflight platform and MobSF/CLI capability detector"`

---

### Task 3: MobSF REST API v1 Client & Token-Safe Distiller (`mobsf_client.py`)

**Files:**
- Create: `skills/bullet-audit/scripts/mobsf_client.py`
- Test: `tests/test_mobsf_client.py`

**Interfaces:**
- Consumes: Python 3.9 stdlib (`urllib.request`, `zipfile`, `json`, `hashlib`, `uuid`).
- Produces (in `skills/bullet-audit/scripts/mobsf_client.py`):
  - `class MobSFClient(base_url: str, api_key: str, timeout: float = 120.0)` sending both `Authorization: <key>` and `X-Mobsf-Api-Key: <key>` (MobSF v3 & v4 compatible), with methods:
    - `health() -> dict`
    - `upload(file_path: Path) -> dict` (stdlib multipart/form-data upload without `requests`)
    - `scan(file_hash: str, scan_type: Optional[str] = None, file_name: Optional[str] = None, re_scan: bool = False) -> dict`
    - `report_json(file_hash: str) -> dict`
    - `scorecard(file_hash: str) -> dict`
    - `delete_scan(file_hash: str) -> dict`
    - `dynamic_get_apps() -> dict`
    - `dynamic_start(file_hash: str) -> dict`
    - `dynamic_tls_tests(file_hash: str) -> dict`
    - `dynamic_stop(file_hash: str) -> dict`
    - `dynamic_report_json(file_hash: str) -> dict`
  - `zip_source_directory(source_dir: Path, out_zip: Path) -> Path` (excludes `.git`, `.bullet`, `build`, `node_modules`, `.dart_tool`, `Pods`, `DerivedData`, `.gradle`).
  - `distill_static_report(raw_report: dict, scorecard: Optional[dict] = None, max_findings: int = 200) -> dict` (extracts app metadata, security score, manifest/plist/ATS findings, binary hardening, code analysis findings, secret hits with redacted values, and domains/permissions summary into a compact JSON bounded well under context limits).
  - `distill_dynamic_report(raw_dynamic: dict, tls_tests: Optional[dict] = None) -> dict`
  - CLI: `python3 scripts/mobsf_client.py {health,static-scan,dynamic-status,dynamic-run,cleanup}`

- [ ] **Step 1: Write failing tests in `tests/test_mobsf_client.py`**
  - Spin up a local `ThreadingHTTPServer` mocking `/api/v1/scans`, `/api/v1/upload`, `/api/v1/scan`, `/api/v1/report_json`, `/api/v1/scorecard`, `/api/v1/delete_scan`, `/api/v1/dynamic/get_apps`, `/api/v1/dynamic/start_analysis`, `/api/v1/android/tls_tests`, `/api/v1/dynamic/stop_analysis`, `/api/v1/dynamic/report_json`.
  - Verify multipart upload, v3/v4 header transmission, source-directory auto-zipping (confirming `.git/` and `node_modules/` are skipped), static report distillation cap (`max_findings`), secret redaction inside distilled findings, and dynamic Android analysis workflow.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `python3 -m unittest tests/test_mobsf_client.py -v`
  - Expected: FAIL.

- [ ] **Step 3: Implement `skills/bullet-audit/scripts/mobsf_client.py`**
  - Pure stdlib multipart encoder, resilient HTTP error handling with clear actionable messages, token-safe distiller capping findings and truncating long file lists.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `python3 -m unittest tests/test_mobsf_client.py -v`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add skills/bullet-audit/scripts/mobsf_client.py tests/test_mobsf_client.py`
  - `git commit -m "feat(audit): add MobSF REST API v1 client and report distiller"`

---

### Task 4: Lightweight Local Binary Inspector (`binary_inspect.py`)

**Files:**
- Create: `skills/bullet-audit/scripts/binary_inspect.py`
- Create: `tests/fixtures/__init__.py`
- Create: `tests/fixtures/synthetic_builders.py` (reusable builders for synthetic APK, AAB, IPA, HAR, and MobSF JSON fixtures used across tests)
- Test: `tests/test_binary_inspect.py`

**Interfaces:**
- Consumes: Python 3.9 stdlib (`zipfile`, `xml.etree.ElementTree`, `plistlib`, `subprocess`, `shutil`); optional `lief` / `bundletool` / `apktool` / `jadx` / `apkid` / `apksigner` / `otool` / `codesign` / `rabin2` / `readelf`.
- Produces (in `skills/bullet-audit/scripts/binary_inspect.py`):
  - `analyze_android_manifest_xml(xml_text: str, source_path: str = "AndroidManifest.xml") -> list[dict]`
  - `analyze_network_security_config(xml_text: str, source_path: str = "res/xml/network_security_config.xml") -> list[dict]`
  - `analyze_ios_info_plist(plist_data: dict, bundle_files: list[str], source_path: str = "Info.plist") -> list[dict]`
  - `analyze_entitlements_plist(entitlements: dict, source_path: str = "entitlements.plist") -> list[dict]`
  - `extract_embedded_mobileprovision_entitlements(mobileprovision_bytes: bytes) -> Optional[dict]` (cross-platform CMS/XML plist slice extraction when `codesign` is unavailable on Linux!)
  - `check_native_binary_hardening(binary_path: Path, kind: str) -> dict`
  - `inspect_binary(artifact_path: Path, work_dir: Path) -> dict` (supports `.apk`, `.aab`, `.xapk`, `.apks`, `.ipa`; detects Flutter `libflutter.so`/`libapp.so`/`App.framework`, React Native Hermes magic bytes `\xc6\x1f\xbc\x03\xc1\x03\x19\x1f`, and Capacitor/Cordova web bundles; records explicit `gaps[]` whenever optional RE tools like `bundletool`/`apktool`/`jadx`/`otool` are absent).
  - CLI: `python3 scripts/binary_inspect.py --file <artifact> --out <json> [--work <dir>]`

- [ ] **Step 1: Write `tests/fixtures/synthetic_builders.py` and failing tests in `tests/test_binary_inspect.py`**
  - Test synthetic APK zip containing vulnerable `AndroidManifest.xml` (`debuggable="true"`, `allowBackup="true"`, `usesCleartextTraffic="true"`, exported Activity/Service without permission), insecure `network_security_config.xml` (`<certificates src="user"/>` in base-config), and Flutter `lib/arm64-v8a/libflutter.so` + `libapp.so` markers.
  - Test synthetic IPA zip containing `Payload/Demo.app/Info.plist` (`NSAllowsArbitraryLoads=True`, custom `CFBundleURLSchemes`, missing `PrivacyInfo.xcprivacy`) and `embedded.mobileprovision` with `get-task-allow=True`.
  - Test synthetic React Native APK with Hermes magic header in `assets/index.android.bundle` -> detected as `react-native` with `hermes_bytecode = True`.
  - Test synthetic `.aab` zip when `bundletool` is absent -> succeeds cleanly in degraded mode with explicit gap recorded.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `python3 -m unittest tests/test_binary_inspect.py -v`
  - Expected: FAIL.

- [ ] **Step 3: Implement `skills/bullet-audit/scripts/binary_inspect.py`**
  - Pure stdlib XML/plist/zip/magic-byte parsers + safe subprocess wrappers for optional tools (`bundletool`, `apktool`, `jadx`, `apkid`, `apksigner`, `otool`, `codesign`, `rabin2`, `readelf`) + optional `lief` import.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `python3 -m unittest tests/test_binary_inspect.py -v`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add skills/bullet-audit/scripts/binary_inspect.py tests/fixtures/ tests/test_binary_inspect.py`
  - `git commit -m "feat(audit): add local binary inspector for APK, AAB, XAPK, IPA, Flutter, and RN"`

---

### Task 5: Defensive Dynamic Telemetry Probe (`dynamic_probe.py`)

**Files:**
- Create: `skills/bullet-audit/scripts/dynamic_probe.py`
- Test: `tests/test_dynamic_probe.py`

**Interfaces:**
- Consumes: `mobsf_client.py` (when `--mode mobsf`), Python 3.9 stdlib (`json`, `plistlib`, `re`, `subprocess`, `pathlib`, `urllib.parse`, `hashlib`).
- Produces (in `skills/bullet-audit/scripts/dynamic_probe.py`):
  - `require_authorization(authorized: bool) -> None` (raises `PermissionError` if `authorized` is False; CLI exits non-zero with clear ethics/authorization message).
  - `analyze_log_lines(lines: list[str], platform: str) -> list[dict]` (flags leaked Bearer/JWT tokens, API keys, passwords, emails/CC-like PII patterns; redacts matched tokens).
  - `analyze_sandbox_directory(container_dir: Path, platform: str) -> list[dict]` (inspects Android `shared_prefs/*.xml` and SQLite text strings, or iOS Simulator `Library/Preferences/*.plist`, `Library/Caches/`, `Documents/`, `Library/SplashBoard/Snapshots/` for plaintext secrets or unmasked snapshots).
  - `analyze_har_file(har_path: Path) -> list[dict]` (offline deterministic inspection of authorized `.har` traffic: cleartext `http://` to non-localhost hosts, secrets/tokens in query strings, cookies missing `Secure`/`HttpOnly`, plaintext password/token leaks in unencrypted HTTP bodies).
  - `run_dynamic_probe(mode: str, authorized: bool, **kwargs) -> dict` supporting `mobsf`, `android-adb`, `ios-simctl`, `proxy-check`.
  - CLI: `python3 scripts/dynamic_probe.py --mode {mobsf,android-adb,ios-simctl,proxy-check} --authorized [--har <file>] [--package <pkg>] [--bundle-id <id>] [--hash <mobsf-hash>] --out <json>`

- [ ] **Step 1: Write failing tests in `tests/test_dynamic_probe.py`**
  - Test authorization gate: calling `run_dynamic_probe(..., authorized=False)` or CLI without `--authorized` refuses to run and exits non-zero.
  - Test `analyze_log_lines` detecting a leaked Bearer JWT and AWS key, asserting raw secret values do NOT appear in output evidence.
  - Test `analyze_sandbox_directory` on synthetic Android `shared_prefs/auth.xml` (plaintext `access_token`) and synthetic iOS Simulator container (`Library/Preferences/com.demo.app.plist` containing `auth_token` + unmasked PNG in `Library/SplashBoard/Snapshots/`).
  - Test `analyze_har_file` on a synthetic `.har` with cleartext `http://api.example.com/login`, `?api_key=sk_live_...`, and missing `Secure`/`HttpOnly` Set-Cookie header, while ignoring `http://localhost:8000` dev traffic.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `python3 -m unittest tests/test_dynamic_probe.py -v`
  - Expected: FAIL.

- [ ] **Step 3: Implement `skills/bullet-audit/scripts/dynamic_probe.py`**
  - Pure defensive telemetry only; zero exploit/bypass scripts; zero OS/emulator proxy mutations.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `python3 -m unittest tests/test_dynamic_probe.py -v`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add skills/bullet-audit/scripts/dynamic_probe.py tests/test_dynamic_probe.py`
  - `git commit -m "feat(audit): add defensive dynamic telemetry probe for MobSF, adb, simctl, and HAR"`

---

### Task 6: Two-Pass Normalizer, Redactor, MASVS/MASWE Mapper, SARIF & Markdown Writer (`normalize_findings.py`)

**Files:**
- Create: `skills/bullet-audit/scripts/normalize_findings.py`
- Test: `tests/test_normalize_findings.py`

**Interfaces:**
- Consumes: `skills/bullet-audit/assets/bullet-findings.schema.json`, outputs of `mobsf_client.py`, `binary_inspect.py`, `dynamic_probe.py`, Semgrep JSON/SARIF, `mobsfscan` JSON, Gitleaks JSON, Trivy/OSV JSON.
- Produces (in `skills/bullet-audit/scripts/normalize_findings.py`):
  - `redact_secrets(text: str) -> str` (masks `AKIA[0-9A-Z]{16}`, `AIza[0-9A-Za-z_-]{35}`, `gh[po]_[A-Za-z0-9]{20,}`, `github_pat_[A-Za-z0-9_]{20,}`, `sk_(live|test)_[A-Za-z0-9]{16,}`, JWT `eyJ...`, `Bearer <token>`, PEM private key blocks, and `password|secret|api_key|token` assignments to `prefix...suffix (sha256:<first12>)`).
  - `map_to_masvs_maswe(rule_id: str, title: str, layer: str, platform: str) -> dict` returning `{masvs, maswe, mastg, cwe, fixability, reference_doc}`.
  - `ingest_source_file(path: Path, tool_hint: Optional[str] = None) -> list[dict]`
  - `deduplicate_findings(findings: list[dict]) -> list[dict]`
  - `apply_triage_overlay(draft: dict, triage_overlay: dict) -> dict`
  - `validate_document(document: dict, schema_path: Path) -> list[str]` (stdlib structural/enum/type validator against `bullet-findings.schema.json`).
  - `to_sarif(document: dict) -> dict` (SARIF 2.1.0 with `suppressions` for `triage.status == "false_positive"`).
  - `to_markdown_report(document: dict) -> str` (antislop plain-spoken engineering Markdown report with Coverage & Gaps table, severity sections, and collapsed Dismissed/False Positives appendix).
  - `finalize_audit(draft_path: Path, out_dir: Path, triage_path: Optional[Path] = None, keep_raw: bool = False) -> dict`
  - CLI:
    - `python3 scripts/normalize_findings.py --phase draft --target <dir> --inputs <files...> --out <draft.json> [--coverage <json>]`
    - `python3 scripts/normalize_findings.py --phase finalize --draft <draft.json> [--triage <triage.json>] --out-dir <target/.bullet> [--keep-raw]`

- [ ] **Step 1: Write failing tests in `tests/test_normalize_findings.py`**
  - Test ingestion of MobSF distilled, `binary_inspect`, `dynamic_probe`, Semgrep JSON, Gitleaks JSON, and Trivy/OSV JSON.
  - Test deduplication merging two identical findings from `mobsf` + `semgrep` into one finding with `source_tools = ["mobsf", "semgrep"]`.
  - Test two-pass triage overlay: `false_positive` finding stays in `findings[]`, is excluded from `summary.total_open` and `summary.by_severity`, increments `summary.false_positives`, appears in SARIF `suppressions`, and renders under a dismissed appendix in `bullet-report.md`.
  - **Review Focus test (`test_finalize_redacts_secrets_and_cleans_raw`):** Verify raw AWS/Google/Stripe/JWT secrets are redacted in JSON, SARIF, and Markdown; verify `.bullet/raw/`, `.bullet/work/`, and `.bullet/bullet-findings.draft.json` are deleted by default after `finalize`, and preserved when `--keep-raw` is passed.
  - Verify `bullet-report.md` passes antislop checks (zero em dashes, zero banned buzzwords).

- [ ] **Step 2: Run test to verify it fails**
  - Run: `python3 -m unittest tests/test_normalize_findings.py -v`
  - Expected: FAIL.

- [ ] **Step 3: Implement `skills/bullet-audit/scripts/normalize_findings.py`**
  - Pure Python 3.9 stdlib; deterministic stable finding IDs (`BLT-<8-hex>`); complete OWASP MASVS 2.1.0 / MASWE 1.0.0 mapping table.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `python3 -m unittest tests/test_normalize_findings.py -v`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add skills/bullet-audit/scripts/normalize_findings.py tests/test_normalize_findings.py`
  - `git commit -m "feat(audit): add two-pass findings normalizer, redactor, SARIF, and Markdown writer"`

---

### Task 7: Closed-Loop Fix Verifier (`verify_fix.py`)

**Files:**
- Create: `skills/bullet-resolve/scripts/verify_fix.py`
- Test: `tests/test_verify_fix.py`

**Interfaces:**
- Consumes: `skills/bullet-resolve/assets/bullet-findings.schema.json`, `skills/bullet-resolve/assets/semgrep/*.yaml`, `.bullet/bullet-findings.json` (plus optional `.bullet/bullet-report.md` and `.bullet/bullet-findings.sarif`).
- Produces (in `skills/bullet-resolve/scripts/verify_fix.py`):
  - `check_git_cleanliness(project_dir: Path) -> dict` returning `{is_git_repo, clean, dirty_files[], tier1_auto_allowed}`.
  - `snapshot_files(project_dir: Path, files: list[Path], snapshot_dir: Path) -> dict` and `restore_snapshot(project_dir: Path, snapshot_dir: Path) -> list[str]`.
  - `detect_build_command(project_dir: Path, platform: str, custom_cmd: Optional[str] = None) -> dict` returning `{command, available, reason}`.
  - `run_security_verifier(finding: dict, project_dir: Path, modified_files: list[Path], assets_dir: Path, mobsf_opts: Optional[dict] = None) -> dict` (multi-verifier dispatch: Semgrep from bundled `assets/semgrep/`, built-in pure-Python config XML/plist/Gradle/pubspec/Dart structural assertions, secret scan, dependency version/SCA check, dynamic/semantic regression test check).
  - `verify_and_update(findings_path: Path, finding_id: str, project_dir: Path, modified_files: list[Path], snapshot_dir: Optional[Path] = None, build_cmd: Optional[str] = None, report_md_path: Optional[Path] = None, sarif_path: Optional[Path] = None) -> dict`
  - CLI:
    - `python3 scripts/verify_fix.py precheck --project <dir>` (git cleanliness check)
    - `python3 scripts/verify_fix.py snapshot --project <dir> --files <f1> ... --out <snapshot-dir>`
    - `python3 scripts/verify_fix.py verify --findings <json> --finding-id <id> --project <dir> --files <f1> ... [--snapshot-dir <dir>] [--build-cmd <cmd>]`

- [ ] **Step 1: Write failing tests in `tests/test_verify_fix.py`**
  - Test dirty git tree check downgrading `tier1_auto_allowed` to `False` vs. clean tree `True`.
  - Test successful Tier 1 config fix (patching `android:debuggable="true"` -> `"false"` + passing mock build command) -> status transitions to `verified_fixed`, updates `bullet-findings.json`, syncs `bullet-report.md` and `bullet-findings.sarif`.
  - **Review Focus test (`test_auto_revert_on_build_failure`):** Failing build command after editing a file -> restores exact pre-edit file contents from snapshot and sets `resolution.status = "verification_failed"`.
  - **Review Focus test (`test_missing_toolchain_marks_unverified`):** Security rescan passes on an iOS finding when `xcodebuild`/`swift` is simulated unavailable -> keeps patch, refuses `verified_fixed`, sets `resolution.status = "patched_unverified_toolchain"` with exact local verification command.
  - Test dynamic finding -> sets `resolution.status = "patched_awaiting_dynamic_retest"` rather than falsely claiming `verified_fixed`.
  - Test refusing to verify/patch a finding with `triage.status = "false_positive"` or `"untriaged"`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `python3 -m unittest tests/test_verify_fix.py -v`
  - Expected: FAIL.

- [ ] **Step 3: Implement `skills/bullet-resolve/scripts/verify_fix.py`**
  - Pure Python 3.9 stdlib; built-in structural verifiers for Android Manifest/NSC/dataExtractionRules, iOS Info.plist/ATS/PrivacyInfo, Flutter `badCertificateCallback`/`encryptedSharedPreferences`/`--obfuscate`, plus Semgrep/Gitleaks/Trivy subprocess dispatch when installed.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `python3 -m unittest tests/test_verify_fix.py -v`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add skills/bullet-resolve/scripts/verify_fix.py tests/test_verify_fix.py`
  - `git commit -m "feat(resolve): add closed-loop fix verifier with auto-revert and multi-verifier rescan"`

---

### Task 8: Consultancy-Grade Hardened PDF Report Generator + Antislop Linter (`generate_report.py`)

**Files:**
- Create: `skills/bullet-report/scripts/generate_report.py`
- Test: `tests/test_generate_report.py`

**Interfaces:**
- Consumes: `skills/bullet-report/assets/bullet-findings.schema.json`, `skills/bullet-report/assets/bullet-logo.svg`, `.bullet/bullet-findings.json`, optional `--narrative <file.json>`.
- Produces (in `skills/bullet-report/scripts/generate_report.py`):
  - `lint_antislop_text(text: str) -> list[dict]` (detects em dashes `—` and spaced ` -- `, banned AI buzzwords/cliches, decorative emoji headings, chatbot openers/closers, and unreplaced placeholders `TBD`/`Lorem ipsum`/`[INSERT ...]`).
  - `compute_risk_posture(document: dict) -> dict` returning `{score, grade, open_counts, resolved_counts, masvs_posture}` derived strictly from measured findings.
  - `render_html_report(document: dict, profile: str = "full", branding: Optional[dict] = None, narrative: Optional[dict] = None, logo_svg: Optional[str] = None) -> str`
  - `detect_pdf_engine(preferred: str = "auto") -> dict` checking `weasyprint` -> Chromium-family (`PATH` + macOS `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`, `Chromium.app`, `Microsoft Edge.app`, `Brave Browser.app`) -> `wkhtmltopdf` -> `stdlib`.
  - `write_stdlib_pdf(document: dict, out_pdf: Path, profile: str = "full", branding: Optional[dict] = None, narrative: Optional[dict] = None) -> dict` (pure-Python stdlib PDF 1.4 multi-page vector writer with header banner, severity color pills, summary & MASVS tables, wrapped Helvetica/Courier finding cards, and `Page X of Y` footers).
  - `generate_pdf_report(findings_path: Path, out_pdf: Path, profile: str = "full", branding: Optional[dict] = None, narrative_path: Optional[Path] = None, engine: str = "auto", save_html: bool = False, antislop_check: bool = True, strict_copy: bool = False) -> dict`
  - CLI: `python3 scripts/generate_report.py --findings <json> --out <pdf> [--profile full|executive|compliance] [--narrative <json>] [--client ...] [--app-name ...] [--app-version ...] [--assessor ...] [--classification Confidential] [--html] [--engine auto|weasyprint|chromium|wkhtmltopdf|stdlib] [--strict-copy]`

- [ ] **Step 1: Write failing tests in `tests/test_generate_report.py`**
  - **Review Focus test (`test_hostile_strings_escaped_and_csp_enforced`):** Feed findings containing `<script>alert(1)</script>`, `<img src=x onerror=fetch('http://evil')>`, and `javascript:alert(1)` -> assert HTML output contains strict CSP `default-src 'none'; style-src 'unsafe-inline'; img-src data:;`, escapes all `<script>` tags, and contains zero executable script tags or external `src=`/`href=` URLs.
  - **Review Focus test (`test_pdf_redacts_raw_secrets`):** Feed finding containing raw `AKIA...` and `sk_live_...` -> assert neither HTML nor stdlib PDF stream contains raw credential strings.
  - Test `lint_antislop_text` + `--strict-copy`: rejects em dashes, `"in today's rapidly evolving threat landscape"`, `"seamless"`, `"robust"`, emoji headings, and `TBD`; passes clean corporate executive summary and plain-spoken 4-part engineering notes.
  - Test all 3 profiles (`full`, `executive`, `compliance`) with and without `--narrative`, verifying inline SVG charts, embedded Bullet SVG logo, OWASP MASVS 8-category posture, and remediation delta section when `verified_fixed > 0`.
  - Test built-in `stdlib` PDF writer produces valid `%PDF-1.4` with `%%EOF`, multiple pages on large findings, and `page_count >= 1`.
  - Test live headless Chrome/WeasyPrint engine when installed on the host machine -> verifies real `%PDF-` file > 10KB with `page_count >= 1`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `python3 -m unittest tests/test_generate_report.py -v`
  - Expected: FAIL.

- [ ] **Step 3: Implement `skills/bullet-report/scripts/generate_report.py`**
  - Apply antislop visual discipline to the HTML/CSS template: deliberate 3-color palette (deep slate `#0F172A`, crisp paper white `#FFFFFF` / subtle `#F8FAFC`, restrained crimson/amber severity markers, single copper/red brand accent `#C2410C`), WCAG AA contrast (>=4.5:1), clean typography, print `@page` margins & running headers/footers, inline SVG severity bar chart and OWASP MASVS 8-category heatmap, and full pure-Python PDF 1.4 vector fallback.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `python3 -m unittest tests/test_generate_report.py -v`
  - Expected: PASS (including live headless Chrome PDF test on macOS).

- [ ] **Step 5: Commit**
  - `git add skills/bullet-report/scripts/generate_report.py tests/test_generate_report.py`
  - `git commit -m "feat(report): add hardened PDF report generator with antislop linter and stdlib fallback"`

---

### Task 9: Deep Progressive Reference Library (12 Authoritative, Antislop Guides)

**Files:**
- Create: `skills/bullet-audit/references/mobsf-setup.md`
- Create: `skills/bullet-audit/references/owasp-masvs-maswe.md`
- Create: `skills/bullet-audit/references/android-audit.md`
- Create: `skills/bullet-audit/references/ios-audit.md`
- Create: `skills/bullet-audit/references/flutter-crossplatform-audit.md`
- Create: `skills/bullet-audit/references/dynamic-dast-playbook.md`
- Create: `skills/bullet-resolve/references/remediation-android.md`
- Create: `skills/bullet-resolve/references/remediation-ios.md`
- Create: `skills/bullet-resolve/references/remediation-flutter.md`
- Create: `skills/bullet-resolve/references/escalation-playbooks.md`
- Create: `skills/bullet-report/references/report-structure.md`
- Create: `skills/bullet-report/references/writing-voice.md`

**Interfaces:**
- Produces: Focused, on-demand reference playbooks loaded by `SKILL.md` only for matching platforms/phases. Every file must contain zero em dashes (except explicit rule documentation in `writing-voice.md`), zero banned AI buzzwords, zero decorative emoji headings, and current 2025-2026 APIs.

- [ ] **Step 1: Write all 6 `bullet-audit` references**
  - `mobsf-setup.md`: Docker one-liner (`127.0.0.1:8000:8000`), `docker-compose.mobsf.yml`, `MOBSF_API_KEY`, Android Dynamic emulator wiring, when to choose local CLI fallback.
  - `owasp-masvs-maswe.md`: OWASP MASVS v2.1.0 8 categories, key MASWE v1.0.0 weakness IDs, severity calibration rubric, fixability tier mapping.
  - `android-audit.md`: Jetpack DataStore + Google Tink (`androidx.datastore:datastore-tink`) vs. deprecated `EncryptedSharedPreferences`, `dataExtractionRules`, `PendingIntent.FLAG_IMMUTABLE`, WebView hardening, `BiometricPrompt` + `CryptoObject`, Play Integrity API, R8/ProGuard, ELF `.so` checks.
  - `ios-audit.md`: Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, ATS exceptions, `PrivacyInfo.xcprivacy`, entitlements (`codesign`), Universal Links (`apple-app-site-association`) vs. custom URL schemes, `WKWebView`, `SecAccessControl`, App Attest, Mach-O/FairPlay `cryptid`.
  - `flutter-crossplatform-audit.md`: 3-surface Flutter audit (Dart + `android/` + `ios/`), `flutter_secure_storage` v10+ (`encryptedSharedPreferences` deprecated/removed in v11, `migrateWithBackup: true`, `resetOnError: true` default warning), `Blutter` AOT symbol/string recovery and `reFlutter` BoringSSL reality, `--obfuscate --split-debug-info`, `badCertificateCallback`, `freeRASP`, plus RN Hermes `.hbc` and Capacitor detection & native checks.
  - `dynamic-dast-playbook.md`: Strictly defensive MASTG v2.0.0 verification playbook (authorization gate, MobSF Dynamic Android, local `adb` logcat/sandbox/dumpsys, iOS Simulator `xcrun simctl`, manual staging `mitmproxy` HAR capture, false-positive triage methodology).

- [ ] **Step 2: Write all 4 `bullet-resolve` references**
  - `remediation-android.md`: Exact modern Kotlin/XML fixes (DataStore + Tink migration, `data_extraction_rules.xml`, `network_security_config.xml`, `PendingIntent`, WebView, `BiometricPrompt` + `CryptoObject`).
  - `remediation-ios.md`: Exact modern Swift/plist fixes (Keychain wrapper + accessibility, strict ATS, `PrivacyInfo.xcprivacy`, `WKWebView`, snapshot masking).
  - `remediation-flutter.md`: Exact Dart + native wrapper fixes (`flutter_secure_storage` v10+ crash-resistant migration with `migrateWithBackup: true`, removing `badCertificateCallback`, release `--obfuscate` CI flags, `freeRASP` setup).
  - `escalation-playbooks.md`: Tier 3 playbooks for secret rotation + git history purge, migrating client secrets to a backend proxy, safe SSL pinning rollout with backup pins and expiry monitoring, and Play Integrity / App Attest server-side verification.

- [ ] **Step 3: Write both `bullet-report` references**
  - `report-structure.md`: Choosing `full`, `executive`, or `compliance`, engagement branding flags, risk score & grade formula, PDF engine hierarchy and troubleshooting.
  - `writing-voice.md`: Antislop copywriting rules, Corporate Executive Voice guide with concrete Before/After examples, Plain-Spoken Engineering Voice 4-part structure (`what_is_wrong`, `how_it_fails`, `how_to_fix`, `how_to_verify`) with concrete Before/After examples, and the Draft -> Antislop Audit -> Final authoring loop.

- [ ] **Step 4: Quick link & antislop sanity check on all 12 references**
  - Run: `python3 -c "from pathlib import Path; files = sorted(Path('skills').glob('*/references/*.md')); print(len(files)); assert len(files) == 12"`
  - Expected: `12` with exit code 0.

- [ ] **Step 5: Commit**
  - `git add skills/*/references/`
  - `git commit -m "docs: add progressive OWASP MASVS audit, remediation, and dual-voice report references"`

---

### Task 10: TDD Skill Authoring (`bullet-audit`, `bullet-resolve`, `bullet-report` `SKILL.md` & `tests/skill_evals/`)

**REQUIRED SUB-SKILL:** Follow `superpowers:writing-skills` RED-GREEN-REFACTOR discipline strictly, completing one skill completely (RED -> GREEN -> REFACTOR) before starting the next.

**Files:**
- Create: `tests/skill_evals/README.md`
- Create: `tests/skill_evals/audit-pressure-scenarios.md`
- Create: `tests/skill_evals/resolve-pressure-scenarios.md`
- Create: `tests/skill_evals/report-pressure-scenarios.md`
- Create: `skills/bullet-audit/SKILL.md`
- Create: `skills/bullet-resolve/SKILL.md`
- Create: `skills/bullet-report/SKILL.md`

**Interfaces:**
- Produces: Three `agentskills.io`-compliant `SKILL.md` files (`name` matches directory; `description` starts with `Use when...`, third-person, <=500 chars, trigger conditions only with zero workflow summary; lean body targeting <=500 words; explicit `python3 scripts/...` calls; progressive pointers to `references/...`).

- [ ] **Step 1: Author `bullet-audit` via RED-GREEN-REFACTOR**
  - Write `tests/skill_evals/audit-pressure-scenarios.md` covering 3+ combined pressures (time pressure + unavailable MobSF -> skipping MobSF warning silently; noisy raw MobSF output -> dumping unverified hits; recommending deprecated `EncryptedSharedPreferences`; running dynamic probe without explicit authorization).
  - Run RED baseline subagent WITHOUT `skills/bullet-audit/SKILL.md` and record baseline rationalizations.
  - Write `skills/bullet-audit/SKILL.md` plugging every observed baseline failure (using positive recipes for shaping + explicit gates/rationalization counters for discipline failures).
  - Run GREEN verification subagent WITH `skills/bullet-audit/SKILL.md`; REFACTOR if any loophole remains.
  - Commit `skills/bullet-audit/SKILL.md` + `tests/skill_evals/audit-pressure-scenarios.md`.

- [ ] **Step 2: Author `bullet-resolve` via RED-GREEN-REFACTOR**
  - Write `tests/skill_evals/resolve-pressure-scenarios.md` covering 3+ combined pressures (editing Tier 2 storage migration without pre-edit user confirmation; auto-committing to git; marking `verified_fixed` on Linux without `xcodebuild`; skipping targeted rescan after edit).
  - Run RED baseline subagent WITHOUT `skills/bullet-resolve/SKILL.md` -> write `skills/bullet-resolve/SKILL.md` -> run GREEN subagent WITH skill -> REFACTOR until compliant.
  - Commit `skills/bullet-resolve/SKILL.md` + `tests/skill_evals/resolve-pressure-scenarios.md`.

- [ ] **Step 3: Author `bullet-report` via RED-GREEN-REFACTOR**
  - Write `tests/skill_evals/report-pressure-scenarios.md` covering 3+ combined pressures (producing executive summary with em dashes and AI buzzwords like "in today's rapidly evolving threat landscape" / "robust"; pasting raw Kotlin/Swift stack traces into executive brief; inventing unmeasured risk stats).
  - Run RED baseline subagent WITHOUT `skills/bullet-report/SKILL.md` -> write `skills/bullet-report/SKILL.md` -> run GREEN subagent WITH skill -> REFACTOR until compliant.
  - Write `tests/skill_evals/README.md` documenting how contributors re-run pressure tests in any agent harness.
  - Commit `skills/bullet-report/SKILL.md`, `tests/skill_evals/report-pressure-scenarios.md`, and `tests/skill_evals/README.md`.

---

### Task 11: Skill Spec Linter, Isolation Tests & Antislop Repo Gate (`test_skill_lint.py`)

**Files:**
- Create: `tests/test_skill_lint.py`

**Interfaces:**
- Consumes: All 3 `skills/*/SKILL.md`, all 12 `skills/*/references/*.md`, all 7 `skills/*/scripts/*.py`, `README.md` (when present), and `lint_antislop_text` from `generate_report.py`.

- [ ] **Step 1: Write `tests/test_skill_lint.py` covering all spec & Review Focus checks**
  - Validate `agentskills.io` YAML frontmatter on all 3 `SKILL.md` files (`name` lowercase alphanumeric/hyphens <=64 chars matching dir name; `description` starts with `Use when`, third-person, <=500 chars, no workflow-summary leaks).
  - Validate zero broken relative Markdown links and zero `../../` escapes anywhere inside `skills/`.
  - Validate every script reference in `SKILL.md` uses explicit interpreter (`python3 scripts/...`, never bare `./scripts/...`).
  - **Review Focus test (`test_all_scripts_python39_compatible_and_help_works`):** Parse every `.py` file with `ast.parse` ensuring zero Python 3.10+ `Match` AST nodes and run `python3 <script> --help` asserting exit code 0.
  - **Review Focus test (`test_standalone_skill_isolation`):** Copy each of `skills/bullet-audit`, `skills/bullet-resolve`, and `skills/bullet-report` alone into an isolated `tempfile.TemporaryDirectory()` (outside the repo), run its primary script `--help` and verify its bundled `assets/` load cleanly with zero `FileNotFoundError`.
  - Validate antislop compliance across all `SKILL.md` and `references/*.md` (zero em dashes outside explicit rule-definition quotes, zero banned AI buzzwords, zero decorative emoji headings).

- [ ] **Step 2: Run full test suite and fix any lint/copy/link violations found**
  - Run: `python3 -m unittest discover -s tests -v`
  - Expected: All tests PASS with 0 failures and 0 errors.

- [ ] **Step 3: Commit**
  - `git add tests/test_skill_lint.py` (plus any lint fixes if needed)
  - `git commit -m "test: add agentskills spec linter, standalone isolation, and antislop checks"`

---

### Task 12: GitHub-Ready `README.md`, End-to-End Smoke Verification & Visual PDF Inspection

**Files:**
- Create: `README.md`
- Modify: `tests/test_skill_lint.py` (enable `README.md` antislop & link verification)

- [ ] **Step 1: Write `README.md`**
  - Centered `assets/bullet-logo.svg`.
  - Crisp, antislop positioning (no em dashes, no buzzwords, no fabricated numbers or badges).
  - One-command install via `npx skills add <owner>/bullet` and individual skill install (`@bullet-audit`, `@bullet-resolve`, `@bullet-report`).
  - Agent compatibility table (Antigravity, Claude Code, OpenAI Codex, Gemini CLI, Cursor, GitHub Copilot).
  - Architecture flow (`bullet-audit` -> `.bullet/bullet-findings.json` -> `bullet-resolve` -> `bullet-report`).
  - MobSF Docker quickstart (`docker compose -f docker-compose.mobsf.yml up -d`) + local CLI fallback table.
  - Defensive scope & ethics statement, testing command (`python3 -m unittest discover -s tests -v`), and MIT License link.

- [ ] **Step 2: Run full offline test suite + end-to-end smoke test (including live PDF visual check)**
  - Run: `python3 -m unittest discover -s tests -v` -> Expected: ALL PASS.
  - Run an end-to-end smoke run in a temporary directory (`/tmp/bullet-smoke`): `preflight.py` -> `binary_inspect.py` -> `normalize_findings.py` (draft + finalize) -> `generate_report.py` (both `auto`/Chrome and `stdlib` engines, `--strict-copy`) -> inspect rendered PDF pages visually via `read_file` to confirm typography, Bullet logo, SVG charts, contrast, and page breaks look consultancy-grade, then remove `/tmp/bullet-smoke`.

- [ ] **Step 3: Commit & verify final repo state**
  - `git add README.md tests/test_skill_lint.py`
  - `git commit -m "docs: add Bullet README with SVG logo, install guide, and workflow docs"`
  - Run: `git status --short && git log --format="%h %an <%ae> %s"`
  - Expected: clean working tree, all commits authored by `Annurdien Rasyid <annurdien.dev@gmail.com>`, full test suite green.
