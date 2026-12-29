# Bullet: Mobile Security Auto-Audit, Resolve, and Report Skills Design Specification

**Date:** 2026-12-29  
**Project:** Bullet (`/Users/mac/dev/bullet`)  
**Status:** Draft (Awaiting Design Approval)

---

## 1. Intent & Why

**Bullet** is an open-source, GitHub-shareable Agent Skills repository built to the [`agentskills.io`](https://agentskills.io) open specification (`npx skills add <owner>/bullet`). It equips any AI coding agent (Antigravity, Claude Code, OpenAI Codex, Gemini CLI, Cursor, GitHub Copilot) with senior mobile AppSec workflows to:

1. **Auto-Audit (`bullet-audit`)** Android, iOS, and Flutter applications (plus auto-detect React Native and Capacitor/Cordova) across **source code**, **compiled binaries** (`.apk`, `.aab`, `.xapk`, `.apks`, `.ipa`), and **defensive dynamic runtime behavior**, aligned with **OWASP MASVS v2.1.0**, **MASWE v1.0.0**, and **MASTG v2.0.0**.
2. **Auto-Resolve (`bullet-resolve`)** confirmed vulnerabilities in source code through a **3-tier safety gate** and **mandatory closed-loop verification** (platform build/tests + targeted security rescan).
3. **Generate Executive & Technical PDF Reports (`bullet-report`)** from `.bullet/bullet-findings.json` (post-audit or post-remediation) into consultancy-grade, print-ready PDF deliverables featuring the Bullet logo, risk scorecard, inline SVG charts, OWASP MASVS v2.1.0 compliance matrix, redacted evidence blocks, and remediation verification proof.

**Target users:** Professional mobile engineers, indie developers, and AppSec practitioners who want rigorous, low-false-positive mobile security audits and safe, verified remediation directly in their AI agent workflow.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Universal cross-agent portability:** Follow `agentskills.io` conventions (`skills/<name>/SKILL.md`, explicit interpreter script invocation `python3 scripts/...`, progressive-disclosure `references/`).
- **100% standalone skill installability:** Installing `bullet-audit`, `bullet-resolve`, or `bullet-report` individually via `npx skills add <owner>/bullet@<skill>` works out of the box with zero `../../` relative path escapes.
- **MobSF-first with graceful lightweight fallback:** Strongly encourage and drive MobSF REST API v1 (static + dynamic) via a deterministic Python client with context-safe report distillation; seamlessly degrade to lightweight local CLI tools (`jadx`, `apktool`, `bundletool`, `apkid`, `apksigner`, `semgrep`, `mobsfscan`, `gitleaks`, `trufflehog`, `trivy`, `osv-scanner`, `otool`, `codesign`, `plutil`, `rabin2`, `readelf`, `lief`, `blutter`, `hermes-dec`, `adb`, `xcrun simctl`, `mitmproxy`) when MobSF is unavailable or the user opts for local-only mode.
- **2025–2026 technical accuracy:** Encode current standards and deprecations:
  - OWASP **MASVS v2.1.0**, **MASWE v1.0.0** (78 weakness IDs), and **MASTG v2.0.0**.
  - Android `androidx.security:security-crypto` (`EncryptedSharedPreferences`) deprecation → **Jetpack DataStore + Google Tink** (`androidx.datastore:datastore-tink`).
  - Flutter `flutter_secure_storage` v10+ migration (`encryptedSharedPreferences` deprecated/removed in v11, `migrateWithBackup: true`, `resetOnError: true` default data-wipe pitfall).
  - Apple **Privacy Manifest (`PrivacyInfo.xcprivacy`)**, **App Attest (`DCAppAttestService`)**, and Keychain `kSecAttrAccessible` hardening.
  - Google **Play Integrity API** (replacing deprecated SafetyNet), Android `dataExtractionRules`, `PendingIntent.FLAG_IMMUTABLE`, `BiometricPrompt` + `CryptoObject`.
  - Flutter `Blutter` (Dart AOT symbol/string recovery) and `reFlutter` (BoringSSL patching) threat awareness.
- **Canonical machine-readable handoff:** Strict JSON Schema (`bullet-findings.schema.json`), SARIF 2.1.0 export, and executive Markdown report (`bullet-report.md`).
- **Closed-loop verified remediation:** No finding transitions to `verified_fixed` without passing both the platform build/test gate and a targeted security rescan with zero new regressions.
- **Consultancy-grade PDF reporting with zero-dependency fallback:** Generate executive, full technical, and OWASP MASVS compliance PDFs via a hardened HTML/CSS+SVG print pipeline (auto-detecting WeasyPrint, headless Chrome/Chromium/Edge/Brave including macOS app bundles, or wkhtmltopdf) backed by a built-in pure-Python stdlib PDF 1.4 fallback so PDF generation succeeds even on minimal Python-only systems.
- **Antislop copywriting & dual-audience communication:** Every report, narrative, and skill output enforces strict anti-AI-slop writing hygiene (no em dashes, no hollow buzzwords or temporal cliches, no fabricated statistics or claims, no emoji headings, active ownership) paired with two distinct audience voices: crisp, board-ready **corporate language** for executives and plain-spoken, easy-to-understand **technical English** for engineers.
- **Professional GitHub packaging:** Custom SVG logo ("Bullet" wordmark with a bullet piercing through it), comprehensive `README.md`, `docker-compose.mobsf.yml`, MIT `LICENSE`, and full offline + TDD test suite.

### Non-Goals
- Not a hosted SaaS, desktop GUI, or PyPI/npm library. It is a self-contained GitHub Agent Skills repository.
- Not an offensive exploitation or red-team toolkit: no exploit payloads, no copy-paste Frida auth/SSL-pinning/root-detection bypass scripts, no binary repacking/patching of third-party APKs/IPAs, and no unauthorized live attacks against remote backends or cloud buckets.
- Not a full backend/API server penetration testing suite (client-discovered backend endpoints and BaaS config files such as `firestore.rules` are audited defensively).

### Anti-Goals
- **Context bloat:** Dumping multi-megabyte raw MobSF JSON into model context or eagerly loading Android + iOS + Flutter docs on every turn.
- **False-positive spam:** Emitting raw regex/MobSF output without semantic triage, reachability checks, and rationale.
- **Silent degradation:** Silently skipping MobSF, dynamic analysis, or unavailable toolchains without explicitly recording coverage gaps and verification limits.
- **Destructive auto-fixes:** Auto-committing without consent, breaking iOS background Keychain tasks, triggering `flutter_secure_storage` data wipes, rolling out unverified SSL pins, or claiming a fix succeeded when native build verification could not run.
- **Credential persistence:** Writing unredacted live secrets into `.bullet/bullet-findings.json`, `.bullet/bullet-findings.sarif`, or `.bullet/bullet-report.md`, or leaving unredacted raw scanner dumps behind by default.
- **AI-slop prose or mismatched audience tone:** Shipping reports filled with generic AI phrasing ("in today's rapidly evolving threat landscape", "robust", "seamless", em-dash clusters, padded summaries) or handing raw code jargon to executives / vague corporate fluff to engineers.

---

## 3. Constraints & Security Ethics

- **Pure Python 3.9+ standard library** for all scripts in `skills/*/scripts/` (`urllib.request`, `zipfile`, `xml.etree.ElementTree`, `plistlib`, `json`, `subprocess`, `pathlib`, `re`, `hashlib`, `shutil`). No `pip install` required; optional modules like `lief` are auto-detected and leveraged if present, with CLI/stdlib fallbacks.
- **Explicit interpreter invocation:** All `SKILL.md` references invoke `python3 scripts/<name>.py ...` (never bare `./scripts/...`), ensuring compatibility with skill packagers that strip executable bits.
- **Cross-OS support:** Primary support for macOS and Linux, with clean degradation when macOS-only tools (`otool`, `codesign`, `plutil`, `xcrun`) are absent on Linux.
- **Authorization & safety gates:**
  - `dynamic_probe.py` enforces an explicit `--authorized` CLI flag; `SKILL.md` requires confirming app ownership/authorization and test-account usage before any dynamic run.
  - Secret scanning never enables live third-party credential verification (e.g., `trufflehog --verify`) by default.
- **Localhost-only MobSF Docker:** `docker-compose.mobsf.yml` binds strictly to `127.0.0.1:8000:8000` and requires `MOBSF_API_KEY` from environment / `.env` (no hardcoded key).
- **Read-only target hygiene during audit:** `bullet-audit` writes artifacts exclusively inside `<target>/.bullet/` and never modifies the target repository's tracked files or `.gitignore`. `preflight.py` inspects `.gitignore` and warns prominently with the exact line to add if `.bullet/` is not ignored.
- **Ephemeral raw artifacts & mandatory secret redaction:** `.bullet/raw/` (raw scanner dumps, logs, MobSF JSON) and `.bullet/work/` (decompiled sources) are **automatically deleted** at the end of `normalize_findings.py --phase finalize` unless `--keep-raw` is passed. All persisted outputs redact secret values to `prefix...suffix (sha256:<first12>)`.
- **Hardened PDF rendering:** Generated HTML strictly escapes all dynamic finding strings, re-applies secret redaction before rendering, enforces a strict CSP (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`), and invokes headless browsers without external network/script execution, preventing XSS/SSRF from malicious strings embedded inside audited APKs/IPAs.
- **Antislop copy & print visual discipline:** All generated narratives, Markdown reports, PDF templates, and repository documentation prohibit em dashes, AI buzzwords, emoji headings, fabricated metrics, and decorative clutter. PDF layouts enforce WCAG AA contrast, purposeful color hierarchy (max 2-3 core colors + 1 accent), and real measured numbers only. A deterministic antislop copy linter inside `generate_report.py` (and `tests/test_skill_lint.py`) verifies compliance.

---

## 4. Approaches Considered

| Approach | Description | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Pure Markdown Skills** | 2 prompt-only `SKILL.md` files + Markdown checklists, no scripts. | Minimal code, but high LLM variance, MobSF API hallucinations, raw JSON context overflow, and fragile Audit→Resolve handoff. | Rejected |
| **B. Three Core Skills (Audit, Resolve, Report) + Deterministic Python Stdlib Scripts + Progressive References** | Paired `bullet-audit`, `bullet-resolve` & `bullet-report` skills with Python 3 stdlib helpers, bundled Semgrep rules, JSON Schema/SARIF contract, hardened PDF generator, and on-demand platform docs. | Minimal permanent context load (only 3 skill descriptions, one per distinct lifecycle stage), deterministic parsing & verification, zero external Python deps, clean standalone installability. Slightly more upfront engineering & testing. | **Selected** |
| **C. Split Multi-Skill Suite (5–6 Skills)** | Separate top-level skills for Android, iOS, Flutter, Dynamic, and Resolve. | Bloats permanent context across turns, duplicates MobSF/normalization logic, and fragments cross-platform Flutter/RN audits. | Rejected |

---

## 5. Repository Structure & Architecture

```text
bullet/
├── README.md                                    # Custom SVG logo, npx skills add, MobSF quickstart, architecture
├── LICENSE                                      # MIT
├── assets/
│   └── bullet-logo.svg                          # "Bullet" wordmark with a bullet piercing through it
├── docker-compose.mobsf.yml                     # Localhost-bound MobSF v4 Docker Compose setup
├── .env.mobsf.example                           # Template for MOBSF_API_KEY
├── docs/
│   └── superpowers/specs/
│       └── 2026-12-29-bullet-design.md          # This design specification
├── skills/
│   ├── bullet-audit/
│   │   ├── SKILL.md                             # Lean orchestration, gates, two-pass triage & completion criteria
│   │   ├── assets/
│   │   │   ├── bullet-findings.schema.json      # Canonical Audit → Resolve JSON Schema
│   │   │   └── semgrep/
│   │   │       ├── android.yaml                 # 2025–2026 Android rules
│   │   │       ├── ios.yaml                     # 2025–2026 iOS/Swift rules
│   │   │       └── flutter.yaml                 # 2025–2026 Flutter/Dart rules
│   │   ├── scripts/
│   │   │   ├── preflight.py                     # Platform/mode detection + MobSF & CLI capability matrix
│   │   │   ├── mobsf_client.py                  # MobSF REST API v1 client (static + dynamic) + distiller
│   │   │   ├── binary_inspect.py                # Local fallback for APK/AAB/XAPK/IPA/Mach-O/ELF/Flutter/RN
│   │   │   ├── dynamic_probe.py                 # Defensive MASTG telemetry (MobSF Dynamic, adb, simctl, HAR)
│   │   │   └── normalize_findings.py            # Two-pass merge, dedup, redaction, MASVS/MASWE, SARIF & MD
│   │   └── references/
│   │       ├── mobsf-setup.md                   # Docker one-liner, Compose, API key, Android Dynamic setup
│   │       ├── owasp-masvs-maswe.md             # MASVS 2.1.0 + MASWE 1.0.0 map, severity & tier rubric
│   │       ├── android-audit.md                 # Deep Android audit playbook (DataStore+Tink, IPC, WebView, etc.)
│   │       ├── ios-audit.md                     # Deep iOS audit playbook (Keychain, ATS, PrivacyInfo, Mach-O)
│   │       ├── flutter-crossplatform-audit.md   # Flutter 3-surface audit + RN/Capacitor detection & native audit
│   │       └── dynamic-dast-playbook.md         # Defensive MASTG v2.0.0 dynamic testing + false-positive triage
│   ├── bullet-resolve/
│   │   ├── SKILL.md                             # 3-Tier safety gate, git hygiene, closed-loop verification
│   │   ├── assets/
│   │   │   ├── bullet-findings.schema.json      # Byte-identical synced copy (enforced by test_schema_sync.py)
│   │   │   └── semgrep/                         # Byte-identical synced copies for standalone rescanning
│   │   │       ├── android.yaml
│   │   │       ├── ios.yaml
│   │   │       └── flutter.yaml
│   │   ├── scripts/
│   │   │   └── verify_fix.py                    # Multi-verifier rescan + build/test gate + report/SARIF sync
│   │   └── references/
│   │       ├── remediation-android.md           # Modern Kotlin/XML patches (DataStore+Tink, rules, WebView, etc.)
│   │       ├── remediation-ios.md               # Modern Swift/plist patches (Keychain, ATS, PrivacyInfo, WKWebView)
│   │       ├── remediation-flutter.md           # Modern Dart + native patches (FSS v10+ safe migration, obfuscation)
│   │       └── escalation-playbooks.md          # Tier 3 playbooks (secret rotation, backend proxy, SSL pinning, attestation)
│   └── bullet-report/
│       ├── SKILL.md                             # PDF report generation workflow, profiles & branding options
│       ├── assets/
│       │   ├── bullet-findings.schema.json      # Byte-identical synced copy (enforced by test_schema_sync.py)
│       │   └── bullet-logo.svg                  # Byte-identical synced copy of root assets/bullet-logo.svg
│       ├── scripts/
│       │   └── generate_report.py               # Hardened HTML+SVG → PDF (WeasyPrint/Chromium/wkhtmltopdf) + stdlib PDF 1.4 fallback
│       └── references/
│           ├── report-structure.md              # Report profiles (full/executive/compliance), branding, risk scoring & engine notes
│           └── writing-voice.md                 # Antislop copywriting rules + Corporate Executive & Plain-Spoken Engineer guides
└── tests/
    ├── fixtures/                                # Synthetic APK/IPA zips, manifests, plists, HARs, MobSF payloads
    ├── test_preflight.py
    ├── test_mobsf_client.py                     # Local mock HTTP server validating MobSF v3/v4 & distillation
    ├── test_binary_inspect.py
    ├── test_dynamic_probe.py
    ├── test_normalize_findings.py
    ├── test_verify_fix.py
    ├── test_generate_report.py                  # Tests XSS escaping, CSP, redaction, SVG charts, 3 profiles & stdlib/headless PDF output
    ├── test_schema_sync.py                      # Enforces byte-identical schema (3 skills), Semgrep rules (audit/resolve) & logo (root/report)
    ├── test_semgrep_rules.py                    # Validates Semgrep YAML rules when semgrep is installed
    ├── test_skill_lint.py                       # Validates agentskills.io frontmatter, links, no ../../, budgets
    └── skill_evals/                             # Structured TDD RED-GREEN-REFACTOR pressure scenarios & README
```

### 5.1 Skill 1: `bullet-audit`

- **Frontmatter (`agentskills.io` + SDO-compliant):**
  - `name: bullet-audit`
  - `description`: Starts with `Use when...`, third-person, under 500 characters, **triggering conditions only** (never summarizes workflow steps). Covers auditing mobile apps (Android, iOS, Flutter, React Native, Capacitor), `.apk`/`.aab`/`.xapk`/`.ipa` binaries or source repos, OWASP MASVS/MASTG security reviews, and MobSF static/dynamic scans.
- **Ordered Workflow & Completion Criteria:**
  1. **Preflight & MobSF Gate:** Run `python3 scripts/preflight.py --target <path> [--binary <path>]`. Inspect detected platform(s), input mode (`source` | `binary` | `hybrid`), `.gitignore` warning for `.bullet/`, MobSF health (`MOBSF_URL` default `http://127.0.0.1:8000`, `MOBSF_API_KEY`), and installed CLI tools. If MobSF is unavailable, explicitly recommend launching MobSF (`references/mobsf-setup.md`) and confirm whether to proceed with local CLI fallback.
  2. **Progressive Reference Loading:** Read ONLY the reference files matching the detected platform(s) and phase (e.g., pure iOS reads `ios-audit.md`; Flutter reads `flutter-crossplatform-audit.md` plus `android-audit.md` and `ios-audit.md` when native directories exist).
  3. **Static Analysis (MobSF Primary + Local CLI Enrichment/Fallback):**
     - *MobSF available:* Run `python3 scripts/mobsf_client.py static-scan --file <artifact-or-source-dir> --out <target>/.bullet/raw` (automatically zips source directories if needed, sends v3/v4 compatible `Authorization` + `X-Mobsf-Api-Key` headers, fetches `report_json` and `scorecard`, and writes a token-bounded `mobsf-distilled.json`).
     - *Local CLI enrichment / fallback:*
       - Binary artifacts (`.apk`, `.aab`, `.xapk`, `.apks`, `.ipa`): `python3 scripts/binary_inspect.py --file <artifact> --out <target>/.bullet/raw/binary-findings.json --work <target>/.bullet/work`. Handles AAB→APK via `bundletool` (or degraded zip inspection), APK manifest/`network_security_config.xml`/exported components/ELF hardening (`lief` → `rabin2` → `readelf`), IPA `Info.plist`/ATS/`PrivacyInfo.xcprivacy`/entitlements (`codesign` or embedded `.mobileprovision` XML)/Mach-O hardening (`lief` → `otool` → `rabin2`), and Flutter/RN/Capacitor detection.
       - Source / decompiled code: Run `semgrep` with bundled `assets/semgrep/` rules (plus `mobsfscan` if installed), secret scanning (`gitleaks` or `trufflehog --no-verification`), and SCA (`trivy` / `osv-scanner` / `dart_audit`).
  4. **Defensive Dynamic Analysis (MASTG v2.0.0, when requested or runtime environment/HAR available):**
     - Require explicit user confirmation of app ownership/authorization and test-account usage, then pass `--authorized`.
     - *Primary (Android):* `python3 scripts/dynamic_probe.py --mode mobsf --authorized ...` (drives MobSF Dynamic Analyzer: checks connected emulator via `/api/v1/dynamic/get_apps`, starts analysis, runs `/api/v1/android/tls_tests` & activity checks, stops analysis, distills `/api/v1/dynamic/report_json`).
     - *Local Fallbacks:*
       - `--mode android-adb --authorized`: bounded `adb logcat` secret/PII pattern scan, `run-as` private `shared_prefs/` & SQLite plaintext checks (debuggable test builds), `dumpsys package` runtime state, and `FLAG_SECURE` window check.
       - `--mode ios-simctl --authorized`: macOS Simulator container inspection (`xcrun simctl get_app_container booted <bundle-id> data`) checking `Library/Preferences/*.plist`, `Caches/`, `Documents/`, `SplashBoard/Snapshots/` for unencrypted secrets or unmasked snapshots, plus bounded `log show`.
       - `--mode proxy-check --authorized --har <file>`: offline deterministic analysis of user-captured `.har` traffic (cleartext `http://`, sensitive URL query params, insecure cookie flags, unencrypted credential exposure). `references/dynamic-dast-playbook.md` documents manual staging capture via `mitmproxy`.
  5. **Draft Normalization & Agent Semantic Triage (Two-Pass):**
     - Pass 1: Run `python3 scripts/normalize_findings.py --phase draft ...` to merge tool outputs, deduplicate, redact secrets, map MASVS/MASWE, and produce `.bullet/bullet-findings.draft.json`.
     - Agent Triage: Inspect **every Critical, High, and actionable Tier 1 / Tier 2 Medium & Low candidate** against actual source/decompiled code, manifest/plist, and build flavor. Verify reachability, review business logic & auth flows scanners miss (adding agent-verified findings if discovered), and classify each candidate as `confirmed`, `needs_manual_check`, or `false_positive` with explicit `rationale` in a triage overlay JSON.
  6. **Final Normalization, Cleanup & Reporting:**
     - Pass 2: Run `python3 scripts/normalize_findings.py --phase finalize --draft ... --triage ...` to validate against `assets/bullet-findings.schema.json`, generate `.bullet/bullet-findings.json`, `.bullet/bullet-findings.sarif` (with SARIF 2.1.0 `suppressions` for false positives), and `.bullet/bullet-report.md` (executive summary, explicit Coverage & Gaps matrix, severity-grouped findings, and collapsed "Dismissed / False Positives" appendix).
     - All prose in `.bullet/bullet-report.md` summaries and triage rationales follows the antislop and plain-spoken engineering writing standard (no em dashes, buzzwords, or filler; concrete facts and clear next actions).
     - Automatically remove `.bullet/raw/`, `.bullet/work/`, and `.bullet/bullet-findings.draft.json` unless `--keep-raw` is passed.

### 5.2 Skill 2: `bullet-resolve`

- **Frontmatter (`agentskills.io` + SDO-compliant):**
  - `name: bullet-resolve`
  - `description`: Starts with `Use when...`, third-person, under 500 characters, triggering conditions only (fixing `.bullet/bullet-findings.json`, resolving mobile security vulnerabilities in Android, iOS, or Flutter codebases, or remediating MobSF/OWASP MASVS findings).
- **Preconditions & Eligibility:**
  - Requires source code access. If findings come from a binary-only audit without source, generate prioritized developer remediation tickets/diffs without binary repacking.
  - Primary input: `.bullet/bullet-findings.json`. If invoked standalone on ad-hoc or raw MobSF findings without `bullet-findings.json`, first normalize/triage the target finding(s) into a minimal valid `.bullet/bullet-findings.json` before applying edits.
  - Only findings with `triage.status == "confirmed"` are eligible for code modification. Untriaged findings must be triaged and confirmed first; `false_positive` findings are always skipped.
- **Git Hygiene & 3-Tier Safety Gate:**
  - **Working tree only (never auto-commit):** `bullet-resolve` edits files in the working tree and leaves branching/committing to the developer unless the user explicitly asks for commits.
  - **Dirty working tree guard:** Before applying Tier 1 fixes, inspect `git status`. If unrelated dirty changes exist (or the directory is not a git repo), downgrade Tier 1 to confirm-before-edit.
  - **Tier 1 (`tier-1-auto`: Safe Deterministic Fixes):** Manifest/plist/config/build hardening (`android:debuggable="false"`, `allowBackup="false"`, `data_extraction_rules.xml`, `network_security_config.xml`, `PendingIntent.FLAG_IMMUTABLE`, `WebView` file-access disablement, removing broad iOS ATS `NSAllowsArbitraryLoads`, removing `badCertificateCallback => true`, adding `--obfuscate --split-debug-info` to Flutter release scripts, safe patch-level dependency bumps). Applied cleanly on a clean tree, then verified immediately.
  - **Tier 2 (`tier-2-guided`: Review-Required Code Refactors):** Storage migrations (`SharedPreferences` → DataStore + Tink; `flutter_secure_storage` v10+ migration using `migrateWithBackup: true` and guarding `resetOnError`), `BiometricPrompt` + `CryptoObject`, iOS Keychain `kSecAttrAccessible` tightening (checking background execution requirements first), securing exported components/deep links, stripping sensitive logs, adding `PrivacyInfo.xcprivacy` entries. **Must present concise risk & migration notes and wait for explicit user confirmation BEFORE editing files**, then apply with unit/migration tests and verify.
  - **Tier 3 (`tier-3-human`: Human Escalation Only):** Rotating/revoking leaked live credentials + git history scrubbing, migrating secrets to a backend proxy, SSL pinning rollout/rotation strategy, Play Integrity / App Attest backend verification, major breaking SDK upgrades, and server-side authorization flaws. Never auto-patched; generates tailored guidance from `references/escalation-playbooks.md` and marks status `escalated`.
  - Tier 2 migration notes and Tier 3 escalation briefs follow the same antislop and plain-spoken engineering standard (concise risk, exact blast radius, concrete verification steps).
- **Mandatory Closed-Loop Verification (`scripts/verify_fix.py`):**
  - Before editing, snapshots target files so regressions can be cleanly auto-reverted.
  - Runs two gates after each fix (or logical batch):
    1. **Build / Analyze / Test Gate:** Auto-detects `./gradlew testDebugUnitTest` / `assembleDebug` / `lint`, `swift test` / `xcodebuild`, or `flutter analyze` & `flutter test` (or user-provided `--build-cmd`).
       - If the patch breaks a build or previously passing test → **auto-revert** the patch and mark `resolution.status = "verification_failed"` with failure diagnostics.
       - If the native toolchain is unavailable on the current OS (e.g., `xcodebuild` on Linux, missing Android SDK) or pre-existing baseline tests are broken → keep the patch only if the security rescan passed, mark `resolution.status = "patched_unverified_toolchain"`, and record the exact local verification command.
    2. **Multi-Verifier Security Rescan Gate:** Dispatches based on finding `layer` and `source_tools`:
       - `semgrep` → re-runs matching rule(s) from bundled `assets/semgrep/`.
       - `config` / `binary` static → built-in Python XML/plist/Gradle/pubspec structural assertions.
       - `secret` → re-runs `gitleaks` (if available) + built-in Python secret/entropy check on modified files.
       - `dependency` → re-runs `trivy` / `osv-scanner` (if available) + lockfile version check.
       - `mobsf` → triggers MobSF rescan when `--mobsf` is explicitly passed, otherwise maps to the corresponding Semgrep/config structural verifier.
       - `dynamic` / semantic `agent-review` → checks build + regression unit test; if runtime re-test is still required and cannot run automatically, sets `resolution.status = "patched_awaiting_dynamic_retest"`.
  - Updates `resolution` inside `.bullet/bullet-findings.json` and syncs the resolution status table in `.bullet/bullet-report.md` and `properties.resolutionStatus` in `.bullet/bullet-findings.sarif` when present.

### 5.3 Skill 3: `bullet-report`

- **Frontmatter (`agentskills.io` + SDO-compliant):**
  - `name: bullet-report`
  - `description`: Starts with `Use when...`, third-person, under 500 characters, **triggering conditions only** (never summarizes workflow steps). Covers generating a professional PDF mobile security report, executive summary PDF, OWASP MASVS compliance PDF, or before-and-after remediation verification report from `.bullet/bullet-findings.json`.
- **Inputs & Report Profiles:**
  - Consumes `.bullet/bullet-findings.json` (works directly after `bullet-audit` for an initial audit report, or after `bullet-resolve` for a combined audit + remediation verification report).
  - Supports three profiles via `--profile`:
    - `full` *(default)*: Cover page (Bullet logo, engagement/app metadata, classification), Executive Summary & Risk Scorecard (0–100 score & grade A–F), inline SVG Severity Distribution & OWASP MASVS v2.1.0 8-Category Compliance Heatmap, Assessment Scope & Coverage/Gaps Table, Remediation Progress Summary (when fixes exist), Detailed Technical Findings grouped by severity (MASVS/MASWE/MASTG/CWE pills, location, redacted evidence block, remediation guidance & verification proof), Appendix A: Dismissed/False Positives Audit Trail, Appendix B: Methodology & Standards.
    - `executive`: Condensed leadership brief (cover, risk scorecard, SVG charts, MASVS compliance posture, critical/high risk highlights, remediation progress).
    - `compliance`: Control-by-control OWASP MASVS v2.1.0 + MASWE v1.0.0 assessment matrix for auditors and compliance reviews.
- **Optional Engagement Branding:** `--client`, `--app-name`, `--app-version`, `--assessor`, `--classification` (default `Confidential`), `--html` (also save print-ready standalone HTML).
- **PDF Renderer Priority (`scripts/generate_report.py`):**
  1. `weasyprint` (native CSS Paged Media `@page` running headers/footers & page counters).
  2. Headless Chromium-family browser (auto-checks `PATH` for `google-chrome`, `chromium`, `chromium-browser`, `msedge`, `brave-browser` **and** macOS `/Applications/*.app/Contents/MacOS/*` bundles) with `--headless --disable-gpu --no-pdf-header-footer --print-to-pdf=...` and strict no-network/no-script CSP HTML.
  3. `wkhtmltopdf` (`--disable-javascript --disable-external-links --disable-local-file-access`).
  4. Built-in **pure-Python stdlib PDF 1.4 writer** (multi-page vector layout with banner, color-coded severity badges, summary & MASVS tables, wrapped Helvetica/Courier finding cards, and page footers), guaranteeing a valid `%PDF-1.4` output with zero external dependencies while reporting `engine_used`, `page_count`, and `bytes`.
- **Narrative Authoring & Dual-Audience Voice:**
  - **Optional Narrative Overlay (`--narrative <file.json>`):** Before rendering, `bullet-report/SKILL.md` guides the agent to author tailored, evidence-backed copy via a **Draft -> Antislop Audit -> Final** loop (following `references/writing-voice.md`), supplying:
    - `executive_summary` and `key_decisions`: written in **Corporate Executive Voice** (calm, objective, board-ready language focused on business risk, customer/regulatory impact, release readiness, clear ownership, and prioritized remediation timelines, with zero fear-mongering and zero raw code jargon).
    - `finding_notes` (keyed by finding `id`): written in **Plain-Spoken Engineering Voice** using a tight 4-part structure (`what_is_wrong`, `how_it_fails`, `how_to_fix`, `how_to_verify`) that explains unfamiliar security concepts in one clear clause without academic bloat or patronizing filler.
  - When `--narrative` is omitted, `generate_report.py` falls back to deterministic antislop templates derived strictly from measured `bullet-findings.json` data (zero fabricated claims).
  - **Built-in Antislop Copy Linter (`--antislop-check` / `--strict-copy`):** Deterministically scans all narrative text before rendering for em dashes (`—` and spaced `--`), banned AI buzzwords (`delve`, `seamless`, `robust`, `holistic`, `cutting-edge`, `next-generation`, `revolutionary`, `game-changer`, `testament`, `tapestry`, `rapidly evolving`, `threat landscape`, `peace of mind`, `at its core`, `let's dive in`, `in conclusion`), decorative emoji headings, chatbot openers/closers, and unreplaced placeholders (`TBD`, `Lorem ipsum`, `[INSERT ...]`).
- **Verification Gate:** Confirms the generated PDF exists, starts with `%PDF-`, has `page_count >= 1`, and reports the renderer used (if the `stdlib` fallback ran, notes how installing Chrome/Chromium or WeasyPrint unlocks full HTML/SVG print styling).

### 5.4 Canonical Finding Schema (`bullet-findings.schema.json`)

- **Top-level fields:**
  - `schema_version`: `"1.0.0"`
  - `generated_at` (ISO-8601 UTC), `target`, `platforms_detected[]`, `input_mode` (`source|binary|hybrid`)
  - `coverage`: `{ mobsf_static, mobsf_dynamic, local_static_tools[], local_dynamic_tools[], gaps[] }`
  - `summary`: `{ total_open, by_severity: { critical, high, medium, low, info }, by_fixability: { ... }, false_positives, verified_fixed, escalated }`
  - `findings[]`
- **Per-finding fields:**
  - `id` (deterministic stable ID, e.g., `BLT-<short-hash>`), `title`, `severity` (`critical|high|medium|low|info`), `confidence` (`high|medium|low`)
  - `platform` (`android|ios|flutter|react-native|capacitor|cross-platform`), `layer` (`source|binary|config|dependency|dynamic`)
  - `masvs`, `maswe`, `mastg[]`, `cwe`, `rule_id`
  - `source_tools[]`
  - `location`: `{ file, start_line, end_line, symbol, component, artifact }`
  - `evidence`: redacted string/excerpt
  - `triage`: `{ status: "untriaged" | "confirmed" | "needs_manual_check" | "false_positive", rationale }`
  - `fixability`: `"tier-1-auto" | "tier-2-guided" | "tier-3-human" | "binary-only-advisory"`
  - `remediation`: `{ summary, reference_doc, verification_hint }`
  - `resolution`: `{ status: "open" | "patched_unverified_toolchain" | "patched_awaiting_dynamic_retest" | "verified_fixed" | "verification_failed" | "escalated" | "wont_fix", files_modified[], verified_at, verification_evidence }`

### 5.5 React Native & Capacitor/Cordova Scope (v1)

- Auto-detected by `preflight.py` and `binary_inspect.py` (including Hermes `.hbc` header detection and `capacitor.config.*` / `assets/public` / `www/` inspection).
- Native `android/` and `ios/` layers are fully audited and remediable via the Android/iOS playbooks.
- JS/TS bundle/config findings are reported as advisory (`tier-3-human` / `binary-only-advisory`), keeping v1's deep custom Semgrep rulesets, verification runners, and remediation playbooks laser-focused on **Android, iOS, and Flutter**.

### 5.6 Verification & Testing Strategy

- **Offline Automated Test Suite (`python3 -m unittest discover -s tests`):** Zero network calls or API keys required:
  - Unit tests for all 7 Python scripts against synthetic fixtures (`tests/fixtures/`), including a local mock HTTP server testing MobSF v3/v4 REST endpoints & report distillation and `test_generate_report.py` (testing HTML escaping/XSS safety, CSP header, secret redaction, SVG chart generation, all 3 profiles, `--narrative` dual-voice rendering, built-in antislop copy linter with `--strict-copy`, built-in stdlib PDF `%PDF-1.4` structural validity, and live headless Chrome/WeasyPrint PDF output when available).
  - `test_schema_sync.py`: guarantees `bullet-findings.schema.json` is byte-for-byte identical across all 3 skills (`bullet-audit`, `bullet-resolve`, `bullet-report`), `semgrep/*.yaml` is identical across `bullet-audit` and `bullet-resolve`, and `bullet-logo.svg` is identical between root `assets/` and `skills/bullet-report/assets/`.
  - `test_semgrep_rules.py`: validates Semgrep rule syntax and test cases automatically when `semgrep` is installed (clean skip otherwise).
  - `test_skill_lint.py`: validates `agentskills.io` YAML frontmatter, `name` format, trigger-only `description` length/prefix, zero broken relative links, zero `../../` references, explicit interpreter script invocations, token budgets, and antislop copy compliance across `README.md`, `SKILL.md`, and `references/*.md` (no em dashes, no banned buzzwords, no decorative emoji headings).
- **TDD Skill Compliance Testing (`tests/skill_evals/`):** Structured pressure scenarios and mini vulnerable fixtures executed via subagents following the `writing-skills` RED-GREEN-REFACTOR cycle before finalizing `SKILL.md` files (with a guide so contributors can re-run scenarios in any agent harness).

---

## 6. Decisions Made vs. Left to the Builder

### Fixed by User
- Repository path (`/Users/mac/dev/bullet`), project name (`Bullet`), logo concept ("Bullet" wordmark with a bullet piercing through it).
- Git commit identity: `Annurdien Rasyid <annurdien.dev@gmail.com>`.
- Cross-agent reusable GitHub repository (`agentskills.io` / `npx skills add`).
- Scope: Android, iOS, Flutter; source + APK/AAB/IPA; static + dynamic analysis.
- Engine policy: MobSF primary & strongly encouraged, with lightweight local CLI fallback.
- Architecture: Approach B (3 paired core skills: `bullet-audit`, `bullet-resolve`, and `bullet-report` + deterministic Python scripts + progressive references).
- Professional PDF report generator skill (`bullet-report`).
- Antislop copywriting standard with dual-audience communication (corporate language for executives, clear easy-to-understand technical speaking for engineers).

### Engineering Calls Settled in This Spec (for User Review)
1. **Logo format:** Custom vector SVG (`assets/bullet-logo.svg`) designed to look crisp on both GitHub light and dark themes.
2. **Standalone skill bundles:** Mirror `bullet-findings.schema.json` across all 3 skills, `semgrep/*.yaml` across `bullet-audit` & `bullet-resolve`, and `bullet-logo.svg` into `bullet-report/assets/` (guarded by `test_schema_sync.py`) so single-skill `npx skills add` works with zero broken paths.
3. **Working-tree-only edits & Tier 2 confirm-before-edit:** `bullet-resolve` never auto-commits without consent, downgrades Tier 1 to confirm-before-edit on dirty working trees, and always asks for confirmation before editing files on Tier 2 refactors.
4. **Strict verification truthfulness & auto-revert:** Failed patches auto-revert to `verification_failed`; missing native toolchains (e.g., `xcodebuild` on Linux) mark `patched_unverified_toolchain` rather than falsely claiming `verified_fixed`.
5. **Two-pass triage & false-positive retention:** All Critical/High and actionable Tier 1/2 Medium/Low candidates are triaged; false positives are preserved in JSON (suppressed in SARIF, collapsed in Markdown) for auditability.
6. **Auto-cleanup of raw artifacts:** `.bullet/raw/` and `.bullet/work/` auto-delete after finalization unless `--keep-raw` is passed; all persisted outputs redact secrets; `bullet-audit` stays read-only outside `.bullet/`.
7. **Defensive dynamic analysis & offline HAR proxy checks:** MobSF Dynamic (Android) + local `adb` / `xcrun simctl` / offline `.har` analysis (`--authorized` flag required); no invasive OS proxy mutation and no offensive bypass/exploit scripts.
8. **React Native & Capacitor v1 scope:** Detection + full native Android/iOS audit + light bundle/config advisory; deep custom Semgrep & remediation focused on Android, iOS, and Flutter.
9. **Testing split:** Pure offline `unittest` suite for scripts, sync, Semgrep, and skill linting + subagent-driven TDD pressure scenarios documented in `tests/skill_evals/`.
10. **Multi-engine hardened PDF pipeline + stdlib PDF 1.4 fallback:** Primary HTML/CSS+SVG print renderer (`weasyprint` → headless Chrome/Chromium/Edge/Brave including macOS app bundles → `wkhtmltopdf`) locked down with strict HTML escaping + `default-src 'none'` CSP, backed by a zero-dependency pure-Python PDF 1.4 fallback so PDF generation works on every machine.
11. **Embedded antislop + dual-voice system (instead of a 4th standalone skill):** Build antislop copywriting and corporate/engineering voice guides directly into `bullet-report` (`references/writing-voice.md` + `--narrative` loop + automated antislop linter in `generate_report.py`) and apply the plain-spoken engineering standard in `bullet-audit` and `bullet-resolve`, ensuring the writing discipline always runs automatically without extra skill context load.

### Left to the Builder (Implementation Plan)
- Exact CLI flag names/help strings beyond the subcommands defined above.
- Internal helper module decomposition inside scripts.
- Exact Semgrep rule IDs, patterns, and synthetic fixture payloads.
- Exact SVG path geometry and color palette for `assets/bullet-logo.svg`.
- Git commit breakdown during implementation.
