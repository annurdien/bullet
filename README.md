<p align="center">
  <img src="assets/bullet-logo.svg" alt="Bullet" width="520" height="130" />
</p>

<p align="center">
  Defensive mobile security skills for AI coding agents: audit, remediate, and report across Android, iOS, Flutter, React Native, and Capacitor.
</p>

Bullet packages four standalone `agentskills.io` skills backed by Python 3.9+ scripts, bundled Semgrep rules, a shared JSON Schema (`bullet-findings.schema.json`), and OWASP MASVS v2.1.0, MASWE v1.0.0, and MASTG v2.0.0 mappings. Each skill ships with its own `references/`, `scripts/`, and `assets/` directory so you can install the full suite or a single skill in isolation.

## Installation

Install all four skills with the skills CLI:

```bash
npx skills add <owner>/bullet
```

Install an individual standalone skill:

```bash
npx skills add <owner>/bullet@bullet-setup
npx skills add <owner>/bullet@bullet-audit
npx skills add <owner>/bullet@bullet-resolve
npx skills add <owner>/bullet@bullet-report
```

Replace `<owner>` with the GitHub user or organization hosting the repository.

To install manually without `npx`, clone this repository and copy `skills/bullet-setup`, `skills/bullet-audit`, `skills/bullet-resolve`, and `skills/bullet-report` into your project `.agents/skills/` directory or your agent's global skills directory. Each skill bundles the schema, references, scripts, and assets it needs (MobSF compose file for `bullet-setup`, Semgrep rules for `bullet-audit` and `bullet-resolve`, and `bullet-logo.svg` for `bullet-report`), so copying a single subdirectory works without the rest of the repository.

## Agent Compatibility

Bullet follows the `agentskills.io` directory layout (`SKILL.md`, `references/`, `scripts/`, `assets/`) with explicit `python3` invocations and zero cross-skill path escapes.

| Agent | Format | Install path or method |
| --- | --- | --- |
| Antigravity | `agentskills.io` | `.agents/skills/` or `npx skills add` |
| Claude Code | `agentskills.io` | `.claude/skills/` or `npx skills add` |
| OpenAI Codex | `agentskills.io` | Project or global skills dir, or `npx skills add` |
| Gemini CLI | `agentskills.io` | Project or global skills dir, or `npx skills add` |
| Cursor | `agentskills.io` | Project or global skills dir, or `npx skills add` |
| GitHub Copilot | `agentskills.io` | Project or global skills dir, or `npx skills add` |

## Architecture and Workflow

The three skills communicate through `.bullet/bullet-findings.json` validated against `bullet-findings.schema.json`. Static audits run MobSF first when reachable, enrich or fall back to local CLI tools when confirmed, apply two-pass semantic triage, and write machine-readable and human-readable outputs inside `.bullet/`.

```mermaid
flowchart LR
  target["Mobile source or APK / AAB / XAPK / APKS / IPA"] --> audit["bullet-audit"]
  audit --> findings[".bullet/bullet-findings.json"]
  audit --> sarif[".bullet/bullet-findings.sarif (SARIF 2.1.0)"]
  audit --> md[".bullet/bullet-report.md"]
  findings --> resolve["bullet-resolve (3-tier gate)"]
  resolve --> findings
  resolve --> sarif
  resolve --> md
  findings --> report["bullet-report"]
  report --> pdf[".bullet/bullet-security-report.pdf"]
  report --> html[".bullet/bullet-security-report.html (optional)"]
```

Normalized findings map across all eight OWASP MASVS v2.1.0 categories, using MASWE v1.0.0 weakness IDs and MASTG v2.0.0 test identifiers. Dismissed false positives remain recorded in `.bullet/bullet-findings.json` with a rationale, appear as suppressed results in SARIF 2.1.0, and list in Appendix A of the report.

## Skills

### `bullet-setup`

Checks your machine, suggests **Kiri** (`brew install --cask kiri`) on macOS when Docker is missing, previews install commands with `--dry-run`, installs approved tools with `--apply`, and starts MobSF locally on `127.0.0.1:8000` with a generated `chmod 600` `.env` file.

| Script | Purpose |
| --- | --- |
| `scripts/setup_env.py` | Runs `check`, `install` (`--dry-run` default or `--apply`), `mobsf-up`, `mobsf-down`, and `verify` across `kiri`, `docker`, MobSF, static/binary CLIs, and PDF renderers. |

References: [SKILL.md](skills/bullet-setup/SKILL.md) and [tool-matrix.md](skills/bullet-setup/references/tool-matrix.md).

### `bullet-audit`

Runs defensive source, binary, and authorized runtime audits, then normalizes results through a two-pass workflow (draft extraction followed by semantic triage and finalization).

| Script | Purpose |
| --- | --- |
| `scripts/preflight.py` | Detects platforms, binary artifacts, `.gitignore` status for `.bullet/`, MobSF reachability, and installed local CLI tools (plus the `lief` Python module). |
| `scripts/mobsf_client.py` | Runs `health`, `static-scan`, `dynamic-status`, `dynamic-run`, and `cleanup` against a local MobSF instance, distilling output and redacting secrets. |
| `scripts/binary_inspect.py` | Inspects APK, AAB, XAPK, APKS, and IPA archives for manifests, plists, hardening flags, privacy manifests, and embedded framework markers. |
| `scripts/dynamic_probe.py` | Runs authorization-gated MASTG v2.0.0 runtime probes across `mobsf`, `android-adb`, `ios-simctl`, and `proxy-check` modes. |
| `scripts/normalize_findings.py` | Executes Pass 1 (`--phase draft`) and Pass 2 (`--phase finalize`) to validate schema compliance, map MASVS/MASWE/MASTG IDs, redact secrets, emit JSON/SARIF/Markdown, and delete raw artifacts. |

Key 2025-2026 mobile security checks covered in `skills/bullet-audit/SKILL.md`, its bundled Semgrep rules, and platform references:

| Area | What Bullet checks and recommends |
| --- | --- |
| Android storage | Flags deprecated `androidx.security:security-crypto` (`EncryptedSharedPreferences`, `EncryptedFile`, `MasterKey`, `MasterKeys`) and recommends Jetpack DataStore encrypted with Google Tink. |
| Flutter secure storage | Flags legacy `encryptedSharedPreferences: true` and reflects `flutter_secure_storage` v10+ Android Keystore RSA-OAEP + AES-GCM ciphers (`RSA_ECB_OAEPwithSHA_256andMGF1Padding` and `AES_GCM_NoPadding`) with `migrateWithBackup: true`. |
| iOS privacy manifest | Verifies `PrivacyInfo.xcprivacy` presence in app bundles and covered third-party SDK frameworks (`MASVS-PRIVACY-1` / `MASWE-0070`). |
| App integrity | Flags deprecated SafetyNet Attestation API usage on Android in favor of Google Play Integrity API, and notes iOS App Attest verification requirements (plus Simulator limits without hardware Secure Enclave). |
| Dart AOT reverse engineering | Documents `Blutter` symbol/object recovery and `reFlutter` BoringSSL patching considerations for Flutter release binaries. |
| Clipboard exposure | Checks `ClipboardManager` and `UIPasteboard.general` handling of tokens, OTPs, passwords, and PII (`MASWE-0030`). |

Selectable scan levels (`--depth` on `preflight.py`, `mobsf_client.py`, `binary_inspect.py`, and `normalize_findings.py`):

| Level | Best for | What runs |
| --- | --- | --- |
| `quick` | Fast pre-PR or smoke check | Local only (no MobSF). Semgrep + gitleaks on source; manifest/AXML, plist, entitlements, and Flutter secret/env/debug files on binaries. |
| `standard` (recommended) | Normal release check | MobSF static (`max 200`, `20` generic secrets) + Semgrep + gitleaks + Trivy/OSV; Flutter asset URLs, top `5` `.so` libs, main Mach-O + top `5` frameworks, `apksigner`. |
| `deep` | Pre-launch or compliance audit | MobSF static (`max 500`, `50` generic secrets) + `trufflehog --no-verification` + `apktool` decode + up to `20` `.so` libs and `25` frameworks + `1 MB` Flutter asset scan + optional authorized runtime checks. |

References: [SKILL.md](skills/bullet-audit/SKILL.md), [scan-levels.md](skills/bullet-audit/references/scan-levels.md), [android-audit.md](skills/bullet-audit/references/android-audit.md), [ios-audit.md](skills/bullet-audit/references/ios-audit.md), [flutter-crossplatform-audit.md](skills/bullet-audit/references/flutter-crossplatform-audit.md), [owasp-masvs-maswe.md](skills/bullet-audit/references/owasp-masvs-maswe.md), [dynamic-dast-playbook.md](skills/bullet-audit/references/dynamic-dast-playbook.md), and [mobsf-setup.md](skills/bullet-audit/references/mobsf-setup.md).

### `bullet-resolve`

Applies small, verified source remediations for confirmed findings only. Binary-only findings receive a developer advisory instead of repacking APKs or IPAs, and edits stay in the working tree without auto-committing.

| Script | Subcommands | Purpose |
| --- | --- | --- |
| `scripts/verify_fix.py` | `precheck` | Checks git working-tree cleanliness before edits; dirty or non-git directories downgrade `tier-1-auto` to confirm-before-edit. |
| `scripts/verify_fix.py` | `snapshot` | Saves pre-edit snapshots of target files before applying a patch. |
| `scripts/verify_fix.py` | `verify` | Runs build and targeted security rescans, auto-reverts failed patches from snapshot, and syncs `.bullet/bullet-findings.json` (plus optional SARIF and Markdown outputs). |

Three-tier safety gate:

| Tier | Scope | Policy |
| --- | --- | --- |
| `tier-1-auto` | Deterministic config, manifest, plist, and build hardening | Allowed on a clean git tree after precheck and snapshot. |
| `tier-2-guided` | Storage migrations, Keychain accessibility, `BiometricPrompt` + `CryptoObject`, exported components, log stripping, `PrivacyInfo.xcprivacy` | Present risk and migration notes first; obtain explicit approval before editing. |
| `tier-3-human` | Secret rotation and git history purge, backend proxy migration, SSL pinning rollout, Play Integrity or App Attest backend verification, major breaking SDK upgrades | Never auto-patch; emit escalation brief from [escalation-playbooks.md](skills/bullet-resolve/references/escalation-playbooks.md) and set `escalated`. |

Exact resolution statuses recorded by `bullet-resolve`:

| Status | Meaning |
| --- | --- |
| `verified_fixed` | Build and targeted security rescan passed. |
| `verification_failed` | Build or rescan failed; modified files reverted from snapshot. |
| `patched_unverified_toolchain` | Required native toolchain (for example `xcodebuild` on Linux) or targeted verifier was unavailable. |
| `patched_awaiting_dynamic_retest` | Static patch landed for a dynamic-layer finding; awaits authorized runtime retest. |
| `escalated` | Tier 3 finding escalated with a structured playbook brief. |

References: [SKILL.md](skills/bullet-resolve/SKILL.md), [remediation-android.md](skills/bullet-resolve/references/remediation-android.md), [remediation-ios.md](skills/bullet-resolve/references/remediation-ios.md), [remediation-flutter.md](skills/bullet-resolve/references/remediation-flutter.md), and [escalation-playbooks.md](skills/bullet-resolve/references/escalation-playbooks.md).

### `bullet-report`

Generates hardened PDF security deliverables from `.bullet/bullet-findings.json` using deterministic scoring: `score = max(0, min(100, 100 - (25*critical + 12*high + 5*medium + 2*low)))`, with grades `A` through `F` (`A` and `B` require zero open Critical findings).

| Script | Key flags | Purpose |
| --- | --- | --- |
| `scripts/generate_report.py` | `--findings`, `--out`, `--profile`, `--narrative`, `--client`, `--app-name`, `--app-version`, `--assessor`, `--classification`, `--html`, `--engine`, `--strict-copy` | Renders HTML/SVG and PDF deliverables, re-redacts secrets, runs `lint_antislop_text()`, and validates `%PDF-` output with `page_count >= 1`. |

Report profiles:

| Profile | Audience | Contents |
| --- | --- | --- |
| `full` (default) | Engineering leads, AppSec teams, sponsors | Cover page, executive summary and risk scorecard, SVG severity chart, remediation progress, scope and coverage gaps, MASVS v2.1.0 8-category matrix, detailed technical findings, Appendix A (dismissed trail), Appendix B (methodology). |
| `executive` | Leadership, founders, product owners | Cover page, executive summary and risk scorecard, remediation progress, and Critical/High highlights without raw code excerpts. |
| `compliance` | Auditors, GRC teams, vendor reviews | Cover page, MASVS v2.1.0 and MASWE v1.0.0 matrix with chart, remediation progress, scope and coverage gaps, Appendices A and B. |

Dual-voice narrative (`--narrative`) separates executive and engineering registers: `executive_summary` and `key_decisions` use board-ready corporate prose focused on business risk, release readiness, coverage gaps, owners, and timelines without code traces or unmeasured claims; `finding_notes` keyed by finding ID uses plain-spoken engineering prose across `what_is_wrong`, `how_it_fails`, `how_to_fix`, and `how_to_verify`. Running with `--strict-copy` fails with a non-zero exit code if `lint_antislop_text()` finds em dashes, spaced double hyphens, banned buzzwords, emoji headings, chatbot phrasing, or unreplaced placeholders.

Security hardening and PDF engine hierarchy:

- Secret re-redaction runs across finding fields, branding inputs, and narrative copy before rendering.
- Standalone HTML escapes dynamic values and sets `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;`.
- `--engine auto` tries `weasyprint`, then `chromium` (`--headless --disable-gpu --no-pdf-header-footer` with isolated temp profile and 60s timeout), then `wkhtmltopdf` (`--disable-javascript --disable-external-links --disable-local-file-access` and 60s timeout), and falls back to `stdlib`, a pure-Python PDF 1.4 vector writer with zero external dependencies.

References: [SKILL.md](skills/bullet-report/SKILL.md), [report-structure.md](skills/bullet-report/references/report-structure.md), and [writing-voice.md](skills/bullet-report/references/writing-voice.md).

## MobSF Quickstart and Local CLI Fallback

Run MobSF locally on loopback so uploaded binaries and scan reports never leave your workstation:

```bash
cp .env.mobsf.example .env
# Generate a key with: openssl rand -hex 32
# Set MOBSF_API_KEY=<generated-key> inside .env
docker compose -f docker-compose.mobsf.yml up -d
```

[docker-compose.mobsf.yml](docker-compose.mobsf.yml) binds the container port strictly to `127.0.0.1:8000:8000` (localhost only) and reads `MOBSF_API_KEY` from `.env` or your shell environment. Never publish `-p 8000:8000` on untrusted networks, and keep `.env` out of version control. Verify connectivity with:

```bash
set -a && source .env && set +a
python3 skills/bullet-audit/scripts/mobsf_client.py health
```

See [mobsf-setup.md](skills/bullet-audit/references/mobsf-setup.md) for emulator dynamic analysis setup and troubleshooting.

When Docker or MobSF is unavailable, confirm local fallback and record skipped engines in `coverage.gaps`. `preflight.py` checks availability for these local tools:

| Category | Tools | Role in local fallback |
| --- | --- | --- |
| Android binary and packaging | `jadx`, `apktool`, `bundletool`, `apkid`, `apksigner` | Decompilation, manifest/resource decoding, App Bundle unpacking, packer/compiler fingerprinting, signature checks. |
| Source SAST | `semgrep`, `mobsfscan` | Runs bundled `assets/semgrep/` rules (`android.yaml`, `ios.yaml`, `flutter.yaml`) and mobile SAST checks. |
| Secrets | `gitleaks`, `trufflehog` | Secret scanning across repositories and history (use `--no-verification` for offline runs). |
| Dependencies | `trivy`, `osv-scanner` | Known vulnerability scanning for manifests and lockfiles. |
| iOS inspection (macOS) | `otool`, `codesign`, `plutil` | Mach-O load commands and flags, code signatures, plist decoding. |
| Native binary hardening | `rabin2`, `readelf`, `lief` (Python module) | ELF and Mach-O inspection (PIE, stack canary, NX/RELRO, symbols). |
| Cross-platform bytecode | `blutter`, `hermes-dec` | Flutter Dart AOT and React Native Hermes bytecode analysis. |
| Runtime and traffic (authorized) | `adb`, `xcrun`, `mitmproxy` | Android/iOS device telemetry and authorized TLS proxy checks. |

## Defensive Scope, Authorization, and Secret Hygiene

Bullet is built strictly for defensive auditing, authorized testing, and source-code remediation on apps you own or have written permission to assess.

- Dynamic probes require explicit authorization: `dynamic_probe.py` refuses to run without `--authorized` after confirming written app authorization and dedicated test accounts.
- Secret redaction normalizes detected credentials, tokens, JWTs, PEM blocks, and secret XML entries as `prefix...suffix (sha256:<first12>)` during normalization and again before PDF rendering.
- Raw artifact cleanup runs automatically: `normalize_findings.py --phase finalize` removes `raw/`, `work/`, and `bullet-findings.draft.json` under `.bullet/` unless `--keep-raw` is passed.
- Target repositories stay read-only outside `.bullet/` during `bullet-audit`. When `.bullet/` is missing from `.gitignore`, `preflight.py` emits a warning and never modifies `.gitignore` or tracked files.

## Repository Layout

```text
assets/
  bullet-logo.svg
docker-compose.mobsf.yml
.env.mobsf.example
LICENSE
README.md
docs/
  superpowers/
    plans/2026-12-29-bullet-implementation-plan.md
    specs/2026-12-29-bullet-design.md
skills/
  bullet-setup/
    SKILL.md
    assets/docker-compose.mobsf.yml
    references/tool-matrix.md
    scripts/setup_env.py
  bullet-audit/
    SKILL.md
    assets/bullet-findings.schema.json
    assets/semgrep/{android,ios,flutter}.yaml
    references/*.md (7 files)
    scripts/{preflight,mobsf_client,binary_inspect,dynamic_probe,normalize_findings}.py
  bullet-resolve/
    SKILL.md
    assets/bullet-findings.schema.json
    assets/semgrep/{android,ios,flutter}.yaml
    references/*.md (4 files)
    scripts/verify_fix.py
  bullet-report/
    SKILL.md
    assets/bullet-findings.schema.json
    assets/bullet-logo.svg
    references/{report-structure,writing-voice}.md
    scripts/generate_report.py
tests/
  fixtures/{__init__,synthetic_builders}.py
  skill_evals/
    README.md
    {audit,resolve,report}-pressure-scenarios.md
  test_{binary_inspect,dynamic_probe,generate_report,mobsf_client,normalize_findings,preflight,schema_sync,semgrep_rules,setup_env,skill_lint,verify_fix}.py
```

## Development and Verification

Run the offline unit, schema, isolation, and antislop lint suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

`tests/test_skill_lint.py` validates `SKILL.md` frontmatter and word budgets, standalone skill isolation, Python 3.9+ AST compatibility, `--help` output, antislop rules across all skill docs and `README.md`, and local Markdown and `<img src="...">` links in `README.md`.

For agent behavior pressure evaluations (RED-GREEN-REFACTOR scenarios run in isolated temporary workspaces across harnesses), see [tests/skill_evals/README.md](tests/skill_evals/README.md).

## License

Released under the [MIT License](LICENSE).
