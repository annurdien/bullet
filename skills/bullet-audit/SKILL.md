---
name: bullet-audit
description: Use when performing a mobile security audit on Android, iOS, Flutter, React Native, or Capacitor apps across source code or APK, AAB, XAPK, APKS, and IPA binaries, OWASP MASVS or MASTG static and dynamic reviews, or MobSF scan output.
---

# bullet-audit

Audit mobile apps defensively across source, binary, and authorized runtime surfaces. Violating the letter of these rules violates the spirit.

## Workflow

1. **Preflight and scan-level gate.** Run:
   ```bash
   python3 scripts/preflight.py --target <path> [--binary <path>] --out <out-dir>/raw/preflight.json
   ```
   Use `<target>/.bullet` as `<out-dir>` (or `.bullet` beside a binary). Never edit `.gitignore` or tracked files; warn if `.bullet/` is missing from `.gitignore`. Using `depth_profiles` and [scan-levels.md](references/scan-levels.md), ask the user to choose a level before scanning (unless already named): **`quick`** (fast local check), **`standard`** (recommended: MobSF + local), or **`deep`** (wider limits, `apktool`/`jadx`, optional authorized runtime checks). If MobSF is down for `standard`/`deep`, suggest `bullet-setup` or [mobsf-setup.md](references/mobsf-setup.md) and confirm local fallback first.

2. **Load matching references only.** Read only detected platform/phase docs: [scan-levels.md](references/scan-levels.md), [android-audit.md](references/android-audit.md), [ios-audit.md](references/ios-audit.md), [flutter-crossplatform-audit.md](references/flutter-crossplatform-audit.md), [owasp-masvs-maswe.md](references/owasp-masvs-maswe.md), and [dynamic-dast-playbook.md](references/dynamic-dast-playbook.md).

3. **Static analysis.** Match the chosen `--depth`:
   ```bash
   python3 scripts/mobsf_client.py static-scan --file <path> --depth <level> --out <out-dir>/raw
   python3 scripts/binary_inspect.py --file <artifact> --depth <level> --out <out-dir>/raw/binary-findings.json --work <out-dir>/work
   ```
   Skip MobSF on `quick`. Cover all 8 OWASP MASVS areas plus permissions, trackers, deep links, frameworks, and Flutter/RN/Capacitor assets. For source: `semgrep` (`assets/semgrep/`) + `gitleaks`; add `trivy`/`osv-scanner` on `standard` and `trufflehog --no-verification` on `deep`.

4. **Authorized dynamic probes (`deep` or requested).** Confirm written app authorization and test accounts before invoking `dynamic_probe.py`, `adb`, or `simctl`, then pass `--authorized`:
   ```bash
   python3 scripts/dynamic_probe.py --mode <mobsf|android-adb|ios-simctl|proxy-check> --authorized --out <out-dir>/raw/dynamic.json
   ```

5. **Draft and triage (two-pass).** Run Pass 1:
   ```bash
   python3 scripts/normalize_findings.py --phase draft --target <path> --depth <level> --inputs <files> --out <out-dir>/bullet-findings.draft.json
   ```
   Write `<out-dir>/triage.json` (`{"BLT-0001": {"status": "confirmed|needs_manual_check|false_positive", "rationale": "..."}}`). Never recommend deprecated `EncryptedSharedPreferences`; use Jetpack DataStore + Google Tink (Android) or `flutter_secure_storage` v10+ Keystore RSA-OAEP + AES-GCM (Flutter).

6. **Finalize and clean up.** Run Pass 2:
   ```bash
   python3 scripts/normalize_findings.py --phase finalize --draft <out-dir>/bullet-findings.draft.json --triage <out-dir>/triage.json --out-dir <out-dir>
   ```
   Validates schema, redacts secrets as `prefix...suffix (sha256:<first12>)`, writes JSON, SARIF, and Markdown, and deletes `raw/`, `work/`, and `draft.json` unless `--keep-raw` is passed.

## Completion Criteria

- [ ] Scan level (`quick`, `standard`, or `deep`) chosen by user and passed via `--depth`
- [ ] MobSF status reported; fallback confirmed if unreachable
- [ ] `.bullet/` `.gitignore` warning checked without editing target files
- [ ] Findings triaged with rationale matching depth
- [ ] Secrets redacted; raw files cleaned unless `--keep-raw`
- [ ] Valid JSON, SARIF, and Markdown written under `<out-dir>`

## Rationalizations and Red Flags

| Excuse | Reality |
| --- | --- |
| "Pick a scan level silently to save a turn." | Always let the user pick `quick`, `standard`, or `deep`. |
| "Docker is down; skip MobSF quietly." | Warn, link `mobsf-setup.md`, and confirm local fallback. |
| "Raw MobSF warnings are enough." | Complete both normalization passes. |
| "Recommend `EncryptedSharedPreferences`." | Deprecated. Use DataStore + Tink or `flutter_secure_storage` v10+. |
| "Emulator is local; skip authorization." | Never probe devices without confirmation. |

Stop if you skip scan-level selection, MobSF confirmation, deprecated-API checks, `.gitignore` safety, or device authorization.
