---
name: bullet-audit
description: Use when performing a mobile security audit on Android, iOS, Flutter, React Native, or Capacitor apps across source code or APK, AAB, XAPK, APKS, and IPA binaries, OWASP MASVS or MASTG static and dynamic reviews, or MobSF scan output.
---

# bullet-audit

Audit mobile apps defensively across source, binary, and authorized runtime surfaces. Violating the letter of these rules violates the spirit.

## Workflow

1. **Preflight and MobSF gate.** Run:
   ```bash
   python3 scripts/preflight.py --target <path> [--binary <path>] --out <out-dir>/raw/preflight.json
   ```
   Use `<target>/.bullet` as `<out-dir>` for source repos (or `.bullet` beside a standalone binary). Never edit `.gitignore` or tracked files; warn if `.bullet/` is missing from `.gitignore`. If MobSF is missing or stopped, suggest running `bullet-setup` (uses Kiri on macOS when Docker is absent) or [mobsf-setup.md](references/mobsf-setup.md), and ask before falling back to local CLI tools.

2. **Load matching references only.** Read only files for detected platforms and phase: [android-audit.md](references/android-audit.md), [ios-audit.md](references/ios-audit.md), [flutter-crossplatform-audit.md](references/flutter-crossplatform-audit.md), [owasp-masvs-maswe.md](references/owasp-masvs-maswe.md), and [dynamic-dast-playbook.md](references/dynamic-dast-playbook.md).

3. **Deep static analysis.** When MobSF is reachable, scan first, then enrich with local inspection (do not skip either):
   ```bash
   python3 scripts/mobsf_client.py static-scan --file <path> --out <out-dir>/raw
   python3 scripts/binary_inspect.py --file <artifact> --out <out-dir>/raw/binary-findings.json --work <out-dir>/work
   ```
   Check all 8 OWASP MASVS areas (Storage, Crypto, Auth, Network, Platform, Code, Resilience, Privacy) plus permissions, trackers, deep links, embedded frameworks, and Flutter/RN/Capacitor assets (`.env`, keys, `.map`, debug blobs, `http://` URLs). For source code, run `semgrep` with `assets/semgrep/` rules, `gitleaks` or `trufflehog --no-verification`, and `trivy` or `osv-scanner`.

4. **Authorized dynamic probes (optional).** Confirm written app authorization and test-account use before invoking `dynamic_probe.py`, `adb`, or `simctl`, then pass `--authorized`:
   ```bash
   python3 scripts/dynamic_probe.py --mode <mobsf|android-adb|ios-simctl|proxy-check> --authorized --out <out-dir>/raw/dynamic.json
   ```
   Check `--help` for mode flags.

5. **Draft and semantic triage (two-pass).** Run Pass 1:
   ```bash
   python3 scripts/normalize_findings.py --phase draft --target <path> --inputs <files> --out <out-dir>/bullet-findings.draft.json
   ```
   Inspect every Critical, High, and actionable Medium or Low candidate in source, manifests, plists, and build flavors. Write `<out-dir>/triage.json` (`{"BLT-0001": {"status": "confirmed|needs_manual_check|false_positive", "rationale": "..."}}`). Never recommend deprecated `EncryptedSharedPreferences`; recommend Jetpack DataStore + Google Tink (native Android) and `flutter_secure_storage` v10+ Android Keystore RSA-OAEP + AES-GCM ciphers (Flutter).

6. **Finalize and clean up.** Run Pass 2:
   ```bash
   python3 scripts/normalize_findings.py --phase finalize --draft <out-dir>/bullet-findings.draft.json --triage <out-dir>/triage.json --out-dir <out-dir>
   ```
   Validates against `assets/bullet-findings.schema.json`, redacts secrets as `prefix...suffix (sha256:<first12>)`, writes `bullet-findings.json`, `bullet-findings.sarif`, and `bullet-report.md`, and deletes `raw/`, `work/`, and `bullet-findings.draft.json` unless `--keep-raw` is passed.

## Completion Criteria

- [ ] MobSF status reported; fallback confirmed if unreachable
- [ ] `.bullet/` `.gitignore` warning checked without editing target files
- [ ] Critical, High, and actionable Medium/Low hits triaged with rationale
- [ ] Secrets redacted as `prefix...suffix (sha256:<first12>)`; raw artifacts cleaned unless `--keep-raw`
- [ ] Valid JSON, SARIF, and Markdown written under `<out-dir>`

## Rationalizations and Red Flags

| Excuse | Reality |
| --- | --- |
| "Docker is down; skip MobSF quietly." | Warn, link `mobsf-setup.md`, and confirm local fallback. |
| "Raw MobSF warnings are enough." | Never dump untriaged output. Complete both normalization passes. |
| "Recommend `EncryptedSharedPreferences`." | Deprecated. Use DataStore + Tink, or `flutter_secure_storage` v10+ RSA-OAEP + AES-GCM. |
| "Emulator is local; skip authorization." | Never run `dynamic_probe.py`, `adb`, or `simctl` unconfirmed. |

Stop if you skip MobSF confirmation, dump untriaged hits, cite deprecated crypto wrappers, edit `.gitignore`, or probe devices unconfirmed.
