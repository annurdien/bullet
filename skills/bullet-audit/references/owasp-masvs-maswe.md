# OWASP MASVS v2.1.0 and MASWE v1.0.0 Mapping Guide

Bullet aligns every normalized finding to **OWASP MASVS v2.1.0**, **MASWE v1.0.0** (78 cataloged mobile weaknesses upstream), and **MASTG v2.0.0** test identifiers. Use this reference during Pass 2 semantic triage, severity calibration, and remediation tier assignment.

## MASVS v2.1.0 Eight Categories

`generate_report.py` computes compliance posture directly across these eight categories:

| Category ID | Label | Scope |
| :--- | :--- | :--- |
| `MASVS-STORAGE` | Storage | Data-at-rest protection in app sandboxes, backups, logs, snapshots, and shared storage. |
| `MASVS-CRYPTO` | Cryptography | Algorithm strength, key generation, storage, lifecycle, and randomness. |
| `MASVS-AUTH` | Authentication | Session handling, biometric binding to cryptographic objects, step-up checks, and logout invalidation. |
| `MASVS-NETWORK` | Network | TLS configuration, certificate and hostname validation, cleartext policies, and pinning. |
| `MASVS-PLATFORM` | Platform | IPC, exported components, deep links, WebViews, clipboard/pasteboard, and custom URL schemes. |
| `MASVS-CODE` | Code Quality | Input validation, dependency hygiene, platform API usage, compiler/binary hardening, and error handling. |
| `MASVS-RESILIENCE` | Resilience | Anti-tampering, debuggability in release builds, integrity attestation, and reverse-engineering friction. |
| `MASVS-PRIVACY` | Privacy | Privacy manifests, data minimization, consent signals, tracking identifiers, and SDK disclosure. |

## High-Frequency MASWE v1.0.0 Weakness IDs

The table below covers the MASWE v1.0.0 identifiers actively mapped by Bullet's normalizer and bundled Semgrep rules. Consult the upstream OWASP MASWE v1.0.0 catalog for the full set of 78 weakness definitions when authoring custom triage rules.

| MASWE ID | Weakness Summary | MASVS Control | Typical MASTG Test | CWE |
| :--- | :--- | :--- | :--- | :--- |
| `MASWE-0001` | Sensitive data stored unencrypted in private app storage | `MASVS-STORAGE-1` | `MASTG-TEST-0200` | `CWE-312` |
| `MASWE-0002` | Sensitive data stored in shared or world-readable storage | `MASVS-STORAGE-2` | `MASTG-TEST-0206` | `CWE-276` |
| `MASWE-0004` | Hardcoded cryptographic keys or credentials in app code/assets | `MASVS-STORAGE-1` | `MASTG-TEST-0209` | `CWE-798` |
| `MASWE-0005` | Insertion of sensitive data into logs | `MASVS-STORAGE-2` | `MASTG-TEST-0202` | `CWE-532` |
| `MASWE-0006` | Sensitive data exposed in backups | `MASVS-STORAGE-2` | `MASTG-TEST-0203` | `CWE-530` |
| `MASWE-0007` | Improper encryption (weak cipher, ECB, static IV) | `MASVS-CRYPTO-1` | `MASTG-TEST-0210` | `CWE-327` |
| `MASWE-0008` | Improper hashing (MD5, SHA-1) | `MASVS-CRYPTO-1` | `MASTG-TEST-0211` | `CWE-328` |
| `MASWE-0012` | Insecure random number generation | `MASVS-CRYPTO-2` | `MASTG-TEST-0212` | `CWE-338` |
| `MASWE-0020` | Biometric prompt not bound to a cryptographic key or `CryptoObject` | `MASVS-AUTH-2` | `MASTG-TEST-0210` | `CWE-287` |
| `MASWE-0026` | Cleartext network communication allowed or used | `MASVS-NETWORK-1` | `MASTG-TEST-0235` | `CWE-319` |
| `MASWE-0027` | Improper TLS certificate or hostname validation | `MASVS-NETWORK-1` | `MASTG-TEST-0236` | `CWE-295` / `CWE-297` |
| `MASWE-0028` | Missing, misconfigured, or bypassable certificate pinning | `MASVS-NETWORK-2` | `MASTG-TEST-0237` | `CWE-295` |
| `MASWE-0029` | Insecure deep links or unverified URL schemes | `MASVS-PLATFORM-3` | `MASTG-TEST-0231` | `CWE-939` |
| `MASWE-0030` | Improper use of the clipboard (pasteboard exposure of secrets or PII) | `MASVS-STORAGE-2` | See note below | `CWE-200` |
| `MASWE-0032` | Improperly exported components, intents, or task hijacking | `MASVS-PLATFORM-1` | `MASTG-TEST-0228` | `CWE-926` / `CWE-1021` |
| `MASWE-0033` | Unsafe WebView configuration (JS bridges, navigation) | `MASVS-PLATFORM-2` | `MASTG-TEST-0231` | `CWE-749` |
| `MASWE-0034` | WebViews allow access to local resources | `MASVS-PLATFORM-2` | `MASTG-TEST-0230` | `CWE-200` |
| `MASWE-0038` | Insufficient protection from screenshots or UI snapshots | `MASVS-STORAGE-2` | `MASTG-TEST-0205` | `CWE-200` |
| `MASWE-0039` | App vulnerable to overlay attacks (tapjacking) | `MASVS-PLATFORM-1` | `MASTG-TEST-0228` | `CWE-1021` |
| `MASWE-0044` | Dependencies with known vulnerabilities (CVEs) | `MASVS-CODE-3` | `MASTG-TEST-0273` | `CWE-1104` |
| `MASWE-0045` | Compiler-provided security features not used (PIE, RELRO, canary, NX, 16KB ELF) | `MASVS-CODE-4` | `MASTG-TEST-0246` | `CWE-693` |
| `MASWE-0046` | Outdated or deprecated platform components/APIs | `MASVS-CODE-3` | `MASTG-TEST-0245` | `CWE-477` |
| `MASWE-0049` | Unsafe dynamic code loading | `MASVS-CODE-4` | `MASTG-TEST-0247` | `CWE-470` |
| `MASWE-0050` | Unsafe handling of untrusted data (SQLi, Zip Slip, traversal, deserialization) | `MASVS-CODE-4` | `MASTG-TEST-0247` | `CWE-89` / `CWE-22` |
| `MASWE-0061` | Debug artifacts not removed | `MASVS-CODE-2` | `MASTG-TEST-0244` | `CWE-710` |
| `MASWE-0063` | Debuggable build or debugging flags enabled in release artifacts | `MASVS-CODE-2` | `MASTG-TEST-0250` | `CWE-489` |
| `MASWE-0070` | Missing privacy manifest or undeclared Required Reason APIs | `MASVS-PRIVACY-1` | `MASTG-TEST-0260` | `CWE-359` |

Do not confuse `MASWE-0030` with `MASWE-0061`:

- **`MASWE-0030`** is *Improper Use of the Clipboard* (`MASVS-PLATFORM-1` / `MASVS-STORAGE-2`, `CWE-200`), covering pasteboard reads/writes of tokens, OTPs, passwords, or payment numbers.
- **`MASWE-0061`** covers leftover debug artifacts, not clipboard usage.

Verify MASTG test IDs directly against the current MASTG v2.0.0 catalog when adding custom findings, since OWASP occasionally splits atomic tests during v2 releases.

## Severity Calibration Rubric

Calibrate every confirmed finding based on realistic exploitability, prerequisite access, and blast radius in a production build. Never leave raw scanner severities unreviewed.

| Severity | Weight in Report Score | Criteria | Concrete Mobile Examples |
| :--- | :--- | :--- | :--- |
| `critical` | 25 | Remote or unauthenticated compromise of user accounts, backend services, or sensitive data in production, with low attacker effort. | Live backend admin/service-role key shipped in binary; disabled TLS validation on auth/payment APIs in release; exported Activity/WebView leading directly to account takeover or arbitrary token theft. |
| `high` | 12 | Significant confidentiality, integrity, or auth impact requiring reachable conditions such as local access, malicious co-installed app, MITM position, or predictable user action. | Session tokens in plaintext `SharedPreferences`/`UserDefaults` or logged to `logcat`; `android:debuggable="true"` or `get-task-allow` in release; broad `NSAllowsArbitraryLoads` on authenticated traffic; client-only biometric gate guarding sensitive actions. |
| `medium` | 5 | Meaningful defense-in-depth failure or scoped exposure with higher preconditions, limited data scope, or partial platform mitigation. | `allowBackup="true"` without `dataExtractionRules` for non-credential data; missing `FLAG_IMMUTABLE` on an internal `PendingIntent` with non-wildcard intent; custom URL scheme handling non-auth actions; outdated dependency with non-trivial exploit path; unmasked app switcher snapshots on sensitive screens. |
| `low` | 2 | Hardening gap with minimal direct exploitability, narrow exposure, or requiring an already privileged attacker. | Deprecated crypto helper in dead or non-sensitive utility path; missing optional `PrivacyInfo.xcprivacy` entry on an internal-only enterprise build; overly verbose non-secret error messages; missing binary hardening flag on a third-party static/utility `.so` with no untrusted input parser. |
| `info` | 0 | Verified architectural observation, compliance documentation note, or positive/neutral posture signal. | Absence of certificate pinning where business risk does not require `MASVS-NETWORK-2`; Hermes bytecode present (expected in React Native); release build missing optional RASP SDK. |

Score caps in `generate_report.py`: any open `critical` finding prevents a grade of `A` or `B` regardless of numeric score.

## Confidence Assignment

Set `confidence` separately from `severity`:

- `high`: directly confirmed in reachable release code, compiled manifest/plist/binary metadata, or defensive runtime telemetry.
- `medium`: strong static evidence where runtime reachability, server-side enforcement, or build flavor wiring could not be proven from source alone.
- `low`: heuristic match in generated code, test-only directories, or obfuscated binaries awaiting manual confirmation.

## Fixability Tier Mapping

Assign `fixability` during Pass 2 triage so `bullet-resolve` enforces its safety gate automatically:

| Tier Value | Meaning | Who Acts | Examples |
| :--- | :--- | :--- | :--- |
| `tier-1-auto` | Safe deterministic config, manifest, plist, or build-flag change with low behavioral risk. | `bullet-resolve` applies on a clean git tree, then verifies immediately. | `android:debuggable="false"`, `allowBackup="false"`, `data_extraction_rules.xml`, `network_security_config.xml`, `PendingIntent.FLAG_IMMUTABLE`, disabling WebView file access, removing broad `NSAllowsArbitraryLoads`, removing `badCertificateCallback => true`, adding `--obfuscate --split-debug-info`. |
| `tier-2-guided` | Code refactor or storage/API migration that can affect existing users, background tasks, or tests. | `bullet-resolve` presents risk and migration notes and waits for explicit user approval before editing. | `SharedPreferences` to DataStore + Tink; `flutter_secure_storage` v10+ migration; `BiometricPrompt` + `CryptoObject`; iOS Keychain `kSecAttrAccessible` tightening; adding `PrivacyInfo.xcprivacy`; snapshot masking; stripping secret logs; locking down exported components or deep links. |
| `tier-3-human` | Architectural, backend, credential-lifecycle, or breaking-upgrade action that cannot be safely auto-patched. | Human engineering, security, or ops team following `escalation-playbooks.md`. Marked `escalated`. | Rotating leaked keys and purging git history; moving API secrets behind a backend proxy; SSL pinning rollout with backup pins; Play Integrity or App Attest server-side verification; server-side authorization flaws; major breaking SDK upgrades. |
| `binary-only-advisory` | Finding discovered in a compiled `.apk`/`.aab`/`.ipa` without access to source code. | Report and ticket handoff only. Never repack third-party binaries. | Missing ELF/Mach-O hardening flags in precompiled artifacts; FairPlay `cryptid=0`; manifest/plist issues in binary-only reviews. |

## Triage Rules for Low False-Positive Output

- Check build flavors (`debug`, `staging`, `profile`, `release`) before confirming debuggable flags, cleartext localhost rules, or trust-all TLS helpers.
- Confirm whether deprecated APIs are actually called at runtime or only retained in unused transitive code or commented-out blocks.
- Confirm whether a `false_positive` should still be recorded with a concrete `rationale` in the triage overlay JSON so `normalize_findings.py --phase finalize` preserves the audit trail (suppressed in SARIF 2.1.0 and listed in Appendix A of the report).
