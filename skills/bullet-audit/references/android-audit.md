# Android Security Audit Playbook

Use this playbook when `preflight.py` detects `android` (native Kotlin/Java, or the `android/` host inside Flutter, React Native, or Capacitor projects). Cross-check every finding against release build configuration (`buildTypes.release`, product flavors, merged manifests) before confirming.

## 1. Local Data Storage (MASVS-STORAGE)

- **Deprecated `security-crypto` check:** Flag `androidx.security:security-crypto` (`EncryptedSharedPreferences`, `EncryptedFile`, `MasterKey`, `MasterKeys`). The library is deprecated in favor of **Jetpack DataStore + Google Tink** (`androidx.datastore:datastore:1.3.0` + `androidx.datastore:datastore-tink:1.3.0` using `AeadSerializer` backed by Android Keystore). Assign `MASVS-CODE-3` / `MASWE-0046` when present as a legacy encryption dependency, and treat migration as `tier-2-guided`.
- **Plaintext storage:** Inspect `SharedPreferences`, unencrypted `DataStore`, Room/SQLite databases, internal files, and external storage (`getExternalFilesDir`, `Environment.getExternalStorageDirectory`, `MediaStore`) for tokens, refresh tokens, PINs, or PII.
- **Backups and device transfer:** Inspect `AndroidManifest.xml` for:
  - `android:allowBackup="true"` (or omitted, since default is `true`).
  - `android:fullBackupContent` (Android 11 and below).
  - `android:dataExtractionRules` (Android 12+, API 31+): verify both `<cloud-backup>` and `<device-transfer>` explicitly exclude sensitive DataStore, Keystore-wrapped blobs, databases, and shared preferences.
- **Logging and clipboard:** Search for `Log.d`, `Log.v`, `Log.i`, `Timber`, `println`, or crash-reporting breadcrumbs containing headers, tokens, passwords, or PII. Inspect `ClipboardManager` usage for secrets/OTPs (`MASWE-0030`) and verify `ClipDescription.EXTRA_IS_SENSITIVE` is set on Android 13+ when copying sensitive text is unavoidable.
- **Snapshots:** Check whether sensitive screens (login, OTP, banking, recovery phrases) apply `WindowManager.LayoutParams.FLAG_SECURE`.

## 2. Cryptography and Biometrics (MASVS-CRYPTO, MASVS-AUTH)

- **Key generation and cipher modes:** Flag hardcoded keys/IVs, `AES/ECB`, static GCM nonces, `DES`, `3DES`, `RC4`, `MD5`, `SHA-1` for signatures/passwords, and `java.util.Random` for security tokens. Verify `AndroidKeyStore` usage sets purpose flags, block mode `GCM`, and padding `NoPadding`.
- **Biometric binding:** Inspect `BiometricPrompt` call sites (`MASWE-0020`). Flag prompts invoked without a `CryptoObject` when protecting local secrets or authorizing sensitive actions, because a callback-only `onAuthenticationSucceeded` gate can be bypassed if the caller only checks a boolean. Verify `setInvalidatedByBiometricEnrollment(true)` where enrollment changes must invalidate access, and confirm server-side authorization checks for remote actions.
- **Lock-screen fallback:** Note whether `setAllowedAuthenticators` allows `DEVICE_CREDENTIAL` alongside `BIOMETRIC_STRONG` (which matches threat model) vs. `BIOMETRIC_WEAK` paired with `CryptoObject` (unsupported for cryptographic operations on Android).

## 3. Network Security (MASVS-NETWORK)

- **Network Security Config:** Locate `res/xml/network_security_config.xml` and confirm `android:networkSecurityConfig` is wired in `<application>`. Flag:
  - `cleartextTrafficPermitted="true"` in `<base-config>` or production `<domain-config>`.
  - `<certificates src="user" />` inside `<base-config>` or release `<domain-config>` (user CAs belong only in `<debug-overrides>`).
  - `android:usesCleartextTraffic="true"` in `AndroidManifest.xml`.
- **Custom TLS trust and verification:** Search for `X509TrustManager` with empty `checkServerTrusted`, `HostnameVerifier { _, _ -> true }`, `SSLSocketFactory` overrides, `WebViewClient.onReceivedSslError` calling `handler.proceed()`, or OkHttp `CertificatePinner` bypassed in release builds. Confirm whether test-only helpers sit exclusively in `src/debug/` or `src/androidTest/`.
- **Certificate pinning (`MASVS-NETWORK-2`):** Note whether high-risk apps (fintech, healthcare, enterprise) pin SPKI hashes via `network_security_config.xml` or OkHttp `CertificatePinner` with backup pins and an expiration date (`<pin-set expiration="...">`). Absence alone is typically `info` or `low` unless mandated by the app's threat model.

## 4. Platform, IPC, and WebView (MASVS-PLATFORM)

- **Exported components:** Inspect every `<activity>`, `<service>`, `<receiver>`, and `<provider>` in the merged release manifest:
  - Explicit `android:exported="true"` or implicit export (on API 31+, `<intent-filter>` requires explicit `android:exported`).
  - Missing `android:permission` on privileged services, receivers, or content providers.
  - Content providers with `android:grantUriPermissions="true"`, overly broad `<path-prefix>` grants, or raw SQL concatenation in `query()`.
- **Deep links and App Links:** Prefer Android App Links (`android:autoVerify="true"` with validated `assetlinks.json` over HTTPS) over custom URI schemes for auth callbacks, magic links, and payment redirects. Check that received URI parameters are validated and never forwarded directly to `WebView.loadUrl()` or `startActivity()`.
- **`PendingIntent` mutability:** Flag `PendingIntent.getActivity`, `getBroadcast`, `getService`, and `getForegroundService` calls lacking `PendingIntent.FLAG_IMMUTABLE` (or using `FLAG_MUTABLE` with an implicit `Intent`, which lets a receiving app fill in the target component and hijack the intent).
- **WebView hardening (`MASWE-0033`):** Inspect every `WebView` configuration for:
  - `javaScriptEnabled = true` paired with untrusted URLs or `@JavascriptInterface` bridges exposing native storage, network, or intent execution.
  - `allowFileAccess = true`, `allowContentAccess = true`, `allowFileAccessFromFileURLs = true`, or `allowUniversalAccessFromFileURLs = true`.
  - Unvalidated `shouldOverrideUrlLoading` routing allowing `javascript:`, `file:`, or `content:` schemes.
  - Debug mode `WebView.setWebContentsDebuggingEnabled(true)` enabled outside `BuildConfig.DEBUG`.
  - Missing `safeBrowsingEnabled` check on supported APIs or missing origin checks for `WebMessageListener`.
- **Intent redirection:** Trace `getParcelableExtra` / `getIntent` passed into `startActivity`, `startService`, or `sendBroadcast` without explicit component/package validation.

## 5. Build, Integrity, and Resilience (MASVS-CODE, MASVS-RESILIENCE)

- **Debug flags:** Confirm `android:debuggable="false"` (and omitted from release manifests) and verify `BuildConfig.DEBUG` gates dev menus, test endpoints, and mock auth.
- **R8 / ProGuard:** Check `buildTypes.release` for `isMinifyEnabled = true`, `isShrinkResources = true`, and `proguard-android-optimize.txt`. Review `proguard-rules.pro` for overly broad `-keep class ** { *; }` rules that strip obfuscation, or missing `-assumenosideeffects` to remove `Log.d`/`Log.v` in release builds. Remember R8 obfuscation slows static analysis; it does not replace server-side checks or secret removal.
- **Device and app integrity:** Check whether high-risk flows rely on the deprecated **SafetyNet Attestation API**. Flag SafetyNet (`SafetyNet.getClient`) as `MASVS-CODE-3` / `MASWE-0046` and recommend migrating to **Google Play Integrity API** with server-side verdict verification (`escalation-playbooks.md`). Check whether tapjacking protection (`filterTouchesWhenObscured` or `SYSTEM_ALERT_WINDOW` overlays) is applied on sensitive confirmation buttons.
- **Dependencies:** Run `trivy` or `osv-scanner` against `gradle.lockfile`, `build.gradle(.kts)`, and `libs.versions.toml` to flag known vulnerable SDKs.
- **Signing:** For `.apk`/`.aab` targets, verify v2/v3 APK Signature Scheme via `apksigner verify --verbose` (reject v1-only JAR signing on modern targets).

## 6. Binary and ELF `.so` Inspection

Run Bullet's binary inspector for `.apk`, `.aab`, `.xapk`, and `.apks` targets:

```bash
python3 scripts/binary_inspect.py \
  --file /path/to/app-release.apk \
  --out /path/to/target/.bullet/raw/binary-findings.json \
  --work /path/to/target/.bullet/work
```

`binary_inspect.py` checks native shared libraries (`lib/<abi>/*.so`) using `lief`, falling back to `rabin2` or `readelf`:

- **PIE (Position Independent Executable):** `ET_DYN` enabled so ASLR randomizes base addresses.
- **NX (No-Execute stack):** `GNU_STACK` segment marked non-executable (`RW`, not `RWE`).
- **Stack Canary:** Presence of `__stack_chk_fail` / `__stack_chk_guard`.
- **RELRO:** Prefer **Full RELRO** (`GNU_RELRO` + `BIND_NOW`); flag missing RELRO or Partial RELRO on first-party security-sensitive native libraries.
- **Stripped symbols:** Note unstripped debug symbols (`debug_info`) in release `.so` binaries.
- **16KB ELF page alignment (Android 15/16):** Confirm every `PT_LOAD` segment has `p_align >= 0x4000` (16384 bytes). `binary_inspect.py` flags non-compliant libraries via `native_elf_not_16kb_aligned`.
- **Credential Manager & Privacy Sandbox:** On Android 15/16 apps, review `androidx.credentials` passkey Relying Party ID verification (`assetlinks.json`) and Privacy Sandbox (`AdServices`, `TopicsManager`, `SdkSandboxManager`) data minimization boundaries.

Also check `bundletool` availability when inspecting `.aab` archives; without `bundletool`, `binary_inspect.py` falls back to degraded zip/proto inspection and records a coverage gap. For Java/Kotlin bytecode review when source is unavailable, decompile locally into `.bullet/work/` with `jadx` or inspect resources with `apktool`.

## 7. Quick Local Audit Commands

```bash
# Semgrep with Bullet's bundled Android rules
semgrep --config skills/bullet-audit/assets/semgrep/android.yaml --json --output .bullet/raw/semgrep-android.json /path/to/android-project

# Secret scan (offline, no live key verification)
gitleaks detect --source /path/to/android-project --no-git --report-format json --report-path .bullet/raw/gitleaks.json

# ELF inspection spot-check when readelf is installed
readelf -l -d -s /path/to/extracted/lib/arm64-v8a/libnative.so
```

Note on standalone installs: if invoked from inside `skills/bullet-audit`, pass `--config assets/semgrep/android.yaml`.


## Multi-Framework CVE, Taint, and Attack-Class Checks

- **Binary SBOM and CVEs (`scripts/cve_scanner.py`):** Extracts Maven/Gradle versions (`META-INF/*.version`, `pom.properties`, AAB `dependencies.pb`) and native `.so` version strings into CycloneDX 1.5 (`.bullet/sbom.cdx.json`), then runs `syft`, `grype`, `trivy`, `osv-scanner`, and `cve-bin-tool` (`deep` mode on `.so` binaries).
- **Decompiled APK SAST and taint (`scripts/deep_engines.py`):** On `deep` scans without source code, runs `jadx` (skipping noisy AndroidX/Kotlin/Google libraries) plus Bullet's 28 Android Semgrep and `mode: taint` rules, Meta Mariana Trench (when installed or configured via `BULLET_MARIANA_TRENCH_IMAGE`), Quark-Engine behavior scoring, and optional Ostorlab OXO (`--enable-oxo`).
- **Additional attack classes checked:** Intent redirection/hijacking, implicit sensitive intents, sticky broadcasts, dynamic `registerReceiver` missing `RECEIVER_NOT_EXPORTED`, StrandHogg task affinity (`singleTask`/`singleInstance` including AXML integer `launchMode` `2`/`3`/`4`), unverified browsable deep links missing `autoVerify="true"`, broad `FileProvider` paths (`<root-path>` or `path="."`), weak custom permissions (`protectionLevel="normal"`), ContentProvider SQLi, Zip Slip, WebView `handler.proceed()`, dynamic DEX loading, weak ciphers/hashes, static IVs, world-readable files, sensitive logs, and `isValidFragment` returning `true`.
- **Attack-chain correlation:** `normalize_findings.py` automatically links exported components, unverified deep links, and broad `FileProvider` entries with matching taint/WebView/SQLi hits on the same component.
