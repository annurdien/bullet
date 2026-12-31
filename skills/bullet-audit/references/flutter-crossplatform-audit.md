# Flutter and Cross-Platform Security Audit Playbook

Use this playbook when `preflight.py` detects `flutter`, `react-native`, or `capacitor`. Cross-platform apps combine a shared application runtime with native Android and iOS hosts. Load `android-audit.md` when `android/` exists and `ios-audit.md` when `ios/` exists; never audit only the Dart or JS layer.

## 1. Flutter Three-Surface Audit

Every Flutter engagement covers three surfaces:

1. **Dart layer (`lib/`, `pubspec.yaml`, `pubspec.lock`, `assets/`):** Business logic, networking, storage packages, debug flags, logging, hardcoded secrets, and WebView plugins.
2. **Android host (`android/`):** `AndroidManifest.xml`, `network_security_config.xml`, `data_extraction_rules.xml`, Gradle release signing/R8, `MainActivity` (`FLAG_SECURE`, intent handling), and platform channels.
3. **iOS host (`ios/`):** `Info.plist` (ATS, URL schemes), `PrivacyInfo.xcprivacy`, entitlements, `AppDelegate` (snapshot masking, deep links), and platform channels.

Also inspect `MethodChannel` / `EventChannel` / `BasicMessageChannel` handlers on both native hosts for missing input validation, unguarded file paths, or secret exposure back to Dart logs.

## 2. Flutter Storage and `flutter_secure_storage` v10+ Reality

- **Plaintext storage:** Flag `shared_preferences`, `Hive` without `HiveAesCipher`, unencrypted `sqflite` / `drift` / `isar`, `GetStorage`, and `path_provider` files holding tokens, refresh tokens, PINs, or PII (`MASVS-STORAGE-1` / `MASWE-0001`).
- **`flutter_secure_storage` v10+ Android backend:**
  - `AndroidOptions(encryptedSharedPreferences: true)` is **deprecated in v10 and removed in v11**. Flag it as `MASVS-CODE-3` / `MASWE-0046`.
  - Do not misstate the v10+ implementation: its Android backend uses **custom Android Keystore-backed RSA-OAEP + AES-GCM ciphers** (`RSA_ECB_OAEPwithSHA_256andMGF1Padding` for key wrapping plus `AES_GCM_NoPadding` for data), **not** Google Tink (`datastore-tink` is the native Android Jetpack DataStore replacement, not `flutter_secure_storage`'s cipher engine).
  - Check migration and data-loss options in `AndroidOptions`:
    - `migrateOnAlgorithmChange: true` (migrates keys stored with legacy RSA/PKCS1 + AES/CBC defaults to OAEP + GCM).
    - `migrateWithBackup: true` (writes backup protection before migrating legacy `EncryptedSharedPreferences` records so partial migration failures do not silently lose data).
    - **`resetOnError: true` pitfall:** Historically, `resetOnError` defaults can silently wipe all stored keys on a Keystore or decryption exception (causing unexplained logouts or lost encryption keys). Audit whether `resetOnError` is explicitly configured (`false` with controlled error recovery when wiping data is unacceptable).
  - **Upgrade milestone caveat:** Apps upgrading from `flutter_secure_storage` v8 must pass through **v10** as a migration milestone before jumping to v11. Direct v8 to v11 jumps remove the legacy `EncryptedSharedPreferences` migration path and risk stranding existing users' stored data.
- **iOS Keychain options:** Check `IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device)` vs. `unlocked_this_device`. Match the app's background-fetch needs (see `ios-audit.md`) and avoid `unlocked` / `first_unlock` variants that allow cross-device backup migration.

## 3. Flutter Networking and TLS

- **`badCertificateCallback` bypass (`MASWE-0027`):** Flag any `HttpClient.badCertificateCallback = (cert, host, port) => true` (and `Dio` / `IOHttpClientAdapter` equivalents) reachable in release builds. Even "only for staging" checks fail if gated on runtime config instead of compile-time flavor separation.
- **Cleartext traffic (`MASWE-0026`):** Check `http://` base URLs across `lib/` and `.env` assets bundled inside `pubspec.yaml` `flutter.assets`. Remember `.env` files listed in `pubspec.yaml` are shipped plaintext inside the APK/IPA bundle and are readable by anyone who unzips the package.
- **Certificate pinning (`MASVS-NETWORK-2`):** Note that Flutter uses BoringSSL compiled inside `libflutter.so` (Android) / `Flutter.framework` (iOS), **not** the system Java trust store or Android `network_security_config.xml` `<pin-set>` for Dart `dart:io` requests. Apps using `cronet_http` or `cupertino_http` delegate TLS back to Android NSC / iOS ATS. Because Dart `dart:io` also ignores the OS HTTP proxy and user CA store during authorized dynamic testing, use a transparent/WireGuard proxy or an authorized QA BoringSSL hook alongside a negative pinning check.

## 4. Dart AOT Reverse Engineering Reality: Blutter, reFlutter, and Obfuscation

Set accurate expectations during triage and client reporting:

- **`Blutter`:** Parses compiled Dart AOT snapshots (`libapp.so` on arm64 Android, `App.framework` on iOS) and recovers Dart class structures, method boundaries, object pools, and string literals **even when `--obfuscate` is enabled**. Obfuscation renames symbols but does not encrypt string constants or hide control flow.
- **`reFlutter`:** Patches the Flutter engine (`libflutter.so` / `Flutter.framework` BoringSSL verification) to redirect traffic and inspect TLS streams on modified binaries. Static client-side pinning alone cannot stop a motivated analyst running a patched binary on a controlled device; pair critical apps with server-side attestation and short-lived server-authorized tokens.
- **Release build flags:** Verify CI/release build scripts include:

```bash
flutter build apk --release --obfuscate --split-debug-info=build/debug-info
flutter build appbundle --release --obfuscate --split-debug-info=build/debug-info
flutter build ipa --release --obfuscate --split-debug-info=build/debug-info
```

  Store the generated symbol files (`build/debug-info/`) privately outside the app artifact for crash de-symbolication (never ship them inside the bundle or commit them to public repos).
- **RASP (`freeRASP`):** For fintech, health, or high-abuse Flutter apps, check whether `freerasp` (Talsec) or equivalent RASP telemetry is configured alongside **server-verified Play Integrity API (Android) and App Attest (iOS)**. Client-only RASP callbacks that exit locally without server-verified verdicts are friction only, not a hard security boundary.

## 5. Flutter Logging, WebViews, and Assets

- Flag `print()` and `debugPrint()` logging tokens, headers, or PII in release builds (wrap debug logging in `if (kDebugMode)`).
- Inspect `webview_flutter` and `flutter_inappwebview` for unrestricted `javascriptMode`, custom JavaScript channels exposing native methods, file URL access, and `onReceivedServerTrustAuthRequest` handlers returning `PROCEED`.
- Inspect `pubspec.yaml` `assets:` for bundled `.env`, `google-services.json` (note Firebase API keys are identifiers, not admin secrets, but check `firestore.rules` / Auth restrictions), service-account JSONs (critical), or private `.pem`/`.p12` files.
- Run `flutter pub outdated` and `osv-scanner` / `trivy` against `pubspec.lock`.

## 6. React Native Detection and Checks (v1 Advisory Scope)

Bullet detects React Native via `package.json` dependencies, `android/` + `ios/` layouts, and compiled bundle artifacts in `binary_inspect.py`:

- **Hermes bytecode (`.hbc`):** Look for `assets/index.android.bundle` (Android) or `main.jsbundle` (iOS) starting with the Hermes magic header (`\xc6\x1f\xbc\x03\xc1\x03\x19\x1f`). Hermes raises the effort slightly over plain JS but is still reversible with **`hermes-dec`** or **`hermes-decomp`**. Treat hardcoded secrets inside RN bundles as public (`tier-3-human`).
- **Source maps:** Flag `.map` files shipped inside production `.apk`/`.ipa` bundles.
- **Native surface:** Audit `android/` and `ios/` in full using `android-audit.md` and `ios-audit.md`.
- **Storage & bridge checks (advisory):** Flag `AsyncStorage` used for tokens/secrets (recommend `react-native-keychain` or `expo-secure-store`), cleartext `http://` URLs, and exposed native modules. JS/TS remediation findings stay `tier-3-human` or `binary-only-advisory` in Bullet v1.

## 7. Capacitor and Cordova Detection and Checks (v1 Advisory Scope)

Bullet detects Capacitor/Cordova via `capacitor.config.{json,ts,js}`, `config.xml`, and web asset directories (`assets/public/` on Android, `public/` or `www/` on iOS):

- **Plaintext web bundles:** Everything in `assets/public/` or `www/` is readable HTML/JS/CSS once unzipped. Flag bundled API secrets, admin tokens, and `.map` files.
- **Bridge and navigation config:** Review `server.url` (must not point to `http://` or untrusted hosts in release), `server.cleartext` (must be `false` in release), `allowNavigation` wildcards, and `android.allowMixedContent` / `webContentsDebuggingEnabled`.
- **Native surface:** Audit `android/` and `ios/` hosts completely (`android-audit.md`, `ios-audit.md`), paying special attention to WebView file access and plugin permissions.

## 8. Quick Local Audit Command

```bash
semgrep --config skills/bullet-audit/assets/semgrep/flutter.yaml --json --output .bullet/raw/semgrep-flutter.json /path/to/flutter-project
```


## Cross-Platform CVE, Taint, and Attack-Class Checks

- **Binary SBOM and CVEs (`scripts/cve_scanner.py`):** Reads Flutter `pubspec.yaml`, `pubspec.lock`, and compressed `NOTICES.Z`, plus React Native/Capacitor `package.json`, into CycloneDX 1.5 (`.bullet/sbom.cdx.json`), then runs `syft`, `grype`, `trivy`, and `osv-scanner`.
- **Expanded Flutter rules (`assets/semgrep/flutter.yaml`):** Covers `InAppWebView` `ServerTrustAuthResponseAction.PROCEED`, `JavaScriptMode.unrestricted`, `sqflite` raw SQL string interpolation, unencrypted sensitive `Hive.openBox`, non-secure `Random()`, `md5`/`sha1`, sensitive `Clipboard.setData`, and sensitive `print`/`debugPrint` logs.
- **New React Native and Capacitor pack (`assets/semgrep/react-native-capacitor.yaml`):** Covers plaintext `AsyncStorage`/`localStorage` secrets, `react-native-webview` file access and wildcard `originWhitelist`, deep link URL taint (`Linking`, Capacitor `appUrlOpen`), `NODE_TLS_REJECT_UNAUTHORIZED = "0"`, cleartext HTTP, `eval`/`dangerouslySetInnerHTML`, hardcoded secrets, sensitive `console.*` logs, and Capacitor `cleartext: true` or wildcard `allowNavigation`.
