# Flutter Remediation Recipes

Use these Dart and native host fixes when resolving confirmed Flutter findings in `bullet-resolve`. Confirm Tier 2 changes (`flutter_secure_storage` migrations, Keystore options, and RASP integration) with the developer before editing files. Always pair Flutter fixes with Android and iOS host fixes from `remediation-android.md` and `remediation-ios.md` when native manifests, plists, or platform channels are affected.

## 1. `flutter_secure_storage` v10+ Safe Migration (Tier 2)

Do not set `AndroidOptions(encryptedSharedPreferences: true)`. That option is **deprecated in v10 and removed in v11**. In v10+, `flutter_secure_storage`'s Android backend uses custom Android Keystore-backed RSA-OAEP + AES-GCM ciphers (`RSA_ECB_OAEPwithSHA_256andMGF1Padding` + `AES_GCM_NoPadding`), **not** Google Tink.

Upgrading from v8 or v9? **Upgrade through `>=10.1.0 <11.0.0` first** (`migrateWithBackup` was added in v10.1.0, not v10.0.0), ship to users so existing entries migrate cleanly, and only then move to v11. Skipping directly from v8 or v9 to v11 drops legacy migration support and risks silently wiping stored credentials. Also verify Android `minSdk` is at least 23/24 for modern Keystore algorithms and catch `PlatformException` explicitly on reads.

Configure explicit migration and error-handling flags so key rotation or transient Keystore errors do not silently wipe data:

```dart
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class SecureTokenStore {
  static const _tokenKey = 'session_access_token';

  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      migrateOnAlgorithmChange: true,
      migrateWithBackup: true,
      // Explicitly guard against silent data wipes on Keystore/decryption errors.
      resetOnError: false,
    ),
    iOptions: IOSOptions(
      // Use first_unlock_this_device only if background tasks read the token while locked.
      accessibility: KeychainAccessibility.unlocked_this_device,
      synchronizable: false,
    ),
  );

  Future<void> saveToken(String token) async {
    await _storage.write(key: _tokenKey, value: token);
  }

  Future<String?> readToken() async {
    try {
      return await _storage.read(key: _tokenKey);
    } on Exception {
      // Surface failure for controlled re-authentication rather than silently wiping.
      return null;
    }
  }

  Future<void> clearToken() async {
    await _storage.delete(key: _tokenKey);
  }
}
```

Migration notes to present before editing:

- **`resetOnError` warning:** `resetOnError: true` wipes all stored keys when decryption or migration fails. Set `resetOnError: false` when wiping keys would destroy local encryption keys or force unexpected logouts, and handle read exceptions explicitly with a controlled re-login or key recovery path.
- **`migrateWithBackup: true`:** Protects records during migration from legacy `EncryptedSharedPreferences` or older RSA/PKCS1 + AES/CBC defaults so a crash mid-migration can recover.
- **Native backup exclusion:** Exclude `sharedpref` / Keystore-wrapped preference files from Android backups in `android/app/src/main/res/xml/data_extraction_rules.xml`, because Android Keystore master keys do not transfer between devices.
- **Test matrix:** Verify fresh install, upgrade from the previous released app version containing real test tokens, and app restart on both Android API 26 to 35 and iOS before shipping.

## 2. Remove `badCertificateCallback` TLS Bypass (Tier 1)

Remove any `badCertificateCallback` returning `true` from production `HttpClient` or `Dio` setup:

```dart
// Before (vulnerable): disables TLS validation in release builds.
// client.badCertificateCallback = (cert, host, port) => true;

// After: rely on default BoringSSL system certificate and hostname validation.
import 'dart:io';

HttpClient createProductionHttpClient() {
  final client = HttpClient();
  // Do not override badCertificateCallback in production code.
  return client;
}
```

If local staging tests need a custom root CA, inject it via a separate `SecurityContext` behind a compile-time flavor entrypoint (for example, `main_dev.dart` using `const bool.fromEnvironment('ENV')`), never a runtime toggle inside production code. For certificate pinning on Dart `dart:io` requests (which use Flutter's embedded BoringSSL rather than Android `network_security_config.xml`), see `escalation-playbooks.md`.

## 3. Guard Debug Logging (Tier 2)

Remove raw `print()` calls logging credentials, tokens, headers, or PII, and gate diagnostic logging to debug builds:

```dart
import 'package:flutter/foundation.dart';

void logDebug(String message) {
  if (kDebugMode) {
    debugPrint(message);
  }
}
```

Never pass tokens, passwords, cookies, or personal identifiers even to `logDebug`, because QA logs are frequently attached to bug tickets and crash reports.

## 4. Release Build Obfuscation Flags (Tier 1)

Add `--obfuscate` and `--split-debug-info` to release CI workflows and build scripts:

```bash
flutter build apk --release --obfuscate --split-debug-info=build/debug-info
flutter build appbundle --release --obfuscate --split-debug-info=build/debug-info
flutter build ipa --release --obfuscate --split-debug-info=build/debug-info
```

Archive `build/debug-info/` in your private crash-reporting pipeline (Firebase Crashlytics, Sentry, or internal artifact storage) for stack trace symbolication. Never bundle `debug-info/` inside the release APK/IPA or commit it to the repository.

Remind teams of the limits documented in `flutter-crossplatform-audit.md`: `--obfuscate` renames symbols only; `Blutter` still extracts Dart string constants and class layouts, and `reFlutter` targets BoringSSL directly. Never store secrets in Dart source or bundled `.env` assets.

## 5. Adding `freeRASP` Telemetry (Tier 2 / Tier 3 Integration)

For high-risk Flutter apps that require tamper and debugger signals alongside **server-verified Play Integrity API and App Attest**, integrate `freerasp` (Talsec) as a defense-in-depth telemetry signal:

```dart
import 'package:freerasp/freerasp.dart';

Future<void> initRasp({
  required String androidPackageName,
  required List<String> androidSigningCertHashesBase64,
  required String iosBundleId,
  required String iosTeamId,
  required String watcherMail,
  required void Function(String threat) onThreat,
}) async {
  final config = TalsecConfig(
    androidConfig: AndroidConfig(
      packageName: androidPackageName,
      signingCertHashes: androidSigningCertHashesBase64,
    ),
    iosConfig: IOSConfig(
      bundleIds: [iosBundleId],
      teamId: iosTeamId,
    ),
    watcherMail: watcherMail,
    isProd: true,
  );

  final callback = ThreatCallback(
    onAppIntegrity: () => onThreat('app_integrity'),
    onDebug: () => onThreat('debugger'),
    onHooks: () => onThreat('hooks'),
    onPrivilegedAccess: () => onThreat('privileged_access'),
    onSimulator: () => onThreat('simulator'),
    onUnofficialStore: () => onThreat('unofficial_store'),
  );

  Talsec.instance.attachListener(callback);
  await Talsec.instance.start(config);
}
```

Do not treat client-side `onThreat` callbacks as your sole enforcement gate. Report signals to your backend as telemetry alongside short-lived session controls and hardware-backed Play Integrity / App Attest verdicts (`escalation-playbooks.md`).

Verify exact `freerasp` API parameter names against the resolved package version in `pubspec.lock` during `flutter analyze`.

## 6. Verification

```bash
python3 scripts/verify_fix.py verify \
  --findings /path/to/target/.bullet/bullet-findings.json \
  --finding-id BLT-0003 \
  --project /path/to/target \
  --files lib/services/secure_token_store.dart \
  --snapshot-dir /path/to/target/.bullet/snapshots/BLT-0003
```

`verify_fix.py` runs `flutter analyze` and `flutter test` plus the matching Semgrep/config verifier when available.

## 7. WebView, Local Database, Randomness, Clipboard, and CVEs

- **InAppWebView TLS bypass (`bullet-flutter-inappwebview-ssl-proceed`):** Return `ServerTrustAuthResponseAction.CANCEL` instead of `PROCEED` in production builds.
- **Unrestricted WebView JavaScript (`bullet-flutter-webview-unrestricted-js`):** When `JavaScriptMode.unrestricted` is needed, add a navigation delegate that allows only `https` hosts you own.
- **Raw SQL interpolation (`bullet-flutter-sqflite-raw-query-interpolation`):** Replace `$variable` inside `rawQuery`, `rawInsert`, `rawUpdate`, `rawDelete`, or `execute` with `?` placeholders and pass values in the parameter list.
- **Unencrypted Hive boxes (`bullet-flutter-hive-unencrypted-sensitive-box`):** Pass `encryptionCipher: HiveAesCipher(key)` using a 32-byte key stored in `flutter_secure_storage`.
- **Weak randomness and hashes (`bullet-flutter-insecure-random`, `bullet-flutter-weak-hash`):** Use `Random.secure()` for tokens, nonces, salts, or OTPs, and switch from `md5`/`sha1` to `sha256` or `sha512`.
- **Clipboard exposure (`bullet-flutter-clipboard-sensitive`):** Avoid copying secrets, OTPs, or recovery phrases to `Clipboard.setData` when users can keep them inside the app.
- **CVEs (`cve:*`):** Run `flutter pub upgrade` for packages flagged by Grype, Trivy, or OSV-Scanner from `pubspec.lock` or `NOTICES.Z`, and update native Android/iOS plugins whose bundled `.so` or `.framework` files report CVEs.
