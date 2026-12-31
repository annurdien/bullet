# iOS Security Audit Playbook

Use this playbook when `preflight.py` detects `ios` (native Swift/Objective-C, or the `ios/` host inside Flutter, React Native, or Capacitor projects). On Linux hosts, macOS-only tools (`otool`, `codesign`, `plutil`, `xcrun`) are unavailable; rely on `binary_inspect.py` with `lief` or `rabin2`, source review, and Semgrep, and document any skipped macOS checks in `coverage.gaps`.

## 1. Keychain, Data Storage, and Privacy (MASVS-STORAGE, MASVS-PRIVACY)

- **Keychain accessibility:** Search for `kSecAttrAccessible` and wrapper libraries (`KeychainAccess`, `Valet`, `SimpleKeychain`).
  - Flag `kSecAttrAccessibleAlways`, `kSecAttrAccessibleAlwaysThisDeviceOnly` (deprecated and exposed during locked boot), and `kSecAttrAccessibleAfterFirstUnlock` / `WhenUnlocked` (non-`ThisDeviceOnly` variants sync via encrypted backups or migrate to new devices).
  - Default target for interactive secrets: **`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`**.
  - **Background-fetch caveat:** If silent push notifications, `BGAppRefreshTask`, or background uploads legitimately read a token while the screen is locked, `WhenUnlockedThisDeviceOnly` returns `errSecInteractionNotAllowed` (`-25308`). In that case, document the background requirement and scope only the background-needed token to **`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`**.
  - Verify `kSecAttrSynchronizable` is `false` for device-bound tokens, and verify Keychain items are cleared on explicit logout (Keychain survives app uninstall on iOS; consider clearing stale items on first fresh launch using a `UserDefaults` marker if required by the threat model).
- **Plaintext storage:** Flag tokens, session cookies, credentials, or PII stored in `UserDefaults.standard`, SwiftUI `@AppStorage`, plist files, unencrypted SQLite/SwiftData (`ModelConfiguration`)/CoreData/Realm stores, `Caches/`, or `Documents/`.
- **iOS 18 Locked and Hidden Apps:** Confirm sensitive data is not leaked via Home Screen Widgets, Live Activities, Spotlight indexes, or App Intents while the app is locked or hidden.
- **Data protection class and backup exclusion:** Check `FileProtectionType.complete` (or `completeUnlessOpen` for background writes) and verify sensitive cached files set `URLResourceValues.isExcludedFromBackup = true`.
- **Keyboard, pasteboard, and snapshots:**
  - Flag sensitive text fields missing `isSecureTextEntry = true` (or SwiftUI `SecureField`) and check whether autocomplete/autocorrection should be disabled (`autocorrectionType = .no`) on OTP/recovery fields.
  - Flag `UIPasteboard.general` reads/writes containing secrets or PII (`MASWE-0030`); prefer `UIPasteboard.setItems(_:options:)` with `localOnly: true` and short `expirationDate` when copying sensitive values is required.
  - Verify sensitive views are masked or blurred during `applicationWillResignActive` / `sceneWillResignActive` so `SplashBoard/Snapshots/` does not persist account balances or PII (`MASWE-0005`).
- **Privacy Manifest (`PrivacyInfo.xcprivacy`, `MASVS-PRIVACY-1` / `MASWE-0070`):**
  - Confirm `PrivacyInfo.xcprivacy` exists inside the app bundle and third-party SDK frameworks that Apple covers.
  - Inspect `NSPrivacyAccessedAPITypes` for Required Reason APIs (`UserDefaults`, file timestamp, system boot time, disk space, active keyboards) and verify declared reason codes match actual usage.
  - Review `NSPrivacyTracking`, `NSPrivacyTrackingDomains`, and `NSPrivacyCollectedDataTypes` against observed SDK behavior and network traffic.

## 2. Cryptography and Biometrics (MASVS-CRYPTO, MASVS-AUTH)

- **Modern crypto APIs:** Prefer **CryptoKit** (`AES.GCM`, `ChaChaPoly`, `SHA256`, `Curve25519`) and Security framework APIs. Flag CommonCrypto calls using `kCCAlgorithmDES`, `kCCAlgorithm3DES`, `kCCAlgorithmRC4`, `kCCOptionECBMode`, `CC_MD5`, `CC_SHA1`, or static keys/IVs. Flag `arc4random` misuse where `SecRandomCopyBytes` or CryptoKit key generation applies.
- **Biometric access control (`MASWE-0020`):** Inspect `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, ...)` calls. Flag boolean-only UI gates that do not unlock a Keychain item or Secure Enclave key protected by **`SecAccessControl`** (`SecAccessControlCreateWithFlags` with `.biometryCurrentSet` or `.biometryAny` and `kSecAttrTokenIDSecureEnclave` for hardware-backed signing keys). Note that `.biometryCurrentSet` invalidates the key when Face ID or Touch ID enrollment changes.

## 3. App Transport Security and TLS (MASVS-NETWORK)

- **ATS configuration in `Info.plist`:** Flag:
  - `NSAllowsArbitraryLoads = true` (global cleartext disable).
  - `NSAllowsArbitraryLoadsInWebContent = true` when unrestricted web content handles sensitive sessions.
  - `NSAllowsLocalNetworking = true` only if unexpected outside local-device features.
  - `NSExceptionDomains` containing `NSExceptionAllowsInsecureHTTPLoads = true`, `NSExceptionMinimumTLSVersion` below `TLSv1.2`, or `NSExceptionRequiresForwardSecrecy = false` on production domains.
- **Custom TLS delegates:** Search `URLSessionDelegate`, `Alamofire`, and `WKNavigationDelegate` for `urlSession(_:didReceive:completionHandler:)` calling `completionHandler(.useCredential, URLCredential(trust: ...))` without strict trust evaluation, or `ServerTrustManager` disabling validation in release builds. Confirm `SecTrustEvaluateWithError` is used (not deprecated `SecTrustEvaluate`).
- **Certificate pinning (`MASVS-NETWORK-2`):** Note whether high-risk apps configure `NSPinnedDomains` in `Info.plist` or SPKI pinning in `URLSessionDelegate` with backup pins and expiration tracking.

## 4. Entitlements, Deep Links, and WKWebView (MASVS-PLATFORM)

- **Entitlements inspection:** For signed `.app` or extracted `.ipa` payloads on macOS, inspect actual signing entitlements rather than only the `.entitlements` source file:

```bash
codesign -d --entitlements :- /path/to/Payload/App.app
```

  On Linux (or without `codesign`), `binary_inspect.py` parses XML from `embedded.mobileprovision`. Check for:
  - `get-task-allow = true` or `com.apple.security.get-task-allow = true` (debug signing; must be `false`/absent in App Store/release builds).
  - Broad `keychain-access-groups` allowing unintended cross-app sharing.
  - `com.apple.developer.associated-domains` entries (`applinks:<domain>`) matching verified production domains.
  - Overly broad `com.apple.developer.networking.networkextension` or file-sharing (`UIFileSharingEnabled`, `LSSupportsOpeningDocumentsInPlace`) flags.
- **Universal Links vs. custom URL schemes (`MASWE-0032`):**
  - Check `CFBundleURLTypes` in `Info.plist`. Custom URL schemes (`myapp://`) can be claimed by any installed app; never trust them for OAuth callbacks, magic-link sign-in, or password resets without PKCE and validation.
  - Prefer **Universal Links** backed by `https://<domain>/.well-known/apple-app-site-association` (served over HTTPS with `application/json`, no redirects, valid `appIDs` and scoped `components`).
  - Validate every incoming URL parameter before routing, loading into a WebView, or invoking state-changing APIs.
- **`WKWebView` hardening (`MASWE-0033`):**
  - Flag legacy `UIWebView` (`MASVS-CODE-3`).
  - Inspect `WKUserContentController.add(_:name:)` message handlers for unvalidated origins or native actions exposing tokens/files.
  - Verify `allowFileAccessFromFileURLs` / `allowUniversalAccessFromFileURLs` are never forced `true` via private KVC keys.
  - Verify `WKNavigationDelegate.webView(_:decidePolicyFor:decisionHandler:)` restricts unexpected schemes and untrusted hosts.
  - Check logout flows clear **`WKWebsiteDataStore.default().removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast)`** (or use `WKWebsiteDataStore.nonPersistent()` for isolated auth/view flows).
  - Check `isInspectable = true` (iOS 16.4+) is gated to `#if DEBUG`.

## 5. App Integrity, Mach-O, and FairPlay `cryptid` (MASVS-CODE, MASVS-RESILIENCE)

- **App Attest (`DCAppAttestService`):** For high-risk endpoints (payments, account creation, abuse-prone APIs), verify whether the app integrates Apple's **App Attest** (DeviceCheck framework) with server-side attestation object and assertion verification. Note that legacy DeviceCheck bits alone do not verify app binary integrity.
- **Dependencies:** Inspect `Package.resolved`, `Podfile.lock`, and embedded `.framework`/`.xcframework` versions via `osv-scanner` or `trivy`.
- **Mach-O hardening (`MASWE-0048`):** Run `binary_inspect.py` against the `.ipa` (uses `lief`, falling back to `otool` or `rabin2`). On macOS, spot-check directly with:

```bash
otool -hv /path/to/Payload/App.app/App
otool -l /path/to/Payload/App.app/App | grep -A 4 LC_ENCRYPTION_INFO_64
otool -I -v /path/to/Payload/App.app/App | grep -E "stack_chk|objc_release"
```

  Check:
  - **PIE:** `PIE` flag set in Mach-O header (`MH_PIE`).
  - **Stack Canary:** Presence of `___stack_chk_fail` / `___stack_chk_guard`.
  - **ARC (Automatic Reference Counting):** Presence of `_objc_release` (for Objective-C/mixed binaries).
  - **NX / non-executable stack/heap:** Absence of writable+executable segments (`ALLOW_STACK_EXECUTION` unset).
  - **FairPlay `cryptid`:** In `LC_ENCRYPTION_INFO_64` (or `LC_ENCRYPTION_INFO`), `cryptid == 1` indicates App Store FairPlay DRM encryption (standard for App Store downloads; expected `0` on ad-hoc, enterprise, simulator, or developer-signed QA builds). Note this context during triage so test-flight/QA IPAs are not falsely escalated as critical vulnerabilities.
- **Logging and build flags:** Verify `print`, `NSLog`, and `os_log` do not log secrets with `.public` privacy interpolation in release builds, and confirm `SWIFT_ACTIVE_COMPILATION_CONDITIONS` does not leak `DEBUG` into Release schemes.


## Multi-Framework CVE, Taint, and Attack-Class Checks

- **Binary SBOM and CVEs (`scripts/cve_scanner.py`):** Extracts embedded `Frameworks/*.framework/Info.plist` identifiers and versions plus native Mach-O version markers into CycloneDX 1.5 (`.bullet/sbom.cdx.json`), then runs `syft`, `grype`, `trivy`, `osv-scanner`, and `cve-bin-tool` (`deep` mode).
- **Additional attack classes checked:** Custom URL schemes without matching `applinks:` in `com.apple.developer.associated-domains`, empty `PrivacyInfo.xcprivacy` stubs (all declaration arrays absent or empty), `URLComponents` query item taint into `WKWebView.load`/`evaluateJavaScript`, KVC `allowFileAccessFromFileURLs`/`allowUniversalAccessFromFileURLs`, `WKUserContentController` bridges, `kSecAttrSynchronizable` iCloud Keychain sync, `FileProtectionType.none`, weak crypto (`MD5`, `SHA1`, `DES`, `ECB`), sensitive `UIPasteboard` writes, and optional Ostorlab OXO (`--enable-oxo`).
- **Attack-chain correlation:** `normalize_findings.py` links custom URL schemes without Universal Links directly to URL-to-`WKWebView` taint hits.
