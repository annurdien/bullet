# iOS Remediation Recipes

Use these Swift and `Info.plist` fixes when resolving confirmed iOS findings in `bullet-resolve`. On Linux hosts where `xcodebuild` and `swift test` cannot verify UIKit/iOS targets, `verify_fix.py` records `patched_unverified_toolchain` with the local macOS command rather than falsely claiming `verified_fixed`.

## 1. Keychain Wrapper with Explicit Accessibility (Tier 2)

Store tokens, session keys, and credentials in Keychain instead of `UserDefaults`. Default to **`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`**. If silent push notifications or `BGAppRefreshTask` jobs read the item while locked, scope only that specific key to **`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`** and document why.

```swift
import Foundation
import Security

enum KeychainError: Error {
    case unexpectedStatus(OSStatus)
}

struct SecureKeychainStore {
    let service: String

    func save(
        _ data: Data,
        account: String,
        accessible: CFString = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    ) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: accessible,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var createQuery = query
            attributes.forEach { createQuery[$0.key] = $0.value }
            let addStatus = SecItemAdd(createQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainError.unexpectedStatus(addStatus)
            }
            return
        }
        guard updateStatus == errSecSuccess else {
            throw KeychainError.unexpectedStatus(updateStatus)
        }
    }

    func read(account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
        return result as? Data
    }

    func delete(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(status)
        }
    }
}
```

When migrating existing users from `UserDefaults` (or weaker `kSecAttrAccessible`), copy once, verify `read(account:)` returns the migrated bytes, and only then remove the old `UserDefaults` entry. Handle `errSecInteractionNotAllowed` gracefully on iOS 15+ App Prewarming so locked-device background launches do not trigger forced logouts. When switching `kSecAttrSynchronizable` from `true` to `false`, delete the old synchronizable item explicitly so stale copies do not remain in iCloud Keychain.

## 2. Biometric-Bound Keychain Item with `SecAccessControl` (Tier 2)

Replace boolean-only `LAContext` gates with a Keychain item guarded by `SecAccessControl`:

```swift
import Foundation
import Security

func saveBiometricSecret(_ data: Data, service: String, account: String) throws {
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        .biometryCurrentSet,
        &error
    ) else {
        throw error!.takeRetainedValue() as Error
    }
    let deleteQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrSynchronizable as String: false,
    ]
    let status = SecItemUpdate(deleteQuery as CFDictionary, [
        kSecValueData as String: data,
        kSecAttrAccessControl as String: access,
    ] as CFDictionary)
    if status == errSecItemNotFound {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessControl as String: access,
            kSecAttrSynchronizable as String: false,
        ]
        let addStatus = SecItemAdd(query as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw KeychainError.unexpectedStatus(addStatus)
        }
        return
    }
    guard status == errSecSuccess else {
        throw KeychainError.unexpectedStatus(status)
    }
}
```

Ensure `NSFaceIDUsageDescription` is declared in `Info.plist` (missing it causes a SIGABRT crash on Face ID devices). Avoid calling `SecItemDelete` before `SecItemAdd`, because devices without a passcode will lose the previous item permanently. `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` plus `.biometryCurrentSet` ensures the item disappears if the user removes the device passcode or enrolls new biometrics. Plan a clean fallback to password/SSO sign-in when `errSecAuthFailed` or `errSecItemNotFound` occurs.

## 3. Strict App Transport Security (`Info.plist`, Tier 1)

Remove `NSAllowsArbitraryLoads` and broad exceptions so iOS enforces TLS 1.2+ with forward secrecy by default:

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
</dict>
```

If a legacy internal or local-only integration requires a temporary exception, scope it strictly to the single domain with `NSExceptionDomains`, never globally, and track removal. For certificate pinning via `NSPinnedDomains`, coordinate backup pins and expiration dates using `escalation-playbooks.md`.

## 4. Privacy Manifest (`PrivacyInfo.xcprivacy`, Tier 2)

Add `PrivacyInfo.xcprivacy` to the app target bundle (confirm it appears in **Copy Bundle Resources**) declaring only the Required Reason APIs and data categories your app genuinely uses:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSPrivacyTracking</key>
    <false/>
    <key>NSPrivacyTrackingDomains</key>
    <array/>
    <key>NSPrivacyCollectedDataTypes</key>
    <array/>
    <key>NSPrivacyAccessedAPITypes</key>
    <array>
        <dict>
            <key>NSPrivacyAccessedAPIType</key>
            <string>NSPrivacyAccessedAPICategoryUserDefaults</string>
            <key>NSPrivacyAccessedAPITypeReasons</key>
            <array>
                <string>CA92.1</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
```

Verify every reason code (such as `CA92.1` for app-only `UserDefaults` access) against Apple's current Required Reason API documentation and audit bundled third-party SDKs for their own manifests before App Store submission.

## 5. `WKWebView` Hardening and Logout Wipe (Tier 1 / Tier 2)

Restrict navigation hosts/schemes, gate Web Inspector to `#if DEBUG`, and wipe persisted website data on logout:

```swift
import WebKit

final class HardenedWebViewDelegate: NSObject, WKNavigationDelegate {
    private let allowedHosts: Set<String>

    init(allowedHosts: Set<String>) {
        self.allowedHosts = Set(allowedHosts.map { $0.lowercased() })
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url,
              url.scheme?.lowercased() == "https",
              let host = url.host?.lowercased(),
              allowedHosts.contains(host) else {
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }
}

func makeHardenedWebView(nonPersistent: Bool = false) -> WKWebView {
    let config = WKWebViewConfiguration()
    config.websiteDataStore = nonPersistent ? .nonPersistent() : .default()
    let webView = WKWebView(frame: .zero, configuration: config)
    #if DEBUG
    if #available(iOS 16.4, *) {
        webView.isInspectable = true
    }
    #endif
    return webView
}

func clearWebViewDataOnLogout(completion: (() -> Void)? = nil) {
    let store = WKWebsiteDataStore.default()
    let types = WKWebsiteDataStore.allWebsiteDataTypes()
    store.removeData(ofTypes: types, modifiedSince: .distantPast) {
        completion?()
    }
}
```

## 6. App Switcher Snapshot Masking (Tier 2)

Mask sensitive screens before iOS captures the `SplashBoard` thumbnail when the app moves to the background (`SceneDelegate`):

```swift
import UIKit

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private var privacyOverlay: UIVisualEffectView?

    func sceneWillResignActive(_ scene: UIScene) {
        guard let window = window, privacyOverlay == nil else { return }
        let overlay = UIVisualEffectView(effect: UIBlurEffect(style: .systemMaterial))
        overlay.frame = window.bounds
        overlay.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        window.addSubview(overlay)
        privacyOverlay = overlay
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        privacyOverlay?.removeFromSuperview()
        privacyOverlay = nil
    }
}
```

For SwiftUI apps, observe `@Environment(\.scenePhase)` and overlay a solid or blurred privacy view whenever `scenePhase != .active`.

## 7. Verification

```bash
python3 scripts/verify_fix.py verify \
  --findings /path/to/target/.bullet/bullet-findings.json \
  --finding-id BLT-0002 \
  --project /path/to/target \
  --files ios/App/Info.plist ios/App/PrivacyInfo.xcprivacy \
  --snapshot-dir /path/to/target/.bullet/snapshots/BLT-0002
```

## 8. Universal Links, WKWebView Bridges, Pasteboard, Logs, and CVEs

- **Custom URL schemes (`ios_url_scheme_without_universal_links`, `bullet-ios-url-scheme-to-webview-taint`):** Add verified `applinks:` domains under `com.apple.developer.associated-domains` and host `apple-app-site-association` on your server. Validate URL scheme (`https`) and host before calling `WKWebView.load` or `evaluateJavaScript`.
- **WKWebView KVC and JS bridges (`bullet-ios-wkwebview-file-access-kvc`, `bullet-ios-wkwebview-js-bridge`):** Remove `setValue(true, forKey: "allowFileAccessFromFileURLs")` and `allowUniversalAccessFromFileURLs`. Inside `userContentController(_:didReceive:)`, verify `message.frameInfo.securityOrigin.host` against an explicit HTTPS allowlist.
- **Keychain sync and file protection (`bullet-ios-keychain-icloud-sync`, `bullet-ios-file-protection-none`):** Keep `kSecAttrSynchronizable` set to `false` for device-bound tokens, and use `FileProtectionType.complete` or `completeUnlessOpen` instead of `.none`.
- **Pasteboard and logs (`bullet-ios-pasteboard-sensitive`, `bullet-ios-sensitive-log`):** Avoid copying passwords, OTPs, or tokens to `UIPasteboard.general`; if required, use `setItems` with `.localOnly: true` and a short `.expirationDate`. Remove secrets and `%{public}` markers from `NSLog`, `print`, and `os_log`.
- **Empty privacy manifest (`ios_privacy_manifest_empty`):** Fill `NSPrivacyAccessedAPITypes`, `NSPrivacyCollectedDataTypes`, and `NSPrivacyTrackingDomains` rather than shipping an empty `PrivacyInfo.xcprivacy` file.
- **CVEs (`cve:*`):** Update CocoaPods, Swift Package Manager dependencies, and embedded `.framework` SDKs flagged in `.bullet/sbom.cdx.json`.
