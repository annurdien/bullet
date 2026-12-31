import Foundation
import WebKit
import LocalAuthentication

func badStorage(token: String) {
  // ruleid: bullet-ios-userdefaults-sensitive-data
  UserDefaults.standard.set(token, forKey: "access_token")
}

func badBiometric(ctx: LAContext) async {
  // ruleid: bullet-ios-lacontext-boolean-auth-gate
  let _ = try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock")
}

func badInspectable(wv: WKWebView) {
  // ruleid: bullet-ios-wkwebview-inspectable
  wv.isInspectable = true
}

func badICloudSync() -> [String: Any] {
  return [
    // ruleid: bullet-ios-keychain-icloud-sync
    kSecAttrSynchronizable as String: true
  ]
}
