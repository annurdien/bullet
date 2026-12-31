# React Native, Expo, and Capacitor Remediation Guide

Use these fixes for confirmed React Native, Expo, and Capacitor findings. Keep edits small, run `snapshot` before changing files, and verify fixes with `verify_fix.py`.

## Storage and Secrets

- **Insecure `AsyncStorage`, `localStorage`, `@capacitor/preferences`, or unencrypted MMKV:** Move tokens, passwords, and API keys to `expo-secure-store`, `react-native-keychain`, or native Keystore/Keychain plugins. Remember `expo-secure-store` enforces a 2048-byte limit per item; store large payloads in encrypted MMKV with a random key stored in Keystore/Keychain.
- **Accessibility defaults:** Set `SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY` or `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY` instead of `ALWAYS`.
- **Hardcoded secrets (`bullet-rn-hardcoded-secret`):** Never embed cloud keys or live tokens in JS/TS or Hermes bundles. Rotate exposed keys with the provider and move privileged calls behind a backend API (Tier 3).

## Expo CNG and React Native New Architecture

- **Expo Continuous Native Generation (CNG):** Do not hand-edit `android/` or `ios/` directly when using `expo prebuild`, because regenerating native folders wipes manual edits. Apply manifest, `Info.plist`, and NSC changes through Expo Config Plugins in `app.json` / `app.config.ts`.
- **NativeModules and TurboModules:** Validate all inputs crossing JS-to-native bridges (`@ReactMethod`, TurboModule specs, Capacitor `@PluginMethod`). Never expose generic shell, SQL, or file-read bridge methods.

## WebView and Deep Links

- **WebView file access (`bullet-rn-webview-file-access`):** Explicitly set `allowFileAccess={false}`, `allowFileAccessFromFileURLs={false}`, and `allowUniversalAccessFromFileURLs={false}` (avoid JSX shorthand booleans). Disable `webviewDebuggingEnabled` in release builds.
- **Wildcard origins and mixed content (`bullet-rn-webview-wildcard-origin`):** Replace `originWhitelist={['*']}` (including multi-item arrays containing `'*'`) with explicit `https://` domains you own, and set `mixedContentMode="never"`.
- **Unvalidated deep links (`bullet-rn-deeplink-unvalidated-taint`):** Parse incoming URLs from `Linking` or Capacitor `appUrlOpen`, verify `protocol === "https:"`, and check `hostname` against an exact allowlist before opening WebViews or running navigation.
- **`eval` and `dangerouslySetInnerHTML` (`bullet-rn-eval-or-dangerous-html`):** Replace dynamic code execution with safe parsing (`JSON.parse`). Sanitize unavoidable HTML via `DOMPurify.sanitize()`.

## Capacitor Config and Sync

- **Config hardening (`bullet-capacitor-cleartext-or-wildcard-nav`):** Set `server.cleartext` to `false`, remove dev `server.url` from production builds, disable `android.allowMixedContent` and `android.webContentsDebuggingEnabled`, and narrow `server.allowNavigation` to explicit HTTPS hosts.
- **Sync after config changes:** Run `npx cap sync` after changing `capacitor.config.*` or native plugins so Android and iOS projects match.

## Transport and Logs

- **Cleartext HTTP (`bullet-rn-cleartext-http-url`):** Switch non-local endpoints to `https://`. Native TLS trust is controlled by Android NSC and iOS ATS (not `NODE_TLS_REJECT_UNAUTHORIZED`).
- **Sensitive console logs (`bullet-rn-sensitive-console-log`):** Strip tokens, passwords, and API keys from `console.*` calls, and disable debug logs in release builds.

## Verification

Run the project's typecheck/test command (for example `npm test` or `npx tsc --noEmit`, with `CI=true`) alongside `python3 scripts/verify_fix.py verify`.
