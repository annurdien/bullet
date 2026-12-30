# React Native and Capacitor Remediation Guide

Use these fixes for confirmed React Native, Expo, and Capacitor findings. Keep edits small, apply `snapshot` before changing files, and verify fixes with `verify_fix.py`.

## Storage and Secrets

- **Insecure `AsyncStorage` / `localStorage` tokens (`bullet-rn-async-storage-sensitive`):** Move tokens, passwords, and API keys to `expo-secure-store`, `react-native-keychain`, or native Keystore/Keychain storage. Delete legacy plaintext keys after migration.
- **Hardcoded secrets (`bullet-rn-hardcoded-secret`):** Never embed cloud keys or live tokens in JS/TS or Hermes bundles. Rotate exposed keys with the provider and move privileged calls behind a backend API (Tier 3).

## WebView and Deep Links

- **WebView file access (`bullet-rn-webview-file-access`):** Set `allowFileAccess={false}`, `allowFileAccessFromFileURLs={false}`, and `allowUniversalAccessFromFileURLs={false}` on `react-native-webview`.
- **Wildcard origins and mixed content (`bullet-rn-webview-wildcard-origin`):** Replace `originWhitelist={['*']}` with explicit `https://` domains you own, and set `mixedContentMode="never"`.
- **Unvalidated deep links (`bullet-rn-deeplink-unvalidated-taint`):** Parse incoming URLs from `Linking` or Capacitor `appUrlOpen`, verify `protocol === "https:"` and check `hostname` against an exact allowlist before opening WebViews or running navigation.
- **`eval` and `dangerouslySetInnerHTML` (`bullet-rn-eval-or-dangerous-html`):** Replace dynamic code execution with safe data parsing (`JSON.parse`) and sanitized components.

## Transport and Logs

- **Disabled TLS check (`bullet-rn-tls-reject-unauthorized-disabled`):** Remove `NODE_TLS_REJECT_UNAUTHORIZED = "0"` and fix certificate trust properly.
- **Cleartext HTTP (`bullet-rn-cleartext-http-url`):** Switch non-local endpoints to `https://`.
- **Capacitor config (`bullet-capacitor-cleartext-or-wildcard-nav`):** Set `server.cleartext` to `false` and narrow `server.allowNavigation` to explicit HTTPS hosts.
- **Sensitive console logs (`bullet-rn-sensitive-console-log`):** Strip tokens, passwords, and API keys from `console.*` calls, and disable debug logs in release builds.

## Verification

Run the project's typecheck/test command (for example `npm test` or `npx tsc --noEmit`) alongside `python3 scripts/verify_fix.py verify`.
