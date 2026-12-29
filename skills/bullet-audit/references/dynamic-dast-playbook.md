# Defensive Dynamic Analysis Playbook (MASTG v2.0.0)

Use this playbook to verify high-risk mobile findings at runtime using strictly defensive telemetry. Bullet never generates exploit payloads, patches third-party binaries, or supplies copy-paste Frida bypass scripts for SSL pinning, auth, or root detection.

## 1. Mandatory Authorization Gate

Before running any dynamic command, confirm all four items with the user:

1. Written authorization exists for the target package/bundle ID and every staging endpoint it calls.
2. Testing runs against a dedicated emulator, simulator, or test device with no personal production data.
3. All credentials are dedicated test accounts (never real customer accounts).
4. Traffic capture targets staging or authorized QA environments only.

`dynamic_probe.py` enforces this boundary in code by requiring `--authorized`; without it, the script exits with code `2`.

## 2. Mode 1: MobSF Dynamic Analyzer (Android Primary)

Use MobSF Dynamic after completing a static upload (`mobsf-setup.md`). Confirm the emulator is online first:

```bash
python3 scripts/mobsf_client.py dynamic-status
```

Run the defensive runtime probe (checks activities, runtime logs, storage, and `/api/v1/android/tls_tests`):

```bash
python3 scripts/dynamic_probe.py \
  --mode mobsf \
  --authorized \
  --hash <md5-scan-hash> \
  --out /path/to/target/.bullet/raw/dynamic-mobsf.json
```

Useful options:

- `--mobsf-url <url>`: override `MOBSF_URL` (default `http://127.0.0.1:8000`).
- `--timeout <seconds>`: request timeout (default `120.0`).
- `--skip-tls-tests`: skip `/api/v1/android/tls_tests` when testing inside an offline lab.

## 3. Mode 2: Local `adb` Inspection (Android Fallback)

When MobSF Dynamic is unavailable, collect defensive runtime telemetry from a connected emulator or test device running a debuggable QA build:

```bash
python3 scripts/dynamic_probe.py \
  --mode android-adb \
  --authorized \
  --package com.example.app \
  --out /path/to/target/.bullet/raw/dynamic-adb.json
```

Pass `--serial <device-id>` when more than one device appears in `adb devices`. `dynamic_probe.py` runs bounded subprocess checks (default `20.0`s timeout, max `2000` log lines by default) covering:

- **`logcat` secret/PII scan:** Searches recent app log lines for bearer tokens, JWTs, API key patterns, passwords, and sensitive identifiers (`MASVS-STORAGE-2` / `MASWE-0006`).
- **Sandbox storage (`run-as`):** For debuggable builds, inspects `shared_prefs/`, SQLite databases, and private files for plaintext credentials or tokens (`MASVS-STORAGE-1` / `MASWE-0001`).
- **Package state (`dumpsys package`):** Records exported components, permissions, backup flags, and debuggable runtime state.
- **Window flag check (`FLAG_SECURE`):** Verifies whether sensitive visible activities set `FLAG_SECURE` to block screenshots and recents thumbnails (`MASWE-0005`).

Note: `run-as` fails cleanly on non-debuggable release builds; record that limit in `coverage.gaps` rather than treating it as a clean pass.

Manual defensive spot-checks (read-only):

```bash
adb shell dumpsys window windows | grep -E "mCurrentFocus|FLAG_SECURE"
adb shell dumpsys package com.example.app | grep -E "flags=|allowBackup|debuggable"
```

## 4. Mode 3: Local iOS Simulator Inspection (`xcrun simctl`)

On macOS with Xcode Simulator booted and a QA build installed:

```bash
python3 scripts/dynamic_probe.py \
  --mode ios-simctl \
  --authorized \
  --bundle-id com.example.app \
  --device booted \
  --out /path/to/target/.bullet/raw/dynamic-ios.json
```

Pass `--container-dir <path>` to inspect an already pulled sandbox directory offline (works on Linux too). Checks cover:

- `Library/Preferences/*.plist`: plaintext tokens, session identifiers, or PII (`MASWE-0001`).
- `Library/Caches/` and `Documents/`: unencrypted SQLite databases or cached API responses containing secrets.
- `Library/SplashBoard/Snapshots/`: app switcher screenshots revealing sensitive screen contents when backgrounded (`MASWE-0005`).
- Bounded simulator unified log check (`log show`) for leaked tokens or URL query secrets.

Reminder: iOS Simulator builds are unsigned for FairPlay and do not test hardware Secure Enclave behavior; note that verification gap when testing `SecAccessControl` biometrics or App Attest.

## 5. Mode 4: Manual Staging Proxy Capture (`mitmproxy`) + Offline HAR Analysis

Bullet never alters OS proxy settings automatically. When you want to verify network behavior against a **staging** API you control:

1. Start `mitmproxy` or `mitmdump` bound to a controlled interface on your lab network:

```bash
mitmdump -w staging-session.mitm --set hardump=staging-session.har
```

2. Point your test emulator or QA device proxy at the lab host, and install the `mitmproxy` CA certificate **only on the staging test device** (or inside a debug build's `<debug-overrides>` in `network_security_config.xml`). Do not ship user-CA trust in release builds.
3. Exercise core test-account flows (login, token refresh, profile read, checkout/action, logout) to record traffic into `staging-session.har`.
4. Stop `mitmdump`, reset the test device proxy, and remove the test CA from the device.
5. Run Bullet's offline HAR analyzer:

```bash
python3 scripts/dynamic_probe.py \
  --mode proxy-check \
  --authorized \
  --har /path/to/staging-session.har \
  --out /path/to/target/.bullet/raw/dynamic-har.json
```

`proxy-check` flags:

- Cleartext `http://` requests to non-loopback hosts (`localhost`, `127.0.0.1`, `::1`, and `10.0.2.2` are excluded as emulator loopback).
- Sensitive credentials, tokens, emails, or session IDs placed in URL query strings (which leak into proxy logs, server access logs, and referrers).
- Missing `Secure` / `HttpOnly` / restrictive `SameSite` flags on session cookies.
- Unencrypted credential fields or excessive PII returned in responses (redacted in persisted outputs).

Delete the raw `.har` file after finalization unless `--keep-raw` is explicitly needed under secure storage controls, because HAR captures contain live test session headers.

## 6. False-Positive Triage Methodology

Before confirming a dynamic finding in Pass 2 (`normalize_findings.py --phase finalize --triage <overlay.json>`):

1. **Confirm build type:** Is the issue reproducible only on a `debug` / QA build (for example, `run-as` working, debug CA accepted via `<debug-overrides>`, or `FLAG_SECURE` disabled for QA screenshots)? Downgrade or mark `false_positive` with rationale citing the exact Gradle/Xcode build condition.
2. **Confirm host reachability:** Ignore `http://10.0.2.2` or `http://localhost` development callbacks that cannot ship in release configs; verify the release base URL config in source.
3. **Verify secret validity without calling third-party APIs:** Check entropy, naming, format, and usage site. Never enable live credential validation against production providers unless explicitly authorized.
4. **Match runtime evidence to source:** Link every dynamic finding to its owning file/symbol when source is available so `bullet-resolve` can patch the root cause instead of treating symptoms.
5. **Preserve unverified gaps honestly:** If TLS pinning stopped proxy inspection on a staging release build (a positive signal) or `run-as` was blocked on a release APK, document that outcome in `coverage.gaps` and set triage status to `needs_manual_check` where runtime behavior remains unobserved.
