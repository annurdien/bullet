# Tier 3 Escalation Playbooks

Bullet never auto-patches Tier 3 findings (`tier-3-human`). These issues involve live credentials, backend architecture, certificate lifecycle, or cryptographic attestation that can break production traffic if edited blindly. Mark each finding `escalated` in `.bullet/bullet-findings.json`, tailor the matching playbook below to the repository's exact files and services, and hand it to engineering, security, and operations owners.

## 1. Secret Rotation and Git History Purge

Use when a live API key, private key, service-account JSON, signing keystore, or webhook secret is committed in source code or bundled into a released APK/IPA.

### Why deleting the line is not enough

Any credential shipped in a binary or committed to git history remains exposed. Anyone with the old commit SHA or an archived APK/IPA can extract it.

### Action sequence

1. **Assess exposure scope:** Check commit date, repo visibility, CI artifact retention, and app store releases carrying the secret. Record only redacted prefixes and SHA-256 digests (`prefix...suffix (sha256:<first12>)`) in tickets and reports.
2. **Issue replacement credential:** Generate a new key/token in the provider console with least-privilege scopes (separate keys for staging and production).
3. **Move secret server-side (preferred):** If the client does not truly need the credential, stop shipping it in mobile builds and follow Playbook 2 below.
4. **Update consumers and verify:** Roll out the replacement via server secret manager or CI environment variables, and monitor error rates until all active traffic shifts.
5. **Revoke the exposed credential:** Disable and delete the leaked key after cutover (immediately if abuse logs show active unauthorized use). Check provider audit logs for anomalous calls during the exposure window.
6. **Purge git history (when repository history is retained or shared):** Coordinate a team freeze, run `git filter-repo` to drop the file or replace the secret string, force-push rewritten refs, expire reflogs, and require all developers and CI caches to re-clone. Note: rewriting history does not recall already-downloaded app binaries or forks.
7. **Prevent recurrence:** Add `gitleaks` in pre-commit and CI checks, and keep `.env`, `*.jks`, `*.keystore`, `*.p12`, and service-account JSON files in `.gitignore`.

### Verification criteria

- Old credential returns HTTP `401`/`403` when tested by the service owner.
- Provider audit logs reviewed for the exposure window.
- `gitleaks detect` reports zero matches on the current tree and rewritten history.

## 2. Migrating Client Secrets to a Backend Proxy

Use when a mobile app calls a third-party paid or privileged API (LLM APIs, SMS/email gateways, payment secret keys, private storage credentials) directly using an embedded secret.

### Why obfuscation fails

R8, Swift stripping, Hermes bytecode, and Flutter `--obfuscate` cannot hide credentials from static string recovery (`jadx`, `Blutter`, `hermes-dec`) or controlled-device network inspection (`reFlutter`, proxy tools).

### Architecture change

```text
Before:  Mobile App --[secret key]--> Third-Party API
After:   Mobile App --[short-lived user session]--> Your Backend Proxy --[secret key from vault]--> Third-Party API
```

### Action sequence

1. **Create a scoped backend endpoint** (for example, `POST /v1/assistant/complete`) hosted behind your existing API gateway or serverless function.
2. **Enforce auth, schema validation, and rate limits:** Require a valid user session JWT/cookie, validate request parameters server-side (never forward arbitrary raw URLs or prompts without policy checks), and apply per-user and per-IP quotas.
3. **Store provider keys in a secret manager** (AWS Secrets Manager, GCP Secret Manager, HashiCorp Vault, or platform equivalent) with automatic rotation support.
4. **Update the mobile client** to call your backend endpoint using the user's existing authenticated session instead of holding the third-party key.
5. **Decommission old mobile builds** once traffic drops off (or enforce minimum supported app version headers if the leaked key must be revoked immediately).

### Verification criteria

- Decompiled APK/IPA strings and `.env` assets contain zero third-party secret keys.
- Unauthenticated or quota-exceeded calls to the new proxy endpoint fail closed (`401`/`429`).

## 3. Safe SSL/TLS Certificate Pinning Rollout

Use for `MASVS-NETWORK-2` requirements (fintech, healthcare, high-risk enterprise apps) where an uncoordinated pin update risks bricking every installed client when a certificate rotates.

### Mandatory preconditions before enabling hard pinning

- Pin **SPKI (Subject Public Key Info) SHA-256 hashes**, not full leaf certificates, or pin the issuing CA/intermediate if your PKI rotates leaf keys frequently.
- Ship **at least one primary pin plus one offline backup key pin** generated from a separately stored backup CSR/key.
- Set a **pin expiration date** (`<pin-set expiration="YYYY-MM-DD">` on Android) so older app versions fail open rather than locking users out forever if a key compromise forces emergency rotation. On iOS, `NSPinnedDomains` in `Info.plist` has **no built-in expiration field**, so pinning an unbacked leaf or short-lived CA risks permanently bricking older app versions until users update. Always pin long-lived SPKI/CA hashes with at least one offline backup pin on iOS.
- Maintain a **remote kill-switch / minimum-version gate** (or staged rollout) so ops can diagnose failures quickly.
- Remember **Flutter `dart:io` caveat:** Flutter's Dart HTTP stack uses BoringSSL inside `libflutter.so`/`Flutter.framework` and ignores Android `network_security_config.xml` and iOS `NSPinnedDomains` for Dart sockets. Pinning for Dart traffic must be configured inside the Dart `SecurityContext` or routed through a native pinned client plugin.

### Phased rollout

1. **Inventory endpoints:** Confirm ownership of every pinned domain (never pin third-party CDN or SaaS domains whose rotation schedule you do not control).
2. **Report-only phase:** Deploy pin validation in report/telemetry mode first so failed pin checks log metrics without dropping requests.
3. **Canary enforcement:** Enable hard enforcement for a small percentage of users across both iOS and Android, watching TLS handshake failure rates by OS version and carrier.
4. **Calendar alerts and runbook:** Track certificate renewal and `<pin-set expiration>` dates at least 60 and 30 days ahead, and test backup-key cutover in staging before touching production.

### Verification criteria

- Staging connection with a valid primary cert succeeds.
- Staging connection with the backup key cert succeeds.
- Staging connection with an untrusted test CA fails closed and triggers telemetry.
- Expiry alert is recorded in the team's monitoring calendar.

## 4. Play Integrity API (Android) and App Attest (iOS) Server-Side Verification

Use when an app relies on deprecated SafetyNet Attestation, client-only root/jailbreak booleans, or needs assurance that API requests come from an untampered official app binary on a genuine device.

### Core rule

Client-side verdicts alone can be spoofed or ignored on a compromised device. Generate a **single-use server nonce**, send it to the client to sign/attest, and verify the returned token **on your backend server** before trusting it.

### Android: Google Play Integrity API (replaces deprecated SafetyNet)

1. Remove `SafetyNet.getClient` / `play-services-safetynet` dependencies and link your Google Cloud project in Play Console.
2. Backend issues a fresh cryptographically random challenge per sensitive operation.
3. Client calls **`StandardIntegrityManager`** (passing `requestHash` bound to the HTTP request) or the legacy **Classic API** (`nonce` for low-frequency checks), then posts the integrity token to your backend.
4. Backend verifies the token via Google's server API (or decrypts/verifies using Play Integrity keys), checking:
   - `requestDetails.requestPackageName` matches your exact package ID.
   - `requestDetails.requestHash` (Standard API) or `requestDetails.nonce` (Classic API) matches the issued challenge and is unexpired/unused.
   - `appIntegrity.appRecognitionVerdict == PLAY_RECOGNIZED`.
   - `deviceIntegrity.deviceRecognitionVerdict` matches your policy (`MEETS_DEVICE_INTEGRITY` at minimum; enforce stronger tiers only if your user base supports it).
5. Define a grace/fallback path for legitimate users on custom ROMs, degraded Play Services, or transient network failures instead of hard-blocking without support recourse.

### iOS: App Attest (`DCAppAttestService`)

1. Client checks `DCAppAttestService.shared.isSupported`, calls `generateKey`, requests a one-time challenge from your backend, and runs `attestKey(keyId, clientDataHash:)`.
2. Backend verifies Apple's CBOR attestation object: certificate chain to Apple App Attest Root CA, `rpIdHash` matching `<TeamID>.<BundleID>`, nonce/challenge match, and key receipt metadata; then stores the public key and initial counter (`0`).
3. On subsequent sensitive requests, client calls `generateAssertion(keyId, clientDataHash:)` over a fresh challenge + request payload.
4. Backend verifies the assertion signature against the stored public key, checks that the assertion counter **strictly increases** (blocking replays), and ties the request to the authenticated user session.
5. Plan for `isSupported == false` (simulators, older hardware, some enterprise setups) and transient Apple server outages.

### Verification criteria

- Replayed token/assertion fails server verification.
- Mismatched package name / bundle ID / nonce fails server verification.
- Modified/debug-signed test build is rejected (or routed to the configured risk-scoring action) by the backend.
