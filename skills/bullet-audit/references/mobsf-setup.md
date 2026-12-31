# MobSF Setup and Operations Guide

MobSF (Mobile Security Framework) is Bullet's primary static and Android dynamic analysis engine. Run it locally bound to loopback so uploaded binaries, source archives, and scan reports never leave your workstation.

## Quick Start with Kiri (Recommended on macOS Without Docker)

If Docker Desktop is not installed on macOS, use **Kiri** (`https://runkiri.com/`), a lightweight Docker-compatible container runtime (or run the `bullet-setup` skill to install it with your approval):

```bash
brew install --cask libracoder/kiri/kiri
kiri start
export MOBSF_API_KEY="$(openssl rand -hex 32)"
kiri compose -f docker-compose.mobsf.yml up -d
```

## Quick Start with Docker

Generate a strong API key and launch MobSF bound to `127.0.0.1:8000` only:

```bash
export MOBSF_API_KEY="$(openssl rand -hex 32)"
docker run -d --name bullet-mobsf \
  -p 127.0.0.1:8000:8000 \
  -e MOBSF_API_KEY="$MOBSF_API_KEY" \
  -v mobsf_data:/home/mobsf/.MobSF \
  opensecurity/mobile-security-framework-mobsf:${MOBSF_IMAGE_TAG:-v4.4.6}
```

Never publish MobSF with `-p 8000:8000` on an untrusted network. Binding to `127.0.0.1:8000:8000` blocks external interfaces from reaching the REST API or uploaded APKs and IPAs.

## Docker Compose Setup

Bullet ships `docker-compose.mobsf.yml` at the repository root with the same loopback-only binding and persistent volume:

```yaml
services:
  mobsf:
    image: opensecurity/mobile-security-framework-mobsf:${MOBSF_IMAGE_TAG:-v4.4.6}
    container_name: bullet-mobsf
    restart: unless-stopped
    ports:
      - "127.0.0.1:8000:8000"
    environment:
      - MOBSF_API_KEY=${MOBSF_API_KEY:?Set MOBSF_API_KEY in environment or .env}
    volumes:
      - mobsf_data:/home/mobsf/.MobSF

volumes:
  mobsf_data:
```

Create a `.env` file (or export the variable in your shell) before starting Compose:

```bash
export MOBSF_API_KEY="$(openssl rand -hex 32)"
docker compose -f docker-compose.mobsf.yml up -d
```

Keep `.env` out of version control. Confirm `preflight.py` and `mobsf_client.py` read `MOBSF_API_KEY` from the environment instead of passing `--api-key` on the command line, which exposes the key in shell history and process listings.

If you point Bullet at a non-default loopback port or local reverse proxy, set `MOBSF_URL`:

```bash
export MOBSF_URL="http://127.0.0.1:8000"
```

## Verifying Connectivity and Running Scans

Run preflight first to confirm MobSF reachability and authentication alongside installed local CLI tools:

```bash
python3 scripts/preflight.py --target /path/to/app
python3 scripts/mobsf_client.py health
```

Run a static scan against a binary artifact (`.apk`, `.aab`, `.xapk`, `.apks`, `.ipa`) or a source directory (automatically zipped by `mobsf_client.py`):

```bash
python3 scripts/mobsf_client.py static-scan \
  --file /path/to/app.apk \
  --out /path/to/target/.bullet/raw \
  --max-findings 200
```

Useful `static-scan` flags:

- `--re-scan`: force MobSF to re-analyze an already uploaded MD5 hash.
- `--save-raw`: also write unredacted `mobsf-raw-report.json` and `mobsf-scorecard.json` (leave off by default to minimize sensitive data on disk).
- `--cleanup`: delete the scan from MobSF immediately after writing `mobsf-distilled.json`.
- `--timeout <seconds>`: HTTP request timeout (default `120.0`).

To delete an older scan from MobSF manually:

```bash
python3 scripts/mobsf_client.py cleanup --hash <md5-scan-hash>
```

`mobsf_client.py` automatically sends both `Authorization` and `X-Mobsf-Api-Key` headers for compatibility across MobSF v3 and v4 deployments, and distills large raw JSON responses into a token-bounded `mobsf-distilled.json` with redacted secrets.

## Wiring MobSF Dynamic Analysis (Android Emulator)

MobSF Dynamic Analyzer tests Android runtime behavior against a connected emulator or dedicated test device. Use only non-production devices and test accounts covered by written authorization.

1. Start an Android emulator (API 29 to 34 `arm64-v8a` image on Apple Silicon Macs, or `x86_64` on Intel/Linux, without production personal data; a writable system or userdebug image is needed for MobSF instrumentation and root CA setup).
2. Confirm `adb` sees the emulator on the host:

```bash
adb devices
```

3. Expose the emulator identifier to the MobSF container via `MOBSF_ANALYZER_IDENTIFIER` (for Docker Desktop on macOS or Windows, `host.docker.internal:5555` after running `adb tcpip 5555` on the emulator; on Linux, use host networking carefully or a dedicated bridge pointing to the emulator port). Restart the container after changing the environment variable.
4. Confirm MobSF detects the running emulator and lists installed apps:

```bash
python3 scripts/mobsf_client.py dynamic-status
```

5. Run dynamic analysis through Bullet's authorization-gated wrapper (preferred over calling `dynamic-run` directly):

```bash
python3 scripts/dynamic_probe.py \
  --mode mobsf \
  --authorized \
  --hash <md5-scan-hash> \
  --out /path/to/target/.bullet/raw/dynamic-mobsf.json
```

If you need to skip `/api/v1/android/tls_tests` (for example, on an isolated offline environment), add `--skip-tls-tests`. See `dynamic-dast-playbook.md` for full defensive runtime checks.

## When to Choose Local CLI Fallback

MobSF is the default recommendation, but local CLI fallback is appropriate when:

- Docker is unavailable or disallowed on the audit machine or CI runner.
- The target contains confidential code or keys and local policy forbids uploading artifacts even to a containerized service.
- You need a fast pre-commit or PR diff check across source files without booting a JVM/Docker analyzer.
- You are auditing an iOS `.ipa` or Swift repository on macOS where `otool`, `codesign`, `plutil`, `xcrun simctl`, and `semgrep` provide faster native inspection.
- `mobsf_client.py health` reports `unreachable` or authentication failure and the user confirms proceeding locally.

When running in local CLI fallback mode, combine:

- `python3 scripts/binary_inspect.py --file <artifact> --out <target>/.bullet/raw/binary-findings.json --work <target>/.bullet/work` for `.apk`, `.aab`, `.xapk`, `.apks`, and `.ipa` archives.
- `semgrep` with bundled `assets/semgrep/` rules (plus `mobsfscan` if installed).
- `gitleaks` or `trufflehog --no-verification` for secret detection.
- `trivy` or `osv-scanner` for dependency advisories.

Record every skipped engine (`mobsf_static: false`, `mobsf_dynamic: false`) in `.bullet/bullet-findings.json` under `coverage.gaps` so report readers see the exact audit boundary.

## Troubleshooting Common Issues

- **HTTP 401 or rejected API key:** Check that `MOBSF_API_KEY` in your shell matches the value passed when creating `bullet-mobsf`. If the container created its own key on first boot, read the printed key from `docker logs bullet-mobsf` or recreate the container with an explicit `MOBSF_API_KEY`.
- **Connection refused on `127.0.0.1:8000`:** Confirm the container is running with `docker ps --filter name=bullet-mobsf` and wait for Gunicorn startup logs before retrying `health`.
- **Read timeout on large APKs or source zips:** Increase `--timeout 300`. Check that `node_modules/`, `build/`, `.gradle/`, and `Pods/` are excluded when scanning source directories.
- **Stale `dynamic-status` output:** Restart the Android emulator, confirm `adb devices` shows `device` (not `offline` or `unauthorized`), then restart `bullet-mobsf`.
- **Disk growth in `mobsf_data`:** Run `python3 scripts/mobsf_client.py cleanup --hash <hash>` after each engagement or prune unused scans in the MobSF web UI.
