# Bullet Tool Matrix and Install Guide

Use this guide to see which tools Bullet uses, what each tool adds to scan depth, and how to install them on macOS or Linux.

## Container Runtime (Required for MobSF)

MobSF runs in a local container bound to `127.0.0.1:8000`.

- **macOS without Docker:** Install **Kiri** (`https://runkiri.com/`), a fast, lightweight Docker-compatible runtime:
  ```bash
  brew install --cask kiri
  kiri start
  ```
  Run MobSF with `kiri compose -f assets/docker-compose.mobsf.yml up -d`.
- **macOS or Linux with Docker:** Run `docker compose -f assets/docker-compose.mobsf.yml up -d`.
- **Linux without Docker:** Install Docker Engine from `https://docs.docker.com/engine/install/`.

## Tool Profiles

| Profile | Tools Included | Best For |
| --- | --- | --- |
| `minimal` | Container runtime (`kiri` or `docker`), `semgrep`, `gitleaks`, `apktool` | Fast first audit with MobSF plus source rules and manifest decoding. |
| `standard` | `minimal` + `jadx`, `trivy`, `osv-scanner`, `bundletool`, `rabin2`, `readelf`, `lief`, PDF engine | Deep source, binary, dependency, and report checks. |
| `full` | `standard` + `trufflehog`, `mitmproxy`, `adb` | Full static and authorized dynamic device testing. |

## What Each Tool Adds

| Tool | What It Does | macOS (`brew` / `pip3`) | Linux Note |
| --- | --- | --- | --- |
| `kiri` | Runs MobSF and Docker Compose files on macOS in a light VM | `brew install --cask kiri` | Not needed; use Docker Engine |
| `semgrep` | Scans Kotlin, Java, Swift, Objective-C, and Dart code with Bullet rules | `brew install semgrep` | `pip3 install --user semgrep` |
| `gitleaks` | Finds hardcoded keys and tokens in source and git history | `brew install gitleaks` | Download release binary |
| `trufflehog` | Adds extra secret detection (always run with `--no-verification`) | `brew install trufflehog` | Download release binary |
| `apktool` | Decodes Android binary XML manifests and resource files | `brew install apktool` | `sudo apt-get install -y apktool` |
| `jadx` | Decompiles APK/DEX bytecode for deeper review when source is absent | `brew install jadx` | Download release zip |
| `bundletool` | Extracts and checks Android `.aab` app bundles | `brew install bundletool` | Download `bundletool.jar` |
| `trivy` | Finds known CVEs in lockfiles and manifests | `brew install trivy` | Install from Aqua Trivy docs |
| `osv-scanner` | Checks dependencies against the OSV database | `brew install osv-scanner` | Download release binary |
| `rabin2` | Reads ELF and Mach-O headers and security flags (`radare2`) | `brew install radare2` | `sudo apt-get install -y radare2` |
| `readelf` | Checks Linux/Android `.so` flags (PIE, NX, RELRO, canary) | `brew install binutils` | `sudo apt-get install -y binutils` |
| `lief` | Cross-platform Python parser for ELF and Mach-O binaries | `python3 -m pip install --user lief` | `python3 -m pip install --user lief` |
| `mitmproxy` | Captures authorized staging HTTPS traffic into HAR files | `brew install mitmproxy` | `pip3 install --user mitmproxy` |
| `adb` | Collects authorized Android logs and app storage info | `brew install --cask android-platform-tools` | `sudo apt-get install -y android-tools-adb` |
| `weasyprint` | Full CSS HTML-to-PDF engine (optional when Chrome is installed) | `brew install weasyprint` | Install Pango/Cairo libs then pip |

On macOS, `otool`, `codesign`, `plutil`, and `xcrun` ship with Xcode Command Line Tools (`xcode-select --install`).

## Quick Troubleshooting

- **`kiri: cannot connect to socket`:** Run `kiri start` or open Kiri.app, then retry `python3 scripts/setup_env.py mobsf-up`.
- **MobSF returns HTTP 401:** Confirm `.env` holds the same `MOBSF_API_KEY` used when starting `bullet-mobsf`. Never print or commit `.env`.
- **Readelf missing on macOS after `brew install binutils`:** Homebrew `binutils` is keg-only. Add `/opt/homebrew/opt/binutils/bin` to `PATH`, or install `lief` so `binary_inspect.py` parses ELF flags directly.
- **No Chrome or WeasyPrint:** `bullet-report` still creates a working PDF using its built-in fallback engine, though Chrome or WeasyPrint gives cleaner charts and layout.
