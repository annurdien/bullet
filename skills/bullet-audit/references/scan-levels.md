# Scan Levels Guide (`quick`, `standard`, `deep`)

Ask the user which scan level they want before starting any build or source scan (unless they already named one). Recommend `standard` for normal checks.

## Comparison Table

| Level | Best For | Typical Time | MobSF Static | Binary & CVE Checks | Source Checks | Dynamic Checks |
| --- | --- | --- | --- | --- | --- | --- |
| `quick` | Fast pre-PR or smoke check | 15 to 30 sec | Skipped (local only) | Manifest/AXML (including StrandHogg, deep links, custom permissions), `file_paths.xml`, NSC, `Info.plist`, entitlements, `PrivacyInfo.xcprivacy`, and Flutter secret files. | Expanded Semgrep (`mode: taint`) across Android, iOS, Flutter, RN/Capacitor + `gitleaks` | Skipped |
| `standard` *(recommended)* | Normal release check | 1 to 3 min | On (`max 200` findings, `20` generic secrets, `180s` timeout) | Everything in `quick` + CycloneDX 1.5 SBOM (`cve_scanner.py`) + Grype/Trivy/OSV CVEs + Flutter asset URLs (`256 KB`) + top `5` `.so` libs and frameworks + `apksigner`. | Everything in `quick` + Grype/Trivy/OSV source CVE checks | Skipped |
| `deep` | Pre-launch, security sign-off, or compliance audit | 4 to 15 min | On (`max 500` findings, `50` generic secrets, `300s` timeout) | Everything in `standard` + `jadx`+Semgrep decompiled APK scan + `cve-bin-tool` on `.so`/Mach-O + Meta Mariana Trench + Quark-Engine + optional Ostorlab OXO (`--enable-oxo`) + `apktool` + up to `20` `.so` libs and `25` frameworks + `1 MB` Flutter asset scan. | Everything in `standard` + `trufflehog --no-verification` and full 8-area MASVS review | Optional (ask first; requires `--authorized`) |

## Exact Commands by Level

Replace `<level>` with `quick`, `standard`, or `deep`:

```bash
# 1. Preflight (shows tool readiness for all 3 levels)
python3 scripts/preflight.py --target <path> --depth <level> --out <out-dir>/raw/preflight.json

# 2. MobSF static scan (standard and deep only)
python3 scripts/mobsf_client.py static-scan --file <path> --depth <level> --out <out-dir>/raw --cleanup

# 3. Local binary check (for APK, AAB, XAPK, APKS, IPA)
python3 scripts/binary_inspect.py --file <artifact> --depth <level> --out <out-dir>/raw/binary-findings.json --work <out-dir>/work

# 4. Binary and source SBOM + CVE scan (standard and deep)
python3 scripts/cve_scanner.py --target <path> [--binary <artifact>] --depth <level> --sbom-out <out-dir>/sbom.cdx.json --out <out-dir>/raw/cve-findings.json

# 5. Deep open-source engines (deep; jadx+semgrep also works on standard)
python3 scripts/deep_engines.py --binary <artifact> --depth <level> --out <out-dir>/raw/deep-findings.json --work <out-dir>/work

# 6. Normalize draft (correlates attack chains and tags test/debug paths)
python3 scripts/normalize_findings.py --phase draft --target <path> --depth <level> --inputs <files> --out <out-dir>/bullet-findings.draft.json
```

## Triage Depth

- **`quick`:** Triage Critical and High items first. Keep skipped checks listed clearly in `coverage.gaps`.
- **`standard`:** Triage Critical, High, CVE, attack-chain, and actionable Medium or Low items.
- **`deep`:** Triage every Critical, High, Medium, Low, CVE, taint trace, and attack chain. Check whether authorized dynamic probes are approved.

## Upgrading from `quick` to `deep`

If a `quick` scan finds High or Critical issues, or if the build is headed to production, suggest running `standard` or `deep` next. If tools listed in `depth_profiles.<level>.tools_missing` are absent, point the user to `bullet-setup`.
