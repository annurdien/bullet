# Scan Levels Guide (`quick`, `standard`, `deep`)

Ask the user which scan level they want before starting any build or source scan (unless they already named one). Recommend `standard` for normal checks.

## Comparison Table

| Level | Best For | Typical Time | MobSF Static | Binary Checks (`binary_inspect.py`) | Source Checks | Dynamic Checks |
| --- | --- | --- | --- | --- | --- | --- |
| `quick` | Fast pre-PR or smoke check | 15 to 30 sec | Skipped (local only) | Manifest/AXML, NSC, Info.plist, entitlements, Flutter `.env`/key/map/debug files. Skips native libs, frameworks, `apktool`, and `apksigner`. | `semgrep` + `gitleaks` | Skipped |
| `standard` *(recommended)* | Normal release check | 1 to 2 min | On (`max 200` findings, `20` generic secrets, `180s` timeout) | Everything in `quick` plus Flutter asset URL scan (`256 KB`), top `5` `.so` libs, main Mach-O + top `5` embedded frameworks, and `apksigner`. | `semgrep` + `gitleaks` + `trivy` or `osv-scanner` | Skipped |
| `deep` | Pre-launch, security sign-off, or compliance audit | 3 to 10 min | On (`max 500` findings, `50` generic secrets, `300s` timeout) | Everything in `standard` plus `apktool` decode when installed, up to `20` `.so` libs, up to `25` embedded frameworks, `1 MB` Flutter asset scan, and `apkid`/`jadx` review when installed. | Everything in `standard` plus `trufflehog --no-verification` and full 8-area MASVS manual review | Optional (ask first; requires `--authorized`) |

## Exact Commands by Level

Replace `<level>` with `quick`, `standard`, or `deep`:

```bash
# 1. Preflight (shows tool readiness for all 3 levels)
python3 scripts/preflight.py --target <path> --depth <level> --out <out-dir>/raw/preflight.json

# 2. MobSF static scan (standard and deep only)
python3 scripts/mobsf_client.py static-scan --file <path> --depth <level> --out <out-dir>/raw --cleanup

# 3. Local binary check (for APK, AAB, XAPK, APKS, IPA)
python3 scripts/binary_inspect.py --file <artifact> --depth <level> --out <out-dir>/raw/binary-findings.json --work <out-dir>/work

# 4. Normalize draft (adds an automatic gap note when --depth quick)
python3 scripts/normalize_findings.py --phase draft --target <path> --depth <level> --inputs <files> --out <out-dir>/bullet-findings.draft.json
```

## Triage Depth

- **`quick`:** Triage Critical and High items first. Keep skipped checks listed clearly in `coverage.gaps`.
- **`standard`:** Triage Critical, High, and actionable Medium or Low items.
- **`deep`:** Triage every Critical, High, Medium, and Low item, check obfuscated classes with R8 mappings or `jadx` when available, and check whether dynamic probes are approved.

## Upgrading from `quick` to `deep`

If a `quick` scan finds High or Critical issues, or if the build is headed to production, suggest running `standard` or `deep` next. If tools listed in `depth_profiles.<level>.tools_missing` are absent, point the user to `bullet-setup`.
