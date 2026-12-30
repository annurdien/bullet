<p align="center">
  <img src="assets/bullet-logo.svg" alt="Bullet" width="520" height="130" />
</p>

<p align="center">
  Defensive mobile security skills for AI coding agents across Android, iOS, Flutter, React Native, and Capacitor source code or APK, AAB, XAPK, APKS, and IPA builds. Mapped to OWASP MASVS v2.1.0, MASWE v1.0.0, and MASTG v2.0.0.
</p>

## Install

Install all four skills:

```bash
npx skills add annurdien/bullet
```

Or install one standalone skill:

```bash
npx skills add annurdien/bullet@bullet-setup
npx skills add annurdien/bullet@bullet-audit
npx skills add annurdien/bullet@bullet-resolve
npx skills add annurdien/bullet@bullet-report
```

Bullet follows `agentskills.io` (Antigravity, Claude Code, OpenAI Codex, Gemini CLI, Cursor, and GitHub Copilot) and requires Python 3.9+ (stdlib only). You can also clone `https://github.com/annurdien/bullet.git` and copy any folder under `skills/` into `.agents/skills/` because each skill bundles everything it needs.

## Skills

| Skill | What it does |
| --- | --- |
| [`bullet-setup`](skills/bullet-setup/SKILL.md) | Checks your machine, installs approved tools (`--dry-run` first), recommends Kiri on macOS if Docker is missing, and starts local MobSF on `127.0.0.1:8000`. |
| [`bullet-audit`](skills/bullet-audit/SKILL.md) | Audits source, binaries, and authorized runtime targets with MobSF or local CLI fallback, triages findings in two passes, and writes `.bullet/bullet-findings.json`, SARIF 2.1.0, and Markdown. |
| [`bullet-resolve`](skills/bullet-resolve/SKILL.md) | Patches confirmed source issues through a 3-tier safety gate with file snapshots, build and rescan checks, and auto-revert on failure. Never repacks binaries or auto-commits. |
| [`bullet-report`](skills/bullet-report/SKILL.md) | Turns `.bullet/bullet-findings.json` into a PDF report (`full`, `executive`, or `compliance`) with deterministic risk scoring, plain-English dual-voice copy, and `--strict-copy` antislop checks. |

## Scan levels

`bullet-audit` asks you to pick a depth before scanning:

| Level | Typical time | Summary |
| --- | --- | --- |
| `quick` | 15 to 30 sec | Local only (no MobSF). Fast pre-PR check on source, manifests, plists, entitlements, and Flutter secret files. |
| `standard` (recommended) | 1 to 2 min | MobSF static scan plus Semgrep, gitleaks, Trivy or OSV, Flutter asset URLs, top `.so` libs, main Mach-O, top frameworks, and `apksigner`. |
| `deep` | 3 to 10 min | Wider MobSF and binary limits, `apktool` decode, `trufflehog --no-verification`, and optional `--authorized` runtime probes. |

See [scan-levels.md](skills/bullet-audit/references/scan-levels.md) for exact limits and commands.

## Local MobSF

Start MobSF locally on loopback:

```bash
python3 skills/bullet-setup/scripts/setup_env.py mobsf-up --env-file .env
```

On macOS without Docker, `bullet-setup` recommends Kiri (`brew install --cask kiri`). MobSF binds strictly to `127.0.0.1:8000` with a `chmod 600` `.env` file, and `bullet-audit` falls back to local CLI tools when you confirm MobSF is off. See [docker-compose.mobsf.yml](docker-compose.mobsf.yml) and [mobsf-setup.md](skills/bullet-audit/references/mobsf-setup.md) for manual setup.

## Safety rules

- Use Bullet only on apps you own or have written permission to test.
- Dynamic probes require `--authorized` confirmation and dedicated test accounts.
- Detected secrets are masked as `prefix...suffix (sha256:<first12>)`, and raw scratch files under `.bullet/` are deleted after finalization unless you pass `--keep-raw`.
- Audits keep target repositories read-only outside `.bullet/` (never edit `.gitignore`), and fixes stay in your working tree without auto-committing.

## Tests

Run the offline unit, schema, isolation, link, and antislop checks:

```bash
python3 -m unittest discover -s tests -v
```

For agent pressure scenarios, see [tests/skill_evals/README.md](tests/skill_evals/README.md).

## License

MIT License. See [LICENSE](LICENSE).
