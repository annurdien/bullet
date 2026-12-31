# Contributing to Bullet

Thank you for helping improve Bullet.

## Local Setup

Bullet's core scripts use the Python 3.9+ standard library only. Clone the repository and run the checks:

```bash
python3 scripts/sync_skills.py --check
python3 -m unittest discover -s tests -v
```

If you edit Semgrep packs or report styling, install `semgrep` and `weasyprint` to run live rule and PDF checks:

```bash
semgrep --validate --metrics=off --config skills/bullet-audit/assets/semgrep/android.yaml
semgrep --test --config skills/bullet-audit/assets/semgrep/android.yaml tests/semgrep_fixtures/android_fixtures.java
```

## Editing Rules

- **Keep skills standalone:** Do not introduce `../../` imports or cross-skill script imports under `skills/`.
- **Edit canonical copies only, then sync:**
  - `skills/bullet-audit/scripts/_bullet_security.py`
  - `skills/bullet-audit/assets/bullet-findings.schema.json`
  - `skills/bullet-audit/assets/semgrep/*.yaml`
  - `docker-compose.mobsf.yml`
  - Run `python3 scripts/sync_skills.py` and verify `python3 scripts/sync_skills.py --check` exits `0`.
- **Keep Python 3.9+ compatibility:** Include `from __future__ import annotations` and avoid `match` statements.
- **Keep `SKILL.md` concise:** Stay under 500 body words and 550 total words.
- **Keep docs plain and clean:** Zero em dashes, zero spaced double hyphens, and zero buzzwords (`test_antislop_compliance_across_skills` enforces this).
- **Never commit test builds or secrets:** Keep `.apk`, `.ipa`, `.aab`, `.env`, `.bullet/`, and `.pdf` out of git.

## Pull Requests

1. Explain what changed and why.
2. Include exact verification output (`sync_skills.py --check`, `unittest`, and `semgrep --test` if rules changed).
3. Keep each commit focused on one area.
