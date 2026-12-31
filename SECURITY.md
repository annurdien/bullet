# Security Policy

## Supported Versions

Bullet v1.0.0 is supported on `main` for Python 3.9+ across macOS and Linux.

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities in Bullet itself (for example, redaction bypasses, command injection, archive bomb gaps, SSRF, or unsafe HTML/PDF rendering).

Report issues privately to the maintainer:

- Email: `annurdien.dev@gmail.com`
- Include: affected script path, minimal synthetic reproduction input, expected behavior, and observed behavior.

Please do not send live customer APKs, IPAs, API keys, or production tokens.

## Security Design Expectations

- All four skills keep shared security controls in `_bullet_security.py` (synced via `scripts/sync_skills.py`).
- MobSF Compose binds strictly to `127.0.0.1:8000` with atomic `0600` `.env` secret creation.
- XML, ZIP, and zlib parsers reject DTD/ENTITY declarations and enforce strict byte caps independent of archive headers.
- WeasyPrint blocks non-`data:` URI fetches, and HTML outputs enforce a strict CSP.
- Dynamic probes require explicit `--authorized` confirmation and dedicated test accounts.
