# Report Structure, Scoring, and PDF Engine Guide

Use this reference when running `skills/bullet-report/scripts/generate_report.py` to turn `.bullet/bullet-findings.json` into a print-ready PDF deliverable (works both immediately after `bullet-audit` and after `bullet-resolve` when remediation proof exists).

## 1. Choosing a Report Profile (`--profile`)

| Profile | Best Audience | Sections Included |
| :--- | :--- | :--- |
| `full` *(default)* | Engineering leads, AppSec teams, and project sponsors needing one complete artifact | Full-bleed dark cover with left crimson spine and `bullet-logo-without-word.png`, Document Control, Revision History, clickable numbered Table of Contents, Assessment Overview (plain narrative, Assessment Summary table, and Domain-by-Severity table), Correlated Attack Chains, Prioritized Fix Plan (3-tier tables: Priority 1 Fix Before Release, Priority 2 Next Sprint, grouped Priority 3 Source Verification and Backlog with exact counts, plus Ownership and Schedule), Remediation Progress Summary (when fixes exist), Assessment Scope, Analysis Coverage, Coverage Gaps, Positive Controls Checked, OWASP MASVS v2.1.0 Compliance Matrix, Known CVEs table, Summary of Findings index, Detailed Technical Findings (`6.1`, `6.2` numbered headings, white spec table with Severity/Status row, sentence-case bold prose subheadings, optional exploit rating/CVSS, reproduction steps, fix example, `#F9FAFB` evidence frame, verification note, references), Appendix A (Dismissed Findings), Appendix B (Methodology and Standards), Appendix C (3x3 Risk Matrix, Severity, and Exploit Difficulty Definitions). |
| `executive` | Leadership, founders, product owners, and board briefings | Full-bleed dark cover (`Security Assessment Brief`), Document Control, Revision History, clickable numbered Table of Contents, Assessment Overview (plain narrative, Assessment Summary table, and Domain-by-Severity table), Positive Controls Checked (when provided), Correlated Attack Chains, Prioritized Fix Plan (3-tier tables without dead finding links), Remediation Progress Summary (when fixes exist), and Key Open Findings. Omits low-level code excerpts and full compliance appendices. |
| `compliance` | Auditors, GRC teams, and third-party vendor security reviews | Full-bleed dark cover (`OWASP MASVS v2.1.0 Compliance Report`), Document Control, Revision History, clickable numbered Table of Contents, OWASP MASVS v2.1.0 + MASWE v1.0.0 Compliance Matrix, Known CVEs table, Remediation Progress Summary, Assessment Scope, Analysis Coverage, Coverage Gaps, Positive Controls Checked, and Appendices A, B, and C. |

## 2. Exact CLI Invocation and Branding Flags

Always invoke explicitly with `python3`:

```bash
python3 scripts/generate_report.py \
  --findings /path/to/target/.bullet/bullet-findings.json \
  --out /path/to/target/.bullet/bullet-security-report.pdf \
  --profile full \
  --narrative /path/to/target/.bullet/report-narrative.json \
  --client "Acme Health" \
  --app-name "Acme Mobile" \
  --app-version "4.2.1 (4210)" \
  --report-version "1.0" \
  --assessor "AppSec Team" \
  --classification "Confidential" \
  --html \
  --strict-copy
```

Flag reference:

- `--findings` *(required)*: path to `.bullet/bullet-findings.json`.
- `--out` *(required)*: destination PDF file path.
- `--profile`: `full`, `executive`, or `compliance` (default: `full`).
- `--narrative`: optional JSON overlay containing plain-English copy (`assessment_overview` or legacy `executive_summary`, `key_decisions`, `positive_controls`, `revision_history`, `roadmap`, `finding_notes` with optional `business_impact`, `code_example`, `difficulty`, `likelihood`, `cvss_score`, `cvss_vector`, `reproduction_steps`, and `references`). See `writing-voice.md`.
- `--baseline`: optional previous `.bullet/bullet-findings.json` to render a Retest Delta and Attestation section (`new`, `fixed`, `still_open`, `regressed`, and score delta).
- `--export-csv`: optional path for a formula-safe, secret-redacted CSV export.
- `--export-sarif`: optional path for a GitHub Code Scanning SARIF 2.1.0 export.
- `--export-md`: optional path for a clean Markdown summary export.
- `--client`: client or organization name displayed on the cover (default when omitted: `Unspecified Client`).
- `--app-name`: application display name (default: target directory/artifact basename).
- `--app-version`: version string such as `4.2.1 (4210)` (default: `Not specified`).
- `--report-version`: report document version shown on the cover and Document Control page (default: `1.0`).
- `--assessor`: assessor name or team (default: `Bullet Security Assessment`).
- `--classification`: cover banner classification label (default: `Confidential`).
- `--html`: also save the standalone, CSP-hardened HTML alongside the PDF.
- `--engine`: `auto`, `weasyprint`, `chromium`, `wkhtmltopdf`, or `stdlib` (default: `auto`).
- `--strict-copy`: fail with a non-zero exit code if the built-in antislop copy linter finds violations in `--narrative` or branding fields.
- `--no-antislop-check`: skip antislop copy linting (use only when rendering owner-supplied legal boilerplate that cannot be edited).

## 3. Two-Track Risk Score, Grade Formula, and CVSS v3.1

`compute_risk_posture()` in `generate_report.py` separates confirmed risk from pending review items:

- **Track 1 (Confirmed Score):** Counts only open **confirmed** findings (excluding `false_positive`, `verified_fixed`, `wont_fix`, and active `.bulletignore` waivers). Findings are grouped by `(rule_id, masvs)` with diminishing-return factors (`1.0`, `0.5`, `0.25`, `0.1`, capped at `2.0x` the group's top severity weight) so repeated native-library flags do not drown out unique bugs.
- **Track 2 (Pending Verification):** Reports `needs_manual_check` and `untriaged` items separately alongside `verification_coverage_pct` without distorting the confirmed score.

```text
group_penalty = min(2 * top_weight, sum(weight_i * factor_i))
score         = max(0, min(100, 100 - round(sum(group_penalty))))
```

Release recommendation (`_release_verdict()`) aligns directly with Track 1: `Hold Release` for confirmed Critical or Grade `D`/`F`; `Conditional Release` for confirmed High or Grade `C`; `Review Before Release` for confirmed Medium or pending Critical/High; `Ready for Release` otherwise.

Cover titles match actual coverage: `"Mobile Penetration Testing Report"` when dynamic testing ran, and `"Mobile Security Assessment Report"` for static-only runs.

`compute_cvss()` computes deterministic CVSS v3.1 scores using explicit `finding.cvss` first, then `finding.cve` CVSS metadata, then a baseline MASWE/severity vector clearly marked `estimated`. Narrative `finding_notes` values always take precedence when supplied.

Grade thresholds:

| Grade | Rule |
| :--- | :--- |
| `A` | `score >= 90` AND `open_critical == 0` |
| `B` | `score >= 80` AND `open_critical == 0` |
| `C` | `score >= 65` (also caps any build with `open_critical > 0` and `score >= 65` at `C`) |
| `D` | `score >= 45` |
| `F` | `score < 45` |

Per-category MASVS v2.1.0 status badges (across all 8 categories):

- `fail`: highest open finding in category is `critical` or `high`.
- `warn`: highest open finding in category is `medium` or `low`.
- `info`: only `info` open findings exist.
- `pass`: zero open findings mapped to that category.

Never override or hand-edit scores inside narrative text. Always quote the exact measured score, grade, and counts produced from `bullet-findings.json`.

## 4. Security Hardening Built into Report Rendering

- **Secret re-redaction:** All finding fields, branding fields, and narrative text pass through `redact_secrets()` before HTML or PDF rendering.
- **Strict HTML escaping & CSP:** All dynamic values are escaped and HTML embeds `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">`, preventing malicious strings inside audited APKs/IPAs from executing script or loading remote resources.
- **Hardened renderer:** WeasyPrint runs with a blocking `url_fetcher` allowing `data:` URIs only (`http://`, `https://`, and `file://` are rejected). Headless Chromium runs with `--headless --disable-gpu --no-pdf-header-footer` and an isolated temporary user data directory (`60`s timeout). `wkhtmltopdf` runs with `--disable-javascript --disable-external-links --disable-local-file-access` (`60`s timeout). CSS emits `bookmark-level` PDF `/Outlines` and TOC `target-counter` page numbers.
- **Typography and print styling:** Offline consulting print system modeled on published penetration test reports: full-bleed `#0B0D11` dark cover with a left `#C82829` spine and white `bullet-logo-without-word.png` mark, clean `#FFFFFF` interior pages, plain numbered headings (`1.`, `6.1`), horizontal-rule tables with white headers, bold colored severity text (no pills, dots, tinted headers, KPI strips, or inline SVG charts), pairing `Helvetica Neue` (with `Helvetica`, `Liberation Sans`, `Arial` fallbacks) with `Menlo` for IDs, paths, CVSS vectors, and `#F9FAFB` framed code and evidence blocks. Zero remote webfont fetches.
- **Output validation:** Confirms the PDF exists, begins with `%PDF-`, and contains at least one page (`/Type /Page`).

## 5. PDF Engine Hierarchy and Troubleshooting

When `--engine auto` is used, `generate_report.py` selects the first available renderer in this order:

1. **`weasyprint`**: Best CSS Paged Media fidelity (`@page` running headers, footers, page counters, crisp SVG charts).
2. **`chromium`**: Auto-detects `google-chrome`, `chromium`, `chromium-browser`, `msedge`, or `brave-browser` on `PATH`, plus macOS app bundles under `/Applications/Google Chrome.app/...`, `/Applications/Chromium.app/...`, and `/Applications/Microsoft Edge.app/...`.
3. **`wkhtmltopdf`**: Legacy HTML-to-PDF renderer with JS, external links, and local file access disabled.
4. **`stdlib`**: Built-in pure-Python PDF 1.4 vector writer (zero external dependencies). Renders banners, severity badges, scorecard, MASVS table, wrapped Helvetica/Courier finding cards, and page footers. Always succeeds even in minimal containers.

### Troubleshooting

- **Output used `stdlib` and looks simpler than HTML/SVG print:** Install WeasyPrint (`pip install weasyprint` plus system Pango/Cairo libraries) or ensure Google Chrome / Chromium is installed, then rerun with `--engine auto` or `--engine chromium`. You can also pass `--html` to inspect or print the hardened HTML manually.
- **WeasyPrint import fails with missing `libpango` / `libcairo` / `gobject`:** On macOS, verify Homebrew `pango` and `cairo` libraries are on the dynamic loader path; on Debian/Ubuntu, install `libpango-1.0-0`, `libpangoft2-1.0-0`, and `libcairo2`. Or switch to `--engine chromium`.
- **Chromium times out after 60s or exits non-zero inside Docker:** Confirm Chromium has a writable temp directory and sufficient `/dev/shm`. Retry with `--engine weasyprint` or `--engine stdlib`.
- **PDF missing pages or non-zero exit with `--strict-copy`:** Read the reported JSON/stderr line numbers and `source` field from `lint_antislop_text()`, fix every flagged phrase or dash in `--narrative` or branding flags, and rerun.
