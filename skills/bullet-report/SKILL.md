---
name: bullet-report
description: Use when generating a mobile security PDF report, assessment overview, OWASP MASVS compliance report, mobile security deliverable, or remediation verification report from .bullet/bullet-findings.json.
---

# bullet-report

Generate hardened, dual-voice PDF security deliverables from verified `.bullet/bullet-findings.json` data. Violating the letter of these rules violates the spirit.

## Inputs and Profile Selection

1. Verify `.bullet/bullet-findings.json` exists (post-audit or post-remediation). Quote scores, grades, and counts directly from the script output; never hand-edit metrics.
2. Select `--profile`:
   - `full` (default): complete engineering and sponsor deliverable.
   - `executive`: concise leadership and release-readiness brief.
   - `compliance`: OWASP MASVS v2.1.0 + MASWE v1.0.0 matrix, scope, and appendices.
3. Gather optional flags: `--client`, `--app-name`, `--app-version`, `--report-version`, `--assessor`, `--classification`, `--html`, and `--engine`.

## Load References First

Read [report-structure.md](references/report-structure.md) and [writing-voice.md](references/writing-voice.md) before drafting narrative copy or customizing branding flags.

## Plain-English Dual-Voice Narrative (`--narrative`)

Run **Draft -> Antislop Audit -> Final** before generating the PDF. Use short sentences, active voice, and everyday words everyone can read on the first try:

- **`assessment_overview`, `key_decisions`, `roadmap`, and `positive_controls` (Plain Business Voice):** Lead with the score, what could go wrong for users or the business, what must wait before launch, what already passed, and who owns each next step. Leave out raw code, stack traces, and unmeasured claims. (`executive_summary` is still accepted as a legacy alias.)
- **`finding_notes` keyed by finding ID (Plain Engineering Voice):** Fill `what_is_wrong`, `business_impact`, `how_it_fails`, `how_to_fix`, `how_to_verify`, and optional `code_example`, `difficulty`, `likelihood`, `cvss_score`, `cvss_vector`, `reproduction_steps`, and `references` with verified details only. Never invent CVSS scores.
- **Deterministic fallback:** Omit `--narrative` only when measured-only fallback text is intended.

During the audit pass, cut em dashes, spaced double hyphens, AI buzzwords, stiff jargon (see [writing-voice.md](references/writing-voice.md)), emoji headings, chatbot phrasing, and placeholders.

## Generate and Verify

Run with the mandatory strict copy gate:

```bash
python3 scripts/generate_report.py \
  --findings <target>/.bullet/bullet-findings.json \
  --out <target>/.bullet/bullet-security-report.pdf \
  --profile <full|executive|compliance> \
  [--narrative <target>/.bullet/report-narrative.json] \
  --strict-copy
```

Fix every reported `lint_antislop_text()` violation and rerun until exit code `0`. Never bypass `--strict-copy` with `--no-antislop-check` for agent-authored copy.

Before delivering, verify:

- [ ] Output PDF exists, starts with `%PDF-`, and reports `page_count >= 1`
- [ ] `engine_used` is reported (if `stdlib` fallback ran, note that installing Chrome/Chromium or WeasyPrint unlocks full HTML/SVG print styling)
- [ ] Zero fabricated metrics, certifications, or timelines appear in narrative fields
- [ ] Risk scores and counts match `.bullet/bullet-findings.json` exactly

## Rationalizations and Red Flags

| Excuse | Reality |
| --- | --- |
| "Add em dashes or buzzwords for executive polish." | Fails antislop rules. Use plain punctuation and concrete facts. |
| "Claim SOC 2 ready or 300% improved to reassure leadership." | Unmeasured claims break evidence rules. Report only verified data. |
| "Paste Kotlin or Swift traces into `assessment_overview`." | Leadership decides release risk; put code details in `finding_notes`. |
| "Drop `--strict-copy` to meet the deadline." | Fix flagged lines and rerun `--strict-copy` to exit `0`. |
| "Skip the `stdlib` note; a PDF exists." | Verify `%PDF-`, `page_count >= 1`, and always report `engine_used`. |

Stop if you fabricate stats, paste traces into executive prose, skip `--strict-copy`, bypass checks with `--no-antislop-check`, or skip PDF verification.
