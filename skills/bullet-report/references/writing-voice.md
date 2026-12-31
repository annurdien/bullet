# Writing Voice and Antislop Copy Guide

Every Bullet narrative, assessment overview, review note, fix note, and report paragraph follows strict anti-AI-slop rules and separates **Leadership and Business Voice** from **Plain-Spoken Engineering Voice**. Pass `--strict-copy` to `generate_report.py` to enforce the automated linter before producing a deliverable. Avoid internal tool jargon (`triage`, `untriaged`, `needs_manual_check`, `Tier 1/2/3`, `WP1`..`WP5`) in client-facing narrative prose; use plain words like `review`, `unreviewed`, `needs review`, and `config fix` / `code change` / `manual fix`.

## 1. Automated Antislop Rules

`generate_report.py`'s `lint_antislop_text()` scans every field of `--narrative` and branding metadata outside fenced code blocks. Fix every violation before shipping:

- **No em dashes (`U+2014`) and no spaced double hyphens.** Replace them with a period, comma, colon, or parentheses. (Code snippets and CLI flags such as `--profile` are unaffected.)
- **No banned AI buzzwords or cliches.** Avoid the exact list enforced by the linter:

```text
delve, seamless, robust, holistic, cutting-edge, next-generation,
revolutionary, game-changer, testament, tapestry, rapidly evolving,
threat landscape, peace of mind, at its core, let's dive in, in conclusion
```

- **No decorative emoji headings.** Headings contain plain words only.
- **No chatbot openers or closers.** Drop conversational filler matched by the linter:

```text
Great question, Certainly!, Absolutely!, I hope this helps,
Let me know if, I'd be happy to help, Would you like me to, You're welcome
```

- **No unreplaced placeholders.** Remove unreplaced template markers before delivery:

```text
TBD, TODO, FIXME, XXX, Lorem ipsum, [INSERT ...], {{...}}
```
- **No stiff, high-register jargon.** Write plain, everyday words instead of heavy phrasing caught by the linter:

```text
leverage, utilize, utilization, facilitate, ameliorate, endeavor,
aforementioned, synergy, paradigm, suboptimal, pervasive,
actionable insights, warrant attention, bounded coverage,
remediation posture, mitigation landscape, holistically, spearhead,
best-in-class, world-class, industry-leading, state-of-the-art
```

### Plain-English Rule (Easy to Understand)

Rewrite stiff phrases into short, everyday sentences (left column shows what to cut; right column shows what to write):

```text
Too stiff: "Two confirmed configuration gaps warrant attention."
Plain:     "Two confirmed settings need fixing before launch."

Too stiff: "Static coverage is bounded because source code was not supplied."
Plain:     "This check covered the built app only because we did not have the source code."

Too stiff: "Utilize the aforementioned mitigation to ameliorate exposure."
Plain:     "Apply this fix to lower the risk."

Too stiff: "Pervasive suboptimal cryptographic posture."
Plain:     "Several places use weak encryption or predictable random numbers."

Too stiff: "Leverage server-side verification mechanisms."
Plain:     "Check the proof on your backend server, not only in the app."
```

Short sentences win. Explain any security acronym in one plain phrase the first time it appears (for example: "ATS, the iOS setting that blocks plain HTTP traffic").

- **Evidence over claims.** Never invent percentages, SLA figures, user counts, or compliance certifications. Cite only measured counts from `bullet-findings.json` and real files or artifacts inspected.
- **Active ownership.** Name the actor ("The mobile team should migrate...", "Release build disables...") instead of actorless passive phrasing ("It was determined that...").
- **No essay filler or theatrical pacing.** Cut "in order to", "it is important to note that", "the result?", "read that again", "It's not just X, it's Y", and trailing "-ing" verdict clauses.

## 2. Narrative Overlay JSON Shape (`--narrative`)

`generate_report.py` reads these exact keys from `--narrative <file.json>`:

```json
{
  "assessment_overview": [
    "First plain business paragraph covering the score, what could go wrong, and whether launch should wait.",
    "Second paragraph covering fix progress, timing, and what was not tested."
  ],
  "key_decisions": [
    "Hold release until BLT-0001 (hardcoded payment key) is rotated and removed from the app.",
    "Plan BLT-0004 (storage upgrade) for next sprint after upgrade testing."
  ],
  "positive_controls": [
    "iOS Runner enables PIE, stack canaries, and ARC.",
    "Android APK is signed with a valid release certificate."
  ],
  "revision_history": [
    {
      "version": "1.0",
      "date": "2026-12-30",
      "author": "AppSec Team",
      "summary": "Initial assessment report."
    }
  ],
  "roadmap": [
    {
      "window": "Fix Before Release",
      "owner": "Backend + Security",
      "finding_ids": "BLT-0001",
      "next_step": "Rotate the payment key and move calls to the backend API."
    }
  ],
  "finding_notes": {
    "BLT-0001": {
      "what_is_wrong": "Plain summary of the bug and exact file path.",
      "business_impact": "One short line explaining what this means for users or the business.",
      "how_it_fails": "Real attack or failure path in one or two sentences.",
      "difficulty": "Low",
      "likelihood": "High",
      "cvss_score": "7.5",
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
      "reproduction_steps": [
        "Open the target artifact and locate the affected config file.",
        "Confirm the secret appears in plaintext inside the packaged build."
      ],
      "how_to_fix": "Exact change needed and who owns it.",
      "how_to_verify": "Exact command or test that proves the bug is fixed.",
      "references": [
        "OWASP MASTG-TEST-0209"
      ],
      "code_example": "// Before: ...\n// After: ..."
    }
  }
}
```

Optional finding metadata (`difficulty`, `likelihood`, `cvss_score`, `cvss_vector`, `reproduction_steps`, `references`) is shown only when supplied. Leave CVSS fields empty unless you verified them; when omitted, `generate_report.py` falls back to explicit `finding.cvss`/`finding.cve` metadata or a clearly labeled `estimated` CVSS v3.1 baseline. Never fabricate counts, dates, or citations. Under `--strict-copy`, `validate_narrative_consistency()` also rejects explicit score or critical/high count contradictions against measured posture.

## 3. Leadership and Business Voice (`assessment_overview`, `key_decisions`)

Legacy note: `generate_report.py` also accepts `executive_summary` as a fallback alias for `assessment_overview`.

**Audience:** Founders, VPs, product owners, CISOs, legal/compliance stakeholders.

**Goal:** Enable a release, budget, or staffing decision in under two minutes.

**How to write it:**

- Lead with posture and release impact (score, grade, open Critical/High counts, and whether launch should proceed or pause).
- Frame risk around customer data, regulatory exposure, account takeover, revenue integrity, or store-rejection risk (for example, missing `PrivacyInfo.xcprivacy`).
- Name clear owners and realistic sequencing (immediate rotation, sprint migration, quarterly roadmap).
- Disclose audit coverage limits plainly (for example, "Dynamic testing was skipped because no staging account was supplied; runtime network behavior remains unverified").
- Keep raw API names, regexes, and stack traces out of executive paragraphs.

### Before and After (Assessment Overview)

Before (AI slop and wrong register, using a banned U+2014 em dash):

```text
In today's rapidly evolving threat landscape, our holistic assessment delved into
your mobile app [em dash] revealing critical gaps in EncryptedSharedPreferences and
badCertificateCallback that undermine peace of mind. Moving to a next-generation,
robust security posture is a game-changer!
```

After (Leadership and Business Voice):

```text
The release candidate scored 46/100 (Grade D) with one Critical, two High, and
one Medium open finding. Release should wait until the team revokes an embedded
payment service key (BLT-0001), restores TLS certificate validation on sign-in
traffic (BLT-0002), and stops logging session tokens on Android (BLT-0003).
One Medium storage migration (BLT-0004) can ship in the following sprint after
upgrade testing. Dynamic testing did not run because no staging test account
was available, so runtime network behavior still needs verification before launch.
```

### Before and After (Key Decision)

Before (vague):

```text
Enhance authentication security posture and streamline secret management workflows.
```

After (decisive and owned):

```text
Backend and Security teams must revoke key sk_l...9f2a (sha256:a1b2c3d4e5f6),
move provider calls behind /v1/payments, and confirm the old key returns HTTP 401
before releasing version 4.2.1.
```

## 4. Plain-Spoken Engineering Voice (`finding_notes`)

**Audience:** Mobile engineers, backend developers, QA engineers.

**Goal:** Let an engineer understand the exact risk, apply the fix, and verify it without translating corporate fluff or academic jargon.

Every entry inside `finding_notes.<ID>` uses four crisp fields:

1. **`what_is_wrong`:** State the concrete defect and where it lives (file, config key, or symbol). Define any unfamiliar security acronym in one plain clause on first mention.
2. **`how_it_fails`:** Describe the realistic attacker position or failure condition and what gets exposed or modified. Avoid dramatized scenarios.
3. **`how_to_fix`:** State the specific API, flag, config block, or architectural change (matching `remediation-android.md`, `remediation-ios.md`, `remediation-flutter.md`, or `escalation-playbooks.md`). Call out user-impact caveats such as backup exclusions or Keychain background reads.
4. **`how_to_verify`:** Give the exact test, build check, or `verify_fix.py` / runtime check that confirms the issue is closed without breaking existing behavior.

### Before and After (`finding_notes`)

Before (academic bloat and buzzwords):

```json
{
  "what_is_wrong": "The application exhibits a pervasive cryptographic storage deficiency leveraging deprecated primitives.",
  "how_it_fails": "Malicious actors leveraging cutting-edge tooling can seamlessly compromise the integrity of the user journey.",
  "how_to_fix": "Adopt a robust, holistic encryption architecture aligned with modern best practices.",
  "how_to_verify": "Conduct comprehensive validation to ensure peace of mind."
}
```

After (Plain-Spoken Engineering Voice):

```json
{
  "what_is_wrong": "lib/services/auth_store.dart configures flutter_secure_storage with encryptedSharedPreferences: true and omits resetOnError, using an Android option deprecated in v10 and removed in v11.",
  "how_it_fails": "Upgrading directly from v8 to v11 drops the legacy migration path and can strand stored tokens. With resetOnError defaulting to true, a transient Android Keystore error wipes every saved key and silently logs users out.",
  "how_to_fix": "Upgrade to flutter_secure_storage v10 first as a migration milestone, remove encryptedSharedPreferences: true so v10 uses its Keystore-backed RSA-OAEP + AES-GCM backend, set migrateOnAlgorithmChange: true and migrateWithBackup: true, and set resetOnError: false with explicit error handling. Exclude Keystore-wrapped preference files in data_extraction_rules.xml.",
  "how_to_verify": "Install the previous release build with a test session token, upgrade in place to the patched build, confirm the token reads back intact, and run flutter analyze, flutter test, and python3 scripts/verify_fix.py verify for this finding ID."
}
```

## 5. Draft, Antislop Audit, Final Loop

Run this three-step pass before invoking `generate_report.py`:

1. **Draft:** Write `assessment_overview`, `key_decisions`, and `finding_notes` strictly from verified entries in `.bullet/bullet-findings.json` and real triage notes.
2. **Audit:** Ask three checks:
   - Are there any em dashes (`U+2014`), spaced double hyphens, buzzwords, emoji headings, chatbot phrases, or placeholders?
   - Does any sentence state a number, date, certification, or impact claim not backed by `bullet-findings.json` or actual source inspection?
   - Would an executive understand the release decision without reading code, and would an engineer know the exact file and verification command?
3. **Final:** Tighten weak sentences, run `generate_report.py --narrative <file> --strict-copy`, and resolve any linter error until exit code `0`.
