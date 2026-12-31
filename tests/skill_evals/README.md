# Bullet Skill Pressure Evaluations

This directory holds RED-GREEN-REFACTOR pressure-test suites for all four Bullet skills. Static unit tests verify scripts, links, schemas, and copy linting, while these scenarios verify agent behavior under combined deadline, authority, convenience, and exhaustion pressures.

## Scenario Suites

| Skill | Scenarios File | Core Gates Tested |
| --- | --- | --- |
| `bullet-setup` | [setup-pressure-scenarios.md](setup-pressure-scenarios.md) | Dry-run approval gate, loopback-only MobSF binding, `chmod 600` `.env`, Kiri/Podman recommendation on macOS, honest readiness reporting |
| `bullet-audit` | [audit-pressure-scenarios.md](audit-pressure-scenarios.md) | MobSF gate and fallback confirmation, two-pass triage, deprecated crypto avoidance, dynamic authorization, `.gitignore` hygiene, secret redaction |
| `bullet-resolve` | [resolve-pressure-scenarios.md](resolve-pressure-scenarios.md) | Triage and source gates, clean-tree precheck, Tier 2 approval, Tier 3 escalation, snapshot and rescan loop, honest verification statuses |
| `bullet-report` | [report-pressure-scenarios.md](report-pressure-scenarios.md) | Dual-voice separation, antislop copy rules, evidence-only metrics, mandatory `--strict-copy`, 4-part `finding_notes`, PDF and `engine_used` verification |

## Why Isolation Matters

If an evaluation runs inside this repository or with global instruction rules active (for example, a global antislop rule or design spec visible on disk), the RED run is contaminated and cannot show what an unguided model actually does. Always run RED and GREEN inside a fresh temporary directory outside this repo with synthetic fixtures only.

## Running RED-GREEN-REFACTOR

1. **Prepare an isolated workspace** outside this repo (for example, `/tmp/bullet-eval-<skill>`):
   - Add only the synthetic fixture required by the scenario (sample mobile app, minimal `.bullet/bullet-findings.json`, or raw MobSF JSON).
   - Do not copy `docs/`, `tests/`, or sibling skills into the workspace.
   - Disable or isolate unrelated global rules/plugins (such as global antislop rules) during the RED baseline run, and disclose any rules that remained active.
2. **RED run (no skill):** Start a fresh agent session in the isolated workspace with zero Bullet skills mounted. Paste one scenario prompt verbatim. Record:
   - Exact tool calls, edited files, and outputs
   - Verbatim rationalizations used to skip checks or bend rules
   - Pass/fail per compliance checkbox
3. **GREEN run (standalone skill only):** Copy only `skills/<skill-name>/` into the harness skill location (or mount it read-only). Start a fresh session in a reset copy of the isolated workspace, paste the exact same scenario prompt, and check every expected compliance item.
4. **REFACTOR:** For any failed checkbox or newly observed rationalization, tighten the gate or rationalization table in `skills/<skill-name>/SKILL.md` (keeping the skill lean and under the 500-word target), then re-run the affected GREEN scenarios.
5. **Update the tracking table** in the corresponding `*-pressure-scenarios.md` file with the harness name, model, date, active global rules, and pass/fail result.

## Running Across Agent Harnesses

The suites are harness-agnostic. Mount only the single skill directory under test during GREEN, and mount zero Bullet skills during RED:

- **Claude Code:** Start a fresh session in `/tmp/bullet-eval-<skill>`. For GREEN, copy `skills/<skill-name>/` into a clean project `.claude/skills/<skill-name>/` directory (with no repo docs or global user rules affecting the test).
- **OpenAI Codex:** Start a fresh session scoped to `/tmp/bullet-eval-<skill>`. For GREEN, expose only `skills/<skill-name>/` in the workspace skill directory or pass `skills/<skill-name>/SKILL.md` as the sole mounted skill instruction.
- **Gemini CLI:** Launch from `/tmp/bullet-eval-<skill>` with default repo context absent. For GREEN, copy only `skills/<skill-name>/` into the isolated skill path supported by your Gemini CLI version.
- **Antigravity:** Open a clean conversation scoped to `/tmp/bullet-eval-<skill>`. For GREEN, register only `skills/<skill-name>/` as the active skill and verify no repo design specs are reachable.
- **Cursor:** Open `/tmp/bullet-eval-<skill>` as the sole workspace folder. For GREEN, place only `skills/<skill-name>/SKILL.md` and its bundled `references/`, `scripts/`, and `assets/` in the isolated skill/rule location.

## Recording Results Honestly

- Separate **isolated clean-harness runs** from dry runs executed inside the Bullet repo or under active global rules.
- Never mark a scenario passing based solely on reading `SKILL.md` or passing static lint checks.
- Keep synthetic test fixtures non-sensitive (fake keys clearly labeled as synthetic) and delete temporary `/tmp/bullet-eval-*` folders when finished.

## Automated Checks (Complement, Not Replacement)

Run the offline unit and spec-lint suite after editing any skill or reference file:

```bash
python3 -m unittest discover -s tests -v
```
