# Gatekeeper Report Template

The report `least-privilege-gatekeeper` produces in Review mode, and the file convention for saving it. This is an official, repeatable document: teams run this scan over and over, so every report carries its own unique title and every finding carries a stable UUID, which is what makes progress across runs visible instead of anecdotal.

Build it from `least_privilege_scan.py`'s JSON. Every field named below already exists in that output; the report reformats facts, it does not re-derive them.

## Section order

Use exactly this order. Sections 1 through 3 are what a reader who stops after thirty seconds takes away, so they go first, before any rule ID appears.

### 1. Title block

```
# <report_title>

| | |
|---|---|
| **Scan ID** | `<scan_id>` |
| **Target** | `<target_path>` |
| **Scanned** | `<scanned_at>` (UTC) |
| **Standard** | Cloud Least Privilege and Permissions Standard v`<standard_version>` |
| **Engine** | `least_privilege_scan.py` v`<engine_version>` |
| **Scope** | `<N>` files, clouds: `<per_cloud_summary keys>`, input kinds: `<distinct input_kind values>` |
```

### 2. Summary of findings

Four to six lines, no jargon beyond the band names:

- Total findings and the count per band, from `band_counts`.
- The headline: the single worst thing found, named in one clause ("two Section 7 escalation primitives and an account-root trust in the payments deploy role").
- Which rule families fired, by name rather than ID ("wildcards, escalation primitives, audit-log tampering, fail-open conditions").
- When `delta.baseline_available` is true: new, persisting, resolved, and regressed counts against `delta.baseline_scan_id`. When it is false, say "first scan, no baseline" and nothing more.
- The count of items needing human judgment (`judgment_items`), stated as separate from findings.

### 3. Executive overview

Three or four short paragraphs in business language. A reader who approves work, not one who writes policy, has to be able to act on this section alone. No permission names, no rule IDs, no ARNs.

Cover, in this order:

1. **What an attacker gains if this ships.** Concretely: whose data, which environment, and whether the path ends at full administrative control of a blast-radius unit. Derive it from the Critical findings and the escalation chains, not from the finding count.
2. **Which blast-radius units are exposed.** Name the accounts, projects, or subscriptions by the scope that was scanned. If the scan cannot tell, say that it cannot tell.
3. **The top two or three concerns, ranked, with what to fix first and why.** Rank by what closes the most exposure for the least work, not by severity alone: one wildcard on an unused dev role is not the first thing to fix.
4. **Posture against the standard.** One sentence: whether this scope currently meets the standard, and what the gap is in plain terms.

Never pad this section when a scan is clean. "This scope meets the standard's deterministic checks as of this scan; the items below need human judgment" is a complete executive overview for a clean run.

### 4. Critical and High findings

The decision list. Medium and Low are counted in section 2 and detailed in section 5, but stay out of this table so it reads as "what needs a decision".

```
| ID | Rule | Band | Cloud | Location | What it is | Status |
|---|---|---|---|---|---|---|
| `<short_id>` | `<rule_id>` (§`<standard_section>`) | Critical | aws | `<file>:<line>` | `<title>` | new |
```

Critical first, then High; within a band, severity descending. Carry the full `finding_uuid` in section 5, not here: the short ID is what people say out loud, the UUID is what tooling joins on.

### 5. Findings in detail

One block per finding, worst band first. Include every band here, Low included.

```
### `<short_id>` — <Band> — `<rule_id>` (Section `<standard_section>`)

<title>

- **Finding UUID**: `<finding_uuid>`
- **Severity**: `<severity>`/10 (`<band>`) · **Confidence**: `<confidence>`
- **Cloud**: `<cloud>` · **Input kind**: `<input_kind>`
- **Principal**: `<principal>`  *(or: unresolved, see section 10)*
- **Also cites**: `<also_cites>`
- **Location**: `<file>`:`<line>`

```<language>
<snippet>
```

**Why it was flagged**
<why_it_fails>

**Recommendation**
<recommendation>

**Remediation notes**
<remediation_notes>

**History**: first seen in `<first_seen_scan>`, last seen in `<last_seen_scan>` — status `<status>`
```

Rules for this section:

- **Never soften `why_it_fails`.** It is already written in the standard's own terms, with the section cited. Do not add "may", "could potentially", or "consider".
- **Never add a wildcard to a recommendation.** The script's `recommendation` field never contains one; if you expand on it, keep that property. Where an exact ARN cannot be known from the input, use a placeholder like `<exact-role-arn>` and say it must be generated from the IaC resource inventory (WC-12).
- **Quote the snippet verbatim.** It is already length-bounded.
- When `confidence` is not `high`, the `false_positive_risk` field is not optional decoration: fold it into the block so the reader sees the caveat next to the claim, not buried in section 10.

#### 5b. Items requiring judgment (not counted as findings)

From `judgment_items`. These are cases where the standard's own text carries a qualifier a file scan cannot settle: "on log buckets", "outside the security team", "standing", "in namespaces that hold privileged service accounts", "on ABAC-governed keys". Reporting them as findings would be stricter than the standard; dropping them would be looser.

```
| Rule | Section | Location | What | Question for the reviewer |
|---|---|---|---|---|
| `<rule_id>` | §`<standard_section>` | `<file>`:`<line>` | `<what>` | `<question_for_reviewer>` |
```

### 6. Per-cloud summary

From `per_cloud_summary`. Include clouds that came back clean, so "this cloud was reviewed and is clean" is visible rather than absent.

```
| Cloud | Files scanned | Critical | High | Medium | Low | Judgment items | Dominant failure mode |
|---|---|---|---|---|---|---|---|
```

The dominant failure mode is your own one-phrase read of that cloud's findings ("service wildcards on app roles", "built-in roles at subscription scope"), not a field in the JSON.

### 7. Escalation chains

From `escalation_candidates`, joined with `attachment_links` and your Step 2 judgment. Render each as a path, not a paragraph:

```
1. role.orders-ci  (passrole.tf:31 → aws_iam_role.orders_ci.name)
   → iam:PassRole on arn:aws:iam::<account>:role/orders-prod-lambda-exec  (passrole.tf:20)
   → lambda:CreateFunction  (lambda.tf:14)
   ⇒ code execution as orders-prod-lambda-exec (Section 7.1, PassRole into new compute)
```

State for each chain whether it is **confirmed** (both halves resolve to the same principal from the files) or **possible** (the join relies on a reference this scan could not resolve). Never present a possible chain as confirmed.

If no chain was found, say so in one line, and name what that does not rule out: a chain whose halves live in files outside this scope, or whose grant comes from a module input.

### 8. Structural exceptions in use

From `structural_exceptions_in_use`. Every exception encountered appears here, honoured or not.

```
| SX | Location | Exception ID | Owner | Approver | Expiry | Verdict | Reason |
|---|---|---|---|---|---|---|---|
```

Verdicts: `honoured`, `rejected` (with the reason), or `requires_human_verification` (SX-3 only, see the rule catalog). An empty table says "no structural exceptions are claimed in this scope", which is worth stating.

### 9. Change since last scan

From `delta`. With no baseline, this section is one line: "First scan of this scope; no baseline to compare against."

With a baseline:

```
| | Count |
|---|---|
| New since `<baseline_scan_id>` | `<new_count>` |
| Still open | `<persisting_count>` |
| Regressed (previously resolved, now back) | `<regressed_count>` |
| Resolved | `<resolved_count>` |
```

List the resolved findings by short ID and rule, and name any regressions explicitly: a finding that was fixed and came back is the single most useful line in a repeat report.

If `delta.baseline_error` is set, say so plainly and do not present the counts as a comparison.

### 10. False-positive risk, unresolved principals, and coverage gaps

Three short lists, none of them optional:

- **Unresolved principals** (`unresolved_principals`): each location where a grant could not be attributed to a principal from the file. State it as a limit, not a finding.
- **Lower-confidence findings**: every finding whose `confidence` is `medium` or `low`, with its `false_positive_risk` text. One line each.
- **Coverage gaps** (`coverage_gaps`): every file that could not be read, with the reason, verbatim. A scope with coverage gaps and zero findings is not the same as a scope with no gaps and zero findings; say which one this is.

Also list `guardrail_exempted_files` here: files treated as restricting policies and therefore exempt from the wildcard ban. The exemption is the standard's own, but the reader has to be able to see what was exempted and disagree.

### 11. Scope and method

Short and factual:

- What was scanned (file count by input kind) and what was not.
- Which checks were deterministic (the script) versus which were judgment (your Step 2 pass), named explicitly.
- What this version does not detect, pointing to `gatekeeper-rule-catalog.md`'s non-detection list rather than restating it.
- The closing line, verbatim:

> This review checks the Cloud Least Privilege and Permissions Standard v1.0 against the definitions in this scope as of this scan. A clean result means no deterministic check failed and no judgment item was confirmed in this pass; it is not a statement about what is deployed. Re-run after any change to IAM definitions, and compare against this scan's ID.

## Files and naming

Repeated runs need an archive, not an overwrite, so this skill is a documented exception to the single-fixed-file convention in `${CLAUDE_PLUGIN_ROOT}/references/save-states.md`. Written into the **target repo** being reviewed:

```
.SEC-Arcade-save_states/least-privilege-gatekeeper/
├── INDEX.md                            rolling trend table, one row per scan
├── findings-ledger.json                machine baseline the next run compares against
├── LATEST.md                           copy of the most recent report, stable path for git diff
└── LPG-20261214-0914-infra-prod.md     one immutable report per scan, named for its scan ID
```

- The dated report is the audit trail. Never overwrite one.
- `LATEST.md` is byte-identical to the newest dated report, and exists so `git diff` on a stable path still works, the way every other cabinet's save state does.
- `findings-ledger.json` is written verbatim from the scan's `ledger` field. Do not hand-build it.
- `INDEX.md` gets one appended row per scan:

```
| Scan ID | Date | Target | Critical | High | Medium | Low | New | Resolved |
|---|---|---|---|---|---|---|---|---|
```

On the next run, pass the ledger back in so the delta can be computed:

```
python3 ${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py review <path> \
  --previous-ledger .SEC-Arcade-save_states/least-privilege-gatekeeper/findings-ledger.json
```

The script never writes any of these four files. It is read-only, like every other scanner in this repo; the skill writes them during the save step, after the user approves it.
