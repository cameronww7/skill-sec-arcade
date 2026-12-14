---
name: least-privilege-gatekeeper
description: Audits IAM and permission definitions against the Cloud Least Privilege and Permissions Standard (wildcards, prohibited roles, escalation primitives, side-channel permissions, fail-open conditions, trust policies, structural exceptions) across Terraform, CloudFormation/CDK/SAM, Bicep/ARM, raw AWS IAM policy JSON, GCP IAM and gcloud bindings, Azure custom roles, Kubernetes RBAC, and CI OIDC trust; it also authors new compliant policies and explains any rule ID. Trigger this for "audit this IAM policy," "is this Terraform least privilege," "review this trust policy," "check this against our least-privilege standard," "does this role have too much access," "write me a scoped policy/role/trust policy," "what does WC-04 mean," "why is iam:PassRole dangerous," or whenever someone pastes or points at a policy, role, binding, or RBAC manifest. This reviews **definitions in files**, never a live cloud account: for a live AWS account's granted-versus-used excess use `cloud-player-perm-audit`, and for triaging one pasted scanner finding use `player-two-verdict`.
---

# Least-Privilege Gatekeeper

**Operational Title: Cloud Least-Privilege Enforcer**

## Why this skill exists

A least-privilege standard that nobody enforces is a document, not a control. This cabinet is the gate: it reads the permission definitions a team actually ships and reports exactly where they break the Cloud Least Privilege and Permissions Standard, with the rule ID, the line, and the fix.

The split of labour matters here more than in most skills. Most of this standard is mechanically checkable: a wildcard either appears in an action string or it does not, a permission either appears in Section 7's escalation list or it does not. All of that belongs to `${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py`, which decides it the same way every run. What genuinely needs judgment is narrow and specific: whether two separately-defensible grants on the same principal form an escalation path, whether a tenancy design actually isolates tenants, and whether a grant matches the purpose it was asked for. That is your part, and it runs second.

## When to use this

- Reviewing IAM, role, binding, or RBAC definitions in a repo or a pull request.
- Someone pastes a policy, trust policy, custom role, or RBAC manifest and asks whether it is least privilege.
- Someone needs a new policy, role, or trust policy written to the standard.
- Someone asks what a rule ID means, why a permission is banned, or how a specific escalation path works.

This is **not** the right skill for:
- Reviewing a live cloud account's actual granted-versus-used permissions. Use [`cloud-player-perm-audit`](../cloud-player-perm-audit) for that; it reads a real AWS account, this one reads files.
- Triaging a single finding another scanner already produced. Use [`player-two-verdict`](../player-two-verdict).
- Auditing a third-party Claude Code skill. Use [`bootleg-cartridge-check`](../bootleg-cartridge-check).

## Hard rules

These hold for the whole run, in every mode:

- **The standard is the only source of truth.** `${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/references/cloud-least-privilege-standard.md` defines every rule, rule ID, banned permission, and exception. Never invent a rule, never renumber one, never soften a requirement, and never add a permission name you cannot point to in that document.
- **Never emit a wildcard.** Not in a fix, not in an example, not in an authored policy. Where an exact ARN cannot be known from the input, use a placeholder like `<exact-role-arn>` and state that it must be generated from the IaC resource inventory (WC-12).
- **Never guess a principal.** If a grant cannot be attributed to a principal, or an attachment cannot be resolved across files, say so. The script reports those in `unresolved_principals`; carry them into the report rather than inferring the link.
- **Report findings from the script's fields.** Do not re-derive a verdict by reading the raw files yourself. The script already bounded every match; your job in Step 2 is the six judgment areas, not re-running the deterministic rules by eye.

## Step 0: Prerequisite check

1. Confirm `python3` is on PATH. The scan cannot run without it; stop and say so plainly if it is missing.
2. Confirm the target path exists and holds permission definitions. If it is an arbitrary directory with no IaC or policy files, say so and ask what should be reviewed.
3. Confirm the data files still match the standard:

```
python3 ${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py verify-data
```

Exit code 2 means a data file has drifted from the standard. **Stop.** Report which check failed and what is missing or extra, quoting the `missing_from_data_file` and `extra_in_data_file` fields. A scan running against a drifted permission list reports a dangerous policy as clean, which is worse than no scan. Re-run this after any edit to the standard.

## Step 1: Run the deterministic scan

```
python3 ${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py review <path>
```

If a previous run's ledger exists in the target repo, pass it so the report can show progress:

```
python3 ${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py review <path> \
  --previous-ledger .SEC-Arcade-save_states/least-privilege-gatekeeper/findings-ledger.json
```

Read the full JSON. It is the only input to the report: every finding already carries its rule ID, standard section, severity, band, confidence, `file:line`, snippet, why it fails, the compliant fix, remediation notes, a stable UUID, and its status against the baseline.

Tell the user the `scan_id` and the band counts before going further, so they know what is coming.

## Step 2: The judgment pass

Six things, and only these six. Everything else was already decided in Step 1.

1. **Escalation chains across grants and files.** Work from `escalation_candidates` (anchors, primitives, and combination partners) joined with `attachment_links`. Section 7's combination rows are the pattern to look for: `iam:PassRole` plus any compute-creation action, `iam.serviceAccounts.actAs` plus any create action, `userAssignedIdentities/assign/action` plus `virtualMachines/write`. A chain whose halves resolve to the same principal from the files is **confirmed**; one that depends on a reference the scan could not resolve is **possible**. Never present a possible chain as confirmed.
2. **Tenant isolation design (Section 9).** TI-04's condition check is mechanical and already done. What is not: whether the tenancy model is stated and matches the data class (TI-01), whether siloed tenants share identities or keys (TI-02), whether a pooled design has a real token broker (TI-03), and whether logs, queues, caches, or indexes are being treated as isolation boundaries (TI-09).
3. **Control-plane to data-plane leakage (Section 13).** The CP-01 classification items name the actions. Decide whether the role carrying them is actually classified and granted as a data role, or whether a control-plane role quietly carries data access (LP-07).
4. **Equivalent-action bypasses (CN-07).** For any deny guardrail in scope, ask what achieves the same outcome by another route. The standard's own examples: a deny on `s3:DeleteObject` is bypassed by `s3:PutLifecycleConfiguration`, a deny on `ec2:TerminateInstances` is weakened by `ec2:ModifyInstanceAttribute`.
5. **Grant versus stated purpose.** Where the user said what a role is for, check the grant against that, not just against the rules. A policy can pass every deterministic check and still grant three services the workload has no reason to touch.
6. **Cross-file principal resolution.** Resolve what the references in `attachment_links` genuinely allow you to resolve, and leave the rest in `unresolved_principals`.

Cite a standard section number for every conclusion in this step. A judgment with no citation is an opinion, and this skill does not issue opinions about the standard.

Also work through `judgment_items`: each one is a case where the standard's own text carries a qualifier a file scan cannot settle ("on log buckets", "outside the security team", "standing", "on ABAC-governed keys"). Answer the `question_for_reviewer` where the context allows, and leave it open where it does not.

## Step 3: Write the report

Follow `${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/references/gatekeeper-report-template.md` section by section. Do not restructure it: teams diff these reports across runs, and a report whose sections move is a report that cannot be diffed.

Two things that are easy to get wrong:

- **The executive overview (section 3) is written for an approver, not an engineer.** No permission names, no rule IDs, no ARNs. What an attacker gains, which blast-radius units are exposed, the top concerns ranked, and what to fix first.
- **Section 10 is not optional.** Unresolved principals, every lower-confidence finding with its false-positive risk, and every coverage gap. A scope with coverage gaps and zero findings is not the same as a clean scope, and the report has to say which one it is.

## Step 4: Author mode

When the user describes a need rather than handing over a definition:

1. Restate the need as exact actions, exact resources, the principal, and the conditions, and ask about anything load-bearing you would otherwise have to guess (the account or project, the environment, the tenancy model). LC-01's access-request fields are the checklist.
2. Build it from the matching pattern in the standard's **Section 20**, not from memory. It has a worked example for an AWS tenant-scoped workload policy, a scoped PassRole, a GitHub OIDC trust, a vendor trust, a GCP custom role and resource-level binding, an Azure custom role, and a Kubernetes Role.
3. Use exact identifiers where the user supplied them and `<placeholder>` form where they did not, naming WC-12 each time.
4. **Run the generated artifact back through Step 1 and show the result.** Author mode output that has not passed its own review does not ship. Zero findings is the bar; if a CP-01 classification item appears, say which role must be classified as a data role and why.
5. Name the companion controls the grant needs but cannot contain: the Section 11 guardrail, the DT-01 detection, and the LC-05 recertification cadence if it touches Section 7 or 8.

## Step 5: Explain mode

When the user asks what a rule means, why a permission is banned, or how an escalation path works, answer from the standard by section number:

- Quote the rule's own row or bullet, then explain it in plain language.
- For a banned permission, name the Section 7 class or Section 8 category it belongs to and the path the standard gives for it.
- Name the compliant alternative, from Section 4.2's collision table or Section 20's examples.
- If the standard does not cover the question, say so rather than extrapolating. "The standard doesn't address this" is a legitimate answer and a more useful one than an invented rule.

This mode is a short answer, not a report. Do not run a scan for it and do not offer to save it.

## Step 6: Save the report

Review mode only. Follow the save prompt in `${CLAUDE_PLUGIN_ROOT}/references/save-states.md`, with the run-directory convention from the report template's "Files and naming" section: this skill archives one immutable report per scan rather than overwriting a single file, because its whole point is showing progress across repeated runs.

Write all four files into the target repo:

```
.SEC-Arcade-save_states/least-privilege-gatekeeper/
├── INDEX.md                            append one row for this scan
├── findings-ledger.json                verbatim from the scan's "ledger" field
├── LATEST.md                           byte-identical copy of this scan's report
└── <scan_id>.md                        this scan's report, never overwritten
```

Never hand-build `findings-ledger.json`; the script already produced it. The next run reads it back through `--previous-ledger`, which is what makes the change-since-last-scan section possible.

## Reference material

- `${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/references/cloud-least-privilege-standard.md`: the standard itself, the only source of truth for every rule. Used in every step, and never modified.
- `${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py`: every deterministic check plus the data-file drift check, used in Steps 0, 1, and 4.
- `${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/references/gatekeeper-report-template.md`: the report's section order and the save-file convention, used in Steps 3 and 6.
- `${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/references/gatekeeper-rule-catalog.md`: rule-to-band mapping, the exception-tag convention, and the explicit list of what this version does not detect, used in Steps 2 and 3.
- `${CLAUDE_PLUGIN_ROOT}/skills/least-privilege-gatekeeper/references/escalation-primitives.json`, `side-channel-permissions.json`, `prohibited-roles.json`, `structural-exceptions.json`: Sections 7, 8, 6.1, and 4.3 in machine-readable form, read by the script. Consult them directly when a finding's citation needs expanding.
- `${CLAUDE_PLUGIN_ROOT}/references/save-states.md`: the shared save convention, used in Step 6.
