```
 _     _____    _    ____ _____   ____  ____  _____     __
| |   | ____|  / \  / ___|_   _| |  _ \|  _ \|_ _\ \   / /
| |   |  _|   / _ \ \___ \ | |   | |_) | |_) || | \ \ / / 
| |___| |___ / ___ \ ___) || |   |  __/|  _ < | |  \ V /  
|_____|_____/_/   \_\____/ |_|   |_|   |_| \_\___|  \_/

  ____    _  _____ _____ _  _______ _____ ____  _____ ____  
 / ___|  / \|_   _| ____| |/ / ____| ____|  _ \| ____|  _ \ 
| |  _  / _ \ | | |  _| | ' /|  _| |  _| | |_) |  _| | |_) |
| |_| |/ ___ \| | | |___| . \| |___| |___|  __/| |___|  _ < 
 \____/_/   \_\_| |_____|_|\_\_____|_____|_|   |_____|_| \_\
```

*Accent: Turnstile Red. The color of the bar that only turns when the credit is exactly right.*

# 🚦 Least-Privilege Gatekeeper

**Operational Title: Cloud Least-Privilege Enforcer**
Audits IAM and permission definitions against the Cloud Least Privilege and Permissions Standard, authors new compliant ones, and explains any rule in it.

*A cabinet in the [sec-arcade](../../): insert token when a policy, role, binding, or RBAC manifest needs to clear the gate before it ships.*

![Claude Code Skill](https://img.shields.io/badge/claude--code-skill-5A67D8)
![Scope](https://img.shields.io/badge/scope-IaC_and_policy_files-brightgreen)
![Clouds](https://img.shields.io/badge/clouds-AWS_·_GCP_·_Azure_·_K8s_·_CI-informational)
![Focus](https://img.shields.io/badge/focus-least_privilege-critical)
![License](https://img.shields.io/badge/license-CC--BY--SA--4.0-blue)

A Claude Code skill that enforces a written least-privilege standard against the permission definitions a team actually ships. It reads Terraform, CloudFormation, CDK synth output, SAM, Bicep, ARM, raw AWS IAM policy JSON, GCP IAM YAML and `gcloud` bindings, Azure custom roles, Kubernetes RBAC, and CI OIDC trust configurations, and reports every violation with its rule ID, its line, and a concrete fix that contains no wildcards.

## Overview

A least-privilege standard nobody enforces is a document, not a control. This is the gate.

The standard it enforces ships with the skill, unchanged, at [`references/cloud-least-privilege-standard.md`](references/cloud-least-privilege-standard.md). It is the single source of truth: every rule ID this skill reports (WC-01, LP-10, PC-04, XT-02, SX-1, and the rest) comes from that document, and the skill never invents a rule, renumbers one, or softens a requirement.

Three modes:

- **Review** (the main one). Audit definitions against the standard. Deterministic checks run first, in a stdlib-only Python script; model judgment runs second, over the script's output, and only on the six things a pattern match genuinely cannot settle.
- **Author**. Generate a compliant policy, role, or trust policy from a described need, built from the standard's own Section 20 reference patterns, then run it back through Review and show the zero-finding result. Output that has not passed its own review does not ship.
- **Explain**. Answer a question about one rule ID, one banned permission, or one escalation path, citing the standard's section. If the standard does not cover it, the answer says so instead of extrapolating.

Run a review, get back an official report with a unique scan ID, an executive overview written for someone who approves work rather than someone who writes policy, a UUID per finding, per-cloud rollups, escalation chains drawn as paths, the structural exceptions in use, and an honest account of what could not be resolved.

## What it checks deterministically

All of this is decided by [`scripts/least_privilege_scan.py`](scripts/least_privilege_scan.py), the same way every run:

- Wildcards in actions, resources, principals, condition operators, GCP condition functions, OIDC subjects, Kubernetes RBAC, and Azure assignable scopes (WC-01 through WC-11)
- Negation elements: `NotAction`, `NotResource`, `NotPrincipal`, Azure `NotActions`/`NotDataActions` (LP-10)
- Prohibited roles and managed policies, from Section 6.1's table (LP-08)
- Every Section 7 escalation primitive, across AWS, GCP, Azure RBAC, Entra, and Kubernetes (PC-04)
- Every Section 8 side-channel, persistence, exfiltration, and obfuscation permission (PC-05)
- `iam:PassRole` and GCP `actAs` scope, both halves of the rule (PC-08)
- Fail-open conditions: `IfExists` in allows, `ForAllValues` with no `Null` guard, non-exact network conditions (CN-01, CN-02, CN-04)
- Trust gaps: account-root principals, vendor trust with no external ID, service-principal trust with no source constraint, OIDC trust with no exact `sub` and `aud` (WC-04, XT-02, XT-03, XT-08)
- Tenant scoping that is not exact equality (TI-04)
- Inline policies, long-lived credentials, console passwords, and org-scope bindings (LP-09, ID-01, ID-04, OP-01)
- Structural exceptions SX-1, SX-2, and SX-3: honoured only when the IaC carries a tagged, unexpired exception that meets every constraint in Section 4.3

And **what it leaves to judgment**, deliberately: escalation combinations spanning multiple grants or files, tenant isolation design, control-plane to data-plane leakage, equivalent-action bypasses of a deny guardrail, whether a grant matches its stated purpose, and cross-file principal resolution.

## How it flows

```
    ┌──────────────────────────────────────────────┐
    │ "Audit this Terraform against our standard"   │
    └──────────────────────────────────────────────┘
                          │
                          ▼
    ┌──────────────────────────────────────────────┐
    │ 0. Prerequisite check                         │
    │ python3 present? target exists?               │
    │ verify-data: do the permission lists still    │
    │ match the standard? stop if not.              │
    └──────────────────────────────────────────────┘
                          │
                          ▼
    ┌──────────────────────────────────────────────┐
    │ 1. Deterministic scan (stdlib python, local)  │
    │ every pattern-matchable rule, one JSON object │
    │ with findings, UUIDs, exceptions, candidates  │
    └──────────────────────────────────────────────┘
                          │
                          ▼
    ┌──────────────────────────────────────────────┐
    │ 2. Judgment pass (AI, six areas only)         │
    │ cross-file chains, tenancy, CP leakage,       │
    │ CN-07 bypasses, purpose fit, principals       │
    └──────────────────────────────────────────────┘
                          │
                          ▼
    ┌──────────────────────────────────────────────┐
    │ 3. Report                                     │
    │ title → summary → executive overview →        │
    │ Critical/High table → findings → per-cloud →  │
    │ chains → exceptions → delta → limits          │
    └──────────────────────────────────────────────┘
                          │
                          ▼
    ┌──────────────────────────────────────────────┐
    │ 6. Save: one immutable report per scan,       │
    │ plus LATEST.md, INDEX.md, findings-ledger.json│
    └──────────────────────────────────────────────┘

    Author mode: need → Section 20 pattern → artifact → back through step 1
    Explain mode: question → the standard's own section, quoted
```

## Prerequisites

- [Claude Code](https://claude.com/claude-code) installed and configured.
- Python 3.10+ on `$PATH`. `least_privilege_scan.py` is stdlib-only: no `pip install`, no network access, no cloud credentials, and it never writes anything.
- Permission definitions to review. Any of: `.tf`, `.json`, `.yaml`/`.yml`, `.bicep`, `.sh` (for `gcloud` bindings), or a CDK synth directory.
- Nothing else. This skill never calls a cloud API, so it needs no profile, no role, and no account access.

## Installation

This skill ships as part of the [`sec-arcade`](https://github.com/cameronww7/skill-sec-arcade) Claude Code plugin.

### Option 1: Install the whole arcade (recommended)

```bash
/plugin marketplace add cameronww7/skill-sec-arcade
/plugin install sec-arcade
```

### Option 2: Just this skill

This cabinet is self-contained: the engine, the standard, and the data files all live inside the skill folder, so a standalone copy needs one directory plus the shared save-state convention.

```bash
git clone --depth 1 https://github.com/cameronww7/skill-sec-arcade.git /tmp/sec-arcade
mkdir -p ~/.claude/sec-arcade-standalone/skills ~/.claude/sec-arcade-standalone/references
cp -r /tmp/sec-arcade/skills/least-privilege-gatekeeper ~/.claude/skills/
cp -r /tmp/sec-arcade/skills/least-privilege-gatekeeper ~/.claude/sec-arcade-standalone/skills/
cp /tmp/sec-arcade/references/save-states.md ~/.claude/sec-arcade-standalone/references/
export CLAUDE_PLUGIN_ROOT=~/.claude/sec-arcade-standalone
```

`SKILL.md` references the script and the standard via `${CLAUDE_PLUGIN_ROOT}/...`, an environment variable Claude Code only sets automatically for a full plugin install. Installing the whole arcade (Option 1) handles this for you.

The script itself needs no `CLAUDE_PLUGIN_ROOT`: it finds its data files in the sibling `references/` directory relative to its own path, so `python3 path/to/skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py review <target>` works from anywhere, including CI. Use `--data-dir` only if you have deliberately moved the data files elsewhere.

## Usage

Point it at a directory, a file, or a pasted policy:

```
Audit infra/iam against our least-privilege standard
```

```
Is this trust policy least privilege? [paste]
```

```
Write me a policy for the payments API: it reads and writes only its own tenant's
rows in the payments table, publishes to its events queue, and uses its own KMS key
```

```
What does WC-04 mean, and why is trusting an account root worse than trusting a role?
```

For a repeat run that shows progress, pass the previous ledger:

```
Re-audit infra/iam and show me what changed since the last scan
```

### Example run (excerpt)

```
# Least-Privilege Gatekeeper Review - infra - LPG-20261214-0914-infra

## 2. Summary of findings

11 findings: 3 Critical, 6 High, 1 Medium, 1 Low. 4 items need human judgment.
Headline: the orders-app role can rewrite its own policy and stop CloudTrail
logging, and its trust policy accepts any principal in account 444455556666.
Families fired: wildcards, escalation primitives, audit-log tampering,
fail-open conditions, trust gaps, inline policies.
Since LPG-20261201-1130-infra: 2 new, 8 still open, 1 resolved, 0 regressed.

## 3. Executive overview

If this ships, anyone who obtains the orders-app role's credentials becomes a
full administrator of the production account, and can switch off the audit
trail that would show it happening. [...]

## 5. Findings in detail

### LPG-3f9a2c41 — Critical — PC-04 (Section 7.1)

Privilege escalation primitive granted

- Finding UUID: 3f9a2c41-8b21-5f0e-9c44-1d2e3f4a5b6c
- Severity: 9/10 (critical) · Confidence: high
- Cloud: aws · Input kind: aws_iam_policy_json
- Principal: orders_app
- Location: overbroad-app-policy.json:13

  "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", ...]

Why it was flagged
Section 7.1 lists iam:CreatePolicyVersion as a privilege escalation primitive
(Policy self-edit: Rewrite an attached policy. iam:CreatePolicyVersion alone
can yield full admin of the account). LP-14 requires it be blocked by
guardrail for every principal outside a named allowlist [...]

## 7. Escalation chains

1. role.orders-ci  (passrole.tf:31 → aws_iam_role.orders_ci.name)
   → iam:PassRole on arn:aws:iam::<account>:role/orders-prod-lambda-exec (passrole.tf:20)
   → lambda:CreateFunction (lambda.tf:14)
   ⇒ code execution as orders-prod-lambda-exec (Section 7.1) — CONFIRMED
```

## Limitations

- **This reads definitions, not deployed state.** A grant created in the console, or drift between IaC and what is live, is invisible here. That is PC-12's job, and [`cloud-player-perm-audit`](../cloud-player-perm-audit)'s.
- **It is a text scan, not a parser.** An action, ARN, or role name assembled from a Terraform `local`, `variable`, or function call cannot be seen. Scan a generated plan's JSON to close this gap.
- **Cross-file references are reported, never resolved.** `aws_iam_role.deployer.name` is carried verbatim into `attachment_links`; anything that cannot be joined lands in `unresolved_principals` and is stated as a limit rather than guessed at.
- **Lifecycle and detection rules are out of scope.** Section 14 (unused-permission removal, JIT, recertification) and Section 16 (SIEM detections) are properties of process and runtime, not of a file. The report cites them as companion controls without claiming to verify them.
- **The guardrail exemption is heuristic.** A file is treated as a restricting policy if it carries a deny marker or is named like an SCP. Every exempted file is listed in the report so the call is visible.
- **Section 18's 90-day exception cap cannot be fully verified.** The tag records an expiry but not an issue date, so the scan can confirm an exception has not expired and cannot confirm its window was 90 days or less.
- **Kubernetes rule grouping is positional**, because YAML offers the block extractor no braces. Those findings carry medium confidence and say so.

The full list, including everything deliberately left to judgment, is in [`references/gatekeeper-rule-catalog.md`](references/gatekeeper-rule-catalog.md) under "What this version does not detect".

## Next cabinet

- [`cloud-player-perm-audit`](../cloud-player-perm-audit) — once the definitions pass the gate, review what a live AWS account's roles actually use versus what they were granted.
- [`patch-for-the-high-score`](../patch-for-the-high-score) or [`patch-boss-rush`](../patch-boss-rush) — to actually apply a fix this review recommends.

## License

[CC BY-SA 4.0](../../LICENSE), same house rules as the rest of [skill-sec-arcade](https://github.com/cameronww7/skill-sec-arcade).
