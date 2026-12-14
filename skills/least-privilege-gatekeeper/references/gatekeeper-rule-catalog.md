# Gatekeeper Rule Catalog

Every check `skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py` performs, what band it lands in, and what this version deliberately does not detect. The script is the implementation; this file is the human-readable mirror. Keep the rule IDs here in sync with `RULE_METADATA` in that script.

**Every rule ID in this catalog comes from the standard.** None are invented here. Where the standard states a requirement without giving it an ID (Sections 7 and 8 have no per-row IDs), findings are reported under the Section 15 pipeline check that performs it, with the subsection cited alongside: Section 7 under PC-04, Section 8 under PC-05.

## Severity bands

The four-band scale is this repo's shared one (`band_for_severity` in `bootleg_cartridge_scan.py` uses the same thresholds), derived from a 1-10 severity: Critical ≥ 9, High ≥ 7, Medium ≥ 4, Low below that.

| Band | What lands here | Why |
|---|---|---|
| **Critical** | Section 7 escalation primitives (PC-04), Section 8 side-channel and obfuscation permissions (PC-05), WC-03, WC-04, WC-05 | These either hand over permissions the principal was never granted, or hand access to principals outside the organization entirely. The Section 7 preamble makes granting one a violation "whatever the scope". |
| **High** | The other wildcard rules (WC-01, WC-02, WC-06 through WC-11), prohibited roles and managed policies (LP-08), negation elements (LP-10), fail-open conditions (CN-01, CN-02, CN-04), PassRole and actAs scope (PC-08), trust gaps (XT-02, XT-03, XT-08), tenant scoping (TI-04), identity and credential rules (ID-01, ID-04) | Each one widens a grant beyond what its purpose needs, or lets a condition that looks protective pass when a context key is absent. |
| **Medium** | Scope rules (OP-01, OP-03), inline policies (LP-09), lifecycle rules | Real violations that do not themselves widen access to a dangerous action. |
| **Low** | Hygiene (LP-02) | Says nothing about how much access the identity holds; it is about whether there is anyone to ask about it later. |

Two notes on where this mapping is an extrapolation rather than a given: the ID-* rules and the Low band were not pinned by the brief that specified the top three bands. ID-01 and ID-04 are placed at High because they are outright prohibitions in the standard's own wording ("prohibited where a federated option exists"), which puts them alongside the prohibited-role rules. LP-02 is the only Low rule.

**Confidence is a separate axis from severity.** A rule can be severe and still medium-confidence, meaning an attack would be serious if real but a text scan cannot be certain the match is real. Every finding carries both, and any finding below high confidence carries a `false_positive_risk` explaining what could make it wrong.

## Deterministic checks

### Wildcards (Section 4.1)

| Rule | Severity | Confidence | Detector | Notes |
|---|---|---|---|---|
| WC-01 | 8 | high | token rule on `action`, `data_action` | Covers full (`*`), service (`s3:*`, `Microsoft.Storage/*`), and partial (`s3:Get*`, `*/read`) wildcards, in any supported format. |
| WC-02 | 8 | high | `detect_resource_wildcards` | Runs the Section 4.3 structural-exception evaluation before reporting. See "Structural exceptions" below. |
| WC-03 | 10 | high | token rule on `principal`, `principal_federated` | Matches `"*"` exactly, including inside a `Principal` block's `AWS` sub-key. |
| WC-04 | 10 | high | token rule on `principal` | Matches an account-root ARN. |
| WC-05 | 10 | high | token rule on `member`, `principal` | `allUsers` and `allAuthenticatedUsers`. |
| WC-06 | 8 | high | `detect_condition_rules` | `StringLike`, `ArnLike`, `ForAnyValue:StringLike`, and the `ForAllValues` variants, in allow statements only. |
| WC-07 | 8 | high | raw-line rule | `startsWith`, `endsWith`, `matches`, `extract` in a GCP condition. |
| WC-08 | 8 | high | raw-line rule | A wildcard in an OIDC `sub`, a `system:serviceaccount:` subject, or an Entra federated credential `subject`. |
| WC-09 | 8 | high | token rule, Kubernetes only | `*` in `verbs`, `resources`, `apiGroups`, or `nonResourceURLs`. |
| WC-10 | 8 | high | token rule on `assignable_scope` | `AssignableScopes` of `/`. |
| WC-11 | 8 | high | `detect_prohibited_roles` | Reported for built-in roles the standard itself defines with a wildcard, currently Azure's Reader (`*/read`). |

WC-12 is not a detector: it is the requirement that exact ARNs be generated from the IaC inventory rather than typed. It is cited in the fix text for WC-02 and WC-04, which is where it applies.

### Core least-privilege, identity, and scope

| Rule | Severity | Confidence | Detector | Notes |
|---|---|---|---|---|
| LP-02 | 2 | medium | `detect_untraceable_identities` | Identity resources with no owner recorded in the resource block. Terraform-style declarations only. |
| LP-08 | 7 | high | `detect_prohibited_roles` | Driven entirely by `prohibited-roles.json`, extracted from Section 6.1. |
| LP-09 | 5 | high | raw-line rule | `aws_iam_role_policy` and siblings, `inline_policy {`, `AWS::IAM::Policy`. |
| LP-10 | 8 | high | token rule on the negation keys | Fires on any non-empty value; an empty `NotActions: []` is not a violation. |
| ID-01 | 7 | high | raw-line rule | A console login profile. |
| ID-04 | 7 | high | raw-line rule | Access keys, GCP service account and HMAC keys, API keys, Entra application and service principal passwords. |
| OP-01 | 5 | high | raw-line rule | Organization, folder, and management-group scoped bindings. |
| OP-03 | 7 | — | judgment item | Azure's RBAC Administrator without an ABAC condition is routed to judgment, because the condition can live outside the file. |

### Escalation primitives and side channels (Sections 7 and 8)

| Rule | Severity | Confidence | Detector | Notes |
|---|---|---|---|---|
| PC-04 | 9 | high | `detect_listed_permissions`, `detect_kubernetes_rbac` | Driven by `escalation-primitives.json`. Reported with the 7.x subsection cited, and with LP-14 and OP-04 as co-citations. |
| PC-05 | 9 | high | `detect_listed_permissions` | Driven by `side-channel-permissions.json`, with DT-01 co-cited: each of these needs a SIEM detection as well as removal. |
| PC-08 | 8 | high | `detect_passrole_and_actas_scope` | Both halves of the 7.1 PassRole rule are required: an exact role ARN *and* `iam:PassedToService` with `StringEquals`. Also covers project-level GCP `actAs`, `serviceAccountUser`, and `serviceAccountTokenCreator`. |

Three deliberate decisions inside this group:

- **Combination partners never fire on their own.** The standard lists `ec2:RunInstances`, `lambda:CreateFunction`, `compute.instances.create` and the rest only as the second half of a PassRole or actAs combination. They are recorded as escalation candidates for the judgment pass, not flagged as findings. (Several of them *are* flagged, but under Section 8's covert-execution row, which lists them unqualified. Where a permission appears in both sections, both citations are kept, because each carries a different guardrail obligation.)
- **`sts:AssumeRole` is scope-checked, not flagged.** The standard qualifies it as "against roles with broad trust". A grant naming exact role ARNs becomes a candidate; a wildcard resource makes it a finding under WC-02.
- **`iam:CreateRole` does fire.** It is in Section 8's shadow-identities row, unqualified, so a deploy role that creates IAM roles is reported. That is the standard's position, not a scanner artifact: Section 4.2 requires such deploy policies be generated from the IaC plan with exact ARNs and an `iam:PermissionsBoundary` condition, and Section 11 requires the guardrail. The finding names that fix.

### Conditions, tenancy, and trust

| Rule | Severity | Confidence | Detector | Notes |
|---|---|---|---|---|
| CN-01 | 8 | high | `detect_condition_rules` | Any `...IfExists` operator in an allow statement. |
| CN-02 | 8 | high | `detect_condition_rules` | `ForAllValues:` with no `Null` guard in the same statement. Suppressed when TI-04 already fired on that statement, which is the more specific rule for the same defect. |
| CN-04 | 7 | medium | `detect_condition_rules` | A wildcard in the values near an `aws:SourceVpc`/`aws:SourceVpce` key. |
| TI-04 | 8 | high | `detect_condition_rules` | A tenant condition key used with a pattern operator, or with no Null guard. |
| XT-02 | 8 | **medium** | `detect_trust_policy_gaps` | Medium on purpose: XT-02 and ID-06 require an external ID for third-party and vendor access, and this scan cannot always tell a vendor account from a sibling account. Every XT-02 finding says so. |
| XT-03 | 8 | high | `detect_trust_policy_gaps` | A service principal with neither `aws:SourceArn` nor `aws:SourceAccount`. |
| XT-08 | 8 | high | `detect_trust_policy_gaps` | An OIDC trust missing a `sub` or `aud` condition. A wildcard inside one is WC-08. |

### Control plane to data plane (Section 13)

CP-01 is reported as a **classification item, never a finding.** The standard's wording is that a role able to call these actions "MUST be classified as a data role" — an obligation to classify, not a prohibition on the action. The standard's own Section 20 compliant example grants `kms:Decrypt`, so treating CP-01 as a finding would flag the definition of compliant. The judgment item asks the reviewer whether the role is classified and documented as a data role, and cites LP-07's requirement that control-plane and data-plane access be granted separately.

The CP-01 permission list lives in the script as a named constant rather than a data file, because it is a single table row. `verify-data` checks it against Section 13 so it cannot drift either.

## Structural exceptions (Section 4.3)

A wildcard that matches an SX allowed form is checked for an exception tag before being reported.

| Verdict | When | Effect |
|---|---|---|
| `honoured` | The tag parses with every Section 18 field, the expiry has not passed, and every SX-specific constraint holds | No finding; the exception is listed in the report |
| `rejected` | Any field missing, the expiry passed, or a constraint failed | The underlying WC-02 finding fires, carrying the rejection reason |
| `requires_human_verification` | SX-3 only, when everything else passes | No finding; flagged for a human to check against the AWS Service Authorization Reference |

**An untagged wildcard that happens to match an SX form is still a finding.** Section 4.3 requires the exception be approved by security leadership and tagged in IaC; matching the shape is not the same as being allowed.

### The exception tag

Section 4.3 requires each exception be "tagged in IaC and checked by the pipeline", and Section 18 requires an "exception tag in IaC", but neither defines a syntax. **The tag format below is this skill's convention, not a rule from the standard.** It lives in `structural-exceptions.json` so a team using a different format changes that file, not the standard.

```
# least-privilege-exception: sx=SX-1 id=EX-2026-014 owner=orders-team approver=security-leadership expiry=2027-03-01 justification="shared bucket, per-tenant prefix"
```

Accepted as a comment above the resource (within 25 lines) or as a `least_privilege_exception` field in the same block. Required keys are Section 18's own record fields: `sx`, `id`, `owner`, `approver`, `expiry`, `justification`.

One limit worth stating: Section 18 caps an exception at 90 days, but the tag records only the expiry, not the issue date, so this scan can verify that an exception has not expired and cannot verify that its window was 90 days or less. That remains a human review step.

## What this version does not detect

Stated plainly, because a scanner's gaps are the part a reader most needs to know.

**Not detectable by any text scan:**

- **Values assembled at plan time.** An action, ARN, or role name built from a Terraform `local`, `variable`, `for_each`, or function call is invisible. Generate the plan and scan its JSON output to close this.
- **Cross-file reference resolution.** `aws_iam_role.deployer.name` is reported verbatim in `attachment_links`, never resolved to a concrete identity. Joining it is the judgment pass's job, and anything that cannot be joined appears in `unresolved_principals` rather than being guessed at.
- **Module inputs.** A policy passed into a module as a variable is scanned where it is defined, not where it is used, so the effective scope can be wider than the file suggests.
- **Deployed state.** This reads definitions. PC-12's deployed-state comparison, and anything created by console drift, is out of scope entirely. `cloud-player-perm-audit` is the cabinet for a live AWS account.

**Left to the model's judgment pass by design** (these are not gaps in the script, they are the division of labour):

- Escalation combinations spanning multiple grants or files (Section 7's "X plus any of Y" rows).
- Tenant isolation design (Section 9), beyond TI-04's mechanical condition check.
- Control-plane to data-plane leakage design (Section 13), beyond CP-01's action match.
- CN-07 equivalent-action bypasses of a deny guardrail.
- Whether a grant matches its stated purpose.

**In the standard but not checked here at all:**

- **Section 14 lifecycle (LC-01 through LC-07).** Unused-permission removal, JIT windows, recertification, and policy regeneration are all properties of process and runtime, not of a definition in a file. LC-07's "drift from the generated baseline is a finding" needs a generated baseline this skill does not have.
- **Section 16 detection (DT-01 through DT-06).** SIEM coverage is not visible in IaC. DT-01 is cited in PC-04 and PC-05 fix text as a required companion control, but its presence is never verified.
- **Section 11 guardrail presence.** The scan reports when a grant needs a guardrail; it does not check whether the SCP, deny policy, or Azure Policy actually exists, because that usually lives in a different repository.
- **ID-02 phishing-resistant MFA, ID-07 IMDSv2, ID-08 break-glass, LP-03 and LP-05 environment separation, OP-02, XT-04 through XT-09 beyond XT-08, CP-02 through CP-04.** Each needs either account-level configuration or organizational context that no single file carries.
- **Entra directory role assignments.** The role names from Section 7.4 and 6.1 are in the data files and are matched where they appear as a role value, but a Graph API permission grant or a PIM eligibility configuration is not something this scan can see.

**Known precision limits:**

- **Kubernetes rule grouping is positional.** YAML gives the block extractor no braces, so a manifest written in an unusual order could pair a verb with a resource from an adjacent rule. Those findings carry medium confidence and say so.
- **The guardrail exemption is heuristic.** A file is treated as restricting if it holds a deny marker or is named like an SCP. A guardrail named nothing like one is scanned as a grant; every exempted file is listed in the report so the call is visible either way.
- **Two findings that share a rule, file, cloud, and normalized snippet collapse into one UUID.** They are the same defect reported twice. Statement-level findings use the statement's `Sid` as their snippet specifically so two different statements do not collide.
