#!/usr/bin/env python3
# ******************************************************************************
# * TITLE:        Least Privilege Scan
# * FILE:         least_privilege_scan.py
# * PART OF:      least-privilege-gatekeeper skill (skill-sec-arcade repo).
# *               Lives inside the skill at
# *               skills/least-privilege-gatekeeper/scripts/ rather than in the
# *               repo-root scripts/, because it is useless without the
# *               standard and the extracted data files in the sibling
# *               references/ directory, and the three have to travel
# *               together. Does not import or reuse cloud_perm_audit.py: that
# *               script reviews a live AWS account through the AWS CLI, this
# *               one reads IaC and policy files off disk and never touches a
# *               cloud API, so the two deliberately share no code path.
# * PURPOSE:      Produces a structured, machine-readable audit of IAM and
# *               permission definitions against the Cloud Least Privilege and
# *               Permissions Standard v1.0, which ships alongside this script
# *               at skills/least-privilege-gatekeeper/references/. It runs
# *               every check in that standard that can be decided by pattern
# *               matching alone (wildcards, negation elements, prohibited
# *               roles, Section 7 escalation primitives, Section 8 side-channel
# *               permissions, fail-open conditions, PassRole scope, trust
# *               policy gaps, structural exception tags) and emits the facts as
# *               JSON. Everything that needs judgment (cross-file escalation
# *               chains, tenant isolation design, control-plane to data-plane
# *               leakage, equivalent-action bypasses) is deliberately left to
# *               the calling skill, which reasons over this output.
# *
# * HOW IT WORKS: 1) Loads the four data files extracted from the standard
# *                  (prohibited roles, escalation primitives, side-channel
# *                  permissions, structural exceptions), so no permission list
# *                  is hard-coded in this script.
# *               2) Walks the target path, inventories every file, classifies
# *                  each one by input kind (terraform, cloudformation, bicep,
# *                  raw IAM policy JSON, GCP IAM, Azure role JSON, Kubernetes
# *                  RBAC, CI OIDC trust), and records anything it cannot read
# *                  as a coverage gap rather than skipping it silently.
# *               3) Extracts (key, value, line) tokens from every readable
# *                  file with one uniform text tracker, so an action string in
# *                  Terraform, in a CloudFormation template, and in a raw
# *                  policy JSON are all matched by the same rule table.
# *               4) Extracts grant blocks (the innermost brace block around
# *                  each Effect marker) for the checks that need statement
# *                  context rather than a single line.
# *               5) Runs the token rules, the raw-line rules, the data-driven
# *                  permission matching, and the statement-block detectors.
# *               6) Evaluates every wildcard that matches a Section 4.3
# *                  structural exception form against its IaC exception tag,
# *                  honouring only tagged, unexpired, constraint-passing ones.
# *               7) Assigns each finding a deterministic UUID, compares
# *                  against a previous run's ledger when one is supplied, and
# *                  prints one JSON object to stdout.
# *
# * USAGE:        python3 least_privilege_scan.py review <path> [options]
# *               python3 least_privilege_scan.py verify-data [options]
# *               Options: --data-dir <dir>, --standard <path>,
# *                        --previous-ledger <path>
# * ARGUMENTS:    mode (positional, str, required) - "review" or "verify-data".
# *               path (positional, str, required for review) - file or
# *               directory to audit.
# * INPUTS:       The filesystem under <path>, plus the four data files and the
# *               standard under the data directory. No network access.
# * OUTPUTS:      One JSON object printed to stdout. No files are written, no
# *               prose or markdown: the calling skill does all interpretation
# *               and all file writing.
# * EXIT CODES:   0 = success (findings are data, not an error).
# *               1 = usage error, missing path, or unreadable data file.
# *               2 = verify-data found drift between the data files and the
# *                   standard, so a pipeline can gate on it.
# * DEPENDENCIES: Python 3 standard library only (datetime, json, os, re, sys,
# *               uuid).
# * PERMISSIONS:  Read-only filesystem access. No network access. No write
# *               access anywhere, including the target.
# * ASSUMPTIONS:  The target is IaC or policy definitions the user already
# *               trusts (their own repo). Files are read as text and pattern
# *               matched; nothing found in them is executed, imported, or
# *               followed as an instruction.
# * FAILURE MODES:An unreadable, oversized, or binary file becomes a coverage
# *               gap rather than crashing the scan. This is a text scan, not a
# *               parser: an action string assembled from a Terraform local or
# *               variable is invisible to it, and a principal referenced
# *               across files is reported as unresolved rather than guessed at.
# * SAFE TO RERUN:Yes. Strictly read-only; nothing on disk is created,
# *               modified, or deleted.
# *
# * AUTHOR:       cameronww7
# * LAST UPDATED: 2026-12-14
# ******************************************************************************

"""Least Privilege Scan: deterministic audit of IAM and permission
definitions against the Cloud Least Privilege and Permissions Standard.

Every rule ID this script emits comes from the standard itself; none are
invented here, and none of the permission lists live in this file. The
lists are loaded from the four JSON data files extracted from the
standard's Sections 4.3, 6.1, 7, and 8, and the verify-data mode
re-derives them from the standard to prove the two have not drifted
apart.

The split between this script and the least-privilege-gatekeeper skill is
deliberate: anything decidable by pattern matching happens here, once,
the same way every run; anything needing judgment happens in the skill,
over this script's JSON output.
"""

import json
import os
import re
import sys
import uuid
from datetime import datetime, date, timezone

# ===== CONFIGURATION =====

# Directories never worth descending into: version control metadata,
# dependency caches, and Terraform's own provider cache, none of which hold
# first-party policy definitions.
EXCLUDE_DIRECTORIES = {".git", "__pycache__", "node_modules", ".terraform", ".venv"}

# Files larger than this are reported as a coverage gap rather than read. A
# policy definition is small; anything far larger is either generated state
# or not a policy at all.
MAXIMUM_FILE_SIZE_BYTES_TO_SCAN = 2 * 1024 * 1024

# How much of the offending line to carry into a finding's snippet. Long
# enough for a reviewer to recognize the grant, short enough that a report
# never reproduces a whole policy file.
MAXIMUM_SNIPPET_LENGTH = 200

# Severity-to-band thresholds on the 1-10 scale this repo already uses in
# scripts/bootleg_cartridge_scan.py, so both scanners' reports read the same.
CRITICAL_SEVERITY_MINIMUM = 9
HIGH_SEVERITY_MINIMUM = 7
MEDIUM_SEVERITY_MINIMUM = 4

# Fixed namespace for finding UUIDs. uuid5 against a constant namespace is
# what makes a finding's ID stable across runs: the same unfixed grant keeps
# the same UUID, which is the only way new/persisting/resolved can be
# computed instead of eyeballed. Never regenerate this value; changing it
# orphans every ledger entry in every repo this skill has ever scanned.
FINDING_UUID_NAMESPACE = uuid.UUID("6f1d0d8e-0a35-4f6b-9c2a-4b1f5a2e7c31")

# Prefix for the short, human-quotable form of a finding UUID.
SHORT_ID_PREFIX = "LPG"
SHORT_ID_HEX_LENGTH = 8

# Where the standard and the four extracted data files live, relative to this
# script: the sibling references/ directory inside the same skill. This skill
# keeps its own scripts/ and references/ rather than using the repo-root ones,
# so the standard, the lists extracted from it, and the engine that reads them
# can never be separated. See ARCHITECTURE.md for why that exception exists.
DEFAULT_DATA_DIRECTORY = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "references")

STANDARD_FILENAME = "cloud-least-privilege-standard.md"
PROHIBITED_ROLES_FILENAME = "prohibited-roles.json"
ESCALATION_PRIMITIVES_FILENAME = "escalation-primitives.json"
SIDE_CHANNEL_FILENAME = "side-channel-permissions.json"
STRUCTURAL_EXCEPTIONS_FILENAME = "structural-exceptions.json"

# File extensions worth reading at all. Everything else in a repo (images,
# compiled output, lockfiles) cannot hold a grant definition.
SCANNABLE_FILE_EXTENSIONS = (
    ".tf", ".tfvars", ".json", ".yaml", ".yml", ".bicep", ".sh", ".bash",
    ".template", ".hcl",
)

# ===== RULE METADATA =====
#
# One entry per rule this script can emit. severity drives the band, and the
# standard_section is what a reader follows back into the standard itself.
# Keep these rule IDs and sections in sync with
# references/gatekeeper-rule-catalog.md, which is the human-readable mirror.
#
# Severity banding follows the mapping the skill documents: Section 7 and 8
# permissions plus WC-03/WC-04/WC-05 are Critical; the other wildcard rules,
# prohibited roles, and fail-open conditions are High; scope and lifecycle
# rules are Medium; hygiene is Low.
RULE_METADATA = {
    "WC-01": {
        "severity": 8, "standard_section": "4.1", "also_cites": ["LP-01"],
        "title": "Wildcard in an action, permission, or Azure action string",
    },
    "WC-02": {
        "severity": 8, "standard_section": "4.1", "also_cites": ["LP-01", "WC-12"],
        "title": "Wildcard in a resource or ARN segment",
    },
    "WC-03": {
        "severity": 10, "standard_section": "4.1", "also_cites": ["XT-01"],
        "title": "Wildcard principal",
    },
    "WC-04": {
        "severity": 10, "standard_section": "4.1", "also_cites": ["XT-01"],
        "title": "Account-root principal in a trust or resource policy",
    },
    "WC-05": {
        "severity": 10, "standard_section": "4.1", "also_cites": ["XT-06"],
        "title": "allUsers or allAuthenticatedUsers binding",
    },
    "WC-06": {
        "severity": 8, "standard_section": "4.1", "also_cites": ["LP-11", "CN-06"],
        "title": "Pattern-matching condition operator in an allow statement",
    },
    "WC-07": {
        "severity": 8, "standard_section": "4.1", "also_cites": ["LP-11"],
        "title": "GCP IAM Condition prefix or pattern function in a grant",
    },
    "WC-08": {
        "severity": 8, "standard_section": "4.1", "also_cites": ["XT-08", "ID-05"],
        "title": "Wildcard in an OIDC or federation subject",
    },
    "WC-09": {
        "severity": 8, "standard_section": "4.1", "also_cites": ["LP-01"],
        "title": "Wildcard in Kubernetes RBAC",
    },
    "WC-10": {
        "severity": 8, "standard_section": "4.1", "also_cites": ["OP-01"],
        "title": "Azure custom role assignable at tenant root",
    },
    "WC-11": {
        "severity": 8, "standard_section": "4.1", "also_cites": ["LP-08"],
        "title": "Built-in role or managed policy that contains wildcards",
    },
    "LP-08": {
        "severity": 7, "standard_section": "3", "also_cites": ["PC-03"],
        "title": "Provider-managed or built-in policy or role attached in production",
    },
    "LP-09": {
        "severity": 5, "standard_section": "3", "also_cites": ["PC-03"],
        "title": "Inline policy",
    },
    "LP-10": {
        "severity": 8, "standard_section": "3", "also_cites": ["CN-06", "PC-02"],
        "title": "Negation element in a grant",
    },
    "LP-12": {
        "severity": 5, "standard_section": "3", "also_cites": ["LC-02"],
        "title": "Standing privileged human access",
    },
    "ID-01": {
        "severity": 7, "standard_section": "5", "also_cites": ["LP-13"],
        "title": "Local IAM user with a console password",
    },
    "ID-04": {
        "severity": 7, "standard_section": "5", "also_cites": ["LP-13", "ID-11"],
        "title": "Long-lived credential defined in IaC",
    },
    "OP-01": {
        "severity": 5, "standard_section": "6.2", "also_cites": ["LP-04"],
        "title": "Grant at organization, folder, or management-group scope",
    },
    "OP-03": {
        "severity": 7, "standard_section": "6.2", "also_cites": ["LP-14"],
        "title": "Unconstrained delegated role-assignment rights",
    },
    "PC-04": {
        "severity": 9, "standard_section": "7", "also_cites": ["LP-14", "OP-04"],
        "title": "Privilege escalation primitive granted",
    },
    "PC-05": {
        "severity": 9, "standard_section": "8", "also_cites": ["LP-14", "OP-04", "DT-01"],
        "title": "Side-channel, persistence, exfiltration, or obfuscation permission granted",
    },
    "PC-08": {
        "severity": 8, "standard_section": "7.1", "also_cites": ["LP-01", "WC-02"],
        "title": "PassRole or actAs granted without the required scope",
    },
    "CN-01": {
        "severity": 8, "standard_section": "12", "also_cites": ["LP-11", "PC-10"],
        "title": "IfExists condition operator in an allow statement",
    },
    "CN-02": {
        "severity": 8, "standard_section": "12", "also_cites": ["LP-11", "PC-10"],
        "title": "ForAllValues condition without a Null guard",
    },
    "CN-04": {
        "severity": 7, "standard_section": "12", "also_cites": ["LP-11"],
        "title": "Network condition that is not an exact ID",
    },
    "TI-04": {
        "severity": 8, "standard_section": "9.1", "also_cites": ["CN-02", "LP-11"],
        "title": "Tenant scoping that does not use exact equality",
    },
    "XT-02": {
        "severity": 8, "standard_section": "10", "also_cites": ["ID-06", "PC-09"],
        "title": "Cross-account trust without sts:ExternalId",
    },
    "XT-03": {
        "severity": 8, "standard_section": "10", "also_cites": ["PC-09"],
        "title": "Service-principal trust without SourceArn or SourceAccount",
    },
    "XT-08": {
        "severity": 8, "standard_section": "10", "also_cites": ["ID-05", "PC-09"],
        "title": "OIDC trust without an exact subject and audience",
    },
    "CP-01": {
        "severity": 5, "standard_section": "13", "also_cites": ["LP-07", "LP-06"],
        "title": "Control-plane grant that carries data access",
    },
    "LP-02": {
        "severity": 2, "standard_section": "3", "also_cites": [],
        "title": "Grant with no owner, workload, or ticket traceability",
    },
}

# ===== KEY ALIASES =====
#
# Normalizes the many spellings of the same grant element across formats, so
# one rule table covers Terraform's `actions`, CloudFormation's `Action`, an
# Azure role's `Actions`, and a GCP role's `includedPermissions`. A key that
# does not normalize to something in here is still treated as a boundary
# (it ends the previous key's value list) but contributes no values.
GENERIC_KEY_ALIASES = {
    "action": "action",
    "actions": "action",
    "notaction": "not_action",
    "notactions": "not_action",
    "dataactions": "data_action",
    "notdataactions": "not_data_action",
    "resource": "resource",
    "resources": "resource",
    "notresource": "not_resource",
    "notresources": "not_resource",
    "principal": "principal",
    "principals": "principal",
    "notprincipal": "not_principal",
    "notprincipals": "not_principal",
    "identifiers": "principal",
    # The sub-keys of an AWS Principal block. Without these, "AWS": "*" and
    # "AWS": "arn:aws:iam::<acct>:root" would be read as an unknown key and
    # their values never checked against WC-03 and WC-04.
    "aws": "principal",
    "federated": "principal_federated",
    "service": "principal_service",
    "canonicaluser": "principal",
    "members": "member",
    "member": "member",
    "role": "role",
    "roles": "role",
    "roledefinitionname": "role",
    "includedpermissions": "action",
    "permissions": "action",
    "assignablescopes": "assignable_scope",
    "scope": "scope",
    "effect": "effect",
    "sid": "sid",
    "expression": "condition_expression",
    "condition": "condition",
    "managedpolicyarns": "managed_policy",
    "policyarn": "managed_policy",
    "policy_arn": "managed_policy",
    "verbs": "verb",
    "apigroups": "api_group",
    "nonresourceurls": "non_resource_url",
    "resourcenames": "resource_name",
    "tags": "tag",
}

# Kubernetes reuses the word "resources" for resource types, not ARNs, so it
# needs its own mapping for that one key. It also uses "service" to mean a
# workload rather than an AWS service principal, so that alias is dropped.
KUBERNETES_KEY_ALIASES = dict(GENERIC_KEY_ALIASES)
KUBERNETES_KEY_ALIASES["resources"] = "k8s_resource"
KUBERNETES_KEY_ALIASES["resource"] = "k8s_resource"
KUBERNETES_KEY_ALIASES.pop("service", None)
KUBERNETES_KEY_ALIASES.pop("aws", None)

# A key declaration is a quoted or bare identifier followed by ":" or "=".
# Quoted ARNs and action strings never match because they contain colons,
# slashes, or dots inside the quotes.
KEY_DECLARATION_PATTERN = re.compile(
    r'(?:"(?P<quoted>[A-Za-z_][A-Za-z0-9_]*)"|(?P<bare>\b[A-Za-z_][A-Za-z0-9_]*\b))\s*(?::|=)')

# Values are quoted strings, or bare YAML list items / scalars that look like
# a permission or scope rather than prose.
QUOTED_VALUE_PATTERN = re.compile(r'"([^"\n]*)"|\'([^\'\n]*)\'')
BARE_YAML_VALUE_PATTERN = re.compile(r'^\s*-\s*([^\s#\'"][^#\n]*?)\s*$')

# AWS condition operators, including the ForAllValues/ForAnyValue set
# qualifiers and the IfExists suffix CN-01 prohibits in allow statements.
CONDITION_OPERATOR_PATTERN = re.compile(
    r'"(?P<operator>(?:ForAllValues:|ForAnyValue:)?'
    r'(?:StringEquals|StringNotEquals|StringEqualsIgnoreCase|StringLike|StringNotLike|'
    r'ArnEquals|ArnNotEquals|ArnLike|ArnNotLike|NumericEquals|NumericLessThan|'
    r'NumericGreaterThan|DateEquals|DateLessThan|DateGreaterThan|Bool|BinaryEquals|'
    r'IpAddress|NotIpAddress|Null)'
    r'(?:IfExists)?)"\s*:')

# Markers that open a grant statement, across formats. The innermost brace
# block containing one of these is that statement's extent.
EFFECT_MARKER_PATTERN = re.compile(r'"Effect"\s*:|(?:^|\s)effect\s*(?:=|:)', re.MULTILINE)

# How a statement says it only restricts. Guardrails are exempt from the
# wildcard ban by the standard's own stated assumption, because a deny cannot
# list every resource ahead of time.
DENY_EFFECT_PATTERN = re.compile(r'"Effect"\s*:\s*"Deny"|effect\s*(?:=|:)\s*"?Deny"?', re.IGNORECASE)

# Filenames and content markers that identify a file as a guardrail rather
# than a grant: an SCP, an RCP, a GCP deny policy, or an Azure Policy deny.
GUARDRAIL_CONTENT_MARKERS = (
    '"deniedPrincipals"', '"deniedPermissions"', '"denyRule"',
    '"effect": "deny"', '"effect":"deny"', '"effect": "Deny"',
    "aws_organizations_policy", "google_iam_deny_policy",
    "Microsoft.Authorization/policyDefinitions",
)
GUARDRAIL_FILENAME_MARKERS = ("scp", "rcp", "deny-policy", "deny_policy", "service-control-policy")

# Which clouds a rule from one cloud may be applied to. Azure and Entra share
# files often enough (an azurerm role assignment next to an azuread service
# principal) that each accepts the other's entries. Without this guard, the
# Azure entry "Owner" in Section 6.1 matches GCP's roles/owner, because both
# end in the same word.
COMPATIBLE_CLOUDS = {
    "aws": {"aws", "ci"},
    "gcp": {"gcp"},
    "azure": {"azure", "entra"},
    "entra": {"azure", "entra"},
    "kubernetes": {"kubernetes"},
    "ci": {"ci", "aws", "azure", "entra", "gcp"},
}


################################################################################
# FUNCTION: clouds_are_compatible
#
# PURPOSE
#     Decides whether a rule belonging to one cloud may be applied to a file
#     attributed to another, which is what keeps a role name that exists in
#     two clouds from being reported against the wrong one.
#
# RESPONSIBILITIES
#     - Treat an unknown cloud on either side as compatible.
#     - Otherwise consult the compatibility table.
#
# IMPORTANT DETAILS
#     - An unknown file cloud is permissive on purpose: a file this scanner
#       could not attribute should still be checked, and a wrong-cloud
#       finding there is more useful than a missed one.
#
# PARAMETERS
#     rule_cloud (str or None)
#         The cloud the rule's data entry belongs to.
#     file_cloud (str or None)
#         The cloud the file was attributed to.
#
# RETURNS
#     bool
#         True when the rule may be applied.
#
# FAILURE CASES
#     - None.
################################################################################
def clouds_are_compatible(rule_cloud, file_cloud):
    """Returns True when a rule from one cloud may be applied to a file
    attributed to another."""
    if not rule_cloud or not file_cloud:
        return True
    if file_cloud in ("unknown", "ci") or rule_cloud == "unknown":
        return True
    return file_cloud in COMPATIBLE_CLOUDS.get(rule_cloud, {rule_cloud})


################################################################################
# FUNCTION: band_for_severity
#
# PURPOSE
#     Converts a rule's numeric 1-10 severity into the four-band label this
#     repo's reports use, so severity and band can never drift apart.
#
# RESPONSIBILITIES
#     - Map a severity integer to exactly one band name.
#
# PROCESS OVERVIEW
#     1. Compare the severity against the three band thresholds, highest
#        first.
#     2. Return the first band whose threshold the severity meets.
#
# IMPORTANT DETAILS
#     - Band is always derived, never stored on a rule, so there is one
#       number per rule to keep correct. Same convention as
#       scripts/bootleg_cartridge_scan.py.
#
# PARAMETERS
#     severity (int)
#         A rule's severity score, 1 to 10.
#
# RETURNS
#     str
#         One of "critical", "high", "medium", "low".
#
# FAILURE CASES
#     - None; anything below every threshold falls through to "low".
################################################################################
def band_for_severity(severity):
    """Derives the critical/high/medium/low band from a 1-10 severity
    score, so the two values can never disagree."""
    if severity >= CRITICAL_SEVERITY_MINIMUM:
        return "critical"
    if severity >= HIGH_SEVERITY_MINIMUM:
        return "high"
    if severity >= MEDIUM_SEVERITY_MINIMUM:
        return "medium"
    return "low"


################################################################################
# FUNCTION: make_snippet
#
# PURPOSE
#     Produces a bounded excerpt of the offending text for a finding, so a
#     report can show exactly what triggered a rule without reproducing a
#     whole policy file.
#
# RESPONSIBILITIES
#     - Strip surrounding whitespace.
#     - Truncate to MAXIMUM_SNIPPET_LENGTH, marking the truncation.
#
# PARAMETERS
#     text (str)
#         The raw matched line or region.
#
# RETURNS
#     str
#         A stripped, length-bounded excerpt.
#
# FAILURE CASES
#     - None.
################################################################################
def make_snippet(text):
    """Returns a stripped, length-bounded excerpt of text, truncated at
    MAXIMUM_SNIPPET_LENGTH with a trailing marker if cut."""
    stripped_text = text.strip()
    if len(stripped_text) <= MAXIMUM_SNIPPET_LENGTH:
        return stripped_text
    return stripped_text[:MAXIMUM_SNIPPET_LENGTH] + "...(truncated)"


################################################################################
# FUNCTION: normalize_snippet_for_uuid
#
# PURPOSE
#     Reduces a snippet to the stable core of what the finding is about, so
#     the same grant produces the same UUID across runs even after
#     reformatting.
#
# RESPONSIBILITIES
#     - Lowercase the text and collapse all whitespace runs.
#     - Drop trailing punctuation that formatting changes.
#
# IMPORTANT DETAILS
#     - Deliberately excludes the line number: moving a grant down a file
#       must not look like a new finding plus a resolved one.
#     - Deliberately includes the file path (the caller adds it), because a
#       grant moved to a different file is a different grant to review.
#
# PARAMETERS
#     text (str)
#         The finding's snippet.
#
# RETURNS
#     str
#         A normalized form suitable for hashing.
#
# FAILURE CASES
#     - None.
################################################################################
def normalize_snippet_for_uuid(text):
    """Lowercases, collapses whitespace, and strips trailing punctuation so
    reformatting a grant does not change its finding UUID."""
    collapsed_text = " ".join(text.lower().split())
    return collapsed_text.rstrip(" ,;")


################################################################################
# FUNCTION: build_finding_uuid
#
# PURPOSE
#     Mints the stable identity a finding carries across every run, which is
#     what makes new/persisting/resolved tracking possible at all.
#
# RESPONSIBILITIES
#     - Build the identity string from rule, file, cloud, and snippet.
#     - Hash it into a uuid5 against this script's fixed namespace.
#
# IMPORTANT DETAILS
#     - uuid5 is deterministic by design. uuid4 would be unique per run and
#       therefore useless for tracking progress over time.
#     - Two genuinely distinct findings that share rule, file, cloud, and
#       normalized snippet collapse into one UUID. That is accepted: they
#       are the same defect reported twice.
#
# PARAMETERS
#     rule_id (str)
#         The standard's rule ID.
#     relative_path (str)
#         The finding's file, relative to the scan root.
#     cloud (str)
#         The cloud the finding belongs to.
#     snippet (str)
#         The offending text.
#
# RETURNS
#     tuple[str, str]
#         (full uuid string, short display ID).
#
# FAILURE CASES
#     - None.
################################################################################
def build_finding_uuid(rule_id, relative_path, cloud, snippet):
    """Returns (uuid, short_id) for a finding, deterministic across runs so
    an unfixed finding keeps the same identity."""
    identity_string = "|".join([
        rule_id,
        relative_path,
        cloud or "unknown",
        normalize_snippet_for_uuid(snippet),
    ])
    finding_uuid = uuid.uuid5(FINDING_UUID_NAMESPACE, identity_string)
    short_id = f"{SHORT_ID_PREFIX}-{finding_uuid.hex[:SHORT_ID_HEX_LENGTH]}"
    return str(finding_uuid), short_id


################################################################################
# FUNCTION: read_file_as_text_or_flag_gap
#
# PURPOSE
#     Gives every part of this scan one "read this file as text, or say
#     honestly why not" primitive, so an unreadable or binary file never
#     crashes the run and never gets silently counted as clean.
#
# RESPONSIBILITIES
#     - Check size against MAXIMUM_FILE_SIZE_BYTES_TO_SCAN before reading.
#     - Detect binary content via an embedded null byte.
#     - Decode as UTF-8, tolerating undecodable bytes.
#
# IMPORTANT DETAILS
#     - "Binary" is a null-byte heuristic, biased toward flagging a gap
#       rather than guessing. Same approach as
#       scripts/bootleg_cartridge_scan.py, kept standalone here because the
#       two scripts scan different trust levels of content.
#
# PARAMETERS
#     file_path (str)
#         Absolute path to read.
#
# RETURNS
#     tuple[str or None, str or None]
#         (text, None) on success, or (None, reason) when it cannot be read
#         as text.
#
# FAILURE CASES
#     - Missing file or permission error: returns (None, "unreadable: ...").
################################################################################
def read_file_as_text_or_flag_gap(file_path):
    """Reads file_path as UTF-8 text, or returns (None, reason) if it is
    too large, binary, or unreadable. Never raises."""
    try:
        file_size_in_bytes = os.path.getsize(file_path)
    except OSError as error:
        return None, f"unreadable: {error}"

    if file_size_in_bytes > MAXIMUM_FILE_SIZE_BYTES_TO_SCAN:
        return None, f"file exceeds {MAXIMUM_FILE_SIZE_BYTES_TO_SCAN} byte scan size cap"

    try:
        with open(file_path, "rb") as file_handle:
            raw_bytes = file_handle.read()
    except OSError as error:
        return None, f"unreadable: {error}"

    if b"\x00" in raw_bytes:
        return None, "binary file, not scanned as text"

    return raw_bytes.decode("utf-8", errors="ignore"), None


################################################################################
# FUNCTION: load_data_file
#
# PURPOSE
#     Loads one of the four JSON data files extracted from the standard,
#     failing loudly rather than scanning with an empty permission list,
#     which would report a dangerous policy as clean.
#
# RESPONSIBILITIES
#     - Resolve the file inside the data directory.
#     - Parse it as JSON.
#     - Exit with a plain, actionable error if either step fails.
#
# IMPORTANT DETAILS
#     - A missing or malformed data file is fatal on purpose. A scan that
#       silently checks nothing is worse than no scan, because it produces a
#       clean report.
#
# PARAMETERS
#     data_directory (str)
#         Directory holding the data files.
#     filename (str)
#         Which data file to load.
#
# RETURNS
#     dict
#         The parsed data file.
#
# FAILURE CASES
#     - Missing file or invalid JSON: prints to stderr and exits 1.
################################################################################
def load_data_file(data_directory, filename):
    """Loads one extracted-from-the-standard JSON data file, or exits 1
    with an actionable error rather than scanning with no rules."""
    file_path = os.path.join(data_directory, filename)
    if not os.path.isfile(file_path):
        print(
            f"Error: required data file {file_path} is missing. This scan cannot run "
            f"without it; a scan with no permission list would report a dangerous "
            f"policy as clean.",
            file=sys.stderr)
        sys.exit(1)
    try:
        with open(file_path, encoding="utf-8") as file_handle:
            return json.load(file_handle)
    except (OSError, ValueError) as error:
        print(f"Error: could not parse data file {file_path}: {error}", file=sys.stderr)
        sys.exit(1)


################################################################################
# FUNCTION: build_permission_index
#
# PURPOSE
#     Flattens the escalation-primitive and side-channel data files into the
#     lookup tables the scan actually needs: exact permission to rule
#     context, suffix patterns, and the qualified permissions that are
#     judgment items rather than findings.
#
# RESPONSIBILITIES
#     - Index every "fires alone" permission by its exact lowercase name.
#     - Index suffix-matched permissions separately.
#     - Index qualified permissions as judgment items with their qualifier.
#     - Index scope-checked anchors (PassRole, actAs, AssumeRole) separately
#       so presence alone is not treated as a finding.
#
# IMPORTANT DETAILS
#     - Keys are lowercased because Azure action strings vary in case
#       between templates while naming the same action.
#     - A permission listed in both Section 7 and Section 8 keeps both
#       citations rather than one overwriting the other.
#
# PARAMETERS
#     escalation_data (dict)
#         Parsed escalation-primitives.json.
#     side_channel_data (dict)
#         Parsed side-channel-permissions.json.
#
# RETURNS
#     dict
#         {"exact": {...}, "suffix": [...], "qualified": {...},
#          "scope_checked": {...}, "combination_partners": {...}}
#
# FAILURE CASES
#     - None; an empty data file yields empty indexes, and load_data_file
#       has already made a missing file fatal.
################################################################################
def build_permission_index(escalation_data, side_channel_data):
    """Flattens the two permission data files into exact, suffix,
    qualified, and scope-checked lookup tables keyed by lowercase
    permission name."""
    permission_index = {
        "exact": {},
        "suffix": [],
        "qualified": {},
        "scope_checked": {},
        "combination_partners": {},
    }

    def record_exact(permission_name, context):
        key = permission_name.lower()
        permission_index["exact"].setdefault(key, []).append(context)

    for entry in escalation_data.get("entries", []):
        context = {
            "rule_id": "PC-04",
            "cloud": entry.get("cloud"),
            "standard_section": entry.get("standard_section"),
            "class": entry.get("class"),
            "path": entry.get("path", ""),
            "also_cites": entry.get("also_cites", []),
        }
        enforcement = entry.get("enforcement", "fires_alone")
        if enforcement == "scope_checked":
            for permission_name in entry.get("permissions", []):
                permission_index["scope_checked"][permission_name.lower()] = dict(
                    context,
                    scope_rule=entry.get("scope_rule", "PC-08"),
                    scope_requirement=entry.get("scope_requirement", ""))
        elif enforcement == "fires_alone":
            for permission_name in entry.get("permissions", []):
                record_exact(permission_name, context)
        for suffix_value in entry.get("suffix_permissions", []):
            permission_index["suffix"].append(dict(
                context, suffix=suffix_value.lower(),
                requires_judgment=entry.get("suffix_requires_judgment", False)))
        for partner_permission in entry.get("combination_with", []):
            permission_index["combination_partners"].setdefault(
                partner_permission.lower(), []).append(context)

    for entry in side_channel_data.get("entries", []):
        context = {
            "rule_id": "PC-05",
            "cloud": entry.get("cloud"),
            "standard_section": "8",
            "class": entry.get("category"),
            "path": "",
            "also_cites": entry.get("also_cites", []),
        }
        for permission_name in entry.get("permissions", []):
            record_exact(permission_name, context)
        for suffix_value in entry.get("suffix_permissions", []):
            permission_index["suffix"].append(dict(context, suffix=suffix_value.lower(),
                                                   requires_judgment=False))
        for qualified_group in entry.get("qualified_permissions", []):
            for permission_name in qualified_group.get("permissions", []):
                permission_index["qualified"].setdefault(permission_name.lower(), []).append(
                    dict(context, qualifier=qualified_group.get("qualifier", "")))

    return permission_index


################################################################################
# FUNCTION: build_prohibited_role_index
#
# PURPOSE
#     Turns prohibited-roles.json into a flat list the role/policy detectors
#     can scan without re-reading the file's nesting on every match.
#
# RESPONSIBILITIES
#     - Produce one record per identifier, carrying its cloud, match kind,
#       rule ID, judgment flag, note, and the standard's own cell text.
#
# PARAMETERS
#     prohibited_roles_data (dict)
#         Parsed prohibited-roles.json.
#
# RETURNS
#     list[dict]
#         One record per identifier.
#
# FAILURE CASES
#     - None.
################################################################################
def build_prohibited_role_index(prohibited_roles_data):
    """Flattens prohibited-roles.json into one record per identifier,
    carrying the cloud, match kind, rule ID, and source cell."""
    prohibited_records = []
    for entry in prohibited_roles_data.get("entries", []):
        for identifier in entry.get("identifiers", []):
            prohibited_records.append({
                "identifier": identifier,
                "identifier_lower": identifier.lower(),
                "cloud": entry.get("cloud"),
                "match_kind": entry.get("match_kind"),
                "rule_id": entry.get("rule_id", "LP-08"),
                "requires_judgment": entry.get("requires_judgment", False),
                "note": entry.get("note", ""),
                "source_cell": entry.get("source_cell", ""),
            })
    return prohibited_records


# ===== INPUT CLASSIFICATION =====

# Content markers that identify what kind of definition a file holds. Order
# matters: the first match wins, so the more specific markers come first.
INPUT_KIND_CONTENT_MARKERS = (
    ("cloudformation_or_sam", ("AWSTemplateFormatVersion", "AWS::Serverless-2016-10-31",
                               "Type: AWS::IAM::", '"Type": "AWS::IAM::')),
    ("arm_template", ("deploymentTemplate.json#", "Microsoft.Authorization/roleAssignments\"",
                      "Microsoft.Authorization/roleDefinitions\"")),
    ("kubernetes", ("rbac.authorization.k8s.io",)),
    ("azure_role_json", ("AssignableScopes", '"IsCustom"')),
    ("aws_iam_policy_json", ('"Version": "2012-10-17"', '"Version":"2012-10-17"',
                             '"Statement"')),
    ("gcp_iam", ("includedPermissions", '"bindings"', "bindings:", "role: roles/",
                 '"role": "roles/')),
)

# Which cloud each Terraform provider prefix belongs to.
TERRAFORM_PROVIDER_CLOUDS = {
    "aws_": "aws",
    "google_": "gcp",
    "azurerm_": "azure",
    "azuread_": "entra",
    "kubernetes_": "kubernetes",
}

# Default cloud per input kind, used when the file itself gives no stronger
# signal.
INPUT_KIND_DEFAULT_CLOUDS = {
    "cloudformation_or_sam": "aws",
    "cdk_synth": "aws",
    "aws_iam_policy_json": "aws",
    "arm_template": "azure",
    "bicep": "azure",
    "azure_role_json": "azure",
    "gcp_iam": "gcp",
    "gcloud_command": "gcp",
    "kubernetes": "kubernetes",
    "ci_oidc": "ci",
}


################################################################################
# FUNCTION: classify_input_kind
#
# PURPOSE
#     Decides what kind of permission definition a file holds, so rules that
#     only make sense for one format (Kubernetes verbs, Azure assignable
#     scopes, OIDC subjects) are applied only where they belong.
#
# RESPONSIBILITIES
#     - Classify by file extension first, then by content markers.
#     - Recognize CDK synth output as CloudFormation living under cdk.out.
#     - Recognize CI workflow files as OIDC trust configuration.
#
# PROCESS OVERVIEW
#     1. Check the extension for formats that are unambiguous (.tf, .bicep).
#     2. For shell files, look for a cloud CLI binding command.
#     3. For structured files, walk the content-marker table in order.
#     4. Fall back to "unknown_structured" so the file is still scanned
#        rather than dropped.
#
# IMPORTANT DETAILS
#     - Classification is a text sniff, not a schema validation. A file that
#       classifies as unknown_structured is still token-scanned; the kind
#       only gates the format-specific rules.
#
# PARAMETERS
#     relative_path (str)
#         Path relative to the scan root, used for cdk.out and
#         .github/workflows detection.
#     text (str)
#         The file's full text.
#
# RETURNS
#     str
#         The input kind name.
#
# FAILURE CASES
#     - None; always returns a kind.
################################################################################
def classify_input_kind(relative_path, text):
    """Returns the input kind for a file, by extension first and content
    markers second, falling back to unknown_structured."""
    lowercase_path = relative_path.replace(os.sep, "/").lower()
    _, extension = os.path.splitext(lowercase_path)

    if extension in (".tf", ".tfvars", ".hcl"):
        return "terraform"
    if extension == ".bicep":
        return "bicep"
    if extension in (".sh", ".bash"):
        if "add-iam-policy-binding" in text or "gcloud projects add-iam" in text:
            return "gcloud_command"
        return "shell_command"

    if ".github/workflows/" in lowercase_path:
        return "ci_oidc"

    for input_kind, markers in INPUT_KIND_CONTENT_MARKERS:
        for marker in markers:
            if marker in text:
                if input_kind == "cloudformation_or_sam" and "cdk.out/" in lowercase_path:
                    return "cdk_synth"
                return input_kind

    return "unknown_structured"


################################################################################
# FUNCTION: detect_cloud_for_file
#
# PURPOSE
#     Attributes a file to a cloud so the report's per-cloud summary is built
#     from evidence rather than guesswork.
#
# RESPONSIBILITIES
#     - Use the input kind's default cloud when that is unambiguous.
#     - For Terraform, count provider prefixes and take the most common.
#
# IMPORTANT DETAILS
#     - A Terraform file can touch several providers. The file-level answer
#       is only a fallback: a finding whose rule came from the permission
#       data files uses that entry's cloud instead, which is always exact.
#
# PARAMETERS
#     input_kind (str)
#         The classified input kind.
#     text (str)
#         The file's full text.
#
# RETURNS
#     str
#         A cloud name, or "unknown" when nothing in the file indicates one.
#
# FAILURE CASES
#     - None.
################################################################################
def detect_cloud_for_file(input_kind, text):
    """Returns the cloud a file belongs to, from its input kind or, for
    Terraform, from whichever provider prefix appears most."""
    if input_kind in INPUT_KIND_DEFAULT_CLOUDS:
        return INPUT_KIND_DEFAULT_CLOUDS[input_kind]

    if input_kind in ("terraform", "unknown_structured", "shell_command"):
        best_cloud = "unknown"
        best_count = 0
        for provider_prefix, cloud_name in TERRAFORM_PROVIDER_CLOUDS.items():
            occurrence_count = text.count('"' + provider_prefix) + text.count(provider_prefix)
            if occurrence_count > best_count:
                best_cloud = cloud_name
                best_count = occurrence_count
        return best_cloud

    return "unknown"


################################################################################
# FUNCTION: inventory_target_files
#
# PURPOSE
#     Builds the one file list the whole scan works from, reading each file
#     once and recording honestly whatever could not be read.
#
# RESPONSIBILITIES
#     - Walk the target directory, or handle a single file target.
#     - Skip excluded directories and non-scannable extensions.
#     - Read each candidate as text, recording coverage gaps.
#     - Classify input kind and cloud for every readable file.
#
# PROCESS OVERVIEW
#     1. Build the candidate path list from the target.
#     2. For each candidate, read it as text or record a coverage gap.
#     3. Classify it and store its lines alongside its text.
#
# IMPORTANT DETAILS
#     - Files are read once here and never re-read, so a finding's line
#       numbers always refer to the same content the rules matched.
#     - A file skipped for its extension is not a coverage gap: it was never
#       a candidate to hold a grant. A file that was a candidate but could
#       not be read is a coverage gap, and is reported.
#
# PARAMETERS
#     target_path (str)
#         Absolute path to a file or directory.
#
# RETURNS
#     tuple[list[dict], list[dict]]
#         (file records, coverage gaps).
#
# FAILURE CASES
#     - An unreadable file becomes a coverage gap, not an exception.
################################################################################
def inventory_target_files(target_path):
    """Walks the target and returns (file_records, coverage_gaps), reading
    every scannable file exactly once."""
    candidate_paths = []
    scan_root = target_path

    if os.path.isfile(target_path):
        scan_root = os.path.dirname(target_path)
        candidate_paths.append(target_path)
    else:
        for directory_path, directory_names, file_names in os.walk(target_path):
            directory_names[:] = [
                name for name in directory_names if name not in EXCLUDE_DIRECTORIES]
            for file_name in file_names:
                _, extension = os.path.splitext(file_name.lower())
                if extension in SCANNABLE_FILE_EXTENSIONS:
                    candidate_paths.append(os.path.join(directory_path, file_name))

    file_records = []
    coverage_gaps = []
    for file_path in sorted(candidate_paths):
        relative_path = os.path.relpath(file_path, scan_root).replace(os.sep, "/")
        text, gap_reason = read_file_as_text_or_flag_gap(file_path)
        if text is None:
            coverage_gaps.append({"file": relative_path, "reason": gap_reason})
            continue
        input_kind = classify_input_kind(relative_path, text)
        file_records.append({
            "relative_path": relative_path,
            "absolute_path": file_path,
            "text": text,
            "lines": text.split("\n"),
            "input_kind": input_kind,
            "cloud": detect_cloud_for_file(input_kind, text),
        })

    return file_records, coverage_gaps


# ===== TOKEN EXTRACTION =====


################################################################################
# FUNCTION: strip_inline_comment
#
# PURPOSE
#     Removes trailing comments from a line before rules see it, so a rule
#     never fires on an example written in a comment, while leaving quoted
#     text untouched (a "#" inside an ARN or a condition value is data).
#
# RESPONSIBILITIES
#     - Walk the line tracking whether the cursor is inside a quoted string.
#     - Cut the line at the first unquoted "#" or "//".
#
# IMPORTANT DETAILS
#     - Exception tags live in comments, so the detectors that look for them
#       read the raw, uncommented-stripped lines instead of this output.
#
# PARAMETERS
#     line (str)
#         One raw line of a file.
#
# RETURNS
#     str
#         The line with any trailing comment removed.
#
# FAILURE CASES
#     - None.
################################################################################
def strip_inline_comment(line):
    """Returns the line with any trailing # or // comment removed, ignoring
    those characters when they appear inside a quoted string."""
    inside_quote_character = None
    index = 0
    while index < len(line):
        character = line[index]
        if inside_quote_character:
            if character == "\\":
                index += 2
                continue
            if character == inside_quote_character:
                inside_quote_character = None
        elif character in ('"', "'"):
            inside_quote_character = character
        elif character == "#":
            return line[:index]
        elif character == "/" and line[index:index + 2] == "//":
            return line[:index]
        index += 1
    return line


################################################################################
# FUNCTION: normalize_key_name
#
# PURPOSE
#     Maps a format's spelling of a grant element onto the one internal name
#     the rule table uses, so Terraform's `actions`, CloudFormation's
#     `Action`, and an Azure role's `Actions` are all the same key.
#
# RESPONSIBILITIES
#     - Lowercase and strip underscores before looking the key up.
#     - Apply the Kubernetes-specific alias table where it differs.
#
# IMPORTANT DETAILS
#     - Kubernetes reuses "resources" to mean resource types rather than
#       ARNs, which is why it needs its own alias table: applying the ARN
#       wildcard rule to `resources: ["pods"]` would be nonsense.
#
# PARAMETERS
#     raw_key (str)
#         The key as written in the file.
#     input_kind (str)
#         The file's classified input kind.
#
# RETURNS
#     str or None
#         The normalized key name, or None when the key is not one this
#         scanner reasons about.
#
# FAILURE CASES
#     - None.
################################################################################
def normalize_key_name(raw_key, input_kind):
    """Returns the internal key name for a file's key spelling, or None if
    this scanner does not reason about that key."""
    alias_table = KUBERNETES_KEY_ALIASES if input_kind == "kubernetes" else GENERIC_KEY_ALIASES
    lookup_key = raw_key.lower().replace("_", "")
    return alias_table.get(lookup_key)


################################################################################
# FUNCTION: extract_values_from_segment
#
# PURPOSE
#     Pulls the individual grant values out of one piece of a line, covering
#     the quoted JSON/HCL form, the YAML list-item form, and the unquoted
#     inline-array form, so no format silently contributes zero values.
#
# RESPONSIBILITIES
#     - Return every quoted string in the segment.
#     - Fall back to YAML list items and bare scalars when nothing is
#       quoted.
#     - Split unquoted inline arrays on commas.
#
# IMPORTANT DETAILS
#     - Structural characters alone ("[", "{", ",") yield no values, which
#       is what keeps an array's opening line from producing an empty token.
#
# PARAMETERS
#     segment_text (str)
#         The part of a line belonging to one key.
#
# RETURNS
#     list[str]
#         The values found, in order.
#
# FAILURE CASES
#     - None; an unparseable segment yields an empty list.
################################################################################
def extract_values_from_segment(segment_text):
    """Returns the grant values in one line segment, handling quoted,
    YAML list-item, and unquoted inline-array forms."""
    quoted_values = []
    for first_group, second_group in QUOTED_VALUE_PATTERN.findall(segment_text):
        quoted_values.append(first_group if first_group else second_group)
    if quoted_values:
        return [value for value in quoted_values if value != ""]

    yaml_item_match = BARE_YAML_VALUE_PATTERN.match(segment_text)
    if yaml_item_match:
        return [yaml_item_match.group(1).strip()]

    bare_text = segment_text.strip().strip("[](){},").strip()
    if not bare_text or bare_text in ("|", ">", "-"):
        return []
    if "," in bare_text:
        return [part.strip() for part in bare_text.split(",") if part.strip()]
    return [bare_text]


################################################################################
# FUNCTION: find_quoted_ranges
#
# PURPOSE
#     Records where every quoted string sits on a line, so the key detector
#     cannot mistake the inside of a value for a key. Without this, the
#     "arn" in "arn:aws:iam::...", the "kms" in "kms:Decrypt", and the
#     "repo" in "repo:org/name" all look like keys followed by a colon, and
#     the real key's value list gets cut off at that point.
#
# RESPONSIBILITIES
#     - Walk the line tracking quote state, honouring backslash escapes.
#     - Return the span of each quoted string, opening quote included.
#
# IMPORTANT DETAILS
#     - The opening quote's own index is the span's start, so a quoted key
#       such as "Action" is treated as starting at the span boundary rather
#       than inside it, and is still recognized as a key.
#
# PARAMETERS
#     line (str)
#         One line of a file.
#
# RETURNS
#     list[tuple[int, int]]
#         (start index of the opening quote, index just past the closing
#         quote) for each quoted string.
#
# FAILURE CASES
#     - An unterminated quote runs to end of line, which is the safe
#       direction: its contents are treated as value text, not as keys.
################################################################################
def find_quoted_ranges(line):
    """Returns the span of every quoted string on a line, so key detection
    can ignore anything written inside a value."""
    quoted_ranges = []
    inside_quote_character = None
    quote_start_index = None

    index = 0
    while index < len(line):
        character = line[index]
        if inside_quote_character:
            if character == "\\":
                index += 2
                continue
            if character == inside_quote_character:
                quoted_ranges.append((quote_start_index, index + 1))
                inside_quote_character = None
        elif character in ('"', "'"):
            inside_quote_character = character
            quote_start_index = index
        index += 1

    if inside_quote_character is not None:
        quoted_ranges.append((quote_start_index, len(line)))

    return quoted_ranges


################################################################################
# FUNCTION: split_line_into_key_segments
#
# PURPOSE
#     Attributes every part of a line to the key it belongs to, so a
#     one-line policy statement ("Action": ["s3:*"], "Resource": "*") is read
#     as correctly as a multi-line one.
#
# RESPONSIBILITIES
#     - Find every key declaration on the line.
#     - Give the text before the first key to the carried-over active key.
#     - Give the text after each key to that key.
#     - Return the key that remains active for the next line.
#
# IMPORTANT DETAILS
#     - A key-shaped token that this scanner does not reason about still
#       ends the previous key's value list. Without that, a "Sid" value
#       would be collected as if it were an action.
#
# PARAMETERS
#     line (str)
#         The comment-stripped line.
#     active_key (str or None)
#         The key carried over from the previous line.
#     input_kind (str)
#         The file's input kind, for key normalization.
#
# RETURNS
#     tuple[list[tuple], str or None]
#         ([(key, segment_text), ...], the key still active afterwards).
#
# FAILURE CASES
#     - None.
################################################################################
def split_line_into_key_segments(line, active_key, input_kind):
    """Splits one line into (key, text) segments and returns the key still
    active for the next line."""
    quoted_ranges = find_quoted_ranges(line)

    def match_starts_inside_a_value(match_start_index):
        for range_start, range_end in quoted_ranges:
            if range_start < match_start_index < range_end:
                return True
        return False

    key_matches = [match for match in KEY_DECLARATION_PATTERN.finditer(line)
                   if not match_starts_inside_a_value(match.start())]
    if not key_matches:
        return [(active_key, line)], active_key

    segments = []
    if key_matches[0].start() > 0:
        segments.append((active_key, line[:key_matches[0].start()]))

    for match_index, key_match in enumerate(key_matches):
        raw_key = key_match.group("quoted") or key_match.group("bare")
        active_key = normalize_key_name(raw_key, input_kind)
        segment_end = (key_matches[match_index + 1].start()
                       if match_index + 1 < len(key_matches) else len(line))
        segments.append((active_key, line[key_match.end():segment_end]))

    return segments, active_key


################################################################################
# FUNCTION: extract_grant_tokens
#
# PURPOSE
#     Produces the (key, value, line) list every token rule runs against,
#     which is what lets one rule table cover Terraform, CloudFormation,
#     Bicep, raw policy JSON, GCP YAML, Azure role JSON, and Kubernetes RBAC
#     without a parser for each.
#
# RESPONSIBILITIES
#     - Walk the file line by line, tracking which key is currently open.
#     - Record every value found, with its exact line number.
#     - Close the active key when its collection closes.
#
# PROCESS OVERVIEW
#     1. Strip any trailing comment from the line.
#     2. Split the line into key segments, carrying the active key over.
#     3. Extract values from each segment and record them.
#     4. Reset the active key when the line closes a collection, or when a
#        plain non-value line ends a YAML block.
#
# IMPORTANT DETAILS
#     - This is a text tracker, not a parser. It cannot see a value built
#       from a Terraform local, variable, or function call, and the skill's
#       report says so rather than implying full coverage.
#
# PARAMETERS
#     file_lines (list[str])
#         The file's lines.
#     input_kind (str)
#         The file's input kind, for key normalization.
#
# RETURNS
#     list[dict]
#         Tokens as {"key", "value", "line", "raw_line"}.
#
# FAILURE CASES
#     - None; an unrecognized format simply yields fewer tokens.
################################################################################
def extract_grant_tokens(file_lines, input_kind):
    """Returns every (key, value, line) grant token in a file, using one
    uniform text tracker for every supported format."""
    tokens = []
    active_key = None

    for line_number, raw_line in enumerate(file_lines, start=1):
        line = strip_inline_comment(raw_line)
        if not line.strip():
            continue

        segments, active_key = split_line_into_key_segments(line, active_key, input_kind)
        for key_name, segment_text in segments:
            if key_name is None:
                continue
            for value in extract_values_from_segment(segment_text):
                tokens.append({
                    "key": key_name,
                    "value": value,
                    "line": line_number,
                    "raw_line": raw_line,
                })

        if line.count("]") > line.count("[") or line.count("}") > line.count("{"):
            active_key = None

    return tokens


# ===== GRANT BLOCK EXTRACTION =====

# Markers whose innermost enclosing brace block is treated as one grant
# statement. The effect marker is deliberately case- and separator-
# insensitive: a policy written as JSON says "Effect":, one written in HCL
# says Effect =, and one written inside jsonencode() says Effect = too.
# `statement {` covers Terraform policy documents that omit an explicit
# effect, where the provider defaults it to Allow.
GRANT_BLOCK_MARKER_PATTERNS = (
    re.compile(r'"?\beffect\b"?\s*[:=]', re.IGNORECASE),
    re.compile(r'(?:^|\s)statement\s*\{'),
)


################################################################################
# FUNCTION: build_brace_maps
#
# PURPOSE
#     Walks a file's text once and records where every brace block opens and
#     closes, which is what lets the statement-level detectors find the
#     extent of a grant without parsing the format.
#
# RESPONSIBILITIES
#     - Track quoted strings so braces inside values are ignored.
#     - Pair each opening brace with its closing brace.
#     - Record the stack of open braces at every character position needed.
#
# PROCESS OVERVIEW
#     1. Walk the text character by character, tracking quote state.
#     2. Push opening brace positions onto a stack.
#     3. On a closing brace, pop and record the pair.
#
# IMPORTANT DETAILS
#     - Escaped quotes inside JSON-in-string policies (common in Terraform
#       heredocs) are handled, so an embedded policy document is still
#       blocked correctly.
#
# PARAMETERS
#     text (str)
#         The file's full text.
#
# RETURNS
#     tuple[dict, list]
#         (open index -> close index, list of (index, open_stack_snapshot)
#         is not returned; instead the open stack is rebuilt by the caller
#         through find_enclosing_block_open_index).
#
# FAILURE CASES
#     - Unbalanced braces: unmatched openers simply have no close recorded,
#       and the block is treated as running to end of file.
################################################################################
def build_brace_maps(text):
    """Returns (matching_close_index, open_positions_in_order) for every
    brace pair in the text, ignoring braces inside quoted strings."""
    matching_close_index = {}
    open_positions_in_order = []
    open_stack = []
    inside_quote_character = None

    index = 0
    while index < len(text):
        character = text[index]
        if inside_quote_character:
            if character == "\\":
                index += 2
                continue
            if character == inside_quote_character:
                inside_quote_character = None
        elif character in ('"', "'"):
            inside_quote_character = character
        elif character == "{":
            open_stack.append(index)
            open_positions_in_order.append(index)
        elif character == "}":
            if open_stack:
                opening_index = open_stack.pop()
                matching_close_index[opening_index] = index
        index += 1

    return matching_close_index, open_positions_in_order


################################################################################
# FUNCTION: find_grant_blocks
#
# PURPOSE
#     Returns each grant statement in a file as a text region with its line
#     range, so the detectors that need statement context (PassRole scope,
#     missing ExternalId, a ForAllValues with no Null guard) can reason over
#     exactly one statement rather than one line or a whole file.
#
# RESPONSIBILITIES
#     - Locate every grant marker in the text.
#     - Resolve each marker to its innermost enclosing brace block.
#     - Record the block's text, line range, and whether it is a deny.
#     - Fall back to one whole-file block when a format has no markers.
#
# PROCESS OVERVIEW
#     1. Build the brace maps for the file.
#     2. For each grant marker, find the innermost open brace before it
#        whose close is after it.
#     3. Deduplicate by opening index and convert offsets to line numbers.
#     4. If no block was found, emit one block covering the whole file.
#
# IMPORTANT DETAILS
#     - The whole-file fallback matters for GCP role YAML, Kubernetes
#       manifests, and Azure role JSON, which have no per-statement
#       structure: those formats define one grant per file.
#     - is_deny drives the guardrail exemption. The standard exempts
#       restricting policies from the wildcard ban because a deny cannot
#       enumerate every resource ahead of time.
#
# PARAMETERS
#     text (str)
#         The file's full text.
#     file_lines (list[str])
#         The file's lines, for line-number conversion.
#
# RETURNS
#     list[dict]
#         Blocks as {"start_line", "end_line", "text", "is_deny"}.
#
# FAILURE CASES
#     - None; a file with no braces yields the whole-file fallback block.
################################################################################
def find_grant_blocks(text, file_lines):
    """Returns every grant statement in a file as a {start_line, end_line,
    text, is_deny} block, falling back to one whole-file block."""
    matching_close_index, open_positions_in_order = build_brace_maps(text)

    line_start_offsets = []
    running_offset = 0
    for line in file_lines:
        line_start_offsets.append(running_offset)
        running_offset += len(line) + 1

    def line_number_for_offset(offset):
        low_index, high_index = 0, len(line_start_offsets) - 1
        while low_index < high_index:
            middle_index = (low_index + high_index + 1) // 2
            if line_start_offsets[middle_index] <= offset:
                low_index = middle_index
            else:
                high_index = middle_index - 1
        return low_index + 1

    # The marker's END offset is used, not its start: for a `statement {`
    # marker the start sits outside the block it opens, while the end sits
    # just inside it. For the "Effect" markers both are inside, so one rule
    # covers all three patterns.
    marker_offsets = []
    for marker_pattern in GRANT_BLOCK_MARKER_PATTERNS:
        for marker_match in marker_pattern.finditer(text):
            marker_offsets.append(marker_match.end())

    block_open_indexes = set()
    for marker_offset in marker_offsets:
        enclosing_open_index = None
        for open_index in open_positions_in_order:
            if open_index > marker_offset:
                break
            close_index = matching_close_index.get(open_index, len(text))
            if close_index > marker_offset:
                enclosing_open_index = open_index
        if enclosing_open_index is not None:
            block_open_indexes.add(enclosing_open_index)

    blocks = []
    for open_index in sorted(block_open_indexes):
        close_index = matching_close_index.get(open_index, len(text) - 1)
        block_text = text[open_index:close_index + 1]
        blocks.append({
            "start_line": line_number_for_offset(open_index),
            "end_line": line_number_for_offset(close_index),
            "text": block_text,
            "is_deny": bool(DENY_EFFECT_PATTERN.search(block_text)),
        })

    if not blocks:
        blocks.append({
            "start_line": 1,
            "end_line": max(len(file_lines), 1),
            "text": text,
            "is_deny": bool(DENY_EFFECT_PATTERN.search(text)),
        })

    return blocks


################################################################################
# FUNCTION: file_is_guardrail
#
# PURPOSE
#     Decides whether a whole file is a guardrail (an SCP, RCP, GCP deny
#     policy, or Azure Policy deny) rather than a grant, because the
#     standard exempts guardrails from the wildcard ban: a policy that only
#     restricts cannot list every resource ahead of time.
#
# RESPONSIBILITIES
#     - Look for guardrail content markers in the text.
#     - Look for guardrail naming conventions in the path.
#
# IMPORTANT DETAILS
#     - This exemption is the standard's own stated assumption, not a
#       softening. Every exempted file is still reported in the scan output
#       so a reader can see what was treated as a guardrail and disagree.
#     - A file holding both a deny guardrail and an allow grant is not
#       exempted wholesale: per-block is_deny handles that case.
#
# PARAMETERS
#     relative_path (str)
#         Path relative to the scan root.
#     text (str)
#         The file's full text.
#
# RETURNS
#     bool
#         True when the whole file is a guardrail.
#
# FAILURE CASES
#     - A guardrail named nothing like one, holding no recognizable marker,
#       is treated as a grant and may produce wildcard findings. The report
#       lists guardrail-exempted files so this is visible either way.
################################################################################
def file_is_guardrail(relative_path, text):
    """Returns True when a file is a restricting policy (SCP, RCP, deny
    policy) and therefore exempt from the wildcard ban."""
    lowercase_path = relative_path.lower()
    for filename_marker in GUARDRAIL_FILENAME_MARKERS:
        if filename_marker in lowercase_path:
            return True
    for content_marker in GUARDRAIL_CONTENT_MARKERS:
        if content_marker in text:
            return True
    return False


# ===== RULE GUIDANCE =====
#
# What a finding says, per rule: why it fails (stated directly, in the
# standard's own terms) and the concrete compliant fix. {value} is replaced
# with the offending token. No fix text here contains a wildcard; where an
# exact ARN cannot be known from the input, the fix uses a placeholder and
# names WC-12, which requires exact ARNs be generated from the IaC resource
# inventory rather than typed by hand.
RULE_GUIDANCE = {
    "WC-01": {
        "why": "WC-01 bans `*` and `?` in any action, permission, or Azure action string, "
               "including service wildcards and partial wildcards. {value} grants every "
               "action matching it today and every action the provider adds to that service "
               "later, without any further review.",
        "fix": "Replace the wildcard action string with the exact actions this workload "
               "calls, listed individually. Generate the list from observed activity "
               "(LC-07: Access Analyzer policy generation, GCP role recommendations) "
               "rather than guessing.",
    },
    "WC-02": {
        "why": "WC-02 bans `*` in any resource or ARN segment: service, region, account, "
               "resource type, or resource ID. {value} covers every current and future "
               "resource matching it in scope.",
        "fix": "Name the exact resource ARNs. Where the resources are created by this same "
               "IaC, generate the ARN list from the resource inventory per WC-12, for "
               "example arn:aws:s3:::<exact-bucket-name>, never typed by hand.",
    },
    "WC-03": {
        "why": "WC-03 bans a wildcard principal. {value} lets any principal in any AWS "
               "account assume this role or reach this resource.",
        "fix": "Name the exact principal ARN, for example "
               "arn:aws:iam::<exact-account-id>:role/<exact-role-name>. Add "
               "aws:PrincipalOrgID per XT-04 to limit resource policies to your own "
               "organization.",
    },
    "WC-04": {
        "why": "WC-04 bans account-root principals. {value} trusts the whole account, which "
               "hands the decision about who may assume this role to every administrator in "
               "that account rather than keeping it here.",
        "fix": "Name the exact role ARN that should assume this, for example "
               "arn:aws:iam::<exact-account-id>:role/<exact-role-name> (WC-12: generated "
               "from the IaC inventory, not typed).",
    },
    "WC-05": {
        "why": "WC-05 bans allUsers and allAuthenticatedUsers in GCP bindings; both are "
               "functional wildcards. {value} exposes this resource to principals outside "
               "your organization entirely.",
        "fix": "Bind the exact service account, for example "
               "serviceAccount:<exact-name>@<exact-project>.iam.gserviceaccount.com, and "
               "enforce iam.allowedPolicyMemberDomains per ID-11 so bindings cannot name "
               "identities outside your domains.",
    },
    "WC-06": {
        "why": "WC-06 bans StringLike, ArnLike, and ForAnyValue:StringLike in allow "
               "conditions, because a pattern operator widens the allow to everything that "
               "matches the pattern. {value} is such an operator.",
        "fix": "Use StringEquals, ArnEquals, or ForAllValues:StringEquals with a Null guard "
               "on the same key (CN-02), so a missing context key fails closed.",
    },
    "WC-07": {
        "why": "WC-07 bans GCP IAM Condition prefix and pattern functions in grants: "
               "startsWith, endsWith, matches, and extract. {value} matches a family of "
               "resource names rather than one.",
        "fix": "Compare the full resource name with ==, for example "
               "resource.name == \"projects/_/buckets/<exact-bucket>/objects/<exact-object>\".",
    },
    "WC-08": {
        "why": "WC-08 bans wildcards in an OIDC or federation subject. {value} lets any "
               "repository, branch, fork pull request, or namespace matching that pattern "
               "assume this role, which is how a fork PR reaches a deploy identity.",
        "fix": "Pin the subject exactly, for example "
               "repo:<exact-org>/<exact-repo>:environment:<exact-environment> (XT-08), and "
               "keep plan and apply as separate identities per ID-05.",
    },
    "WC-09": {
        "why": "WC-09 bans `*` in Kubernetes RBAC verbs, resources, apiGroups, and "
               "nonResourceURLs. {value} grants every one of them, including resources "
               "installed by future CRDs.",
        "fix": "List the exact apiGroups, resources, and verbs this workload needs, and add "
               "resourceNames to limit the rule to named objects, as in the standard's "
               "Section 20 Kubernetes example.",
    },
    "WC-10": {
        "why": "WC-10 requires that an Azure custom role's AssignableScopes never be `/`, "
               "the tenant root. {value} makes this role assignable anywhere in the tenant.",
        "fix": "Set AssignableScopes to the exact resource group or management group, for "
               "example /subscriptions/<exact-subscription-id>/resourceGroups/<exact-rg>.",
    },
    "LP-08": {
        "why": "LP-08 prohibits provider-managed and built-in policies and roles in "
               "production, and Section 6.1 names {value} specifically. These are written "
               "for every customer, so they bundle routine access with deletion, key "
               "administration, and secret reads.",
        "fix": "Copy only the actions this workload actually calls into a customer-managed "
               "policy or custom role and trim it. LC-07: regenerate the policy from "
               "observed activity before each recertification.",
    },
    "LP-09": {
        "why": "LP-09 prohibits inline policies, because they are hidden from central review "
               "and cannot be versioned or reused. {value} defines permissions inline on the "
               "principal.",
        "fix": "Move the statements into a customer-managed policy (aws_iam_policy) or a "
               "custom role, then attach it, so the grant can be found, versioned, and "
               "reviewed.",
    },
    "LP-10": {
        "why": "LP-10 prohibits NotAction, NotResource, NotPrincipal, and Azure NotActions "
               "or NotDataActions in grants. A negated allow grants every action the "
               "provider releases in future automatically, with no review.",
        "fix": "Replace the negation with an explicit allow-list of the exact actions, "
               "resources, or principals intended (CN-06).",
    },
    "ID-01": {
        "why": "ID-01 requires humans authenticate through federation only, with no local "
               "IAM users holding console passwords. {value} creates exactly that.",
        "fix": "Remove the login profile and grant human access through IAM Identity Center, "
               "Workforce Identity Federation, or Entra ID, with phishing-resistant MFA "
               "(ID-02) and JIT elevation (LP-12).",
    },
    "ID-04": {
        "why": "ID-04 prohibits access keys, service account keys, HMAC keys, API keys, and "
               "client secrets wherever a federated option exists. {value} creates a "
               "long-lived credential that stays valid until someone rotates it.",
        "fix": "Delete it and use a platform identity instead (ID-03): an IAM role, a GCP "
               "service account via Workload Identity, or an Azure managed identity. Where "
               "a key is genuinely unavoidable, ID-04 still requires a 90-day maximum "
               "lifetime, secrets-manager storage, an owner tag, and alerting on use from "
               "new IPs or ASNs.",
    },
    "OP-01": {
        "why": "OP-01 requires grants be made at the lowest scope the platform supports. "
               "{value} binds at organization, folder, or management-group level, which is "
               "reserved for platform and security roles.",
        "fix": "Re-bind at the resource, resource group, bucket, project, account, or "
               "subscription that actually needs it.",
    },
    "PC-04": {
        "why": "Section {section} lists {value} as a privilege escalation primitive ({class}: "
               "{path}). LP-14 requires it be blocked by guardrail for every principal "
               "outside a named allowlist of security and platform roles, and the Section 7 "
               "preamble makes granting it elsewhere a violation whatever the scope.",
        "fix": "Remove this permission from the grant. If a platform or security role "
               "genuinely needs it, move the grant to that named role, register it per "
               "Section 18 with security leadership approval, and add the SIEM detection "
               "DT-01 requires for its API event.",
    },
    "PC-05": {
        "why": "Section 8 lists {value} under {class}: it creates an unmonitored access path "
               "or reduces visibility after a breach. LP-14 requires it be denied by "
               "guardrail to every principal except named security or platform roles.",
        "fix": "Remove this permission from the grant, and add the Section 11 guardrail "
               "that denies it org-wide except for the named security role ARNs. DT-01 "
               "requires a SIEM detection mapped to this action's API event.",
    },
    "PC-08": {
        "why": "Section 7.1's PassRole rule requires iam:PassRole name exact role ARNs and "
               "carry iam:PassedToService with StringEquals. Unscoped, it lets this "
               "principal pass any role it can name into new compute and run code as that "
               "role, up to full admin.",
        "fix": "Scope it to the one role and the one service, following the standard's "
               "Section 20 example: Action iam:PassRole, Resource "
               "arn:aws:iam::<exact-account-id>:role/<exact-role-name>, Condition "
               "StringEquals on iam:PassedToService set to the exact service principal.",
    },
    "CN-01": {
        "why": "CN-01 prohibits ...IfExists operators in allow statements for security "
               "conditions: a missing context key makes them pass. {value} therefore fails "
               "open.",
        "fix": "Use the plain operator (StringEquals, ArnEquals) and pair it with "
               "\"Null\": {\"<the-condition-key>\": \"false\"} so the statement denies when "
               "the key is absent.",
    },
    "CN-02": {
        "why": "CN-02 requires every ForAllValues: condition pair with a Null guard, because "
               "ForAllValues evaluates to true when the key is absent. This statement uses "
               "{value} with no \"Null\" guard on the same key, so a request that omits the "
               "key is allowed.",
        "fix": "Add \"Null\": {\"<the-condition-key>\": \"false\"} alongside the existing "
               "operator, as the standard's Section 20 tenant-scoped example does for "
               "dynamodb:LeadingKeys.",
    },
    "CN-04": {
        "why": "CN-04 requires network conditions (aws:SourceVpce, aws:SourceVpc) be exact "
               "IDs. {value} is not exact, so the condition admits more than the intended "
               "endpoint.",
        "fix": "Pin the exact endpoint ID, for example vpce-<exact-id>, with StringEquals.",
    },
    "TI-04": {
        "why": "TI-04 requires tenant scoping in policy use exact equality, with a Null "
               "guard. {value} does not meet that, so a request that omits or varies the "
               "tenant key can read across tenants.",
        "fix": "Use ForAllValues:StringEquals on the tenant key against "
               "${aws:PrincipalTag/tenant_id} plus \"Null\" guards on both the tenant key "
               "and the principal tag, exactly as the standard's Section 20 example does. "
               "TI-07 additionally requires principals cannot set their own tenant tags.",
    },
    "XT-02": {
        "why": "XT-02 requires vendor and cross-account trust carry sts:ExternalId with "
               "StringEquals, with a value unique to your account. Without it this role is "
               "open to the confused deputy problem: another of that vendor's customers can "
               "coerce the vendor into assuming your role.",
        "fix": "Add Condition StringEquals on sts:ExternalId set to the vendor-issued value "
               "unique to your account, as in the standard's Section 20 vendor trust "
               "example.",
    },
    "XT-03": {
        "why": "XT-03 requires resource policies that trust an AWS service principal include "
               "aws:SourceArn or aws:SourceAccount with StringEquals or ArnEquals. Without "
               "one, any account's resource in that service can invoke through this trust.",
        "fix": "Add Condition StringEquals on aws:SourceAccount set to your exact account "
               "ID, or ArnEquals on aws:SourceArn set to the exact calling resource ARN.",
    },
    "XT-08": {
        "why": "XT-08 requires the OIDC trust's sub and aud both be exact. {value} leaves "
               "one of them unpinned, so tokens this role was never meant to accept still "
               "satisfy the trust.",
        "fix": "Pin both: aud to sts.amazonaws.com and sub to "
               "repo:<exact-org>/<exact-repo>:environment:<exact-environment>, per the "
               "standard's Section 20 CI/CD trust example. Pull request and fork refs MUST "
               "NOT map to write roles.",
    },
    "OP-03": {
        "why": "OP-03 requires delegated role-assignment rights be constrained by an ABAC "
               "condition limiting which roles and principal types can be assigned. {value} "
               "is granted without one.",
        "fix": "Add the ABAC condition to the role assignment so only the intended role "
               "definitions and principal types can be assigned, or use a permissions "
               "boundary (AWS) or Principal Access Boundary plus deny policy (GCP).",
    },
}

# Section 13's CP-01 list, quoted from the standard: "A role that can call
# these actions has data access and MUST be classified as a data role".
# This is a classification obligation, not a prohibition, so matches are
# reported as classification items rather than findings. Kept here rather
# than in a data file because it is a single row; verify-data checks it
# against the standard's CP-01 row so it cannot drift either.
CONTROL_PLANE_DATA_ACCESS_PERMISSIONS = (
    "listKeys",
    "listAccountSas",
    "beginGetAccess",
    "getAccessToken",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "kms:Decrypt",
)
CONTROL_PLANE_DATA_ACCESS_SOURCE_CELL = (
    "A role that can call these actions has data access and MUST be classified as a data "
    "role: `listKeys`, `listAccountSas`, `beginGetAccess`, `getAccessToken`, "
    "`secretsmanager:GetSecretValue`, `ssm:GetParameter` with decryption, `kms:Decrypt`."
)


################################################################################
# FUNCTION: fill_template
#
# PURPOSE
#     Substitutes values into a guidance template without str.format, because
#     the fix text legitimately contains JSON braces that format() would try
#     to interpret as fields.
#
# RESPONSIBILITIES
#     - Replace each {name} placeholder with its value.
#
# PARAMETERS
#     template (str)
#         The guidance template.
#     **values
#         Placeholder names and their replacements.
#
# RETURNS
#     str
#         The filled template.
#
# FAILURE CASES
#     - A placeholder with no supplied value is left in place rather than
#       raising, so a report never fails to render over a missing field.
################################################################################
def fill_template(template, **values):
    """Replaces {name} placeholders in a guidance template, leaving JSON
    braces in the text untouched."""
    filled_text = template
    for placeholder_name, replacement_value in values.items():
        filled_text = filled_text.replace("{" + placeholder_name + "}", str(replacement_value))
    return filled_text


################################################################################
# FUNCTION: build_finding
#
# PURPOSE
#     Assembles one finding with every field the skill's report requires, so
#     no detector can emit a half-populated finding that the report then has
#     to apologize for.
#
# RESPONSIBILITIES
#     - Look up severity, section, title, and citations from RULE_METADATA.
#     - Derive the band from the severity.
#     - Mint the deterministic finding UUID and short ID.
#
# IMPORTANT DETAILS
#     - Every field the report template needs is set here, including
#       false_positive_risk, which is deliberately a first-class field
#       rather than an afterthought: a finding whose confidence is not high
#       must say why in the report.
#
# PARAMETERS
#     rule_id (str)
#         The standard's rule ID.
#     record (dict)
#         The file record the finding came from.
#     line_number (int)
#         1-indexed line.
#     snippet (str)
#         The offending text.
#     why_it_fails (str)
#         Direct statement of the failure, in the standard's terms.
#     recommendation (str)
#         The concrete compliant fix.
#     cloud (str or None)
#         Overrides the file's cloud when the rule knows better.
#     confidence (str)
#         "high", "medium", or "low".
#     remediation_notes (str)
#         Blast radius, guardrail, verification, ownership hints.
#     false_positive_risk (str)
#         What could make this a false positive, stated plainly.
#     standard_section (str or None)
#         Overrides the rule's default section (used for 7.1 vs 7.3).
#     principal (str or None)
#         The resolved principal, or None when it could not be resolved.
#
# RETURNS
#     dict
#         One finding.
#
# FAILURE CASES
#     - An unknown rule_id falls back to severity 5 rather than raising, so
#       a detector bug degrades one finding instead of the whole scan.
################################################################################
def build_finding(rule_id, record, line_number, snippet, why_it_fails, recommendation,
                  cloud=None, confidence="high", remediation_notes="",
                  false_positive_risk="", standard_section=None, principal=None):
    """Assembles one fully-populated finding, including its deterministic
    UUID and its derived severity band."""
    rule_metadata = RULE_METADATA.get(rule_id, {})
    severity = rule_metadata.get("severity", 5)
    finding_cloud = cloud or record.get("cloud") or "unknown"
    bounded_snippet = make_snippet(snippet)
    finding_uuid, short_id = build_finding_uuid(
        rule_id, record["relative_path"], finding_cloud, bounded_snippet)

    return {
        "finding_uuid": finding_uuid,
        "short_id": short_id,
        "rule_id": rule_id,
        "title": rule_metadata.get("title", rule_id),
        "standard_section": standard_section or rule_metadata.get("standard_section", ""),
        "also_cites": list(rule_metadata.get("also_cites", [])),
        "severity": severity,
        "band": band_for_severity(severity),
        "confidence": confidence,
        "cloud": finding_cloud,
        "input_kind": record["input_kind"],
        "principal": principal,
        "file": record["relative_path"],
        "line": line_number,
        "snippet": bounded_snippet,
        "why_it_fails": why_it_fails,
        "recommendation": recommendation,
        "remediation_notes": remediation_notes,
        "false_positive_risk": false_positive_risk,
    }


################################################################################
# FUNCTION: block_for_line
#
# PURPOSE
#     Finds the grant statement a given line sits in, so a detector can ask
#     whether that statement is an allow or a deny before firing.
#
# RESPONSIBILITIES
#     - Return the smallest block whose line range contains the line.
#
# IMPORTANT DETAILS
#     - Smallest wins because blocks nest: a condition block sits inside a
#       statement block, which may sit inside a document block.
#
# PARAMETERS
#     blocks (list[dict])
#         The file's grant blocks.
#     line_number (int)
#         The line to locate.
#
# RETURNS
#     dict or None
#         The innermost containing block, or None.
#
# FAILURE CASES
#     - None.
################################################################################
def block_for_line(blocks, line_number):
    """Returns the smallest grant block containing the given line, or None."""
    smallest_block = None
    for block in blocks:
        if block["start_line"] <= line_number <= block["end_line"]:
            block_span = block["end_line"] - block["start_line"]
            if smallest_block is None:
                smallest_block = block
            elif block_span < (smallest_block["end_line"] - smallest_block["start_line"]):
                smallest_block = block
    return smallest_block


################################################################################
# FUNCTION: line_only_restricts
#
# PURPOSE
#     Decides whether a given line belongs to a guardrail rather than a
#     grant, which is the single place the standard's guardrail exemption is
#     applied.
#
# RESPONSIBILITIES
#     - Treat a whole-file guardrail as restricting.
#     - Treat a line inside a Deny statement as restricting.
#
# IMPORTANT DETAILS
#     - The standard's own assumption: "Guardrails that only restrict (deny
#       statements, SCPs, RCPs, Azure Policy deny, GCP deny policies) are
#       exempt, because a deny can't list every resource ahead of time."
#       Applying that in one function means no detector can forget it.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     blocks (list[dict])
#         The file's grant blocks.
#     line_number (int)
#         The line in question.
#
# RETURNS
#     bool
#         True when the line is part of a restricting policy.
#
# FAILURE CASES
#     - None.
################################################################################
def line_only_restricts(record, blocks, line_number):
    """Returns True when a line belongs to a guardrail or a Deny statement,
    which the standard exempts from the wildcard ban."""
    if record.get("is_guardrail"):
        return True
    containing_block = block_for_line(blocks, line_number)
    return bool(containing_block and containing_block["is_deny"])


# Patterns that name the principal a grant is attached to, searched upward
# from a finding's line. Ordered most specific first.
PRINCIPAL_HINT_PATTERNS = (
    re.compile(r'resource\s+"(?:aws_iam_role|aws_iam_user|aws_iam_group)"\s+"([^"]+)"'),
    re.compile(r'resource\s+"(?:google_service_account)"\s+"([^"]+)"'),
    re.compile(r'resource\s+"(?:azurerm_user_assigned_identity|azuread_application)"\s+"([^"]+)"'),
    re.compile(r'"RoleName"\s*:\s*"([^"]+)"'),
    re.compile(r'\brole\s*=\s*([A-Za-z0-9_."\[\].-]+)'),
    re.compile(r'\brole_name\s*=\s*"?([A-Za-z0-9_.-]+)'),
    re.compile(r'\bprincipal_id\s*=\s*([A-Za-z0-9_."\[\].-]+)'),
    re.compile(r'--member="?([^"\s]+)'),
    re.compile(r'\bname:\s*([A-Za-z0-9_.:-]+)'),
)

# How far back to look for a principal before giving up and reporting the
# grant as unresolved.
PRINCIPAL_LOOKBACK_LINES = 40


################################################################################
# FUNCTION: resolve_principal_hint
#
# PURPOSE
#     Names the principal a grant attaches to where the file says so, so
#     escalation chains can be grouped per principal, and reports honestly
#     that it could not when the file does not say.
#
# RESPONSIBILITIES
#     - Search upward from the finding's line for a principal declaration.
#     - Return None rather than guessing when nothing matches.
#
# IMPORTANT DETAILS
#     - This is a same-file textual heuristic, never a resolution of
#       Terraform references across files. A principal defined in another
#       file, or attached through a separate attachment resource, comes back
#       None and is listed in the scan's unresolved_principals, which the
#       skill is required to surface rather than paper over.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     line_number (int)
#         The finding's line.
#
# RETURNS
#     str or None
#         A principal reference as written in the file, or None.
#
# FAILURE CASES
#     - Returns None when no declaration is found within
#       PRINCIPAL_LOOKBACK_LINES.
################################################################################
def resolve_principal_hint(record, line_number):
    """Returns the principal reference a grant attaches to, searched upward
    from the finding's line, or None when the file does not say."""
    first_line_index = max(0, line_number - PRINCIPAL_LOOKBACK_LINES)
    for line_index in range(min(line_number, len(record["lines"])) - 1,
                            first_line_index - 1, -1):
        line = record["lines"][line_index]
        for hint_pattern in PRINCIPAL_HINT_PATTERNS:
            hint_match = hint_pattern.search(line)
            if hint_match:
                return hint_match.group(1).strip('"')
    return None


# ===== TOKEN RULE TABLE =====
#
# One entry per check that a single (key, value) token settles on its own.
# keys are the normalized grant elements the rule applies to; value_pattern
# is matched against the token's value. Rules that need statement context
# (PassRole scope, missing ExternalId, ForAllValues without a Null guard)
# are not here, they are separate detectors below.
TOKEN_RULES = (
    {"rule_id": "WC-01",
     "keys": ("action", "data_action"),
     "value_pattern": re.compile(r"[*?]"),
     "confidence": "high",
     "input_kinds": None,
     "false_positive_risk": ""},
    {"rule_id": "WC-03",
     "keys": ("principal", "principal_federated"),
     "value_pattern": re.compile(r"^\*$"),
     "confidence": "high",
     "input_kinds": None,
     "false_positive_risk": ""},
    {"rule_id": "WC-04",
     "keys": ("principal",),
     "value_pattern": re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:root$"),
     "confidence": "high",
     "input_kinds": None,
     "false_positive_risk": ""},
    {"rule_id": "WC-05",
     "keys": ("member", "principal"),
     "value_pattern": re.compile(r"^(allUsers|allAuthenticatedUsers)$"),
     "confidence": "high",
     "input_kinds": None,
     "false_positive_risk": ""},
    {"rule_id": "WC-09",
     "keys": ("verb", "k8s_resource", "api_group", "non_resource_url"),
     "value_pattern": re.compile(r"\*"),
     "confidence": "high",
     "input_kinds": ("kubernetes",),
     "false_positive_risk": ""},
    {"rule_id": "WC-10",
     "keys": ("assignable_scope",),
     "value_pattern": re.compile(r"^/$"),
     "confidence": "high",
     "input_kinds": None,
     "false_positive_risk": ""},
    {"rule_id": "LP-10",
     "keys": ("not_action", "not_resource", "not_principal", "not_data_action"),
     "value_pattern": re.compile(r"\S"),
     "confidence": "high",
     "input_kinds": None,
     "false_positive_risk": ""},
)


################################################################################
# FUNCTION: detect_token_rules
#
# PURPOSE
#     Runs every check that one (key, value) token settles by itself: the
#     wildcard rules, the Kubernetes RBAC wildcards, the Azure tenant-root
#     assignable scope, and the negation ban.
#
# RESPONSIBILITIES
#     - Apply each token rule to each matching token.
#     - Skip tokens inside guardrails and Deny statements.
#     - Resolve a principal hint for each finding.
#
# PROCESS OVERVIEW
#     1. For every token, find the rules whose keys include its key.
#     2. Skip the rule when it is scoped to other input kinds.
#     3. Skip the token when its line only restricts.
#     4. Build a finding from the rule's guidance.
#
# IMPORTANT DETAILS
#     - WC-02 is deliberately not here: a resource wildcard may be a
#       Section 4.3 structural exception, which needs the exception-tag
#       evaluation in detect_resource_wildcards.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     tokens (list[dict])
#         The file's grant tokens.
#     blocks (list[dict])
#         The file's grant blocks.
#
# RETURNS
#     list[dict]
#         Findings.
#
# FAILURE CASES
#     - None; a token matching no rule produces nothing.
################################################################################
def detect_token_rules(record, tokens, blocks):
    """Runs the single-token rules (wildcards, K8s RBAC, assignable scope,
    negations) across one file's tokens."""
    findings = []
    for token in tokens:
        for token_rule in TOKEN_RULES:
            if token["key"] not in token_rule["keys"]:
                continue
            if token_rule["input_kinds"] and record["input_kind"] not in token_rule["input_kinds"]:
                continue
            if not token_rule["value_pattern"].search(token["value"]):
                continue
            if line_only_restricts(record, blocks, token["line"]):
                continue

            rule_id = token_rule["rule_id"]
            guidance = RULE_GUIDANCE[rule_id]
            findings.append(build_finding(
                rule_id=rule_id,
                record=record,
                line_number=token["line"],
                snippet=token["raw_line"],
                why_it_fails=fill_template(guidance["why"], value=f'"{token["value"]}"'),
                recommendation=fill_template(guidance["fix"], value=f'"{token["value"]}"'),
                confidence=token_rule["confidence"],
                false_positive_risk=token_rule["false_positive_risk"],
                principal=resolve_principal_hint(record, token["line"]),
                remediation_notes=build_remediation_notes(rule_id, record),
            ))
    return findings


################################################################################
# FUNCTION: build_remediation_notes
#
# PURPOSE
#     Gives each finding the practical context a remediator needs beyond the
#     fix itself: which guardrail should also exist, and how to verify the
#     fix landed.
#
# RESPONSIBILITIES
#     - Name the Section 11 guardrail that backs the rule, where there is
#       one.
#     - Name the pipeline check that should have caught it (Section 15).
#
# IMPORTANT DETAILS
#     - Fixing the grant alone leaves the next grant free to repeat it,
#       which is why Section 11 requires the org-level guardrail as well.
#       Saying so in every finding is the difference between a fix and a
#       control.
#
# PARAMETERS
#     rule_id (str)
#         The rule being reported.
#     record (dict)
#         The file record, for the cloud-specific guardrail name.
#
# RETURNS
#     str
#         A short remediation note.
#
# FAILURE CASES
#     - An unmapped rule returns the generic pipeline-check note.
################################################################################
def build_remediation_notes(rule_id, record):
    """Returns the guardrail and verification note for a finding, so the
    report names the control as well as the fix."""
    cloud = record.get("cloud", "unknown")
    guardrail_by_cloud = {
        "aws": "an SCP denying this for every principal outside the named platform and "
               "security role ARNs (Section 11)",
        "gcp": "an org-level IAM deny policy for every principal outside the named security "
               "groups (Section 11)",
        "azure": "an Azure Policy deny plus PIM for any role holding this action "
                 "(Section 11)",
        "entra": "PIM-gated assignment and an app instance property lock (ID-12, Section 11)",
        "kubernetes": "a cluster-platform-only RBAC baseline, with pods denied access to node "
                      "IMDS (ID-07)",
    }
    pipeline_check_by_rule = {
        "WC-01": "PC-01", "WC-02": "PC-01", "WC-03": "PC-07", "WC-04": "PC-09",
        "WC-05": "PC-07", "WC-06": "PC-10", "WC-07": "PC-01", "WC-08": "PC-09",
        "WC-09": "PC-01", "WC-10": "PC-01", "LP-08": "PC-03", "LP-09": "PC-03",
        "LP-10": "PC-02", "PC-04": "PC-04", "PC-05": "PC-05", "PC-08": "PC-08",
        "CN-01": "PC-10", "CN-02": "PC-10", "XT-02": "PC-09", "XT-03": "PC-09",
        "XT-08": "PC-09", "TI-04": "PC-01", "ID-04": "PC-03", "OP-01": "PC-06",
    }
    notes = []
    if rule_id in ("PC-04", "PC-05", "WC-03", "WC-04", "WC-05") and cloud in guardrail_by_cloud:
        notes.append("Guardrail: this also needs " + guardrail_by_cloud[cloud] +
                     ", or the next grant repeats it.")
    pipeline_check = pipeline_check_by_rule.get(rule_id)
    if pipeline_check:
        notes.append(f"Verify by re-running this scan after the fix; Section 15's "
                     f"{pipeline_check} is the pipeline check that should block this on "
                     f"merge.")
    if rule_id in ("PC-04", "PC-05"):
        notes.append("LC-05 requires quarterly recertification of any grant containing a "
                     "Section 7 or 8 permission.")
    return " ".join(notes)


# ===== RAW LINE RULE TABLE =====
#
# Checks that are about how a resource is declared rather than about a grant
# value: an inline policy, a long-lived credential, a console password, a
# binding at org or management-group scope, and the two wildcard rules whose
# syntax never appears as a plain key/value token (a GCP condition function,
# an OIDC subject pattern).
RAW_LINE_RULES = (
    {"rule_id": "LP-09", "cloud": None, "input_kinds": None, "confidence": "high",
     "pattern": re.compile(
         r'resource\s+"(?:aws_iam_role_policy|aws_iam_user_policy|aws_iam_group_policy)"'
         r'|\binline_policy\s*\{'
         r'|"Type"\s*:\s*"AWS::IAM::Policy"')},
    {"rule_id": "ID-01", "cloud": "aws", "input_kinds": None, "confidence": "high",
     "pattern": re.compile(r'resource\s+"aws_iam_user_login_profile"|"AWS::IAM::UserLoginProfile"')},
    {"rule_id": "ID-04", "cloud": None, "input_kinds": None, "confidence": "high",
     "pattern": re.compile(
         r'resource\s+"(?:aws_iam_access_key|google_service_account_key'
         r'|google_storage_hmac_key|google_apikeys_key|azuread_application_password'
         r'|azuread_service_principal_password)"'
         r'|"Type"\s*:\s*"AWS::IAM::AccessKey"')},
    {"rule_id": "OP-01", "cloud": None, "input_kinds": None, "confidence": "high",
     "pattern": re.compile(
         r'resource\s+"(?:google_organization_iam_binding|google_organization_iam_member'
         r'|google_folder_iam_binding|google_folder_iam_member)"'
         r'|gcloud\s+organizations\s+add-iam-policy-binding'
         r'|gcloud\s+resource-manager\s+folders\s+add-iam-policy-binding'
         r'|/providers/Microsoft\.Management/managementGroups/')},
    {"rule_id": "WC-07", "cloud": "gcp", "input_kinds": None, "confidence": "high",
     "pattern": re.compile(r'\b(?:startsWith|endsWith|matches|extract)\s*\(')},
    {"rule_id": "WC-08", "cloud": None, "input_kinds": None, "confidence": "high",
     "pattern": re.compile(
         r'"[^"]*:sub"\s*:\s*"[^"]*\*'
         r'|system:serviceaccount:[^"\s]*\*'
         r'|\bsubject\s*=\s*"[^"]*\*')},
)


################################################################################
# FUNCTION: detect_raw_line_rules
#
# PURPOSE
#     Runs the checks that are about a declaration rather than a grant value:
#     inline policies, long-lived credentials, console passwords, org-scope
#     bindings, GCP condition functions, and OIDC subject patterns.
#
# RESPONSIBILITIES
#     - Apply each raw-line rule to each line of the file.
#     - Skip lines that belong to a guardrail or a Deny statement.
#
# IMPORTANT DETAILS
#     - These run on the comment-stripped line, so an example written in a
#       comment does not produce a finding. The structural-exception tag
#       detector is the one place that reads comments on purpose.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     blocks (list[dict])
#         The file's grant blocks.
#
# RETURNS
#     list[dict]
#         Findings.
#
# FAILURE CASES
#     - None.
################################################################################
def detect_raw_line_rules(record, blocks):
    """Runs the declaration-level rules line by line across one file."""
    findings = []
    for line_number, raw_line in enumerate(record["lines"], start=1):
        line = strip_inline_comment(raw_line)
        if not line.strip():
            continue
        for raw_rule in RAW_LINE_RULES:
            if raw_rule["input_kinds"] and record["input_kind"] not in raw_rule["input_kinds"]:
                continue
            rule_match = raw_rule["pattern"].search(line)
            if not rule_match:
                continue
            if line_only_restricts(record, blocks, line_number):
                continue

            rule_id = raw_rule["rule_id"]
            guidance = RULE_GUIDANCE[rule_id]
            matched_text = rule_match.group(0).strip()
            findings.append(build_finding(
                rule_id=rule_id,
                record=record,
                line_number=line_number,
                snippet=raw_line,
                why_it_fails=fill_template(guidance["why"], value=f"`{matched_text}`"),
                recommendation=fill_template(guidance["fix"], value=f"`{matched_text}`"),
                cloud=raw_rule["cloud"],
                confidence=raw_rule["confidence"],
                principal=resolve_principal_hint(record, line_number),
                remediation_notes=build_remediation_notes(rule_id, record),
            ))
    return findings


################################################################################
# FUNCTION: detect_listed_permissions
#
# PURPOSE
#     Matches every action in the file against the Section 7 and Section 8
#     permission lists extracted from the standard, which is the single
#     highest-value check this scanner performs: these are the permissions
#     the standard says must be denied by guardrail everywhere outside a
#     named allowlist.
#
# RESPONSIBILITIES
#     - Emit PC-04 findings for Section 7 permissions that fire alone.
#     - Emit PC-05 findings for Section 8 permissions that fire alone.
#     - Emit judgment items for permissions the standard itself qualifies.
#     - Record escalation candidates for combination halves and
#       scope-checked anchors, without flagging them on their own.
#     - Record control-plane-to-data-plane classification items (CP-01).
#
# PROCESS OVERVIEW
#     1. For every action token, normalize it to lowercase.
#     2. Look it up in the scope-checked, exact, qualified, and suffix
#        indexes in that order.
#     3. Build the matching finding, judgment item, or candidate.
#
# IMPORTANT DETAILS
#     - A permission listed in both Section 7 and Section 8 produces two
#       findings, one per section, because each carries a different
#       guardrail obligation and a reader following the citation needs both.
#     - Combination partners (lambda:CreateFunction for PassRole,
#       compute.instances.create for actAs) are never flagged on their own
#       here. The standard lists them only as the second half of a
#       combination, so they become escalation candidates for the skill's
#       cross-grant judgment pass.
#     - CP-01 is a classification obligation, not a prohibition: the
#       standard says such a role "MUST be classified as a data role", so a
#       match is a classification item rather than a finding. Treating it as
#       a finding would flag the standard's own Section 20 example.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     tokens (list[dict])
#         The file's grant tokens.
#     blocks (list[dict])
#         The file's grant blocks.
#     permission_index (dict)
#         The flattened permission lookup tables.
#
# RETURNS
#     tuple[list, list, list]
#         (findings, judgment items, escalation candidates).
#
# FAILURE CASES
#     - An action assembled from a variable or local is invisible to this
#       check, which is recorded as a known gap in the rule catalog.
################################################################################
def detect_listed_permissions(record, tokens, blocks, permission_index):
    """Matches action tokens against the Section 7 and 8 permission lists,
    returning findings, judgment items, and escalation candidates."""
    findings = []
    judgment_items = []
    escalation_candidates = []

    for token in tokens:
        if token["key"] not in ("action", "data_action"):
            continue
        if line_only_restricts(record, blocks, token["line"]):
            continue

        permission_value = token["value"].strip()
        lookup_key = permission_value.lower()
        principal = resolve_principal_hint(record, token["line"])

        scope_checked_context = permission_index["scope_checked"].get(lookup_key)
        if scope_checked_context:
            escalation_candidates.append({
                "principal": principal,
                "permission": permission_value,
                "class": scope_checked_context["class"],
                "standard_section": scope_checked_context["standard_section"],
                "cloud": scope_checked_context["cloud"],
                "file": record["relative_path"],
                "line": token["line"],
                "role_in_chain": "anchor",
                "path": scope_checked_context["path"],
            })

        exact_contexts = permission_index["exact"].get(lookup_key, [])
        for context in exact_contexts:
            guidance = RULE_GUIDANCE[context["rule_id"]]
            findings.append(build_finding(
                rule_id=context["rule_id"],
                record=record,
                line_number=token["line"],
                snippet=token["raw_line"],
                why_it_fails=fill_template(
                    guidance["why"], value=f"`{permission_value}`",
                    section=context["standard_section"], **{"class": context["class"]},
                    path=context["path"]),
                recommendation=fill_template(guidance["fix"], value=f"`{permission_value}`"),
                cloud=context["cloud"],
                confidence="high",
                standard_section=context["standard_section"],
                principal=principal,
                remediation_notes=build_remediation_notes(context["rule_id"], record),
            ))
            escalation_candidates.append({
                "principal": principal,
                "permission": permission_value,
                "class": context["class"],
                "standard_section": context["standard_section"],
                "cloud": context["cloud"],
                "file": record["relative_path"],
                "line": token["line"],
                "role_in_chain": "primitive",
                "path": context["path"],
            })

        for context in permission_index["qualified"].get(lookup_key, []):
            judgment_items.append({
                "kind": "qualified_permission",
                "rule_id": context["rule_id"],
                "standard_section": context["standard_section"],
                "cloud": context["cloud"],
                "file": record["relative_path"],
                "line": token["line"],
                "snippet": make_snippet(token["raw_line"]),
                "what": f"{permission_value} is listed in Section 8 under "
                        f"{context['class']}, but only {context['qualifier']}.",
                "question_for_reviewer": f"Does this grant apply {permission_value} "
                                         f"{context['qualifier']}? If it does, it is a "
                                         f"PC-05 finding; if not, the standard does not "
                                         f"prohibit it here.",
            })

        for suffix_context in permission_index["suffix"]:
            if not lookup_key.endswith(suffix_context["suffix"]):
                continue
            # Skip only when the same rule already matched this action
            # exactly. An action listed in both Section 7 and Section 8 keeps
            # both citations, because each carries its own guardrail
            # obligation, but neither is reported twice under one rule.
            if any(context["rule_id"] == suffix_context["rule_id"]
                   for context in exact_contexts):
                continue
            if suffix_context.get("requires_judgment"):
                judgment_items.append({
                    "kind": "suffix_permission",
                    "rule_id": suffix_context["rule_id"],
                    "standard_section": suffix_context["standard_section"],
                    "cloud": suffix_context["cloud"],
                    "file": record["relative_path"],
                    "line": token["line"],
                    "snippet": make_snippet(token["raw_line"]),
                    "what": f"{permission_value} matches the generic "
                            f"{suffix_context['suffix']} form in Section "
                            f"{suffix_context['standard_section']} ({suffix_context['class']}).",
                    "question_for_reviewer": "Section 7.2 qualifies this form as applying "
                                             "'on resources holding privileged identities'. "
                                             "Does this resource hold one?",
                })
                continue
            guidance = RULE_GUIDANCE[suffix_context["rule_id"]]
            findings.append(build_finding(
                rule_id=suffix_context["rule_id"],
                record=record,
                line_number=token["line"],
                snippet=token["raw_line"],
                why_it_fails=fill_template(
                    guidance["why"], value=f"`{permission_value}`",
                    section=suffix_context["standard_section"],
                    **{"class": suffix_context["class"]}, path=suffix_context["path"]),
                recommendation=fill_template(guidance["fix"], value=f"`{permission_value}`"),
                cloud=suffix_context["cloud"],
                confidence="medium",
                standard_section=suffix_context["standard_section"],
                principal=principal,
                false_positive_risk=f"Matched by suffix on `{suffix_context['suffix']}` "
                                    f"because the standard wrote this action without a "
                                    f"resource-provider namespace. Confirm the action is "
                                    f"the one Section 8 means.",
                remediation_notes=build_remediation_notes(suffix_context["rule_id"], record),
            ))

        for context in permission_index["combination_partners"].get(lookup_key, []):
            escalation_candidates.append({
                "principal": principal,
                "permission": permission_value,
                "class": context["class"],
                "standard_section": context["standard_section"],
                "cloud": context["cloud"],
                "file": record["relative_path"],
                "line": token["line"],
                "role_in_chain": "partner",
                "path": context["path"],
            })

        for data_access_permission in CONTROL_PLANE_DATA_ACCESS_PERMISSIONS:
            if (lookup_key == data_access_permission.lower()
                    or lookup_key.endswith("/" + data_access_permission.lower())
                    or lookup_key.endswith("/" + data_access_permission.lower() + "/action")):
                judgment_items.append({
                    "kind": "control_plane_data_access",
                    "rule_id": "CP-01",
                    "standard_section": "13",
                    "cloud": record.get("cloud"),
                    "file": record["relative_path"],
                    "line": token["line"],
                    "snippet": make_snippet(token["raw_line"]),
                    "what": f"{permission_value} is a CP-01 action: a role that can call it "
                            f"has data access.",
                    "question_for_reviewer": "CP-01 requires this role be classified as a "
                                             "data role, and LP-07 requires control-plane "
                                             "and data-plane access be granted separately. "
                                             "Is this role classified and documented as a "
                                             "data role?",
                })
                break

    return findings, judgment_items, escalation_candidates


################################################################################
# FUNCTION: detect_prohibited_roles
#
# PURPOSE
#     Finds the provider-managed policies and built-in roles Section 6.1
#     prohibits in production, which is the single most common way a grant
#     becomes over-permissioned without anyone writing a wildcard.
#
# RESPONSIBILITIES
#     - Match role and managed-policy values against the 6.1 identifiers.
#     - Apply the *FullAccess name-suffix rule.
#     - Route conditionally-prohibited entries to judgment items instead of
#       findings.
#     - Report project-scoped GCP serviceAccountUser/TokenCreator under
#       PC-08.
#
# IMPORTANT DETAILS
#     - Entries flagged requires_judgment in the data file carry a condition
#       the standard itself states ("outside the security team", "standing",
#       "at most 3 named owners", "without an ABAC condition") that a file
#       scan cannot settle. Reporting them as hard findings would be
#       stricter than the standard; dropping them would be looser. They
#       become judgment items so neither happens.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     tokens (list[dict])
#         The file's grant tokens.
#     blocks (list[dict])
#         The file's grant blocks.
#     prohibited_records (list[dict])
#         The flattened 6.1 index.
#
# RETURNS
#     tuple[list, list]
#         (findings, judgment items).
#
# FAILURE CASES
#     - A managed policy attached through a variable is invisible, recorded
#       as a known gap in the rule catalog.
################################################################################
def detect_prohibited_roles(record, tokens, blocks, prohibited_records):
    """Matches role and managed-policy values against Section 6.1's
    prohibited list, returning findings and judgment items."""
    findings = []
    judgment_items = []

    for token in tokens:
        if token["key"] not in ("role", "managed_policy", "resource", "action"):
            continue
        token_value = token["value"].strip()
        if token["key"] in ("resource", "action") and not token_value.startswith(
                "arn:aws:iam::aws:policy/"):
            continue
        if line_only_restricts(record, blocks, token["line"]):
            continue

        token_value_lower = token_value.lower()
        final_segment = token_value_lower.rsplit("/", 1)[-1]

        for prohibited_record in prohibited_records:
            if not clouds_are_compatible(prohibited_record["cloud"], record.get("cloud")):
                continue
            match_kind = prohibited_record["match_kind"]
            identifier_lower = prohibited_record["identifier_lower"]

            if match_kind == "name_suffix":
                is_match = (final_segment.endswith(identifier_lower)
                            and final_segment != identifier_lower)
            elif match_kind in ("managed_policy_name", "role_name",
                                "role_name_at_project_scope", "role_name_standing",
                                "role_name_without_abac_condition"):
                is_match = token_value_lower == identifier_lower or final_segment == identifier_lower
            elif match_kind == "default_service_account_with_editor":
                is_match = (identifier_lower in token_value_lower
                            and "roles/editor" in record["text"])
            else:
                # policy_shape and custom_role_wildcard_action are already
                # reported by WC-01, which is the rule they actually break.
                is_match = False

            if not is_match:
                continue

            if match_kind == "role_name_at_project_scope":
                binding_is_project_scoped = (
                    "google_project_iam" in record["text"]
                    or "projects/" in token["raw_line"]
                    or "gcloud projects add-iam-policy-binding" in record["text"])
                if not binding_is_project_scoped:
                    continue

            if prohibited_record["requires_judgment"]:
                judgment_items.append({
                    "kind": "prohibited_role_conditional",
                    "rule_id": prohibited_record["rule_id"],
                    "standard_section": "6.1",
                    "cloud": prohibited_record["cloud"],
                    "file": record["relative_path"],
                    "line": token["line"],
                    "snippet": make_snippet(token["raw_line"]),
                    "what": f"{token_value} matches Section 6.1's prohibited entry "
                            f"\"{prohibited_record['source_cell']}\".",
                    "question_for_reviewer": prohibited_record["note"],
                })
                continue

            rule_id = prohibited_record["rule_id"]
            guidance = RULE_GUIDANCE.get(rule_id, RULE_GUIDANCE["LP-08"])
            findings.append(build_finding(
                rule_id=rule_id,
                record=record,
                line_number=token["line"],
                snippet=token["raw_line"],
                why_it_fails=fill_template(guidance["why"], value=f"`{token_value}`")
                + " " + prohibited_record["note"],
                recommendation=fill_template(guidance["fix"], value=f"`{token_value}`"),
                cloud=prohibited_record["cloud"],
                confidence="high",
                standard_section="6.1",
                principal=resolve_principal_hint(record, token["line"]),
                remediation_notes=build_remediation_notes(rule_id, record),
            ))

    return findings, judgment_items


################################################################################
# FUNCTION: detect_kubernetes_rbac
#
# PURPOSE
#     Applies Section 7.5's Kubernetes prohibitions, which are expressed as
#     verb-and-resource pairs rather than permission strings and therefore
#     cannot be matched by the generic permission lookup.
#
# RESPONSIBILITIES
#     - Group a manifest's tokens into individual RBAC rules.
#     - Flag the prohibited verbs, the prohibited resources, and the
#       prohibited verb-resource pairs.
#     - Flag a cluster-admin role reference.
#     - Route pod-creation in privileged namespaces to a judgment item.
#
# PROCESS OVERVIEW
#     1. Group tokens into rules, starting a new group at each apiGroups
#        key.
#     2. For each group, collect its verbs and resources.
#     3. Compare them against the 7.5 entries.
#
# IMPORTANT DETAILS
#     - Grouping is positional because Kubernetes YAML has no braces for the
#       block extractor to use. A manifest whose rules are written in an
#       unusual order can therefore pair a verb with the wrong resource;
#       findings from this detector carry medium confidence for that reason.
#     - Pod creation is prohibited only "in namespaces that hold privileged
#       service accounts", which a manifest alone does not establish, so it
#       is a judgment item with the namespace named.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     tokens (list[dict])
#         The file's grant tokens.
#     escalation_data (dict)
#         Parsed escalation-primitives.json, for the 7.5 entries.
#
# RETURNS
#     tuple[list, list]
#         (findings, judgment items).
#
# FAILURE CASES
#     - A manifest this scanner classified as something other than
#       kubernetes is not checked here at all.
################################################################################
def detect_kubernetes_rbac(record, tokens, escalation_data):
    """Applies Section 7.5's verb-and-resource prohibitions to one
    Kubernetes RBAC manifest."""
    findings = []
    judgment_items = []

    kubernetes_entries = [entry for entry in escalation_data.get("entries", [])
                          if entry.get("cloud") == "kubernetes"]

    rule_groups = []
    current_group = None
    previous_key = None
    for token in tokens:
        if token["key"] not in ("verb", "k8s_resource", "api_group", "resource_name", "role"):
            continue
        if token["key"] == "api_group" and previous_key != "api_group":
            current_group = {"verbs": [], "resources": [], "resource_names": [],
                             "roles": [], "first_line": token["line"]}
            rule_groups.append(current_group)
        if current_group is None:
            current_group = {"verbs": [], "resources": [], "resource_names": [],
                             "roles": [], "first_line": token["line"]}
            rule_groups.append(current_group)
        if token["key"] == "verb":
            current_group["verbs"].append(token)
        elif token["key"] == "k8s_resource":
            current_group["resources"].append(token)
        elif token["key"] == "resource_name":
            current_group["resource_names"].append(token)
        elif token["key"] == "role":
            current_group["roles"].append(token)
        previous_key = token["key"]

    namespace_match = re.search(r'^\s*namespace:\s*([A-Za-z0-9_.-]+)', record["text"],
                                re.MULTILINE)
    namespace_name = namespace_match.group(1) if namespace_match else "unknown"

    # A binding names its role through roleRef.name, whose key ("name") is
    # far too generic to alias as a role globally, so the prohibited role
    # names from 7.5 are matched against the manifest text directly.
    line_number_for_offset = build_line_lookup(record["lines"])
    for entry in kubernetes_entries:
        for prohibited_role_name in entry.get("role_names", []):
            role_reference_pattern = re.compile(
                r'^\s*"?name"?\s*:\s*"?' + re.escape(prohibited_role_name) + r'"?\s*$',
                re.MULTILINE)
            for role_reference_match in role_reference_pattern.finditer(record["text"]):
                line_number = line_number_for_offset(role_reference_match.start())
                guidance = RULE_GUIDANCE["PC-04"]
                findings.append(build_finding(
                    rule_id="PC-04",
                    record=record,
                    line_number=line_number,
                    snippet=record["lines"][line_number - 1],
                    why_it_fails=fill_template(
                        guidance["why"], value=f"`{prohibited_role_name}`",
                        section=entry.get("standard_section", "7.5"),
                        **{"class": entry.get("class", "")}, path=entry.get("path", "")),
                    recommendation="Bind a purpose-built Role or ClusterRole listing the "
                                   "exact apiGroups, resources, verbs, and resourceNames "
                                   "this workload needs, following the standard's Section "
                                   "20 Kubernetes example, instead of cluster-admin.",
                    cloud="kubernetes",
                    confidence="high",
                    standard_section=entry.get("standard_section", "7.5"),
                    principal=resolve_principal_hint(record, line_number),
                    remediation_notes=build_remediation_notes("PC-04", record),
                ))

    for rule_group in rule_groups:
        group_verbs = {token["value"].lower(): token for token in rule_group["verbs"]}
        group_resources = {token["value"].lower(): token for token in rule_group["resources"]}
        group_roles = {token["value"].lower(): token for token in rule_group["roles"]}

        for entry in kubernetes_entries:
            entry_verbs = [verb.lower() for verb in entry.get("verbs", [])]
            entry_resources = [resource.lower() for resource in entry.get("resources", [])]
            entry_roles = [role.lower() for role in entry.get("role_names", [])]
            entry_permissions = [permission.lower() for permission in entry.get("permissions", [])]

            matched_token = None
            matched_description = None

            if entry_verbs and not entry_resources:
                for verb_name in entry_verbs:
                    if verb_name in group_verbs:
                        matched_token = group_verbs[verb_name]
                        matched_description = f"verb `{verb_name}`"
                        break
            elif entry_verbs and entry_resources:
                matched_resource = next(
                    (name for name in entry_resources if name in group_resources), None)
                matched_verb = next((name for name in entry_verbs if name in group_verbs), None)
                if matched_resource and matched_verb:
                    matched_token = group_resources[matched_resource]
                    matched_description = f"`{matched_verb}` on `{matched_resource}`"
            elif entry_resources:
                matched_resource = next(
                    (name for name in entry_resources if name in group_resources), None)
                if matched_resource:
                    matched_token = group_resources[matched_resource]
                    matched_description = f"resource `{matched_resource}`"

            if matched_token is None:
                for role_name in entry_roles + entry_permissions:
                    if role_name in group_roles:
                        matched_token = group_roles[role_name]
                        matched_description = f"role reference `{role_name}`"
                        break

            if matched_token is None:
                continue

            if entry.get("enforcement") == "combination_only" or entry.get("requires_judgment"):
                judgment_items.append({
                    "kind": "kubernetes_conditional",
                    "rule_id": "PC-04",
                    "standard_section": entry.get("standard_section", "7.5"),
                    "cloud": "kubernetes",
                    "file": record["relative_path"],
                    "line": matched_token["line"],
                    "snippet": make_snippet(matched_token["raw_line"]),
                    "what": f"{matched_description} in namespace `{namespace_name}` matches "
                            f"Section 7.5's \"{entry.get('class')}\" entry.",
                    "question_for_reviewer": entry.get("note", "")
                    or "Does this namespace hold privileged service accounts?",
                })
                continue

            guidance = RULE_GUIDANCE["PC-04"]
            findings.append(build_finding(
                rule_id="PC-04",
                record=record,
                line_number=matched_token["line"],
                snippet=matched_token["raw_line"],
                why_it_fails=fill_template(
                    guidance["why"], value=matched_description,
                    section=entry.get("standard_section", "7.5"),
                    **{"class": entry.get("class", "")}, path=entry.get("path", "")),
                recommendation=fill_template(guidance["fix"], value=matched_description),
                cloud="kubernetes",
                confidence="medium",
                standard_section=entry.get("standard_section", "7.5"),
                principal=resolve_principal_hint(record, matched_token["line"]),
                false_positive_risk="Kubernetes RBAC rules are grouped positionally because "
                                    "YAML gives the block extractor no braces to use, so a "
                                    "verb could in principle be paired with a resource from "
                                    "an adjacent rule. Confirm against the manifest.",
                remediation_notes=build_remediation_notes("PC-04", record),
            ))

    return findings, judgment_items


# ===== STATEMENT-LEVEL DETECTORS =====

# Condition operators the standard bans from allow statements because they
# match a pattern rather than an exact value (WC-06).
PATTERN_CONDITION_OPERATORS = ("stringlike", "arnlike", "foranyvalue:stringlike",
                               "forallvalues:stringlike", "foranyvalue:arnlike")

# Condition keys that carry tenant identity. TI-04 requires exact equality
# plus a Null guard on each of them.
TENANT_CONDITION_KEY_PATTERN = re.compile(
    r'dynamodb:LeadingKeys|kms:EncryptionContext:|aws:PrincipalTag/tenant', re.IGNORECASE)

# Network condition keys CN-04 requires be exact IDs.
NETWORK_CONDITION_KEY_PATTERN = re.compile(r'aws:SourceVpce?\b')


################################################################################
# FUNCTION: build_line_lookup
#
# PURPOSE
#     Builds the offset-to-line-number function the text-offset detectors
#     need, so a match found in a file's full text can be reported at the
#     exact line a reader will open.
#
# RESPONSIBILITIES
#     - Precompute each line's starting offset.
#     - Return a closure that binary-searches those offsets.
#
# PARAMETERS
#     file_lines (list[str])
#         The file's lines.
#
# RETURNS
#     callable
#         offset -> 1-indexed line number.
#
# FAILURE CASES
#     - An offset past the end of the file returns the last line.
################################################################################
def build_line_lookup(file_lines):
    """Returns a function mapping a character offset in a file's text to a
    1-indexed line number."""
    line_start_offsets = []
    running_offset = 0
    for line in file_lines:
        line_start_offsets.append(running_offset)
        running_offset += len(line) + 1

    def line_number_for_offset(offset):
        low_index, high_index = 0, len(line_start_offsets) - 1
        while low_index < high_index:
            middle_index = (low_index + high_index + 1) // 2
            if line_start_offsets[middle_index] <= offset:
                low_index = middle_index
            else:
                high_index = middle_index - 1
        return low_index + 1

    return line_number_for_offset


################################################################################
# FUNCTION: block_summary_line
#
# PURPOSE
#     Produces a distinctive one-line description of a grant statement, used
#     as the snippet for findings that are about a whole statement rather
#     than a single value.
#
# RESPONSIBILITIES
#     - Prefer the statement's Sid, which is what a policy author named it.
#     - Otherwise use the first line inside the block that carries content.
#
# IMPORTANT DETAILS
#     - This is not cosmetic. A statement's opening line is often just "{"
#       or "Statement = [{", and the finding UUID is built from the snippet,
#       so two different statements in one file with the same opening line
#       would otherwise collapse into a single finding identity.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     block (dict)
#         The grant block to describe.
#
# RETURNS
#     str
#         A distinctive description of the statement.
#
# FAILURE CASES
#     - A block with no Sid and no content lines falls back to its opening
#       line.
################################################################################
def block_summary_line(record, block):
    """Returns a distinctive one-line description of a grant statement, its
    Sid where it has one, so statement-level findings get distinct
    identities."""
    sid_match = re.search(r'"?\bSid\b"?\s*[:=]\s*"([^"]+)"', block["text"])
    if sid_match:
        return f'Sid "{sid_match.group(1)}"'

    structural_only_lines = ("{", "}", "[{", "}]", "},", "{,", "[", "]", "})", "}),")
    for line in record["lines"][block["start_line"] - 1:block["end_line"]]:
        stripped_line = line.strip()
        if stripped_line and stripped_line not in structural_only_lines:
            return stripped_line

    return record["lines"][block["start_line"] - 1]


################################################################################
# FUNCTION: tokens_within_block
#
# PURPOSE
#     Returns the grant tokens belonging to one statement, so a statement-
#     level detector can inspect that statement's resources or actions
#     without re-parsing its text.
#
# PARAMETERS
#     tokens (list[dict])
#         The file's tokens.
#     block (dict)
#         The block to filter to.
#     key_names (tuple[str])
#         Which keys to keep.
#
# RETURNS
#     list[dict]
#         The matching tokens.
#
# FAILURE CASES
#     - None.
################################################################################
def tokens_within_block(tokens, block, key_names):
    """Returns the tokens of the given keys whose line falls inside one
    grant block."""
    return [token for token in tokens
            if token["key"] in key_names
            and block["start_line"] <= token["line"] <= block["end_line"]]


################################################################################
# FUNCTION: detect_passrole_and_actas_scope
#
# PURPOSE
#     Checks the one escalation primitive the standard permits in a scoped
#     form: iam:PassRole must name exact role ARNs and carry
#     iam:PassedToService with StringEquals, and GCP actAs must be bound on
#     the single service account rather than at project level.
#
# RESPONSIBILITIES
#     - For each allow statement mentioning PassRole, verify both halves of
#       the 7.1 PassRole rule.
#     - For actAs, verify the binding is not project-scoped.
#
# PROCESS OVERVIEW
#     1. Skip deny statements and guardrail files.
#     2. Collect the statement's resource values.
#     3. Require every resource be an exact role ARN with no wildcard.
#     4. Require iam:PassedToService with StringEquals in the same
#        statement.
#
# IMPORTANT DETAILS
#     - Both halves are required: an exact ARN without PassedToService still
#       lets the role be passed into any service that accepts it, and
#       PassedToService without an exact ARN still lets any role be passed
#       into that one service.
#     - A statement with no resource token at all is treated as unscoped,
#       because a PassRole grant with no resource is the broadest form.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     tokens (list[dict])
#         The file's tokens.
#     blocks (list[dict])
#         The file's grant blocks.
#
# RETURNS
#     list[dict]
#         Findings.
#
# FAILURE CASES
#     - A PassRole grant whose resource comes from a Terraform reference
#       resolves to that reference text, which is not an exact ARN, so it is
#       reported with the reference named. The report's false-positive
#       section carries that caveat.
################################################################################
def detect_passrole_and_actas_scope(record, tokens, blocks):
    """Verifies iam:PassRole names exact role ARNs with iam:PassedToService,
    and that GCP actAs is not bound at project level."""
    findings = []
    guidance = RULE_GUIDANCE["PC-08"]

    for block in blocks:
        if block["is_deny"] or record.get("is_guardrail"):
            continue
        block_text = block["text"]

        if re.search(r"iam:PassRole", block_text, re.IGNORECASE):
            resource_tokens = tokens_within_block(tokens, block, ("resource",))
            resource_values = [token["value"] for token in resource_tokens]
            has_only_exact_role_arns = bool(resource_values) and all(
                value.startswith("arn:aws") and ":role/" in value and "*" not in value
                for value in resource_values)
            has_passed_to_service = ("iam:PassedToService" in block_text
                                     and "StringEquals" in block_text)

            if not (has_only_exact_role_arns and has_passed_to_service):
                missing_parts = []
                if not has_only_exact_role_arns:
                    missing_parts.append("an exact role ARN in Resource")
                if not has_passed_to_service:
                    missing_parts.append("an iam:PassedToService StringEquals condition")
                findings.append(build_finding(
                    rule_id="PC-08",
                    record=record,
                    line_number=block["start_line"],
                    snippet=block_summary_line(record, block),
                    why_it_fails=guidance["why"] + " This statement is missing "
                    + " and ".join(missing_parts) + ".",
                    recommendation=guidance["fix"],
                    cloud="aws",
                    confidence="high",
                    standard_section="7.1",
                    principal=resolve_principal_hint(record, block["start_line"]),
                    remediation_notes=build_remediation_notes("PC-08", record),
                ))

        if "iam.serviceAccounts.actAs" in block_text:
            binding_is_project_scoped = (
                "google_project_iam" in record["text"]
                or "gcloud projects add-iam-policy-binding" in record["text"])
            if binding_is_project_scoped:
                findings.append(build_finding(
                    rule_id="PC-08",
                    record=record,
                    line_number=block["start_line"],
                    snippet=block_summary_line(record, block),
                    why_it_fails="Section 7.2 lists iam.serviceAccounts.actAs as an "
                                 "escalation primitive, and Section 4.2 requires it be bound "
                                 "on the single service account resource. Bound at project "
                                 "level it grants actAs on every service account in the "
                                 "project (Section 17).",
                    recommendation="Bind actAs on the one service account resource with "
                                   "google_service_account_iam_member, naming "
                                   "serviceAccount:<exact-name>@<exact-project>."
                                   "iam.gserviceaccount.com, not at project level.",
                    cloud="gcp",
                    confidence="high",
                    standard_section="7.2",
                    principal=resolve_principal_hint(record, block["start_line"]),
                    remediation_notes=build_remediation_notes("PC-08", record),
                ))

    return findings


################################################################################
# FUNCTION: detect_condition_rules
#
# PURPOSE
#     Applies Section 12's fail-closed requirements: no IfExists operators in
#     allow statements, no pattern operators, every ForAllValues paired with
#     a Null guard, and exact network IDs.
#
# RESPONSIBILITIES
#     - Flag IfExists operators (CN-01) and pattern operators (WC-06).
#     - Flag ForAllValues statements with no Null guard (CN-02).
#     - Flag non-exact network conditions (CN-04).
#     - Flag tenant conditions that are not exact equality (TI-04), and
#       suppress the overlapping CN-02 finding for the same statement.
#
# IMPORTANT DETAILS
#     - These are the quietest failures in the whole standard: a policy with
#       a fail-open condition reads as if it is scoped, and only stops being
#       scoped when a context key happens to be absent.
#     - TI-04 supersedes CN-02 on the same statement because it is the more
#       specific rule and names the actual consequence (cross-tenant
#       access), rather than reporting the same missing Null guard twice.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     tokens (list[dict])
#         The file's tokens.
#     blocks (list[dict])
#         The file's grant blocks.
#
# RETURNS
#     list[dict]
#         Findings.
#
# FAILURE CASES
#     - A condition written in a format this scanner does not recognize as
#       an operator is not checked; the recognized operator list is in
#       CONDITION_OPERATOR_PATTERN.
################################################################################
def detect_condition_rules(record, tokens, blocks):
    """Applies Section 12's fail-closed condition rules plus TI-04's exact
    tenant equality requirement."""
    findings = []
    line_number_for_offset = build_line_lookup(record["lines"])

    for operator_match in CONDITION_OPERATOR_PATTERN.finditer(record["text"]):
        operator_text = operator_match.group("operator")
        line_number = line_number_for_offset(operator_match.start())
        if line_only_restricts(record, blocks, line_number):
            continue

        rule_id = None
        if operator_text.endswith("IfExists"):
            rule_id = "CN-01"
        elif operator_text.lower() in PATTERN_CONDITION_OPERATORS:
            rule_id = "WC-06"
        if rule_id is None:
            continue

        guidance = RULE_GUIDANCE[rule_id]
        findings.append(build_finding(
            rule_id=rule_id,
            record=record,
            line_number=line_number,
            snippet=record["lines"][line_number - 1],
            why_it_fails=fill_template(guidance["why"], value=f"`{operator_text}`"),
            recommendation=fill_template(guidance["fix"], value=f"`{operator_text}`"),
            confidence="high",
            principal=resolve_principal_hint(record, line_number),
            remediation_notes=build_remediation_notes(rule_id, record),
        ))

    for block in blocks:
        if block["is_deny"] or record.get("is_guardrail"):
            continue
        block_text = block["text"]
        has_null_guard = '"Null"' in block_text or re.search(r'\bnull\s*=\s*\{', block_text)
        tenant_key_match = TENANT_CONDITION_KEY_PATTERN.search(block_text)
        uses_pattern_operator = any(
            operator_name in block_text.lower() for operator_name in PATTERN_CONDITION_OPERATORS)

        tenant_finding_raised = False
        if tenant_key_match and (uses_pattern_operator or not has_null_guard):
            guidance = RULE_GUIDANCE["TI-04"]
            tenant_key_text = tenant_key_match.group(0)
            findings.append(build_finding(
                rule_id="TI-04",
                record=record,
                line_number=line_number_for_offset(
                    record["text"].find(tenant_key_text)),
                snippet=tenant_key_text,
                why_it_fails=fill_template(
                    guidance["why"],
                    value=("a pattern operator on " + tenant_key_text
                           if uses_pattern_operator
                           else tenant_key_text + " with no Null guard")),
                recommendation=guidance["fix"],
                confidence="high",
                principal=resolve_principal_hint(record, block["start_line"]),
                remediation_notes=build_remediation_notes("TI-04", record),
            ))
            tenant_finding_raised = True

        if "ForAllValues:" in block_text and not has_null_guard and not tenant_finding_raised:
            guidance = RULE_GUIDANCE["CN-02"]
            findings.append(build_finding(
                rule_id="CN-02",
                record=record,
                line_number=block["start_line"],
                snippet=block_summary_line(record, block),
                why_it_fails=fill_template(guidance["why"], value="`ForAllValues:`"),
                recommendation=guidance["fix"],
                confidence="high",
                principal=resolve_principal_hint(record, block["start_line"]),
                remediation_notes=build_remediation_notes("CN-02", record),
            ))

        for network_key_match in NETWORK_CONDITION_KEY_PATTERN.finditer(block_text):
            following_text = block_text[network_key_match.end():network_key_match.end() + 200]
            if "*" not in following_text.split("}")[0]:
                continue
            guidance = RULE_GUIDANCE["CN-04"]
            absolute_offset = record["text"].find(network_key_match.group(0))
            findings.append(build_finding(
                rule_id="CN-04",
                record=record,
                line_number=line_number_for_offset(absolute_offset),
                snippet=network_key_match.group(0),
                why_it_fails=fill_template(guidance["why"],
                                           value=f"`{network_key_match.group(0)}`"),
                recommendation=guidance["fix"],
                confidence="medium",
                principal=resolve_principal_hint(record, block["start_line"]),
                false_positive_risk="Matched by looking for a wildcard in the condition's "
                                    "values near the key; confirm the value itself is the "
                                    "wildcard and not an adjacent condition.",
                remediation_notes=build_remediation_notes("CN-04", record),
            ))

    return findings


################################################################################
# FUNCTION: detect_trust_policy_gaps
#
# PURPOSE
#     Applies Section 10's confused-deputy protections, which are the checks
#     that decide whether someone outside the account can use an identity
#     inside it: vendor trust without an external ID, service-principal
#     trust without a source constraint, and OIDC trust without an exact
#     subject and audience.
#
# RESPONSIBILITIES
#     - Flag sts:AssumeRole statements with an AWS principal and no
#       sts:ExternalId (XT-02).
#     - Flag service-principal trust with neither aws:SourceArn nor
#       aws:SourceAccount (XT-03).
#     - Flag OIDC trust missing an exact sub or aud (XT-08).
#
# IMPORTANT DETAILS
#     - XT-02 carries medium confidence on purpose. The standard requires an
#       external ID for third-party and vendor access specifically; a
#       same-account role-to-role trust may legitimately omit it, and this
#       scanner cannot always tell a vendor account from a sibling account.
#       The finding says so rather than overstating.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     blocks (list[dict])
#         The file's grant blocks.
#
# RETURNS
#     list[dict]
#         Findings.
#
# FAILURE CASES
#     - A trust policy split across files (a role in one, its trust document
#       in another) is evaluated per file; an unresolved reference is
#       reported rather than assumed compliant.
################################################################################
def detect_trust_policy_gaps(record, blocks):
    """Applies XT-02, XT-03, and XT-08 to each trust or resource policy
    statement in one file."""
    findings = []

    for block in blocks:
        if block["is_deny"] or record.get("is_guardrail"):
            continue
        block_text = block["text"]

        trusts_web_identity = ("sts:AssumeRoleWithWebIdentity" in block_text
                               or "oidc-provider/" in block_text)
        trusts_plain_assume_role = bool(
            re.search(r'sts:AssumeRole(?!With)', block_text))
        has_aws_principal = bool(re.search(r'"AWS"\s*:|type\s*=\s*"AWS"', block_text))
        has_service_principal = bool(re.search(r'"Service"\s*:|type\s*=\s*"Service"',
                                               block_text))

        if trusts_plain_assume_role and has_aws_principal and "sts:ExternalId" not in block_text:
            guidance = RULE_GUIDANCE["XT-02"]
            findings.append(build_finding(
                rule_id="XT-02",
                record=record,
                line_number=block["start_line"],
                snippet=block_summary_line(record, block),
                why_it_fails=guidance["why"],
                recommendation=guidance["fix"],
                cloud="aws",
                confidence="medium",
                principal=resolve_principal_hint(record, block["start_line"]),
                false_positive_risk="XT-02 and ID-06 require an external ID for third-party "
                                    "and vendor access. A same-account role-to-role trust "
                                    "may legitimately omit it. Confirm whether the trusted "
                                    "principal belongs to a third party before treating this "
                                    "as a violation.",
                remediation_notes=build_remediation_notes("XT-02", record),
            ))

        if has_service_principal and not re.search(
                r'aws:SourceArn|aws:SourceAccount', block_text):
            guidance = RULE_GUIDANCE["XT-03"]
            findings.append(build_finding(
                rule_id="XT-03",
                record=record,
                line_number=block["start_line"],
                snippet=block_summary_line(record, block),
                why_it_fails=guidance["why"],
                recommendation=guidance["fix"],
                cloud="aws",
                confidence="high",
                principal=resolve_principal_hint(record, block["start_line"]),
                remediation_notes=build_remediation_notes("XT-03", record),
            ))

        if trusts_web_identity:
            missing_claims = []
            if ":aud" not in block_text:
                missing_claims.append("aud")
            if ":sub" not in block_text:
                missing_claims.append("sub")
            if missing_claims:
                guidance = RULE_GUIDANCE["XT-08"]
                findings.append(build_finding(
                    rule_id="XT-08",
                    record=record,
                    line_number=block["start_line"],
                    snippet=block_summary_line(record, block),
                    why_it_fails=fill_template(
                        guidance["why"],
                        value="This OIDC trust has no " + " or ".join(missing_claims)
                        + " condition, so it"),
                    recommendation=guidance["fix"],
                    cloud="ci",
                    confidence="high",
                    principal=resolve_principal_hint(record, block["start_line"]),
                    remediation_notes=build_remediation_notes("XT-08", record),
                ))

    return findings


# ===== STRUCTURAL EXCEPTIONS =====

# Matches the exception tag in either of its two documented forms: a comment
# marker, or a JSON/HCL field. This is the one detector that reads comments
# rather than stripping them, because the tag lives in one.
# The body runs to end of line rather than stopping at the first quote,
# because the justification field is itself quoted and would otherwise be
# cut off, making every tagged exception look like it was missing a required
# Section 18 field.
EXCEPTION_TAG_PATTERN = re.compile(
    r'least[-_]privilege[-_]exception["\']?\s*[:=]\s*["\']?(?P<body>[^\n]+)',
    re.IGNORECASE)

# Key=value pairs inside an exception tag body, allowing quoted values for
# the justification field.
EXCEPTION_TAG_FIELD_PATTERN = re.compile(r'(\w+)\s*=\s*(?:"([^"]*)"|(\S+))')


################################################################################
# FUNCTION: parse_exception_tag
#
# PURPOSE
#     Reads a structural-exception tag out of the lines above a wildcard
#     resource, so a wildcard the standard allows under Section 4.3 can be
#     told apart from one that simply has not been dealt with.
#
# RESPONSIBILITIES
#     - Search the lookback window for the tag marker.
#     - Parse its key=value fields.
#
# IMPORTANT DETAILS
#     - Reads raw lines, comments included, unlike every other detector.
#       The tag convention itself is defined in structural-exceptions.json,
#       not in the standard, which mandates that exceptions be tagged in IaC
#       but does not say how.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     line_number (int)
#         The line holding the wildcard resource.
#     lookback_lines (int)
#         How far above to search.
#
# RETURNS
#     tuple[dict or None, int or None]
#         (parsed fields, the line the tag was found on).
#
# FAILURE CASES
#     - No tag in the window returns (None, None), which the caller treats
#       as an untagged wildcard.
################################################################################
def parse_exception_tag(record, line_number, lookback_lines):
    """Finds and parses a least-privilege-exception tag in the lines above a
    wildcard resource, returning (fields, tag_line) or (None, None)."""
    first_line_index = max(0, line_number - lookback_lines - 1)
    last_line_index = min(line_number, len(record["lines"]))
    for line_index in range(last_line_index - 1, first_line_index - 1, -1):
        tag_match = EXCEPTION_TAG_PATTERN.search(record["lines"][line_index])
        if not tag_match:
            continue
        parsed_fields = {}
        for field_match in EXCEPTION_TAG_FIELD_PATTERN.finditer(tag_match.group("body")):
            field_name = field_match.group(1).lower()
            field_value = field_match.group(2) if field_match.group(2) is not None \
                else field_match.group(3)
            parsed_fields[field_name] = field_value
        return parsed_fields, line_index + 1
    return None, None


################################################################################
# FUNCTION: evaluate_structural_exception
#
# PURPOSE
#     Decides whether a tagged wildcard actually qualifies for the Section
#     4.3 exception it claims, which is what stops the exception mechanism
#     from becoming a way to wave through any wildcard at all.
#
# RESPONSIBILITIES
#     - Confirm the claimed SX ID matches the resource's actual form.
#     - Confirm every Section 18 tag field is present.
#     - Confirm the expiry has not passed.
#     - Confirm each SX-specific constraint from the data file.
#
# PROCESS OVERVIEW
#     1. Check the tag names an SX ID that exists and matches this form.
#     2. Check required fields and expiry.
#     3. Run the per-SX constraint checks against the resource and the
#        statement's actions.
#
# IMPORTANT DETAILS
#     - SX-3's "actions with no resource types" condition cannot be verified
#       without the AWS Service Authorization Reference, which this skill
#       does not ship or fetch. A tagged SX-3 that passes everything else is
#       returned as requires_human_verification rather than being quietly
#       honoured or quietly failed.
#     - SX-3 is never honoured when any of the statement's actions appear in
#       Section 7 or 8, because 4.3 forbids that outright.
#
# PARAMETERS
#     exception_entry (dict)
#         The matching SX entry from structural-exceptions.json.
#     tag_fields (dict)
#         The parsed tag.
#     resource_value (str)
#         The wildcard resource being claimed.
#     action_values (list[str])
#         The statement's action values.
#     required_keys (list[str])
#         The Section 18 fields the tag must carry.
#     permission_index (dict)
#         Used for SX-3's Section 7 and 8 check.
#
# RETURNS
#     tuple[str, list[str]]
#         (verdict, reasons). Verdict is "honoured", "rejected", or
#         "requires_human_verification".
#
# FAILURE CASES
#     - An unparseable expiry date is treated as a rejection, never as a
#       pass.
################################################################################
def evaluate_structural_exception(exception_entry, tag_fields, resource_value, action_values,
                                  required_keys, permission_index):
    """Returns (verdict, reasons) for a tagged structural exception, honouring
    it only when every Section 4.3 and Section 18 condition is met."""
    rejection_reasons = []
    checks = exception_entry.get("checks", {})
    rejection_messages = exception_entry.get("rejection_reasons", {})

    missing_fields = [key for key in required_keys if key not in tag_fields]
    if missing_fields:
        rejection_reasons.append(
            "missing_field: the tag omits " + ", ".join(sorted(missing_fields))
            + ", which Section 18 requires on every exception record")

    expiry_value = tag_fields.get("expiry")
    if expiry_value:
        try:
            expiry_date = date.fromisoformat(expiry_value)
            if expiry_date < datetime.now(timezone.utc).date():
                rejection_reasons.append(
                    f"expired: the exception expired on {expiry_value}; Section 18 caps "
                    f"exceptions at 90 days and requires re-review to renew")
        except ValueError:
            rejection_reasons.append(
                f"missing_field: expiry \"{expiry_value}\" is not an ISO-8601 date")

    resource_match = re.match(exception_entry["resource_pattern"], resource_value)
    if not resource_match:
        rejection_reasons.append(
            f"constraint_failed:allowed_form: {resource_value} does not match "
            f"{exception_entry['id']}'s allowed form "
            f"{exception_entry['source_cell_allowed_form']}")

    if checks.get("actions_must_be_individual") or checks.get("actions_individually_named"):
        wildcard_actions = [value for value in action_values if "*" in value or "?" in value]
        if wildcard_actions:
            key_name = ("actions_must_be_individual" if checks.get("actions_must_be_individual")
                        else "actions_individually_named")
            rejection_reasons.append(
                "constraint_failed:" + key_name + ": " + rejection_messages.get(key_name, "")
                + " (" + ", ".join(wildcard_actions) + ")")

    allowed_actions = checks.get("allowed_actions")
    if allowed_actions:
        allowed_actions_lower = [action.lower() for action in allowed_actions]
        disallowed_actions = [value for value in action_values
                              if value.lower() not in allowed_actions_lower]
        if disallowed_actions:
            rejection_reasons.append(
                "constraint_failed:allowed_actions: "
                + rejection_messages.get("allowed_actions", "")
                + " (" + ", ".join(disallowed_actions) + ")")

    if checks.get("forbidden_action_sources"):
        listed_actions = [value for value in action_values
                          if value.lower() in permission_index["exact"]]
        if listed_actions:
            rejection_reasons.append(
                "constraint_failed:forbidden_action_sources: "
                + rejection_messages.get("forbidden_action_sources", "")
                + " (" + ", ".join(listed_actions) + ")")

    if rejection_reasons:
        return "rejected", rejection_reasons

    if checks.get("requires_service_authorization_reference_check"):
        return "requires_human_verification", [exception_entry.get("verification_gap", "")]

    return "honoured", []


################################################################################
# FUNCTION: detect_resource_wildcards
#
# PURPOSE
#     Applies WC-02 to every resource value, and routes the wildcards the
#     standard allows in a closed set of cases through the Section 4.3
#     exception evaluation instead of flagging them outright.
#
# RESPONSIBILITIES
#     - Flag any wildcard in a resource or ARN segment.
#     - Recognize resources matching an SX allowed form.
#     - Honour, reject, or escalate for human verification each tagged
#       exception.
#     - Record every exception encountered, honoured or not.
#
# PROCESS OVERVIEW
#     1. For each resource token containing a wildcard, skip guardrails.
#     2. Find the SX entry whose allowed form it matches, if any.
#     3. With no SX match, emit a plain WC-02 finding.
#     4. With an SX match but no tag, emit WC-02 noting the exception was
#        never registered.
#     5. With a tag, evaluate it and either suppress the finding or emit it
#        with the rejection reason.
#
# IMPORTANT DETAILS
#     - An untagged wildcard that happens to match an SX form is still a
#       finding. Section 4.3 requires the exception be registered, approved,
#       and tagged; matching the shape is not the same as being allowed.
#
# PARAMETERS
#     record (dict)
#         The file record.
#     tokens (list[dict])
#         The file's tokens.
#     blocks (list[dict])
#         The file's grant blocks.
#     structural_exceptions_data (dict)
#         Parsed structural-exceptions.json.
#     permission_index (dict)
#         Used for SX-3's Section 7 and 8 constraint.
#
# RETURNS
#     tuple[list, list]
#         (findings, structural exceptions in use).
#
# FAILURE CASES
#     - A resource built from a Terraform reference is not an ARN literal,
#       so it is neither flagged nor exception-matched; such references are
#       listed in the scan's unresolved section.
################################################################################
def detect_resource_wildcards(record, tokens, blocks, structural_exceptions_data,
                              permission_index):
    """Applies WC-02 and the Section 4.3 structural-exception evaluation to
    every wildcard-bearing resource value in one file."""
    findings = []
    exceptions_in_use = []

    exception_tag_configuration = structural_exceptions_data.get("exception_tag", {})
    required_keys = list(exception_tag_configuration.get("required_keys", {}).keys())
    lookback_lines = exception_tag_configuration.get("lookback_lines", 10)

    for token in tokens:
        if token["key"] != "resource":
            continue
        resource_value = token["value"].strip()
        if "*" not in resource_value and "?" not in resource_value:
            continue
        if line_only_restricts(record, blocks, token["line"]):
            continue

        containing_block = block_for_line(blocks, token["line"])
        action_values = []
        if containing_block:
            action_values = [action_token["value"] for action_token
                             in tokens_within_block(tokens, containing_block,
                                                    ("action", "data_action"))]

        matching_exception_entry = None
        for exception_entry in structural_exceptions_data.get("entries", []):
            if re.match(exception_entry["resource_pattern"], resource_value):
                matching_exception_entry = exception_entry
                break

        tag_fields, tag_line = parse_exception_tag(record, token["line"], lookback_lines)

        if tag_fields and matching_exception_entry is None:
            claimed_exception_id = tag_fields.get("sx", "unknown")
            exceptions_in_use.append({
                "sx_id": claimed_exception_id,
                "file": record["relative_path"],
                "line": tag_line,
                "resource": resource_value,
                "tag_fields": tag_fields,
                "verdict": "rejected",
                "reasons": [f"constraint_failed:allowed_form: {resource_value} does not match "
                            f"any Section 4.3 allowed form, so no structural exception "
                            f"applies to it"],
            })

        if matching_exception_entry is not None and tag_fields is not None:
            verdict, reasons = evaluate_structural_exception(
                matching_exception_entry, tag_fields, resource_value, action_values,
                required_keys, permission_index)
            exceptions_in_use.append({
                "sx_id": matching_exception_entry["id"],
                "claimed_sx_id": tag_fields.get("sx"),
                "file": record["relative_path"],
                "line": tag_line,
                "resource": resource_value,
                "tag_fields": tag_fields,
                "verdict": verdict,
                "reasons": reasons,
            })
            if verdict in ("honoured", "requires_human_verification"):
                continue

        guidance = RULE_GUIDANCE["WC-02"]
        why_it_fails = fill_template(guidance["why"], value=f"`{resource_value}`")
        if matching_exception_entry is not None and tag_fields is None:
            why_it_fails += (
                f" It matches {matching_exception_entry['id']}'s allowed form, but Section "
                f"4.3 requires every structural exception be approved by security leadership "
                f"and tagged in IaC, and no exception tag was found within "
                f"{lookback_lines} lines above it.")
        elif matching_exception_entry is not None and tag_fields is not None:
            why_it_fails += (
                f" It claims {matching_exception_entry['id']}, but that exception was "
                f"rejected: " + "; ".join(reasons))

        findings.append(build_finding(
            rule_id="WC-02",
            record=record,
            line_number=token["line"],
            snippet=token["raw_line"],
            why_it_fails=why_it_fails,
            recommendation=fill_template(guidance["fix"], value=f"`{resource_value}`"),
            confidence="high",
            principal=resolve_principal_hint(record, token["line"]),
            remediation_notes=build_remediation_notes("WC-02", record),
        ))

    return findings, exceptions_in_use


# Identity resources that LP-02's traceability requirement applies to, and
# how far into the resource block to look for an owner tag. Only identities
# are checked, not policies: LP-02 asks who owns the grant, and the identity
# is where that question is answered.
IDENTITY_RESOURCE_PATTERN = re.compile(
    r'resource\s+"(aws_iam_role|aws_iam_user|google_service_account'
    r'|azurerm_user_assigned_identity)"\s+"([^"]+)"')
IDENTITY_OWNER_LOOKAHEAD_LINES = 25
OWNER_TAG_PATTERN = re.compile(r'\bowner\b', re.IGNORECASE)


################################################################################
# FUNCTION: detect_untraceable_identities
#
# PURPOSE
#     Applies LP-02's traceability requirement: every grant must be traceable
#     to an owner, a workload or job function, and a ticket or IaC commit.
#     An identity with no owner recorded anywhere is the reason stale grants
#     survive recertification, because nobody can be asked about them.
#
# RESPONSIBILITIES
#     - Find identity resources.
#     - Check for an owner reference inside the resource block.
#
# IMPORTANT DETAILS
#     - This is the one Low-band rule, and it is hygiene: it says nothing
#       about how much access the identity has. The owner check looks for
#       the word "owner" anywhere in the resource block, which accepts a
#       tags map, a description, or a comment: the aim is a name to ask, not
#       a particular tag schema the standard does not specify.
#     - Only Terraform-style resource declarations are checked; a raw policy
#       JSON has nowhere to carry this.
#
# PARAMETERS
#     record (dict)
#         The file record.
#
# RETURNS
#     list[dict]
#         Findings.
#
# FAILURE CASES
#     - An owner recorded in a separate module or a tagging policy rather
#       than on the resource reads as missing here; the finding is Low band
#       for that reason.
################################################################################
def detect_untraceable_identities(record):
    """Flags identity resources with no owner recorded in the resource
    block, per LP-02's traceability requirement."""
    findings = []
    for line_number, line in enumerate(record["lines"], start=1):
        identity_match = IDENTITY_RESOURCE_PATTERN.search(strip_inline_comment(line))
        if not identity_match:
            continue
        last_line_index = min(line_number + IDENTITY_OWNER_LOOKAHEAD_LINES,
                              len(record["lines"]))
        block_text = "\n".join(record["lines"][line_number - 1:last_line_index])
        if OWNER_TAG_PATTERN.search(block_text):
            continue
        resource_type, resource_name = identity_match.group(1), identity_match.group(2)
        findings.append(build_finding(
            rule_id="LP-02",
            record=record,
            line_number=line_number,
            snippet=line,
            why_it_fails=f"LP-02 requires every grant be traceable to an owner, a workload "
                         f"or job function, and a ticket or IaC commit. The identity "
                         f"{resource_type}.{resource_name} records no owner, so there is "
                         f"nobody to ask about it at the recertification LC-05 requires.",
            recommendation=f"Add an owner to {resource_type}.{resource_name}, for example a "
                           f"tags map carrying owner, workload, and the ticket or change "
                           f"reference that authorized it.",
            confidence="medium",
            false_positive_risk="An owner recorded in a wrapper module, a provider-level "
                                "default_tags block, or an organization tagging policy is "
                                "not visible from this resource block.",
            principal=resource_name,
            remediation_notes="Hygiene only: this says nothing about how much access the "
                              "identity holds.",
        ))
    return findings


# ===== CROSS-FILE LINKS =====

# Resources that attach a policy or role to a principal. These are what make
# a cross-file escalation chain possible: the grant is in one file and the
# principal it lands on is in another.
ATTACHMENT_RESOURCE_PATTERN = re.compile(
    r'resource\s+"([A-Za-z0-9_]*(?:policy_attachment|iam_member|iam_binding|'
    r'role_assignment|user_policy_attachment|role_policy_attachment))"\s+"([^"]+)"')

# Fields inside an attachment resource that name the principal or the policy.
ATTACHMENT_FIELD_PATTERNS = {
    "principal_reference": re.compile(
        r'\b(?:role|user|group|member|principal_id|service_account_id)\s*=\s*(.+)'),
    "policy_reference": re.compile(
        r'\b(?:policy_arn|policy|role_definition_name|role_definition_id)\s*=\s*(.+)'),
}

# How far into an attachment resource to look for its fields.
ATTACHMENT_FIELD_LOOKAHEAD_LINES = 15

# Version of this scanner, reported with every scan so a saved report says
# which engine produced it.
ENGINE_VERSION = "1.0.0"


################################################################################
# FUNCTION: collect_attachment_links
#
# PURPOSE
#     Records the policy-to-principal attachments a file declares, so the
#     skill's judgment pass can follow a grant in one file to the principal
#     it lands on in another, which is how a cross-file escalation chain is
#     found at all.
#
# RESPONSIBILITIES
#     - Find attachment-style resources.
#     - Capture the principal and policy references they name.
#
# IMPORTANT DETAILS
#     - The references are reported verbatim, exactly as written
#       (aws_iam_role.deployer.name, var.role_name), and are never resolved
#       to a concrete identity. Resolving a Terraform reference requires the
#       graph, which this text scan does not build; guessing would be worse
#       than reporting the reference and saying so.
#
# PARAMETERS
#     record (dict)
#         The file record.
#
# RETURNS
#     list[dict]
#         One entry per attachment resource found.
#
# FAILURE CASES
#     - An attachment declared in a format this pattern does not cover is
#       not captured, which can leave a real chain unreported. The report's
#       method section states this.
################################################################################
def collect_attachment_links(record):
    """Returns the policy-to-principal attachments a file declares, with
    their references captured verbatim rather than resolved."""
    attachment_links = []
    for line_number, line in enumerate(record["lines"], start=1):
        attachment_match = ATTACHMENT_RESOURCE_PATTERN.search(line)
        if not attachment_match:
            continue
        link = {
            "file": record["relative_path"],
            "line": line_number,
            "resource_type": attachment_match.group(1),
            "resource_name": attachment_match.group(2),
            "principal_reference": None,
            "policy_reference": None,
        }
        last_line_index = min(line_number + ATTACHMENT_FIELD_LOOKAHEAD_LINES,
                              len(record["lines"]))
        for following_line in record["lines"][line_number:last_line_index]:
            for field_name, field_pattern in ATTACHMENT_FIELD_PATTERNS.items():
                if link[field_name] is not None:
                    continue
                field_match = field_pattern.search(strip_inline_comment(following_line))
                if field_match:
                    link[field_name] = field_match.group(1).strip().strip('",')
        attachment_links.append(link)
    return attachment_links


################################################################################
# FUNCTION: deduplicate_findings
#
# PURPOSE
#     Collapses the same defect reported twice, which happens when two
#     detectors legitimately cover the same line, so a reader counts one
#     problem rather than two.
#
# RESPONSIBILITIES
#     - Keep the first finding per (rule, file, line, snippet).
#
# IMPORTANT DETAILS
#     - Deduplication is per rule, not per line: one line that breaks two
#       different rules is two findings, because it needs two fixes.
#
# PARAMETERS
#     findings (list[dict])
#         All findings from every detector.
#
# RETURNS
#     list[dict]
#         Deduplicated findings.
#
# FAILURE CASES
#     - None.
################################################################################
def deduplicate_findings(findings):
    """Keeps one finding per rule, file, line, and snippet, so the same
    defect found by two detectors is counted once."""
    seen_keys = set()
    deduplicated = []
    for finding in findings:
        finding_key = (finding["rule_id"], finding["file"], finding["line"],
                       finding["snippet"])
        if finding_key in seen_keys:
            continue
        seen_keys.add(finding_key)
        deduplicated.append(finding)
    return deduplicated


################################################################################
# FUNCTION: build_scan_identity
#
# PURPOSE
#     Mints the scan's own identity, so every saved report has a unique,
#     chronologically sortable title rather than overwriting the last one
#     anonymously.
#
# RESPONSIBILITIES
#     - Build a scan ID from the timestamp and the target's name.
#     - Build the human-readable report title.
#
# IMPORTANT DETAILS
#     - The slug comes from the target directory name so several scans of
#       different scopes on the same day stay distinguishable.
#
# PARAMETERS
#     target_path (str)
#         The absolute target path.
#     scanned_at (datetime)
#         The scan's UTC timestamp.
#
# RETURNS
#     tuple[str, str]
#         (scan_id, report_title).
#
# FAILURE CASES
#     - A target whose name has no alphanumeric characters yields the slug
#       "target".
################################################################################
def build_scan_identity(target_path, scanned_at):
    """Returns (scan_id, report_title) for this run, unique per scan and
    sortable by date."""
    base_name = os.path.basename(os.path.normpath(target_path))
    scope_slug = re.sub(r"[^a-z0-9]+", "-", base_name.lower()).strip("-") or "target"
    scan_id = f"{SHORT_ID_PREFIX}-{scanned_at.strftime('%Y%m%d-%H%M')}-{scope_slug}"
    report_title = f"Least-Privilege Gatekeeper Review - {base_name} - {scan_id}"
    return scan_id, report_title


################################################################################
# FUNCTION: compute_delta_and_ledger
#
# PURPOSE
#     Turns this run's findings into progress information against the last
#     run, which is the whole point of giving findings stable UUIDs: a team
#     running this repeatedly needs to see what is new, what is still open,
#     and what they actually fixed.
#
# RESPONSIBILITIES
#     - Classify each current finding as new, persisting, or regressed.
#     - List the previous findings that no longer appear as resolved.
#     - Produce the updated ledger for the skill to write.
#
# PROCESS OVERVIEW
#     1. Load the previous ledger if one was supplied.
#     2. Compare UUID sets in both directions.
#     3. Stamp each finding with its status and first/last seen scan.
#     4. Build the new ledger from the current findings plus the resolved
#        history.
#
# IMPORTANT DETAILS
#     - The script never writes the ledger. It returns it so the skill can
#       write it during the save step the user approves, which keeps this
#       script strictly read-only like every other scanner in this repo.
#     - A finding previously marked resolved that reappears is "regressed",
#       not "new": that distinction is what makes a report worth keeping.
#
# PARAMETERS
#     findings (list[dict])
#         This run's findings, stamped in place.
#     scan_id (str)
#         This run's scan ID.
#     previous_ledger_path (str or None)
#         Path to the previous run's ledger.
#
# RETURNS
#     tuple[dict, dict]
#         (delta summary, updated ledger).
#
# FAILURE CASES
#     - An unreadable or malformed ledger is reported in the delta as a
#       baseline error and the run is treated as having no baseline, rather
#       than silently claiming every finding is new.
################################################################################
def compute_delta_and_ledger(findings, scan_id, previous_ledger_path):
    """Classifies findings as new, persisting, or regressed against a
    previous ledger, and returns (delta, updated ledger)."""
    previous_findings = {}
    baseline_error = None
    baseline_scan_id = None

    if previous_ledger_path:
        try:
            with open(previous_ledger_path, encoding="utf-8") as ledger_handle:
                previous_ledger = json.load(ledger_handle)
            previous_findings = previous_ledger.get("findings", {})
            baseline_scan_id = previous_ledger.get("last_scan_id")
        except (OSError, ValueError) as error:
            baseline_error = f"could not read previous ledger {previous_ledger_path}: {error}"

    current_uuids = set()
    new_uuids, persisting_uuids, regressed_uuids = [], [], []

    for finding in findings:
        finding_uuid = finding["finding_uuid"]
        current_uuids.add(finding_uuid)
        previous_entry = previous_findings.get(finding_uuid)
        if previous_entry is None:
            finding["status"] = "new"
            finding["first_seen_scan"] = scan_id
            new_uuids.append(finding_uuid)
        elif previous_entry.get("status") == "resolved":
            finding["status"] = "regressed"
            finding["first_seen_scan"] = previous_entry.get("first_seen_scan", scan_id)
            regressed_uuids.append(finding_uuid)
        else:
            finding["status"] = "persisting"
            finding["first_seen_scan"] = previous_entry.get("first_seen_scan", scan_id)
            persisting_uuids.append(finding_uuid)
        finding["last_seen_scan"] = scan_id

    resolved_entries = []
    for previous_uuid, previous_entry in previous_findings.items():
        if previous_uuid in current_uuids:
            continue
        if previous_entry.get("status") == "resolved":
            continue
        resolved_entries.append({
            "finding_uuid": previous_uuid,
            "rule_id": previous_entry.get("rule_id"),
            "file": previous_entry.get("file"),
            "first_seen_scan": previous_entry.get("first_seen_scan"),
            "last_seen_scan": previous_entry.get("last_seen_scan"),
        })

    updated_ledger = {
        "schema": "least-privilege-gatekeeper-ledger-v1",
        "last_scan_id": scan_id,
        "findings": {},
    }
    for finding in findings:
        updated_ledger["findings"][finding["finding_uuid"]] = {
            "rule_id": finding["rule_id"],
            "file": finding["file"],
            "band": finding["band"],
            "first_seen_scan": finding["first_seen_scan"],
            "last_seen_scan": finding["last_seen_scan"],
            "status": finding["status"],
        }
    for resolved_entry in resolved_entries:
        updated_ledger["findings"][resolved_entry["finding_uuid"]] = {
            "rule_id": resolved_entry["rule_id"],
            "file": resolved_entry["file"],
            "band": previous_findings.get(resolved_entry["finding_uuid"], {}).get("band"),
            "first_seen_scan": resolved_entry["first_seen_scan"],
            "last_seen_scan": resolved_entry["last_seen_scan"],
            "status": "resolved",
            "resolved_in_scan": scan_id,
        }

    delta = {
        "baseline_scan_id": baseline_scan_id,
        "baseline_available": bool(previous_findings) and baseline_error is None,
        "baseline_error": baseline_error,
        "new_count": len(new_uuids),
        "persisting_count": len(persisting_uuids),
        "regressed_count": len(regressed_uuids),
        "resolved_count": len(resolved_entries),
        "resolved": resolved_entries,
    }
    return delta, updated_ledger


################################################################################
# FUNCTION: build_per_cloud_summary
#
# PURPOSE
#     Produces the per-cloud roll-up the report opens with, so a reader sees
#     immediately which cloud carries the exposure rather than inferring it
#     from a flat finding list.
#
# RESPONSIBILITIES
#     - Count files, findings per band, and judgment items per cloud.
#
# PARAMETERS
#     file_records (list[dict])
#         Every scanned file.
#     findings (list[dict])
#         Deduplicated findings.
#     judgment_items (list[dict])
#         Items needing human judgment.
#
# RETURNS
#     dict
#         cloud -> counts.
#
# FAILURE CASES
#     - None; a cloud with no findings still appears with zeroes if it has
#       files, which is what makes "this cloud was reviewed and is clean"
#       visible rather than absent.
################################################################################
def build_per_cloud_summary(file_records, findings, judgment_items):
    """Returns per-cloud file counts, finding counts by band, and judgment
    item counts, including clouds that came back clean."""
    summary = {}

    def ensure_cloud(cloud_name):
        if cloud_name not in summary:
            summary[cloud_name] = {"files_scanned": 0, "critical": 0, "high": 0,
                                   "medium": 0, "low": 0, "judgment_items": 0}
        return summary[cloud_name]

    for record in file_records:
        ensure_cloud(record["cloud"])["files_scanned"] += 1
    for finding in findings:
        ensure_cloud(finding["cloud"])[finding["band"]] += 1
    for judgment_item in judgment_items:
        ensure_cloud(judgment_item.get("cloud") or "unknown")["judgment_items"] += 1

    return summary


################################################################################
# FUNCTION: scan_target
#
# PURPOSE
#     Runs the whole review: loads the data files, inventories the target,
#     runs every detector over every file, evaluates structural exceptions,
#     and assembles the single JSON object the skill builds its report from.
#
# RESPONSIBILITIES
#     - Load and index the four data files.
#     - Inventory and classify the target's files.
#     - Run every detector per file.
#     - Deduplicate, sort, summarize, and compute the delta.
#
# PROCESS OVERVIEW
#     1. Load data files and build the permission and prohibited-role
#        indexes.
#     2. Inventory the target, recording coverage gaps.
#     3. Per file: mark guardrails, extract tokens and blocks, run
#        detectors.
#     4. Deduplicate and sort findings worst-first.
#     5. Build summaries, resolve the delta, and return everything.
#
# IMPORTANT DETAILS
#     - Findings are sorted by severity descending, then file, then line, so
#       the report's first entry is always the worst one.
#     - Guardrail-exempted files are listed explicitly in the output. The
#       exemption is the standard's own, but a reader must be able to see
#       what was exempted and disagree with it.
#
# PARAMETERS
#     target_path (str)
#         Absolute path to the file or directory to review.
#     data_directory (str)
#         Directory holding the standard and the four data files.
#     previous_ledger_path (str or None)
#         Previous run's ledger, for the progress delta.
#
# RETURNS
#     dict
#         The full scan result.
#
# FAILURE CASES
#     - A missing data file exits 1 via load_data_file rather than scanning
#       with no rules.
################################################################################
def scan_target(target_path, data_directory, previous_ledger_path=None):
    """Runs the full deterministic review of a target and returns the scan
    result as one dictionary."""
    prohibited_roles_data = load_data_file(data_directory, PROHIBITED_ROLES_FILENAME)
    escalation_data = load_data_file(data_directory, ESCALATION_PRIMITIVES_FILENAME)
    side_channel_data = load_data_file(data_directory, SIDE_CHANNEL_FILENAME)
    structural_exceptions_data = load_data_file(data_directory, STRUCTURAL_EXCEPTIONS_FILENAME)

    permission_index = build_permission_index(escalation_data, side_channel_data)
    prohibited_records = build_prohibited_role_index(prohibited_roles_data)

    file_records, coverage_gaps = inventory_target_files(target_path)

    all_findings = []
    all_judgment_items = []
    all_escalation_candidates = []
    all_exceptions_in_use = []
    all_attachment_links = []
    guardrail_exempted_files = []

    for record in file_records:
        record["is_guardrail"] = file_is_guardrail(record["relative_path"], record["text"])
        if record["is_guardrail"]:
            guardrail_exempted_files.append({
                "file": record["relative_path"],
                "reason": "classified as a restricting policy (SCP, RCP, or deny policy), "
                          "which the standard exempts from the wildcard ban because a deny "
                          "cannot list every resource ahead of time",
            })

        tokens = extract_grant_tokens(record["lines"], record["input_kind"])
        blocks = find_grant_blocks(record["text"], record["lines"])

        all_findings.extend(detect_token_rules(record, tokens, blocks))
        all_findings.extend(detect_raw_line_rules(record, blocks))
        all_findings.extend(detect_passrole_and_actas_scope(record, tokens, blocks))
        all_findings.extend(detect_condition_rules(record, tokens, blocks))
        all_findings.extend(detect_trust_policy_gaps(record, blocks))
        all_findings.extend(detect_untraceable_identities(record))

        permission_findings, permission_judgment, escalation_candidates = \
            detect_listed_permissions(record, tokens, blocks, permission_index)
        all_findings.extend(permission_findings)
        all_judgment_items.extend(permission_judgment)
        all_escalation_candidates.extend(escalation_candidates)

        prohibited_findings, prohibited_judgment = detect_prohibited_roles(
            record, tokens, blocks, prohibited_records)
        all_findings.extend(prohibited_findings)
        all_judgment_items.extend(prohibited_judgment)

        wildcard_findings, exceptions_in_use = detect_resource_wildcards(
            record, tokens, blocks, structural_exceptions_data, permission_index)
        all_findings.extend(wildcard_findings)
        all_exceptions_in_use.extend(exceptions_in_use)

        if record["input_kind"] == "kubernetes":
            kubernetes_findings, kubernetes_judgment = detect_kubernetes_rbac(
                record, tokens, escalation_data)
            all_findings.extend(kubernetes_findings)
            all_judgment_items.extend(kubernetes_judgment)

        all_attachment_links.extend(collect_attachment_links(record))

    findings = deduplicate_findings(all_findings)
    findings.sort(key=lambda finding: (-finding["severity"], finding["file"], finding["line"]))

    # One entry per location, listing every permission involved, rather than
    # one entry per permission: a reader needs to know which grants cannot be
    # attributed, not the same line repeated.
    unresolved_permissions_by_location = {}
    for candidate in all_escalation_candidates:
        if candidate["principal"] is not None:
            continue
        location_key = (candidate["file"], candidate["line"])
        unresolved_permissions_by_location.setdefault(location_key, [])
        if candidate["permission"] not in unresolved_permissions_by_location[location_key]:
            unresolved_permissions_by_location[location_key].append(candidate["permission"])

    unresolved_principals = []
    for (file_path, line_number), permissions in sorted(
            unresolved_permissions_by_location.items()):
        unresolved_principals.append({
            "file": file_path,
            "line": line_number,
            "permissions": permissions,
            "what": f"{', '.join(permissions)} granted here, but the principal it attaches "
                    f"to could not be resolved from this file. Reported rather than guessed "
                    f"at: check the attachment_links list and any module inputs to join it.",
        })

    scanned_at = datetime.now(timezone.utc)
    scan_id, report_title = build_scan_identity(target_path, scanned_at)
    delta, updated_ledger = compute_delta_and_ledger(findings, scan_id, previous_ledger_path)

    return {
        "scan_id": scan_id,
        "report_title": report_title,
        "engine_version": ENGINE_VERSION,
        "standard_version": structural_exceptions_data.get("standard_version", "unknown"),
        "target_path": target_path,
        "scanned_at": scanned_at.isoformat(),
        "files_inventoried": [
            {"file": record["relative_path"], "input_kind": record["input_kind"],
             "cloud": record["cloud"], "is_guardrail": record["is_guardrail"]}
            for record in file_records
        ],
        "coverage_gaps": coverage_gaps,
        "guardrail_exempted_files": guardrail_exempted_files,
        "findings": findings,
        "judgment_items": all_judgment_items,
        "escalation_candidates": all_escalation_candidates,
        "attachment_links": all_attachment_links,
        "structural_exceptions_in_use": all_exceptions_in_use,
        "unresolved_principals": unresolved_principals,
        "per_cloud_summary": build_per_cloud_summary(file_records, findings, all_judgment_items),
        "band_counts": {
            band_name: sum(1 for finding in findings if finding["band"] == band_name)
            for band_name in ("critical", "high", "medium", "low")
        },
        "delta": delta,
        "ledger": updated_ledger,
    }


# ===== DATA FILE DRIFT CHECK =====

# Markdown table separator rows, which carry no data.
TABLE_SEPARATOR_CELL_PATTERN = re.compile(r"^:?-{2,}:?$")

# Backticked tokens inside a markdown cell.
BACKTICKED_TOKEN_PATTERN = re.compile(r"`([^`]+)`")


################################################################################
# FUNCTION: extract_standard_section_lines
#
# PURPOSE
#     Returns the body of one numbered section of the standard, so the drift
#     check reads the same text a human would when auditing the data files
#     by hand.
#
# RESPONSIBILITIES
#     - Find the heading that starts the section.
#     - Collect lines until the next heading of the same or higher level.
#
# PARAMETERS
#     standard_lines (list[str])
#         The standard's lines.
#     heading_prefix (str)
#         The heading text to start at, for example "### 7.1".
#
# RETURNS
#     list[str]
#         The section's body lines.
#
# FAILURE CASES
#     - A heading that does not exist returns an empty list, which the
#       caller reports as drift rather than treating as an empty section.
################################################################################
def extract_standard_section_lines(standard_lines, heading_prefix):
    """Returns the body lines of one section of the standard, by heading
    prefix."""
    body_lines = []
    inside_section = False
    for line in standard_lines:
        if line.startswith("#"):
            if line.startswith(heading_prefix):
                inside_section = True
                continue
            if inside_section:
                break
        if inside_section:
            body_lines.append(line)
    return body_lines


################################################################################
# FUNCTION: extract_markdown_table_rows
#
# PURPOSE
#     Parses a markdown table out of a section body, which is the form every
#     permission list in the standard takes.
#
# RESPONSIBILITIES
#     - Keep only table lines.
#     - Split each into trimmed cells.
#     - Drop separator rows.
#
# PARAMETERS
#     body_lines (list[str])
#         A section's body.
#
# RETURNS
#     list[list[str]]
#         Rows of cells, header row first.
#
# FAILURE CASES
#     - A section with no table returns an empty list.
################################################################################
def extract_markdown_table_rows(body_lines):
    """Returns a section's markdown table as rows of trimmed cells, header
    row first, with separator rows dropped."""
    table_rows = []
    for line in body_lines:
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if all(TABLE_SEPARATOR_CELL_PATTERN.match(cell) for cell in cells):
            continue
        table_rows.append(cells)
    return table_rows


################################################################################
# FUNCTION: permission_is_derivable_from_tokens
#
# PURPOSE
#     Confirms an expanded permission in a data file still traces back to a
#     token the standard actually wrote, so the prefix expansion the data
#     files perform can never quietly introduce a permission name the
#     standard does not contain.
#
# RESPONSIBILITIES
#     - Accept an exact token match.
#     - Accept a token that is the expansion's trailing segment.
#
# IMPORTANT DETAILS
#     - The standard writes shorthand lists where a bare token inherits the
#       previous token's prefix (`cloudtrail:StopLogging`, `DeleteTrail`) and
#       occasionally a partial word (`AuthorizeSecurityGroupIngress`/
#       `Egress`). Both forms are accepted; anything else is drift.
#
# PARAMETERS
#     permission_name (str)
#         The expanded permission from the data file.
#     source_tokens (list[str])
#         The exact backticked tokens from the standard's cell.
#
# RETURNS
#     bool
#         True when the permission traces back to a token.
#
# FAILURE CASES
#     - None.
################################################################################
def permission_is_derivable_from_tokens(permission_name, source_tokens):
    """Returns True when an expanded permission name traces back to a token
    the standard wrote, either exactly or as its trailing segment."""
    for token in source_tokens:
        if permission_name == token:
            return True
        if permission_name.endswith(token) and len(permission_name) > len(token):
            return True
    return False


################################################################################
# FUNCTION: verify_data_files
#
# PURPOSE
#     Proves the four data files still say what the standard says, which is
#     the only thing standing between a standard update and a scanner that
#     silently stops checking something.
#
# RESPONSIBILITIES
#     - Compare Section 6.1's table cells against prohibited-roles.json.
#     - Compare Sections 7.1-7.4's permission cells against
#       escalation-primitives.json, and 7.5's tokens against its entries.
#     - Compare Section 8's cells and tokens against
#       side-channel-permissions.json.
#     - Compare Section 4.3's allowed forms and constraints against
#       structural-exceptions.json.
#     - Confirm the CP-01 row still matches this script's constant.
#     - Confirm every expanded permission traces back to a source token.
#
# PROCESS OVERVIEW
#     1. Read the standard and each data file.
#     2. Re-extract each section's cells and tokens.
#     3. Compare both directions, reporting missing and extra entries.
#
# IMPORTANT DETAILS
#     - Comparison is two-directional on purpose. A permission dropped from
#       the data file means the scanner stopped checking it; a permission
#       added to the data file means the scanner enforces something the
#       standard does not say, and this skill is not allowed to add rules.
#
# PARAMETERS
#     data_directory (str)
#         Directory holding the data files.
#     standard_path (str)
#         Path to the standard.
#
# RETURNS
#     dict
#         {"ok": bool, "checks": [...]} with one entry per comparison.
#
# FAILURE CASES
#     - A missing standard file is reported as a failed check rather than
#       raising.
################################################################################
def verify_data_files(data_directory, standard_path):
    """Re-derives Sections 4.3, 6.1, 7, and 8 from the standard and compares
    them against the data files, two-directionally."""
    checks = []

    standard_text, gap_reason = read_file_as_text_or_flag_gap(standard_path)
    if standard_text is None:
        return {
            "ok": False,
            "standard_path": standard_path,
            "checks": [{"name": "standard_readable", "ok": False,
                        "detail": f"could not read the standard: {gap_reason}"}],
        }
    standard_lines = standard_text.split("\n")

    prohibited_roles_data = load_data_file(data_directory, PROHIBITED_ROLES_FILENAME)
    escalation_data = load_data_file(data_directory, ESCALATION_PRIMITIVES_FILENAME)
    side_channel_data = load_data_file(data_directory, SIDE_CHANNEL_FILENAME)
    structural_exceptions_data = load_data_file(data_directory, STRUCTURAL_EXCEPTIONS_FILENAME)

    def add_set_comparison(check_name, standard_values, data_values, note=""):
        missing_from_data_file = sorted(standard_values - data_values)
        extra_in_data_file = sorted(data_values - standard_values)
        checks.append({
            "name": check_name,
            "ok": not missing_from_data_file and not extra_in_data_file,
            "missing_from_data_file": missing_from_data_file,
            "extra_in_data_file": extra_in_data_file,
            "note": note,
        })

    # Section 6.1: every table cell must appear as a source_cell.
    prohibited_rows = extract_markdown_table_rows(
        extract_standard_section_lines(standard_lines, "### 6.1"))
    standard_prohibited_cells = set()
    for row in prohibited_rows[1:]:
        for cell in row:
            if cell:
                standard_prohibited_cells.add(cell)
    data_prohibited_cells = {entry.get("source_cell", "")
                             for entry in prohibited_roles_data.get("entries", [])}
    add_set_comparison("section_6_1_cells", standard_prohibited_cells, data_prohibited_cells,
                       "Every Section 6.1 table cell must be carried as a source_cell in "
                       "prohibited-roles.json, and nothing else may be.")

    # Sections 7.1-7.4: every permissions-column cell must appear as a
    # source_cell, keyed by its class.
    for subsection in ("7.1", "7.2", "7.3", "7.4"):
        subsection_rows = extract_markdown_table_rows(
            extract_standard_section_lines(standard_lines, "### " + subsection))
        standard_cells = {f"{row[0]}||{row[1]}" for row in subsection_rows[1:] if len(row) >= 2}
        data_cells = {f"{entry.get('class')}||{entry.get('source_cell')}"
                      for entry in escalation_data.get("entries", [])
                      if entry.get("standard_section") == subsection}
        add_set_comparison(f"section_{subsection.replace('.', '_')}_cells",
                           standard_cells, data_cells,
                           f"Section {subsection}'s class and permissions cells must match "
                           f"escalation-primitives.json entry for entry.")

    # Section 7.5 is a bullet list rather than a table, so it is compared at
    # token level.
    kubernetes_section_lines = extract_standard_section_lines(standard_lines, "### 7.5")
    standard_kubernetes_tokens = set()
    for line in kubernetes_section_lines:
        standard_kubernetes_tokens.update(BACKTICKED_TOKEN_PATTERN.findall(line))
    data_kubernetes_tokens = set()
    for entry in escalation_data.get("entries", []):
        if entry.get("standard_section") == "7.5":
            data_kubernetes_tokens.update(entry.get("source_tokens", []))
    add_set_comparison("section_7_5_tokens", standard_kubernetes_tokens,
                       data_kubernetes_tokens,
                       "Section 7.5 is a bullet list, so it is compared token by token "
                       "rather than cell by cell.")

    # Section 8: every cell must appear as a source_cell, and every token in
    # the section must be accounted for.
    side_channel_rows = extract_markdown_table_rows(
        extract_standard_section_lines(standard_lines, "## 8."))
    standard_side_channel_cells = set()
    standard_side_channel_tokens = set()
    for row in side_channel_rows[1:]:
        for cell in row[1:]:
            if cell:
                standard_side_channel_cells.add(cell)
                standard_side_channel_tokens.update(BACKTICKED_TOKEN_PATTERN.findall(cell))
    data_side_channel_cells = {entry.get("source_cell", "")
                               for entry in side_channel_data.get("entries", [])}
    data_side_channel_tokens = set()
    for entry in side_channel_data.get("entries", []):
        data_side_channel_tokens.update(entry.get("source_tokens", []))
    add_set_comparison("section_8_cells", standard_side_channel_cells,
                       data_side_channel_cells,
                       "Every Section 8 cloud cell must be carried as a source_cell.")
    add_set_comparison("section_8_tokens", standard_side_channel_tokens,
                       data_side_channel_tokens,
                       "Every backticked token in Section 8 must be carried in a "
                       "source_tokens list.")

    # Section 4.3: allowed form and constraints text, per exception ID.
    structural_rows = extract_markdown_table_rows(
        extract_standard_section_lines(standard_lines, "### 4.3"))
    standard_exception_strings = {f"{row[0]}||{row[1]}||{row[2]}"
                                  for row in structural_rows[1:] if len(row) >= 3}
    data_exception_strings = {
        f"{entry.get('id')}||{entry.get('source_cell_allowed_form')}"
        f"||{entry.get('source_cell_constraints')}"
        for entry in structural_exceptions_data.get("entries", [])}
    add_set_comparison("section_4_3_rows", standard_exception_strings,
                       data_exception_strings,
                       "Each structural exception's allowed form and constraints text must "
                       "match Section 4.3 exactly.")

    # CP-01: this script holds Section 13's data-access list as a constant
    # rather than a data file, because it is a single row. Confirm it still
    # matches the standard.
    control_plane_row_present = CONTROL_PLANE_DATA_ACCESS_SOURCE_CELL in standard_text
    missing_control_plane_permissions = [
        permission for permission in CONTROL_PLANE_DATA_ACCESS_PERMISSIONS
        if f"`{permission}`" not in standard_text]
    checks.append({
        "name": "section_13_cp_01_row",
        "ok": control_plane_row_present and not missing_control_plane_permissions,
        "missing_from_data_file": missing_control_plane_permissions,
        "extra_in_data_file": [],
        "note": "CONTROL_PLANE_DATA_ACCESS_PERMISSIONS in this script must still match the "
                "CP-01 row in Section 13."
        if control_plane_row_present else
        "The CP-01 row text in Section 13 no longer matches this script's copy of it.",
    })

    # Expansion consistency: every expanded permission must trace back to a
    # token the standard wrote.
    expansion_problems = []
    for data_file_name, data_file in (("escalation-primitives.json", escalation_data),
                                      ("side-channel-permissions.json", side_channel_data)):
        for entry in data_file.get("entries", []):
            source_tokens = entry.get("source_tokens", [])
            expanded_permissions = list(entry.get("permissions", []))
            for qualified_group in entry.get("qualified_permissions", []):
                expanded_permissions.extend(qualified_group.get("permissions", []))
            for combination_permission in entry.get("combination_with", []):
                expanded_permissions.append(combination_permission)
            for permission_name in expanded_permissions:
                if not permission_is_derivable_from_tokens(permission_name, source_tokens):
                    expansion_problems.append(
                        f"{data_file_name}: {entry.get('class') or entry.get('category')}: "
                        f"{permission_name} does not trace back to any token the standard "
                        f"wrote in that cell")
    checks.append({
        "name": "permission_expansion_consistency",
        "ok": not expansion_problems,
        "missing_from_data_file": [],
        "extra_in_data_file": expansion_problems,
        "note": "Every fully-qualified permission in a data file must be the standard's own "
                "token, or that token with the prefix the standard's shorthand implies.",
    })

    return {
        "ok": all(check["ok"] for check in checks),
        "standard_path": standard_path,
        "data_directory": data_directory,
        "checks": checks,
    }


# ===== MAIN =====


################################################################################
# FUNCTION: parse_command_line_options
#
# PURPOSE
#     Reads the optional flags off the command line, keeping the required
#     arguments positional the way every other script in this repo does.
#
# RESPONSIBILITIES
#     - Collect --data-dir, --standard, and --previous-ledger.
#     - Return the remaining positional arguments.
#
# PARAMETERS
#     arguments (list[str])
#         sys.argv[1:].
#
# RETURNS
#     tuple[list[str], dict]
#         (positional arguments, options).
#
# FAILURE CASES
#     - A flag with no value exits 1 with a usage error rather than being
#       silently ignored, because silently ignoring --data-dir would scan
#       against the wrong permission lists.
################################################################################
def parse_command_line_options(arguments):
    """Splits sys.argv[1:] into positional arguments and the three supported
    options, exiting 1 on a flag with no value."""
    positional_arguments = []
    options = {"data_dir": None, "standard": None, "previous_ledger": None}
    option_names = {"--data-dir": "data_dir", "--standard": "standard",
                    "--previous-ledger": "previous_ledger"}

    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument in option_names:
            if index + 1 >= len(arguments):
                print(f"Error: {argument} requires a value.", file=sys.stderr)
                sys.exit(1)
            options[option_names[argument]] = arguments[index + 1]
            index += 2
            continue
        if argument.startswith("--"):
            print(f"Error: unknown option {argument}.", file=sys.stderr)
            sys.exit(1)
        positional_arguments.append(argument)
        index += 1

    return positional_arguments, options


################################################################################
# FUNCTION: main
#
# PURPOSE
#     CLI entry point for both modes: the review that produces the scan JSON,
#     and the verify-data check that proves the data files still match the
#     standard.
#
# PROCESS OVERVIEW
#     1. Read the mode from sys.argv[1].
#     2. For verify-data, run the drift check and exit 2 on drift.
#     3. For review, validate the target path and print the scan JSON.
#
# PARAMETERS
#     None
#         Reads sys.argv directly.
#
# RETURNS
#     None
#         Prints JSON to stdout, or an error to stderr with a non-zero exit
#         code.
#
# FAILURE CASES
#     - Missing mode or path: usage error, exit 1.
#     - Data file drift in verify-data: exit 2, so a pipeline can gate on it.
################################################################################
def main():
    """CLI entry point: `least_privilege_scan.py review <path>` or
    `least_privilege_scan.py verify-data`."""
    if len(sys.argv) < 2:
        print("Usage: least_privilege_scan.py review <path> [--data-dir <dir>] "
              "[--previous-ledger <path>]\n"
              "       least_privilege_scan.py verify-data [--data-dir <dir>] "
              "[--standard <path>]", file=sys.stderr)
        sys.exit(1)

    mode = sys.argv[1]
    positional_arguments, options = parse_command_line_options(sys.argv[2:])
    data_directory = os.path.abspath(options["data_dir"] or DEFAULT_DATA_DIRECTORY)

    if mode == "verify-data":
        standard_path = os.path.abspath(
            options["standard"] or os.path.join(data_directory, STANDARD_FILENAME))
        verification_result = verify_data_files(data_directory, standard_path)
        print(json.dumps(verification_result, indent=2))
        sys.exit(0 if verification_result["ok"] else 2)

    if mode != "review":
        print(f"Error: unknown mode {mode}. Expected \"review\" or \"verify-data\".",
              file=sys.stderr)
        sys.exit(1)

    if not positional_arguments:
        print("Usage: least_privilege_scan.py review <path> [--data-dir <dir>] "
              "[--previous-ledger <path>]", file=sys.stderr)
        sys.exit(1)

    target_path = os.path.abspath(positional_arguments[0])
    if not os.path.exists(target_path):
        print(f"Error: {target_path} does not exist.", file=sys.stderr)
        sys.exit(1)

    scan_result = scan_target(target_path, data_directory, options["previous_ledger"])
    print(json.dumps(scan_result, indent=2))


if __name__ == "__main__":
    main()






