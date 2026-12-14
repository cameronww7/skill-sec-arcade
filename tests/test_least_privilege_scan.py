#!/usr/bin/env python3
# ******************************************************************************
# * TITLE:        Least Privilege Scan Test Suite
# * FILE:         test_least_privilege_scan.py
# * PART OF:      least-privilege-gatekeeper skill (skill-sec-arcade repo).
# * PURPOSE:      Exercises the least-privilege-gatekeeper skill's own
# *               scripts/least_privilege_scan.py against the fixture
# *               set under tests/fixtures/least_privilege_gatekeeper/. Every
# *               cloud the standard covers (AWS, GCP, Azure/Entra, Kubernetes,
# *               CI OIDC) has a compliant fixture built from the standard's
# *               own Section 20 examples, which must produce zero findings,
# *               and a non-compliant fixture whose every planted violation
# *               must be detected by its specific rule ID. A scanner that is
# *               noisy on the standard's own compliant examples is as useless
# *               as one that misses real violations, so both directions are
# *               asserted.
# *
# *               Also covers the three behaviours that are not per-rule: the
# *               cross-file escalation chain (where neither file alone shows
# *               the path), the structural-exception evaluation (a correctly
# *               tagged SX-1 must not be flagged, an expired one must be), and
# *               the deterministic finding UUIDs that make progress tracking
# *               across repeated runs possible.
# * HOW IT WORKS: Standard library unittest. Calls
# *               least_privilege_scan.scan_target() directly against each
# *               fixture directory, no subprocess needed since the function is
# *               a pure, read-only function of the filesystem.
# * USAGE:        python3 -m unittest tests.test_least_privilege_scan -v
# *               (run from the repo root)
# * ARGUMENTS:    None (standard unittest discovery).
# * INPUTS:       tests/fixtures/least_privilege_gatekeeper/*, plus the four
# *               data files and the standard under
# *               skills/least-privilege-gatekeeper/references/.
# * OUTPUTS:      Test results to stdout/stderr via unittest's runner. The
# *               delta test writes a ledger into a temporary directory and
# *               removes it; nothing else is written anywhere.
# * EXIT CODES:   Standard unittest exit codes (0 = all passed).
# * DEPENDENCIES: Python 3 standard library only (json, os, shutil, sys,
# *               tempfile, unittest). Imports least_privilege_scan.py directly
# *               via sys.path, the same pattern test_bootleg_cartridge_scan.py
# *               uses, but from the skill's own scripts/ directory rather than
# *               the repo-root one: this skill keeps its engine, its standard,
# *               and its data files together.
# * PERMISSIONS:  Read-only apart from the delta test's temporary directory.
# * ASSUMPTIONS:  Run from an environment with Python 3.10+.
# * FAILURE MODES:A missing or renamed fixture fails the specific test that
# *               depends on it, not the whole suite.
# * SAFE TO RERUN:Yes.
# *
# * AUTHOR:       cameronww7
# * LAST UPDATED: 2026-12-14
# ******************************************************************************

"""Tests for skills/least-privilege-gatekeeper/scripts/least_privilege_scan.py
against the fixtures under
tests/fixtures/least_privilege_gatekeeper/. See the module header above for
what each fixture group covers and why both the quiet-on-compliant and
loud-on-violating directions are asserted."""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

SCRIPTS_DIRECTORY = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "skills", "least-privilege-gatekeeper",
    "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS_DIRECTORY))

import least_privilege_scan  # noqa: E402

FIXTURES_DIRECTORY = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "fixtures", "least_privilege_gatekeeper")

DATA_DIRECTORY = os.path.abspath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "skills", "least-privilege-gatekeeper",
    "references"))

STANDARD_PATH = os.path.join(DATA_DIRECTORY, least_privilege_scan.STANDARD_FILENAME)

# The Cloud Least Privilege and Permissions Standard v1.0 as authored. This
# skill reads the standard and never edits it, so the checksum is pinned
# here: an accidental edit to the document the whole skill cites would
# otherwise go unnoticed until a report cited a rule that had quietly moved.
EXPECTED_STANDARD_CHECKSUM = "ae8e2afdc8313d04e8139c4b788e759a"
EXPECTED_STANDARD_VERSION = "1.0"


def review_fixture(fixture_name, previous_ledger_path=None):
    """Test helper: runs a full review of one fixture directory against the
    shipped data files, exactly as the skill's Step 1 does."""
    return least_privilege_scan.scan_target(
        os.path.join(FIXTURES_DIRECTORY, fixture_name), DATA_DIRECTORY, previous_ledger_path)


def findings_by_rule_id(findings, rule_id):
    """Test helper: returns every finding matching rule_id. Returns an empty
    list, never raises, so callers can assert on length directly."""
    return [finding for finding in findings if finding["rule_id"] == rule_id]


def rule_ids_in(result):
    """Test helper: the set of rule IDs a scan produced findings for."""
    return {finding["rule_id"] for finding in result["findings"]}


class CompliantFixtureTests(unittest.TestCase):
    """Every compliant fixture is built from the standard's own Section 20
    reference examples. If the scanner flags one of those, it is flagging
    the standard's own definition of compliant, which would make every
    report untrustworthy."""

    COMPLIANT_FIXTURES = ("aws_compliant", "gcp_compliant", "azure_compliant",
                          "k8s_compliant", "ci_oidc_compliant")

    def test_every_compliant_fixture_has_zero_findings(self):
        for fixture_name in self.COMPLIANT_FIXTURES:
            with self.subTest(fixture=fixture_name):
                result = review_fixture(fixture_name)
                self.assertEqual(
                    result["findings"], [],
                    f"{fixture_name} produced findings: "
                    f"{[(f['rule_id'], f['file'], f['line']) for f in result['findings']]}")

    def test_every_compliant_fixture_has_zero_coverage_gaps(self):
        for fixture_name in self.COMPLIANT_FIXTURES:
            with self.subTest(fixture=fixture_name):
                self.assertEqual(review_fixture(fixture_name)["coverage_gaps"], [])

    def test_compliant_fixtures_are_classified_by_input_kind(self):
        expected_input_kinds = {
            "aws_compliant": {"aws_iam_policy_json"},
            "gcp_compliant": {"gcp_iam", "gcloud_command"},
            "azure_compliant": {"azure_role_json"},
            "k8s_compliant": {"kubernetes"},
            "ci_oidc_compliant": {"aws_iam_policy_json", "ci_oidc"},
        }
        for fixture_name, expected_kinds in expected_input_kinds.items():
            with self.subTest(fixture=fixture_name):
                result = review_fixture(fixture_name)
                actual_kinds = {entry["input_kind"] for entry in result["files_inventoried"]}
                self.assertEqual(actual_kinds, expected_kinds)

    def test_control_plane_data_access_is_a_classification_item_not_a_finding(self):
        """CP-01 is a classification obligation, not a prohibition: the
        standard says such a role MUST be classified as a data role. The
        standard's own compliant example grants kms:Decrypt, so treating
        CP-01 as a finding would flag Section 20 itself."""
        result = review_fixture("aws_compliant")
        control_plane_items = [item for item in result["judgment_items"]
                               if item["rule_id"] == "CP-01"]
        self.assertTrue(control_plane_items)
        self.assertEqual(findings_by_rule_id(result["findings"], "CP-01"), [])


class AwsNonCompliantTests(unittest.TestCase):
    """Every violation planted in aws_noncompliant must be detected by its
    specific rule ID, at the file it was planted in."""

    @classmethod
    def setUpClass(cls):
        cls.result = review_fixture("aws_noncompliant")

    def test_detects_action_wildcard(self):
        matches = findings_by_rule_id(self.result["findings"], "WC-01")
        self.assertTrue(any(match["file"] == "overbroad-app-policy.json" for match in matches))

    def test_detects_resource_wildcard(self):
        matches = findings_by_rule_id(self.result["findings"], "WC-02")
        self.assertEqual({match["file"] for match in matches},
                         {"overbroad-app-policy.json", "orders-iam.tf"})

    def test_detects_wildcard_principal_as_critical(self):
        matches = findings_by_rule_id(self.result["findings"], "WC-03")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["band"], "critical")

    def test_detects_account_root_principal_as_critical(self):
        matches = findings_by_rule_id(self.result["findings"], "WC-04")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["band"], "critical")

    def test_detects_pattern_condition_operator(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "WC-06"))

    def test_detects_section_seven_escalation_primitive_as_critical(self):
        matches = findings_by_rule_id(self.result["findings"], "PC-04")
        self.assertTrue(matches)
        self.assertEqual(matches[0]["band"], "critical")
        self.assertEqual(matches[0]["standard_section"], "7.1")

    def test_detects_section_eight_permission_as_critical(self):
        matches = findings_by_rule_id(self.result["findings"], "PC-05")
        self.assertTrue(matches)
        self.assertEqual(matches[0]["band"], "critical")
        self.assertEqual(matches[0]["standard_section"], "8")

    def test_detects_unscoped_passrole(self):
        matches = findings_by_rule_id(self.result["findings"], "PC-08")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["file"], "orders-iam.tf")

    def test_detects_prohibited_managed_policies(self):
        matches = findings_by_rule_id(self.result["findings"], "LP-08")
        self.assertEqual(len(matches), 2)
        self.assertTrue(all(match["standard_section"] == "6.1" for match in matches))

    def test_detects_inline_policy(self):
        matches = findings_by_rule_id(self.result["findings"], "LP-09")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["band"], "medium")

    def test_detects_negation_element(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "LP-10"))

    def test_detects_if_exists_operator(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "CN-01"))

    def test_detects_non_exact_tenant_scoping(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "TI-04"))

    def test_detects_missing_external_id_on_each_cross_account_statement(self):
        matches = findings_by_rule_id(self.result["findings"], "XT-02")
        self.assertEqual(len(matches), 2)
        self.assertTrue(all(match["confidence"] == "medium" for match in matches),
                        "XT-02 must stay medium confidence: a same-account role-to-role "
                        "trust may legitimately omit an external ID")
        self.assertTrue(all(match["false_positive_risk"] for match in matches))

    def test_detects_service_principal_without_source_constraint(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "XT-03"))

    def test_detects_long_lived_credential_and_console_password(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "ID-04"))
        self.assertTrue(findings_by_rule_id(self.result["findings"], "ID-01"))

    def test_detects_untraceable_identity_as_low_band(self):
        matches = findings_by_rule_id(self.result["findings"], "LP-02")
        self.assertTrue(matches)
        self.assertEqual(matches[0]["band"], "low")

    def test_every_finding_carries_the_fields_the_report_requires(self):
        for finding in self.result["findings"]:
            with self.subTest(rule=finding["rule_id"], line=finding["line"]):
                for required_field in ("finding_uuid", "short_id", "rule_id",
                                       "standard_section", "severity", "band", "confidence",
                                       "cloud", "file", "line", "snippet", "why_it_fails",
                                       "recommendation", "status"):
                    self.assertTrue(finding[required_field] not in (None, ""),
                                    f"{required_field} is empty")

    def test_no_recommendation_introduces_a_wildcard(self):
        """A fix that reintroduces a wildcard is not a fix. Placeholders such
        as <exact-role-arn> are how an unknowable ARN is expressed instead."""
        for finding in self.result["findings"]:
            with self.subTest(rule=finding["rule_id"], line=finding["line"]):
                self.assertNotIn("*", finding["recommendation"])


class GcpNonCompliantTests(unittest.TestCase):
    """GCP-specific rules: basic roles, allUsers, project-level actAs
    bindings, condition functions, and service account keys."""

    @classmethod
    def setUpClass(cls):
        cls.result = review_fixture("gcp_noncompliant")

    def test_detects_all_users_binding_as_critical(self):
        matches = findings_by_rule_id(self.result["findings"], "WC-05")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["band"], "critical")

    def test_detects_basic_role(self):
        matches = findings_by_rule_id(self.result["findings"], "LP-08")
        self.assertTrue(any("roles/owner" in match["snippet"] for match in matches))

    def test_basic_role_is_not_also_reported_against_another_cloud(self):
        """Section 6.1 lists Azure's "Owner" and GCP's "roles/owner" in the
        same table. Without a cloud guard, the Azure entry matches the GCP
        value and the file gets a judgment item it should never see."""
        azure_judgment_items = [item for item in self.result["judgment_items"]
                                if item.get("cloud") in ("azure", "entra")]
        self.assertEqual(azure_judgment_items, [])

    def test_detects_project_level_service_account_user(self):
        matches = findings_by_rule_id(self.result["findings"], "PC-08")
        self.assertTrue(matches)
        self.assertEqual(matches[0]["cloud"], "gcp")

    def test_detects_condition_pattern_function(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "WC-07"))

    def test_detects_organization_scoped_binding(self):
        matches = findings_by_rule_id(self.result["findings"], "OP-01")
        self.assertTrue(matches)
        self.assertEqual(matches[0]["band"], "medium")

    def test_detects_service_account_key(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "ID-04"))

    def test_detects_gcp_escalation_and_side_channel_permissions(self):
        escalation_matches = findings_by_rule_id(self.result["findings"], "PC-04")
        side_channel_matches = findings_by_rule_id(self.result["findings"], "PC-05")
        self.assertTrue(any("setIamPolicy" in match["snippet"]
                            for match in escalation_matches))
        self.assertTrue(any("logging.sinks.delete" in match["snippet"]
                            for match in side_channel_matches))


class AzureNonCompliantTests(unittest.TestCase):
    """Azure-specific rules: wildcard actions in a custom role, tenant-root
    assignable scopes, NotActions, and the control-plane secrets path."""

    @classmethod
    def setUpClass(cls):
        cls.result = review_fixture("azure_noncompliant")

    def test_detects_partial_wildcard_action(self):
        matches = findings_by_rule_id(self.result["findings"], "WC-01")
        self.assertTrue(any("*/read" in match["snippet"] for match in matches))

    def test_detects_tenant_root_assignable_scope(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "WC-10"))

    def test_detects_not_actions(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "LP-10"))

    def test_detects_role_assignment_write_primitive(self):
        matches = findings_by_rule_id(self.result["findings"], "PC-04")
        self.assertTrue(any("roleAssignments/write" in match["snippet"]
                            for match in matches))

    def test_list_keys_is_cited_under_both_section_seven_and_section_eight(self):
        """Microsoft.Storage/storageAccounts/listKeys/action appears in
        Section 7.3 and in Section 8's credential side doors. Each carries a
        different guardrail obligation, so both citations are kept."""
        rule_ids_on_list_keys = {
            finding["rule_id"] for finding in self.result["findings"]
            if "listKeys" in finding["snippet"]}
        self.assertEqual(rule_ids_on_list_keys, {"PC-04", "PC-05"})

    def test_detects_contributor_assignment(self):
        matches = findings_by_rule_id(self.result["findings"], "LP-08")
        self.assertTrue(any("Contributor" in match["snippet"] for match in matches))


class KubernetesNonCompliantTests(unittest.TestCase):
    """Section 7.5's Kubernetes prohibitions, which are verb-and-resource
    pairs rather than permission strings."""

    @classmethod
    def setUpClass(cls):
        cls.result = review_fixture("k8s_noncompliant")

    def test_detects_wildcards_in_verbs_resources_and_api_groups(self):
        matches = findings_by_rule_id(self.result["findings"], "WC-09")
        self.assertEqual(len(matches), 3)

    def test_detects_secret_reads(self):
        matches = findings_by_rule_id(self.result["findings"], "PC-04")
        self.assertTrue(any("secrets" in match["snippet"] for match in matches))

    def test_detects_escalate_and_bind_verbs(self):
        matches = findings_by_rule_id(self.result["findings"], "PC-04")
        self.assertTrue(any("escalate" in match["snippet"] for match in matches))

    def test_detects_cluster_admin_binding(self):
        matches = findings_by_rule_id(self.result["findings"], "PC-04")
        self.assertTrue(any(match["file"] == "orders-ci-binding.yaml" for match in matches))


class CiOidcNonCompliantTests(unittest.TestCase):
    """CI federation rules: a wildcard OIDC subject and a trust with no
    audience condition."""

    @classmethod
    def setUpClass(cls):
        cls.result = review_fixture("ci_oidc_noncompliant")

    def test_detects_wildcard_oidc_subject_in_both_formats(self):
        matches = findings_by_rule_id(self.result["findings"], "WC-08")
        self.assertEqual({match["file"] for match in matches},
                         {"orders-deploy-trust.json", "entra-federated-credential.tf"})

    def test_detects_missing_audience_condition(self):
        self.assertTrue(findings_by_rule_id(self.result["findings"], "XT-08"))


class CrossFileEscalationTests(unittest.TestCase):
    """The chain fixture splits an escalation path across two files: the
    PassRole half is correctly scoped on its own, and the compute-creation
    half never mentions PassRole. Neither file alone shows the path, so the
    script's job is to surface the parts and the attachment that joins them,
    and to say plainly where it could not resolve the principal."""

    @classmethod
    def setUpClass(cls):
        cls.result = review_fixture("cross_file_escalation_chain")

    def test_correctly_scoped_passrole_is_not_flagged(self):
        self.assertEqual(findings_by_rule_id(self.result["findings"], "PC-08"), [])

    def test_passrole_is_recorded_as_a_chain_anchor(self):
        anchors = [candidate for candidate in self.result["escalation_candidates"]
                   if candidate["role_in_chain"] == "anchor"]
        self.assertEqual(len(anchors), 1)
        self.assertEqual(anchors[0]["permission"], "iam:PassRole")
        self.assertEqual(anchors[0]["file"], "passrole.tf")

    def test_compute_creation_is_recorded_as_a_combination_partner(self):
        partners = {candidate["permission"] for candidate
                    in self.result["escalation_candidates"]
                    if candidate["role_in_chain"] == "partner"}
        self.assertIn("lambda:CreateFunction", partners)

    def test_attachment_links_name_the_same_principal_in_both_files(self):
        """This is what makes the cross-file join possible: the script does
        not resolve the Terraform reference, it reports it verbatim from
        both files so the skill's judgment pass can match them."""
        principal_references = {link["principal_reference"]
                                for link in self.result["attachment_links"]}
        files_with_links = {link["file"] for link in self.result["attachment_links"]}
        self.assertEqual(principal_references, {"aws_iam_role.orders_ci.name"})
        self.assertEqual(files_with_links, {"passrole.tf", "lambda.tf"})

    def test_unresolved_principal_is_reported_rather_than_guessed(self):
        unresolved_files = {entry["file"] for entry in self.result["unresolved_principals"]}
        self.assertIn("lambda.tf", unresolved_files)

    def test_unresolved_principals_are_one_entry_per_location(self):
        locations = [(entry["file"], entry["line"])
                     for entry in self.result["unresolved_principals"]]
        self.assertEqual(len(locations), len(set(locations)))


class StructuralExceptionTests(unittest.TestCase):
    """Section 4.3's closed list of structural exceptions. A correctly
    tagged, unexpired, constraint-passing exception must not be flagged; an
    expired one must be, with the reason attached."""

    def test_correctly_tagged_exception_is_honoured_and_not_flagged(self):
        result = review_fixture("sx1_tagged_exception")
        self.assertEqual(result["findings"], [])
        self.assertEqual(len(result["structural_exceptions_in_use"]), 1)
        exception_entry = result["structural_exceptions_in_use"][0]
        self.assertEqual(exception_entry["sx_id"], "SX-1")
        self.assertEqual(exception_entry["verdict"], "honoured")

    def test_expired_exception_is_rejected_and_the_wildcard_is_flagged(self):
        result = review_fixture("sx1_rejected_exception")
        wildcard_findings = findings_by_rule_id(result["findings"], "WC-02")
        self.assertEqual(len(wildcard_findings), 1)
        exception_entry = result["structural_exceptions_in_use"][0]
        self.assertEqual(exception_entry["verdict"], "rejected")
        self.assertTrue(any("expired" in reason for reason in exception_entry["reasons"]))
        self.assertIn("rejected", wildcard_findings[0]["why_it_fails"])

    def test_untagged_wildcard_matching_an_exception_form_is_still_flagged(self):
        """Matching SX-1's shape is not the same as being allowed: 4.3
        requires the exception be approved and tagged in IaC."""
        result = review_fixture("aws_noncompliant")
        resource_wildcard_findings = findings_by_rule_id(result["findings"], "WC-02")
        self.assertTrue(any("no exception tag was found" in finding["why_it_fails"]
                            for finding in resource_wildcard_findings))


class AuthoredOutputTests(unittest.TestCase):
    """Author mode's output must pass this skill's own review with zero
    findings. These three artifacts answer three different requests: a
    tenant-scoped AWS workload policy, a GitHub OIDC deploy trust, and a GCP
    custom role with a resource-level binding."""

    @classmethod
    def setUpClass(cls):
        cls.result = review_fixture("authored")

    def test_authored_artifacts_review_clean(self):
        self.assertEqual(
            self.result["findings"], [],
            f"authored output produced findings: "
            f"{[(f['rule_id'], f['file']) for f in self.result['findings']]}")

    def test_authored_artifacts_cover_all_three_requests(self):
        self.assertEqual(len(self.result["files_inventoried"]), 4)

    def test_authored_artifacts_contain_no_wildcards(self):
        for file_entry in self.result["files_inventoried"]:
            file_path = os.path.join(FIXTURES_DIRECTORY, "authored", file_entry["file"])
            with self.subTest(file=file_entry["file"]):
                with open(file_path, encoding="utf-8") as artifact_handle:
                    self.assertNotIn("*", artifact_handle.read())


class FindingIdentityTests(unittest.TestCase):
    """Finding UUIDs are deterministic by design: the same unfixed finding
    must keep the same identity across runs, or progress over time cannot be
    computed at all."""

    def test_uuids_are_stable_across_runs(self):
        first_run = review_fixture("aws_noncompliant")
        second_run = review_fixture("aws_noncompliant")
        self.assertEqual([finding["finding_uuid"] for finding in first_run["findings"]],
                         [finding["finding_uuid"] for finding in second_run["findings"]])

    def test_uuids_are_unique_per_finding(self):
        """Two distinct statements in one file must not collapse into one
        identity, which is why statement-level findings use the statement's
        Sid as their snippet rather than its opening brace."""
        result = review_fixture("aws_noncompliant")
        finding_uuids = [finding["finding_uuid"] for finding in result["findings"]]
        self.assertEqual(len(finding_uuids), len(set(finding_uuids)))

    def test_short_id_is_derived_from_the_uuid(self):
        result = review_fixture("aws_noncompliant")
        for finding in result["findings"]:
            with self.subTest(rule=finding["rule_id"]):
                expected_short_id = (
                    f"{least_privilege_scan.SHORT_ID_PREFIX}-"
                    f"{finding['finding_uuid'].replace('-', '')[:least_privilege_scan.SHORT_ID_HEX_LENGTH]}")
                self.assertEqual(finding["short_id"], expected_short_id)

    def test_line_number_does_not_change_a_finding_uuid(self):
        """A grant moved down a file is the same grant. Including the line
        number in the identity would report it as one resolved finding plus
        one new one on every reformat."""
        first_uuid, _ = least_privilege_scan.build_finding_uuid(
            "WC-01", "iam.tf", "aws", '"Action": ["s3:*"]')
        second_uuid, _ = least_privilege_scan.build_finding_uuid(
            "WC-01", "iam.tf", "aws", '   "Action": ["s3:*"],  ')
        self.assertEqual(first_uuid, second_uuid)


class ProgressTrackingTests(unittest.TestCase):
    """The delta against a previous run's ledger is the reason findings have
    stable identities. A fixed finding must come back as resolved, and the
    rest must come back as persisting rather than new."""

    def setUp(self):
        self.temporary_directory = tempfile.mkdtemp()
        self.scope_directory = os.path.join(self.temporary_directory, "scope")
        shutil.copytree(os.path.join(FIXTURES_DIRECTORY, "aws_noncompliant"),
                        self.scope_directory)

    def tearDown(self):
        shutil.rmtree(self.temporary_directory, ignore_errors=True)

    def test_first_run_reports_no_baseline(self):
        result = least_privilege_scan.scan_target(self.scope_directory, DATA_DIRECTORY, None)
        self.assertFalse(result["delta"]["baseline_available"])
        self.assertEqual(result["delta"]["new_count"], len(result["findings"]))

    def test_fixing_one_finding_reports_it_as_resolved(self):
        first_run = least_privilege_scan.scan_target(
            self.scope_directory, DATA_DIRECTORY, None)
        ledger_path = os.path.join(self.temporary_directory, "findings-ledger.json")
        with open(ledger_path, "w", encoding="utf-8") as ledger_handle:
            json.dump(first_run["ledger"], ledger_handle)

        terraform_path = os.path.join(self.scope_directory, "orders-iam.tf")
        with open(terraform_path, encoding="utf-8") as terraform_handle:
            original_text = terraform_handle.read()
        fixed_text = original_text.replace(
            '  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"',
            "  policy_arn = aws_iam_policy.orders_custom_read.arn")
        self.assertNotEqual(original_text, fixed_text, "fixture no longer matches the test")
        with open(terraform_path, "w", encoding="utf-8") as terraform_handle:
            terraform_handle.write(fixed_text)

        second_run = least_privilege_scan.scan_target(
            self.scope_directory, DATA_DIRECTORY, ledger_path)
        self.assertTrue(second_run["delta"]["baseline_available"])
        self.assertEqual(second_run["delta"]["resolved_count"], 1)
        self.assertEqual(second_run["delta"]["new_count"], 0)
        self.assertEqual(second_run["delta"]["persisting_count"], len(second_run["findings"]))
        self.assertEqual(second_run["delta"]["resolved"][0]["rule_id"], "LP-08")

    def test_unreadable_ledger_is_reported_rather_than_treated_as_no_findings(self):
        bad_ledger_path = os.path.join(self.temporary_directory, "broken-ledger.json")
        with open(bad_ledger_path, "w", encoding="utf-8") as ledger_handle:
            ledger_handle.write("{not json")
        result = least_privilege_scan.scan_target(
            self.scope_directory, DATA_DIRECTORY, bad_ledger_path)
        self.assertFalse(result["delta"]["baseline_available"])
        self.assertIsNotNone(result["delta"]["baseline_error"])


class RuleFamilyCoverageTests(unittest.TestCase):
    """Between them, the non-compliant fixtures must exercise every rule
    family the standard defines and this scanner can detect. A family with
    no fixture is a family with no regression test."""

    NON_COMPLIANT_FIXTURES = ("aws_noncompliant", "gcp_noncompliant", "azure_noncompliant",
                              "k8s_noncompliant", "ci_oidc_noncompliant",
                              "cross_file_escalation_chain", "sx1_rejected_exception")

    @classmethod
    def setUpClass(cls):
        cls.all_rule_ids = set()
        cls.all_judgment_rule_ids = set()
        for fixture_name in cls.NON_COMPLIANT_FIXTURES:
            result = review_fixture(fixture_name)
            cls.all_rule_ids.update(rule_ids_in(result))
            cls.all_judgment_rule_ids.update(
                item["rule_id"] for item in result["judgment_items"])

    def test_every_detectable_rule_family_fires(self):
        expected_families = {
            "WC": "wildcard rules",
            "LP": "core least-privilege rules",
            "ID": "identity and credential rules",
            "OP": "over-permission scope rules",
            "TI": "tenant isolation rules",
            "XT": "cross-account trust rules",
            "CN": "fail-closed condition rules",
            "PC": "pipeline checks, which carry Section 7 and Section 8",
        }
        fired_families = {rule_id.split("-")[0] for rule_id in self.all_rule_ids}
        for family_prefix, description in expected_families.items():
            with self.subTest(family=family_prefix, description=description):
                self.assertIn(family_prefix, fired_families)

    def test_control_plane_family_is_covered_as_a_judgment_item(self):
        self.assertIn("CP-01", self.all_judgment_rule_ids)

    def test_both_section_seven_and_section_eight_fire(self):
        self.assertIn("PC-04", self.all_rule_ids)
        self.assertIn("PC-05", self.all_rule_ids)


class DataFileDriftTests(unittest.TestCase):
    """The data files are extracted from the standard, so they can drift
    from it. verify-data re-derives Sections 4.3, 6.1, 7, and 8 from the
    standard and compares both directions; if this test fails, either the
    standard changed or a data file is wrong."""

    @classmethod
    def setUpClass(cls):
        cls.result = least_privilege_scan.verify_data_files(DATA_DIRECTORY, STANDARD_PATH)

    def test_no_drift_between_the_data_files_and_the_standard(self):
        failed_checks = [check for check in self.result["checks"] if not check["ok"]]
        self.assertEqual(
            failed_checks, [],
            f"data files have drifted from the standard: "
            f"{[(c['name'], c.get('missing_from_data_file'), c.get('extra_in_data_file')) for c in failed_checks]}")

    def test_every_section_is_actually_compared(self):
        """A check that silently compares two empty sets would pass while
        verifying nothing, so the expected check names are asserted."""
        check_names = {check["name"] for check in self.result["checks"]}
        self.assertEqual(check_names, {
            "section_6_1_cells", "section_7_1_cells", "section_7_2_cells",
            "section_7_3_cells", "section_7_4_cells", "section_7_5_tokens",
            "section_8_cells", "section_8_tokens", "section_4_3_rows",
            "section_13_cp_01_row", "permission_expansion_consistency",
        })

    def test_the_shipped_standard_is_unmodified(self):
        """The standard is this skill's input, never its output: nothing in
        this repo edits it. The checksum below is the v1.0 document as
        authored, and pinning it is what keeps "never edited" enforced rather
        than merely asserted in CLAUDE.md.

        If this fails because the standard was legitimately revised, update
        both this checksum and the version it records, then re-run
        verify-data: a revision almost certainly moves the Section 4.3, 6.1,
        7, or 8 content the data files were extracted from."""
        with open(STANDARD_PATH, "rb") as standard_handle:
            actual_checksum = hashlib.md5(standard_handle.read()).hexdigest()
        self.assertEqual(
            actual_checksum, EXPECTED_STANDARD_CHECKSUM,
            "the shipped standard has changed; see this test's docstring before updating "
            "the pinned checksum")

    def test_the_standard_still_declares_the_version_the_data_files_claim(self):
        """Each data file records which version of the standard it was
        extracted from. If the document's own version line moves on without
        the data files following, every citation in every report is wrong."""
        with open(STANDARD_PATH, encoding="utf-8") as standard_handle:
            standard_text = standard_handle.read()
        self.assertIn(f"Version {EXPECTED_STANDARD_VERSION}", standard_text)
        for data_filename in (least_privilege_scan.PROHIBITED_ROLES_FILENAME,
                              least_privilege_scan.ESCALATION_PRIMITIVES_FILENAME,
                              least_privilege_scan.SIDE_CHANNEL_FILENAME,
                              least_privilege_scan.STRUCTURAL_EXCEPTIONS_FILENAME):
            with self.subTest(data_file=data_filename):
                with open(os.path.join(DATA_DIRECTORY, data_filename),
                          encoding="utf-8") as data_handle:
                    data_file = json.load(data_handle)
                self.assertEqual(data_file["standard_version"], EXPECTED_STANDARD_VERSION)


class GuardrailExemptionTests(unittest.TestCase):
    """The standard exempts policies that only restrict from the wildcard
    ban, because a deny cannot list every resource ahead of time. The
    exemption must be applied, and must be visible in the output so a reader
    can disagree with it."""

    def setUp(self):
        self.temporary_directory = tempfile.mkdtemp()
        guardrail_path = os.path.join(self.temporary_directory, "deny-policy.json")
        with open(guardrail_path, "w", encoding="utf-8") as guardrail_handle:
            guardrail_handle.write(json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "DenySection8AuditTamperOutsideSecurity",
                    "Effect": "Deny",
                    "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"],
                    "Resource": "*",
                }],
            }, indent=2))

    def tearDown(self):
        shutil.rmtree(self.temporary_directory, ignore_errors=True)

    def test_deny_guardrail_produces_no_findings(self):
        result = least_privilege_scan.scan_target(
            self.temporary_directory, DATA_DIRECTORY, None)
        self.assertEqual(result["findings"], [])

    def test_guardrail_exemption_is_reported(self):
        result = least_privilege_scan.scan_target(
            self.temporary_directory, DATA_DIRECTORY, None)
        self.assertEqual(len(result["guardrail_exempted_files"]), 1)


if __name__ == "__main__":
    unittest.main()
