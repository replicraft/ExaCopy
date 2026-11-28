"""Verify completed opt-in unit tests in the pinned nextest JUnit report."""

import argparse
from pathlib import Path
from xml.etree import ElementTree

MAX_REPORT_BYTES = 1024 * 1024
CLI_SUITE = "exacopy-cli"
PLATFORM_SUITE = "exacopy-platform"
SFTP_SUITE = "exacopy-sftp"
TRANSFER_SUITE = "exacopy-transfer"
REMOTE_CASE = (
    "assembly::linux::remote_continued::tests::"
    "actual_signed_kind40_must_form_the_exact_clean_successor"
)
REMOTE_PREFLIGHT_CASE = (
    "assembly::linux::remote_continued::tests::hosted_witness::preflight::tests::"
    "original_capture_budget_and_native_projection_match_signed_next_pass"
)
SSH_SESSION_CASES = {
    "assembly::ssh_session::tests::host_and_route_admission_precede_credential_offer_liveness",
    "assembly::ssh_session::tests::protected_key_worker_rechecks_the_same_offer_before_reading",
}
PUBLIC_STAGE_CASES = {
    (
        "assembly::linux::public_stage::qualification::tests::"
        "wrong_running_image_refuses_before_native_root_admission"
    ),
    "args::parser::tests::new_commands_keep_raw_input_and_baseline_paths",
    "args::parser::tests::verification_defaults_to_human_and_defers_invalid_path_values",
    "args::parser::tests::invalid_manifest_cli_syntax_never_returns_a_command",
    "args::parser::tests::help_reports_explicit_verification_baseline_and_creation_output",
    "args::parser::tests::plan_accepts_one_explicit_profile_and_output_and_refuses_unknown_policy",
    "args::parser::tests::public_stage_command_availability_follows_its_exact_feature",
    "args::parser::tests::public_stage_selection_keeps_owner_key_separate_from_legacy_recovery",
    "public_stage_inspect::tests::public_stage_reports_checked_absence_without_inventing_evidence",
    "public_stage_inspect::tests::public_stage_journal_reports_only_the_last_accepted_observation",
    "public_stage_inspect::tests::accepted_owner_key_is_canonical_and_refusals_do_not_reveal_paths",
}
WITNESSED_RESUME_CASES = {
    (
        "assembly::linux::remote_journal::tests::capture::witnessed::"
        "held_native_donor_compares_a_live_positive_tail_and_refuses_a_changed_prefix"
    ),
    "assembly::linux::remote_journal::startup::witnessed::tests::witnessed_donor_extent_keeps_one_window_and_room_for_a_positive_tail",
    "assembly::linux::remote_witness_authority::tests::explicit_strategy_without_explicit_retention_is_never_consent",
    "assembly::linux::remote_witness_authority::tests::approval_is_bound_to_the_original_grant_instance_and_revokes_permanently",
    "assembly::linux::remote_continued::original::outcome::tests::source_refusal_is_kept_separate_from_retained_content_mismatch",
    "remote_report::tests::observed_incumbent_with_unconfirmed_record_preserves_conflict_evidence",
    "args::parser::remote::tests::witnessed_resume_requires_consent_and_both_independent_inputs",
    "remote_report::tests::witnessed_receipt_projection_reports_committed_evidence_and_retention",
    "assembly::linux::remote_continued::original::outcome::tests::confirmed_native_result_without_receipt_is_never_success",
    "assembly::linux::remote_continued::original::outcome::tests::observed_conflict_without_a_confirmed_record_requires_reconciliation",
    "assembly::linux::remote_continued::original::outcome::tests::confirmed_receipt_is_returned_only_for_the_actual_published_result",
    "assembly::linux::remote_continued::tests::actual_signed_kind40_must_form_the_exact_clean_successor",
    (
        "args::parser::remote_inspect_witness::tests::"
        "witness_inspection_accepts_only_explicit_read_only_inputs"
    ),
    (
        "remote_inspect_witness::report::tests::"
        "witness_inspection_projects_verified_commitment_and_redacts_refusals"
    ),
    (
        "remote_report::tests::"
        "published_with_omissions_uses_dedicated_nonclean_status_and_precise_evidence"
    ),
    "witness_archive::tests::valid_strict_report_preserves_independent_selection",
    "witness_archive::tests::duplicate_unknown_and_positional_fields_are_refused",
    "witness_archive::tests::incoherent_or_noncanonical_report_is_refused",
    "witness_archive::tests::complete_report_is_bounded_and_requires_one_document",
    "remote_report::tests::archive::producer_report_roundtrips_the_independently_selected_archive",
    "remote_report::tests::archive::inconsistent_archive_cannot_be_reported_as_committed_success",
}
APFS_CASES = {
    "args::parser::recovery::apfs::tests::inspect_apfs_requires_independent_exact_selectors_and_keeps_raw_container_bytes",
    "apfs_inspect::report::tests::apfs_inspection_keeps_reconciliation_separate_from_history_and_receipt",
    "assembly::macos::job::tests::cli_inspection::apfs_inspect_dispatch_binds_the_independent_selection_and_preserves_the_job",
}
APFS_DEFAULT_CASE = "args::parser::recovery::tests::inspect_apfs_is_hidden_without_the_exact_target_and_feature"
MANAGED_SYNC_RECREATE_CASES = {
    "args::parser::sync_managed::tests::prepare_recreate_requires_explicit_direction_conflict_and_receipt",
    "args::parser::sync_managed::tests::signed_recreate_requires_an_independently_selected_pair_and_expiry",
    "sync_preview::managed_command::recreate::tests::prepare_recreate_refuses_oversize_receipt_without_candidate",
    "sync_preview::managed_command::recreate::tests::plan_expiry_preserves_fraction_and_refuses_seconds_overflow",
    (
        "sync_preview::managed_command::export_recreate::tests::"
        "signed_export_report_round_trips_the_exact_members_without_authority"
    ),
    "sync_preview::managed_command::export_recreate::tests::refused_export_has_no_association_or_bundle",
    (
        "assembly::linux::managed_sync::manual_recreate::tests::"
        "manual_recreate_selects_only_the_current_survivor_and_exact_conflict"
    ),
    (
        "assembly::linux::managed_sync::manual_recreate::tests::"
        "manual_recreate_refuses_nonabsence_and_the_absent_peers_read_ceiling"
    ),
}
WINDOWS_BOOTSTRAP_CASES = {
    "args::parser::recovery::windows_bootstrap::tests::windows_bootstrap_parser_requires_exact_independent_selection",
    "windows_bootstrap_inspect::tests::windows_bootstrap_report_projects_only_historical_evidence",
    "windows_bootstrap_inspect::tests::windows_bootstrap_weak_key_refuses_with_no_reported_history",
}
WINDOWS_BOOTSTRAP_DEFAULT_CASE = (
    "args::parser::recovery::tests::inspect_windows_bootstrap_is_hidden_without_the_exact_target_and_feature"
)
WINDOWS_SFTP_CAPTURE_CASES = {
    CLI_SUITE: {
        (
            "assembly::windows_capture::selection::tests::"
            "selected_scope_preserves_dns_basis_account_bytes_route_and_raw_path"
        ),
        (
            "assembly::windows_capture::selection::tests::"
            "full_supervisor_width_changes_commitment_and_same_numbers_cannot_enter"
        ),
        (
            "assembly::windows_capture::progress::tests::"
            "refused_append_reports_possible_changes_without_a_confirmed_boundary"
        ),
        (
            "assembly::windows_capture::progress::tests::"
            "dropped_capture_future_preserves_the_previously_confirmed_boundary"
        ),
    },
    PLATFORM_SUITE: {
        (
            "windows::read::protected::bootstrap::capture_stage::authenticated::journal::tests::"
            "exact_capture_limit_admits_one_final_byte_and_refuses_overflow"
        ),
        (
            "windows::read::protected::bootstrap::capture_stage::authenticated::journal::tests::"
            "dropping_a_partly_written_append_disallows_reuse_or_terminal_success"
        ),
        (
            "windows::read::protected::bootstrap::capture_stage::authenticated::journal::tests::"
            "next_append_starts_at_the_full_synchronized_predecessor"
        ),
    },
}
SFTP_SOURCE_CASES = {
    "source::only_an_authorized_held_data_read_exposes_the_distinct_timeout",
    "source::refused_read_keeps_wire_failure_as_detail_under_the_binding_error",
    "source::tests::invalid_positive_interval_refuses_before_data_and_retires_scope",
    "source::tests::key_auth::async_protected_key_broker_requires_current_grant_before_actual_offer",
    "source::tests::key_auth::rejected_key_ends_the_attempt_without_password_or_subsystem_fallback",
    "source::tests::key_auth::same_host_rekey_keeps_the_authenticated_session",
    "source::tests::key_auth::supplied_key_authenticates_once_with_a_verified_authority",
    "source::tests::key_auth::untrusted_host_or_mismatched_authority_does_not_receive_a_key_offer",
    "source::tests::pending::a_matching_binding_still_needs_current_activation_authority",
    "source::tests::pending::callback_refusal_preserves_durable_error_and_discards_stale_success",
    "source::tests::pending::empty_absolute_root_is_not_a_relative_dot_request",
    "source::tests::pending::expired_or_retired_attempt_does_not_open_a_remote_handle",
    "source::tests::pending::oversized_paths_are_refused_before_any_source_request",
    "source::tests::pending::pending_metadata_activates_exactly_the_same_held_handle",
    "source::tests::pending::revoked_or_expired_after_pending_open_refuses_before_callback",
    "source::tests::pending::typed_absolute_source_preserves_leading_slash_on_the_same_handle",
    "source::tests::pending::typed_source_sends_exact_posix_names_for_both_path_roots",
    "source::tests::pending::wrong_attempt_or_epoch_cannot_activate_pending_source",
    "source::tests::scoped_source_checks_live_observation_and_reads_high_offset_short_replies",
}
REQUIRED_CASES = {
    "sftp-source": SFTP_SOURCE_CASES,
    "remote": {REMOTE_CASE, REMOTE_PREFLIGHT_CASE} | SSH_SESSION_CASES,
    "public-stage": PUBLIC_STAGE_CASES,
    "witnessed-resume": WITNESSED_RESUME_CASES,
    "apfs-copy": APFS_CASES,
    "apfs-default": {APFS_DEFAULT_CASE},
    "managed-sync-recreate": MANAGED_SYNC_RECREATE_CASES,
    "windows-bootstrap-inspect": WINDOWS_BOOTSTRAP_CASES,
    "windows-bootstrap-default": {WINDOWS_BOOTSTRAP_DEFAULT_CASE},
    "windows-sftp-capture": WINDOWS_SFTP_CAPTURE_CASES[CLI_SUITE] | WINDOWS_SFTP_CAPTURE_CASES[PLATFORM_SUITE],
}


class NoDoctype(ElementTree.TreeBuilder):
    def doctype(self, name, public_id, system_id):
        raise ValueError("JUnit document types are prohibited")


def check_attendance(report, lane):
    required = REQUIRED_CASES[lane]
    with report.open("rb") as stream:
        data = stream.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("JUnit report exceeds 1 MiB")

    root = ElementTree.fromstring(data, parser=ElementTree.XMLParser(target=NoDoctype()))
    if root.tag != "testsuites" or root.get("name") != "nextest-run":
        raise ValueError("expected a nextest JUnit report")
    if lane not in ("apfs-copy", "apfs-default", "windows-bootstrap-default", "windows-sftp-capture") and len(root) != 1:
        raise ValueError("expected one nextest JUnit suite")

    suites = {}
    for suite in root:
        name = suite.get("name")
        if suite.tag != "testsuite" or not name or name in suites:
            raise ValueError("expected unique named nextest JUnit suites")
        if lane == "apfs-copy" and name.partition("::")[0] not in (CLI_SUITE, TRANSFER_SUITE):
            raise ValueError(f"unexpected APFS JUnit suite: {name}")
        suites[name] = suite
    unit_suite = SFTP_SUITE if lane == "sftp-source" else CLI_SUITE
    if unit_suite not in suites:
        raise ValueError(f"expected the {unit_suite} unit-test suite")
    if lane == "apfs-copy" and len(suites.get(TRANSFER_SUITE, ())) == 0:
        raise ValueError(f"expected the {TRANSFER_SUITE} unit-test suite with completed cases")

    check_summary(root, sum(map(len, suites.values())))
    cases = {name: checked_cases(suite, name) for name, suite in suites.items()}
    if lane == "windows-sftp-capture":
        if cases.keys() != WINDOWS_SFTP_CAPTURE_CASES.keys():
            raise ValueError("expected exactly the CLI and platform Windows SFTP capture unit-test suites")
        for suite, expected in WINDOWS_SFTP_CAPTURE_CASES.items():
            if missing := expected - cases[suite]:
                raise ValueError(f"required {suite} testcases missing: {', '.join(sorted(missing))}")
            if unexpected := cases[suite] - expected:
                raise ValueError(f"unexpected {suite} testcases: {', '.join(sorted(unexpected))}")
        return sorted(required)

    attended = cases[unit_suite]
    missing = required - attended
    if missing:
        raise ValueError(f"required testcases missing: {', '.join(sorted(missing))}")
    if lane in ("public-stage", "managed-sync-recreate", "sftp-source") and (unexpected := attended - required):
        raise ValueError(f"unexpected {lane} testcases: {', '.join(sorted(unexpected))}")
    return sorted(required)


def check_summary(summary, length):
    if summary.get("tests") != str(length):
        raise ValueError("JUnit test count does not match the suite")
    if any(summary.get(status) != "0" for status in ("skipped", "failures", "errors")):
        raise ValueError("JUnit reports skipped or unsuccessful tests")


def checked_cases(suite, suite_name):
    check_summary(suite, len(suite))
    attended = set()
    for case in suite:
        name = case.get("name")
        if case.tag != "testcase" or case.get("classname") != suite_name or not name:
            raise ValueError(f"expected a named {suite_name} testcase")
        if name in attended:
            raise ValueError(f"duplicate testcase {name!r}")
        # These CI profiles disable retries and omit output from successful tests.
        if len(case) or not case.get("timestamp") or not case.get("time"):
            raise ValueError(f"testcase {name!r} lacks a successful execution record")
        attended.add(name)
    return attended


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", choices=REQUIRED_CASES)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        attended = check_attendance(args.report, args.lane)
    except (OSError, ValueError, LookupError, ElementTree.ParseError) as error:
        parser.exit(1, f"CLI {args.lane} attendance failed: {error}\n")
    for name in attended:
        suite = SFTP_SUITE if args.lane == "sftp-source" else CLI_SUITE
        if args.lane == "windows-sftp-capture" and name in WINDOWS_SFTP_CAPTURE_CASES[PLATFORM_SUITE]:
            suite = PLATFORM_SUITE
        print(f"Passed {suite}::{name}")


if __name__ == "__main__":
    main()
