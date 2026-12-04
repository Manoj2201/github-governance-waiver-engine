"""Unit and structural integrity tests for the GitHub Governance Waiver Engine."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from src.governance_engine import (
    MAX_WAIVER_DAYS,
    POST_CHANGE_REVIEW_SLA_HOURS,
    SIMULATED_FAILURE_MARKER,
    extract_expiry_date,
    extract_waiver_id,
    is_review_overdue,
    is_waiver_expired,
    main,
    parse_issue_form_fields,
    scan_repository_for_simulated_failure,
    validate_break_glass_issue,
    validate_waiver_issue,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
TEMPLATES_DIR = REPO_ROOT / ".github" / "ISSUE_TEMPLATE"


def _make_waiver_body(expiry_date: str = "2026-12-15") -> str:
    return (
        "### Target Repository & Branch\n\n"
        "main / production\n\n"
        "### Finding Severity\n\n"
        "Critical\n\n"
        "### Scan Tool & Finding ID / CVE\n\n"
        "Snyk - CVE-2026-99999\n\n"
        "### Business Justification\n\n"
        "Critical customer hotfix required prior to upstream patch.\n\n"
        "### Compensating Control\n\n"
        "WAF virtual patch enabled and endpoint restricted.\n\n"
        "### Remediation Plan & Commitment\n\n"
        "Upgrade dependency in sprint 42 (@sec-eng).\n\n"
        "### Expiry Date (YYYY-MM-DD)\n\n"
        f"{expiry_date}\n\n"
        "### Named Requester and Named Approver\n\n"
        "Requester: @dev | Approver: @sec-lead\n"
    )


def _make_waiver_issue(
    *,
    state: str = "OPEN",
    labels: list[str] | None = None,
    expiry_date: str = "2026-12-15",
    created_at: str = "2026-12-04T10:00:00Z",
    body: str | None = None,
) -> dict:
    label_list = labels if labels is not None else ["gate-waiver", "status:approved"]
    return {
        "number": 42,
        "state": state,
        "labels": [{"name": name} for name in label_list],
        "createdAt": created_at,
        "body": body if body is not None else _make_waiver_body(expiry_date),
    }


# ---------------------------------------------------------------------------
# PR Waiver Reference & Issue Form Parsing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pr_body", "expected"),
    [
        ("Fixes checkout bug.\n\nWaiver: #42", 42),
        ("waiver #7", 7),
        ("WAIVER:   #108\nMore details", 108),
        ("No waiver here", None),
        ("Waiver: 42", None),
        ("", None),
        (None, None),
    ],
)
def test_extract_waiver_id(pr_body: str | None, expected: int | None) -> None:
    assert extract_waiver_id(pr_body) == expected


def test_parse_issue_form_fields_and_expiry_extraction() -> None:
    body = _make_waiver_body("2026-12-14")
    fields = parse_issue_form_fields(body)
    assert fields["Finding Severity"] == "Critical"
    assert fields["Expiry Date (YYYY-MM-DD)"] == "2026-12-14"
    expiry = extract_expiry_date(body)
    assert expiry is not None
    assert expiry.isoformat() == "2026-12-14"


@pytest.mark.parametrize(
    "bad_body",
    [
        None,
        "",
        "### Business Justification\n\nNo expiry section",
        _make_waiver_body("not-a-date"),
        _make_waiver_body("2026-02-30"),
    ],
)
def test_extract_expiry_date_rejects_missing_or_invalid_dates(bad_body: str | None) -> None:
    assert extract_expiry_date(bad_body) is None


# ---------------------------------------------------------------------------
# Gate Waiver Validation & Expiry Policies
# ---------------------------------------------------------------------------


def test_validate_waiver_issue_success() -> None:
    issue = _make_waiver_issue(expiry_date="2026-12-15", created_at="2026-12-04T10:00:00Z")
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    result = validate_waiver_issue(issue, now=now)
    assert result.ok is True
    assert result.metadata == {"expiry_date": "2026-12-15"}


def test_validate_waiver_issue_rejects_closed_issue() -> None:
    issue = _make_waiver_issue(state="CLOSED")
    now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
    result = validate_waiver_issue(issue, now=now)
    assert result.ok is False
    assert "not OPEN" in result.reason


def test_validate_waiver_issue_rejects_missing_required_labels() -> None:
    issue = _make_waiver_issue(labels=["gate-waiver", "status:pending-review"])
    now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
    result = validate_waiver_issue(issue, now=now)
    assert result.ok is False
    assert "status:approved" in result.reason


def test_validate_waiver_issue_rejects_blocked_expired_label() -> None:
    issue = _make_waiver_issue(labels=["gate-waiver", "status:approved", "status:expired"])
    now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
    result = validate_waiver_issue(issue, now=now)
    assert result.ok is False
    assert "status:expired" in result.reason


def test_validate_waiver_issue_rejects_on_or_after_expiry_date() -> None:
    issue = _make_waiver_issue(expiry_date="2026-12-10", created_at="2026-12-04T00:00:00Z")
    on_expiry = datetime(2026, 12, 10, 0, 1, tzinfo=timezone.utc)
    result = validate_waiver_issue(issue, now=on_expiry)
    assert result.ok is False
    assert "expired on 2026-12-10" in result.reason


def test_validate_waiver_issue_enforces_14_day_maximum_duration() -> None:
    issue = _make_waiver_issue(expiry_date="2026-12-25", created_at="2026-12-04T00:00:00Z")
    now = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
    result = validate_waiver_issue(issue, now=now)
    assert result.ok is False
    assert f"maximum {MAX_WAIVER_DAYS}-day window" in result.reason


def test_validate_waiver_issue_rejects_expiry_before_creation() -> None:
    issue = _make_waiver_issue(expiry_date="2026-12-01", created_at="2026-12-04T00:00:00Z")
    now = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    result = validate_waiver_issue(issue, now=now)
    assert result.ok is False
    assert "precedes creation date" in result.reason


def test_is_waiver_expired_boundary() -> None:
    issue = _make_waiver_issue(expiry_date="2026-12-10")
    before = datetime(2026, 12, 9, 23, 59, tzinfo=timezone.utc)
    at_cron = datetime(2026, 12, 10, 2, 0, tzinfo=timezone.utc)

    assert is_waiver_expired(issue, now=before) == (False, "2026-12-10")
    assert is_waiver_expired(issue, now=at_cron) == (True, "2026-12-10")


# ---------------------------------------------------------------------------
# Break-Glass Validation & Post-Change Review SLA
# ---------------------------------------------------------------------------


def test_validate_break_glass_issue_cases() -> None:
    valid = {"state": "OPEN", "labels": [{"name": "break-glass"}, {"name": "review:pending"}]}
    closed = {"state": "CLOSED", "labels": [{"name": "break-glass"}]}
    unlabeled = {"state": "OPEN", "labels": [{"name": "bug"}]}

    assert validate_break_glass_issue(valid).ok is True
    assert validate_break_glass_issue(closed).ok is False
    assert validate_break_glass_issue(unlabeled).ok is False


def test_is_review_overdue_sla_boundaries() -> None:
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)

    within_sla = {
        "updatedAt": "2026-12-05T12:00:00Z",
        "labels": [{"name": "break-glass"}, {"name": "deployed"}],
    }
    exact_sla = {
        "updatedAt": "2026-12-04T12:00:00Z",
        "labels": [{"name": "break-glass"}, {"name": "deployed"}],
    }
    over_sla = {
        "updatedAt": "2026-12-04T11:59:00Z",
        "labels": [{"name": "break-glass"}, {"name": "deployed"}],
    }
    already_flagged = {
        "updatedAt": "2026-12-01T00:00:00Z",
        "labels": [{"name": "break-glass"}, {"name": "deployed"}, {"name": "review:overdue"}],
    }

    assert POST_CHANGE_REVIEW_SLA_HOURS == 48
    assert is_review_overdue(within_sla, now=now) is False
    assert is_review_overdue(exact_sla, now=now) is False
    assert is_review_overdue(over_sla, now=now) is True
    assert is_review_overdue(already_flagged, now=now) is False


# ---------------------------------------------------------------------------
# Repository Scan & CLI Subcommands
# ---------------------------------------------------------------------------


def test_scan_repository_excludes_governance_meta_files(tmp_path: Path) -> None:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "test.yml").write_text(SIMULATED_FAILURE_MARKER, encoding="utf-8")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "notes.md").write_text(SIMULATED_FAILURE_MARKER, encoding="utf-8")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "service.py").write_text(f"# {SIMULATED_FAILURE_MARKER}\n", encoding="utf-8")

    matches = scan_repository_for_simulated_failure(tmp_path)
    assert matches == ["app/service.py"]


def test_actual_repository_has_no_accidental_simulated_gate_failure() -> None:
    assert scan_repository_for_simulated_failure(REPO_ROOT) == []


def test_cli_check_expired_waivers_and_overdue_reviews(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    issues_payload = [
        _make_waiver_issue(expiry_date="2020-01-01", labels=["gate-waiver", "status:approved"]),
        {
            "number": 99,
            "state": "OPEN",
            "labels": [{"name": "gate-waiver"}, {"name": "status:pending-review"}],
            "body": _make_waiver_body("2099-01-01"),
        },
    ]
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(issues_payload)))
    rc = main(["check-expired-waivers"])
    assert rc == 0
    expired = json.loads(capsys.readouterr().out)
    assert expired == [{"number": 42, "expiry_date": "2020-01-01", "has_approved_label": True}]

    overdue_payload = [
        {
            "number": 7,
            "updatedAt": "2020-01-01T00:00:00Z",
            "labels": [{"name": "break-glass"}, {"name": "deployed"}],
        },
        {
            "number": 8,
            "updatedAt": "2020-01-01T00:00:00Z",
            "labels": [{"name": "break-glass"}, {"name": "deployed"}, {"name": "review:overdue"}],
        },
    ]
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(overdue_payload)))
    rc = main(["check-overdue-reviews"])
    assert rc == 0
    overdue = json.loads(capsys.readouterr().out)
    assert overdue == [{"number": 7}]


# ---------------------------------------------------------------------------
# GitHub Issue Template & Workflow YAML Structural Validation
# ---------------------------------------------------------------------------


def test_issue_templates_are_valid_and_consistent() -> None:
    gate_waiver = yaml.safe_load((TEMPLATES_DIR / "gate-waiver.yml").read_text(encoding="utf-8"))
    break_glass = yaml.safe_load((TEMPLATES_DIR / "break-glass.yml").read_text(encoding="utf-8"))

    assert "gate-waiver" in gate_waiver["labels"]
    assert "status:pending-review" in gate_waiver["labels"]
    waiver_ids = {item.get("id") for item in gate_waiver["body"] if "id" in item}
    assert {"finding_severity", "scan_tool_finding_id", "expiry_date", "requester_approver"}.issubset(waiver_ids)

    assert "break-glass" in break_glass["labels"]
    assert "review:pending" in break_glass["labels"]
    bg_ids = {item.get("id") for item in break_glass["body"] if "id" in item}
    assert {"criteria_check", "incident_reference", "change_summary", "bypassed_gates"}.issubset(bg_ids)


def test_workflows_are_valid_yaml_with_least_privilege_permissions() -> None:
    expected_workflows = {
        "waiver-validation.yml",
        "waiver-expiry.yml",
        "break-glass-deploy.yml",
        "post-change-review-reminder.yml",
        "ci-tests.yml",
    }
    actual_workflows = {path.name for path in WORKFLOWS_DIR.glob("*.yml")}
    assert expected_workflows.issubset(actual_workflows)

    for workflow_path in WORKFLOWS_DIR.glob("*.yml"):
        data = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        triggers = data.get("on") if "on" in data else data.get(True)
        assert triggers, f"{workflow_path.name} missing 'on' triggers"
        assert "jobs" in data and data["jobs"], f"{workflow_path.name} missing jobs"
        for job_name, job in data["jobs"].items():
            assert "permissions" in job, f"{workflow_path.name}:{job_name} missing explicit permissions"


def test_workflow_security_and_guardrail_invariants() -> None:
    bg_deploy = yaml.safe_load((WORKFLOWS_DIR / "break-glass-deploy.yml").read_text(encoding="utf-8"))
    audit_step = next(
        step for step in bg_deploy["jobs"]["validate-and-deploy"]["steps"]
        if step["name"] == "Append Audit Record"
    )
    assert "steps.validate.outcome == 'success'" in audit_step["if"]

    waiver_val = (WORKFLOWS_DIR / "waiver-validation.yml").read_text(encoding="utf-8")
    assert "process.env.FINDING_DETAIL" in waiver_val
    assert "${{ steps.scan.outputs.finding_detail }}" not in waiver_val.split("uses: actions/github-script@v7")[1]
