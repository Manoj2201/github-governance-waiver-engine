"""Core policy evaluation and parsing logic for CI/CD gate waivers and break-glass flows."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

MAX_WAIVER_DAYS = 14
POST_CHANGE_REVIEW_SLA_HOURS = 48
SIMULATED_FAILURE_MARKER = "SIMULATE_GATE_FAILURE"
SIMULATED_FAILURE_DETAIL = "CRITICAL: Unmitigated CVE-2026-99999 detected."

WAIVER_REQUIRED_LABELS = frozenset({"gate-waiver", "status:approved"})
WAIVER_BLOCKED_LABELS = frozenset({"status:expired"})
BREAK_GLASS_REQUIRED_LABELS = frozenset({"break-glass"})

SCAN_EXCLUDED_DIRS = frozenset({
    ".git",
    ".github",
    ".pytest_cache",
    ".venv",
    "__pycache__",
    "docs",
    "tests",
    "venv",
})
SCAN_EXCLUDED_FILES = frozenset({
    "README.md",
    "src/governance_engine.py",
})

_WAIVER_REF_RE = re.compile(r"waiver:?\s+#(\d+)", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_HEADING_RE = re.compile(r"^###\s+(.+?)\s*$")


@dataclass(frozen=True)
class ValidationResult:
    """Structured outcome of a governance policy validation."""

    ok: bool
    reason: str
    metadata: dict[str, Any] | None = None


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def parse_iso_datetime(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _issue_label_names(issue: dict[str, Any]) -> set[str]:
    labels = issue.get("labels") or []
    names: set[str] = set()
    for label in labels:
        if isinstance(label, dict) and "name" in label:
            names.add(str(label["name"]))
        elif isinstance(label, str):
            names.add(label)
    return names


def extract_waiver_id(pr_body: str | None) -> int | None:
    """Extract the referenced waiver issue number from a pull request body."""
    if not pr_body:
        return None
    match = _WAIVER_REF_RE.search(pr_body)
    if not match:
        return None
    return int(match.group(1))


def parse_issue_form_fields(body: str | None) -> dict[str, str]:
    """Parse GitHub Issue Form markdown (`### Label` sections) into a field dictionary."""
    if not body:
        return {}

    fields: dict[str, list[str]] = {}
    current_heading: str | None = None

    for line in body.splitlines():
        heading_match = _HEADING_RE.match(line)
        if heading_match:
            current_heading = heading_match.group(1).strip()
            fields.setdefault(current_heading, [])
            continue
        if current_heading is not None:
            fields[current_heading].append(line)

    return {
        heading: "\n".join(lines).strip()
        for heading, lines in fields.items()
    }


def extract_expiry_date(body: str | None) -> date | None:
    """Extract and validate the `YYYY-MM-DD` Expiry Date from a gate-waiver issue body."""
    if not body:
        return None

    fields = parse_issue_form_fields(body)
    candidate_text = ""
    for heading, value in fields.items():
        if "expiry date" in heading.lower():
            candidate_text = value
            break

    if not candidate_text:
        lines = body.splitlines()
        for idx, line in enumerate(lines):
            if "expiry date" in line.lower():
                candidate_text = "\n".join(lines[idx : idx + 3])
                break

    if not candidate_text:
        return None

    match = _ISO_DATE_RE.search(candidate_text)
    if not match:
        return None

    try:
        return date.fromisoformat(match.group(1))
    except ValueError:
        return None


def validate_waiver_issue(
    issue: dict[str, Any],
    now: datetime | None = None,
    max_days: int = MAX_WAIVER_DAYS,
) -> ValidationResult:
    """Validate that a gate-waiver issue is open, approved, bounded, and unexpired."""
    state = str(issue.get("state", "")).upper()
    if state != "OPEN":
        return ValidationResult(
            ok=False,
            reason=f"Waiver is not OPEN (State: {state or 'UNKNOWN'}).",
        )

    labels = _issue_label_names(issue)
    if not WAIVER_REQUIRED_LABELS.issubset(labels):
        missing = sorted(WAIVER_REQUIRED_LABELS - labels)
        return ValidationResult(
            ok=False,
            reason=(
                "Waiver requires both 'gate-waiver' and 'status:approved' labels "
                f"(missing: {', '.join(missing)})."
            ),
        )

    blocked = sorted(WAIVER_BLOCKED_LABELS & labels)
    if blocked:
        return ValidationResult(
            ok=False,
            reason=f"Waiver carries blocked label(s): {', '.join(blocked)}.",
        )

    expiry_date = extract_expiry_date(issue.get("body"))
    if expiry_date is None:
        return ValidationResult(
            ok=False,
            reason="Missing or invalid YYYY-MM-DD expiry date in waiver body.",
        )

    created_at_raw = issue.get("createdAt")
    if created_at_raw:
        created_date = parse_iso_datetime(str(created_at_raw)).date()
        if expiry_date < created_date:
            return ValidationResult(
                ok=False,
                reason=(
                    f"Waiver expiry date {expiry_date.isoformat()} precedes "
                    f"creation date {created_date.isoformat()}."
                ),
            )
        max_allowed_date = created_date + timedelta(days=max_days)
        if expiry_date > max_allowed_date:
            return ValidationResult(
                ok=False,
                reason=(
                    f"Waiver expiry date {expiry_date.isoformat()} exceeds the "
                    f"maximum {max_days}-day window (max: {max_allowed_date.isoformat()})."
                ),
            )

    current_date = _utc_now(now).date()
    if current_date >= expiry_date:
        return ValidationResult(
            ok=False,
            reason=f"Waiver expired on {expiry_date.isoformat()}.",
        )

    return ValidationResult(
        ok=True,
        reason=f"Waiver verified successfully (expires {expiry_date.isoformat()}).",
        metadata={"expiry_date": expiry_date.isoformat()},
    )


def is_waiver_expired(
    issue: dict[str, Any],
    now: datetime | None = None,
) -> tuple[bool, str | None]:
    """Determine whether an open waiver issue has reached or passed its expiry date."""
    expiry_date = extract_expiry_date(issue.get("body"))
    if expiry_date is None:
        return False, None

    current_date = _utc_now(now).date()
    if current_date >= expiry_date:
        return True, expiry_date.isoformat()
    return False, expiry_date.isoformat()


def validate_break_glass_issue(issue: dict[str, Any]) -> ValidationResult:
    """Validate that a break-glass incident issue is OPEN and properly labeled."""
    state = str(issue.get("state", "")).upper()
    labels = _issue_label_names(issue)
    if state != "OPEN" or not BREAK_GLASS_REQUIRED_LABELS.issubset(labels):
        return ValidationResult(
            ok=False,
            reason="Issue must be OPEN and labeled 'break-glass'.",
        )
    return ValidationResult(
        ok=True,
        reason="Break-glass authorization record verified.",
    )


def is_review_overdue(
    issue: dict[str, Any],
    now: datetime | None = None,
    sla_hours: int = POST_CHANGE_REVIEW_SLA_HOURS,
) -> bool:
    """Return True if a deployed break-glass issue exceeded the review SLA without alert."""
    labels = _issue_label_names(issue)
    if "review:overdue" in labels:
        return False

    updated_raw = issue.get("updatedAt")
    if not updated_raw:
        return False

    current_dt = _utc_now(now)
    updated_dt = parse_iso_datetime(str(updated_raw))
    return (current_dt - updated_dt) > timedelta(hours=sla_hours)


def scan_repository_for_simulated_failure(root: Path | str = ".") -> list[str]:
    """Return relative paths containing the simulated gate failure marker."""
    root_path = Path(root).resolve()
    matches: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(d for d in dirnames if d not in SCAN_EXCLUDED_DIRS)
        for filename in sorted(filenames):
            full_path = Path(dirpath) / filename
            rel_posix = full_path.relative_to(root_path).as_posix()
            if rel_posix in SCAN_EXCLUDED_FILES:
                continue
            try:
                content = full_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if SIMULATED_FAILURE_MARKER in content:
                matches.append(rel_posix)

    return matches


def _write_github_output(outputs: dict[str, str]) -> None:
    output_file = os.environ.get("GITHUB_OUTPUT")
    lines = [f"{key}={value}" for key, value in outputs.items()]
    if output_file:
        with open(output_file, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    else:
        for line in lines:
            print(line)


def _cmd_scan_repo(args: argparse.Namespace) -> int:
    matches = scan_repository_for_simulated_failure(args.root)
    if matches:
        _write_github_output({
            "has_blocking_finding": "true",
            "finding_detail": SIMULATED_FAILURE_DETAIL,
            "matched_files": ",".join(matches),
        })
    else:
        _write_github_output({
            "has_blocking_finding": "false",
        })
    return 0


def _cmd_extract_waiver_id(args: argparse.Namespace) -> int:
    pr_body = args.pr_body if args.pr_body is not None else os.environ.get("PR_BODY", "")
    waiver_id = extract_waiver_id(pr_body)
    if waiver_id is None:
        print(
            "::error::No waiver referenced. Add 'Waiver: #<issue_number>' to the PR description.",
            file=sys.stderr,
        )
        return 1
    print(waiver_id)
    return 0


def _cmd_validate_waiver(_: argparse.Namespace) -> int:
    issue = json.load(sys.stdin)
    result = validate_waiver_issue(issue)
    if not result.ok:
        print(f"::error::{result.reason}", file=sys.stderr)
        return 1
    print(result.reason)
    return 0


def _cmd_check_expired_waivers(_: argparse.Namespace) -> int:
    issues = json.load(sys.stdin)
    expired: list[dict[str, Any]] = []
    for issue in issues:
        is_exp, expiry_str = is_waiver_expired(issue)
        if is_exp and expiry_str is not None:
            labels = _issue_label_names(issue)
            expired.append({
                "number": issue["number"],
                "expiry_date": expiry_str,
                "has_approved_label": "status:approved" in labels,
            })
    print(json.dumps(expired))
    return 0


def _cmd_validate_break_glass(_: argparse.Namespace) -> int:
    issue = json.load(sys.stdin)
    result = validate_break_glass_issue(issue)
    if not result.ok:
        print(f"::error::{result.reason}", file=sys.stderr)
        return 1
    print(result.reason)
    return 0


def _cmd_check_overdue_reviews(_: argparse.Namespace) -> int:
    issues = json.load(sys.stdin)
    overdue = [
        {"number": issue["number"]}
        for issue in issues
        if is_review_overdue(issue)
    ]
    print(json.dumps(overdue))
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for workflow integrations."""
    parser = argparse.ArgumentParser(description="GitHub Governance Waiver Engine CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan-repo", help="Scan workspace for simulated findings")
    scan_parser.add_argument("--root", default=".", help="Repository root path")
    scan_parser.set_defaults(func=_cmd_scan_repo)

    extract_parser = subparsers.add_parser("extract-waiver-id", help="Extract Waiver #<id> from PR body")
    extract_parser.add_argument("--pr-body", default=None, help="Pull request body text")
    extract_parser.set_defaults(func=_cmd_extract_waiver_id)

    val_waiver_parser = subparsers.add_parser("validate-waiver", help="Validate waiver issue JSON from stdin")
    val_waiver_parser.set_defaults(func=_cmd_validate_waiver)

    exp_parser = subparsers.add_parser("check-expired-waivers", help="Filter expired waivers from stdin JSON")
    exp_parser.set_defaults(func=_cmd_check_expired_waivers)

    bg_parser = subparsers.add_parser("validate-break-glass", help="Validate break-glass issue JSON from stdin")
    bg_parser.set_defaults(func=_cmd_validate_break_glass)

    overdue_parser = subparsers.add_parser("check-overdue-reviews", help="Filter overdue break-glass reviews")
    overdue_parser.set_defaults(func=_cmd_check_overdue_reviews)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
