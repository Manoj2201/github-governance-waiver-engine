# Architecture & Governance Specification

This document describes the architecture, lifecycle state machines, policy invariants, and security controls of the **GitHub Governance Waiver Engine**.

---

## Design Principles

1. **GitHub-Native Audit Trail**: Every exception request, approval, PR bypass, emergency deployment, and expiration event is persisted immutably in GitHub Issues, Labels, and Pull Request comments without external databases.
2. **Time-Bounded Risk Acceptance**: Gate waivers require an explicit `YYYY-MM-DD` expiry date capped at **14 calendar days** from issue creation and are automatically revoked on expiry.
3. **Least-Privilege Automation**: Each GitHub Actions workflow declares explicit, minimal `permissions:` scoped strictly to the resources it reads or mutates.
4. **Deterministic Policy Evaluation**: All parsing, boundary checks, and date arithmetic live in [src/governance_engine.py](../src/governance_engine.py) with zero third-party runtime dependencies, enabling identical execution in CI and local `pytest` suites.

---

## System Architecture



```mermaid
flowchart TD
    PR["Pull Request (opened / edited / synchronize)"] --> Scan["PR Gate Validation: scan-repo"]
    Scan -- "No blocking findings" --> Pass["Gate Passes"]
    Scan -- "Blocking finding detected" --> Ref["Extract 'Waiver: #ID' from PR body"]
    Ref --> Fetch["Fetch Waiver Issue via gh CLI"]
    Fetch --> Validate["governance_engine: validate-waiver"]
    Validate -- "Valid & unexpired" --> Comment["Post PR Audit Comment & Pass"]
    Validate -- "Missing / Unapproved / Expired / >14d" --> Fail["Fail PR Check"]

    CronExp["Daily Cron (02:00 UTC)"] --> ExpScan["List open 'gate-waiver' issues"]
    ExpScan --> ExpEval["governance_engine: check-expired-waivers"]
    ExpEval -- "today >= expiry_date" --> ExpClose["Add 'status:expired', remove 'status:approved', close issue"]

    BG["Break-Glass Incident Issue (OPEN + 'break-glass')"] --> Dispatch["workflow_dispatch: break-glass-deploy.yml"]
    Dispatch --> BGVal["governance_engine: validate-break-glass"]
    BGVal -- "Valid" --> Deploy["Execute Emergency Deployment"]
    Deploy --> Audit["Post Audit Log Comment & add 'deployed'"]

    CronSLA["Weekday Cron (08:00 UTC)"] --> SLAScan["List open 'break-glass' + 'deployed' issues"]
    SLAScan --> SLAEval["governance_engine: check-overdue-reviews"]
    SLAEval -- "age > 48h & no 'review:overdue'" --> Alert["Post SLA Alert & add 'review:overdue'"]
```

---

## Lifecycle State Machines

### Gate Waiver Lifecycle

```mermaid
stateDiagram-v2
    [*] --> PendingReview: Issue created via gate-waiver.yml
    PendingReview --> Approved: Approver adds 'status:approved'
    PendingReview --> Expired: Expiry date reached (02:00 UTC cron)
    Approved --> Expired: Expiry date reached (02:00 UTC cron)
    Approved --> ClosedRemediated: Finding fixed & issue closed
    Expired --> [*]: Issue closed (not_planned)
    ClosedRemediated --> [*]
```

### Break-Glass Deployment & Post-Change Review Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Authorized: Issue created ('break-glass', 'review:pending')
    Authorized --> Deployed: break-glass-deploy.yml succeeds ('deployed')
    Deployed --> ReviewOverdue: Open > 48h without closure ('review:overdue')
    Deployed --> ClosedWithRCA: RCA attached & issue closed within 48h
    ReviewOverdue --> ClosedWithRCA: RCA attached & issue closed
    ClosedWithRCA --> [*]
```

---

## Component Reference

### 1. Issue Forms (`.github/ISSUE_TEMPLATE/`)

- **[gate-waiver.yml](../.github/ISSUE_TEMPLATE/gate-waiver.yml)**
  - Initial labels: `gate-waiver`, `status:pending-review`
  - Captures target repo/branch, severity (`Critical`, `High`, `Medium`), scan tool & CVE/finding ID, business justification, compensating control, remediation plan, `Expiry Date (YYYY-MM-DD)`, and named requester/approver.
- **[break-glass.yml](../.github/ISSUE_TEMPLATE/break-glass.yml)**
  - Initial labels: `break-glass`, `review:pending`
  - Enforces 3 mandatory pre-condition checkboxes (active P1/P2 incident, normal path too slow, On-Call Lead / IC authorization), incident context, change summary, bypassed gates, and security notification contacts.

### 2. Policy Engine (`src/governance_engine.py`)

Exposes both Python functions and a CLI (`python3 -m src.governance_engine <subcommand>`):

| Subcommand | Caller Workflow | Responsibility |
| --- | --- | --- |
| `scan-repo` | `waiver-validation.yml` | Scans workspace for `SIMULATE_GATE_FAILURE`, excluding `.git`, `.github`, `docs`, `tests`, `README.md`, and `src/governance_engine.py`. |
| `extract-waiver-id` | `waiver-validation.yml` | Extracts `Waiver: #<id>` from `PR_BODY`. |
| `validate-waiver` | `waiver-validation.yml` | Verifies `OPEN` state, `gate-waiver` + `status:approved` labels, absence of `status:expired`, valid `YYYY-MM-DD` date, `<= 14` days from `createdAt`, and `today_utc < expiry_date`. |
| `check-expired-waivers` | `waiver-expiry.yml` | Identifies open `gate-waiver` issues where `today_utc >= expiry_date`. |
| `validate-break-glass` | `break-glass-deploy.yml` | Verifies `OPEN` state and `break-glass` label. |
| `check-overdue-reviews` | `post-change-review-reminder.yml` | Identifies open `break-glass` + `deployed` issues without `review:overdue` where `now_utc - updatedAt > 48h`. |

### 3. Workflows (`.github/workflows/`)

| Workflow | Trigger | Permissions | Key Safeguards |
| --- | --- | --- | --- |
| `waiver-validation.yml` | `pull_request` (`opened`, `edited`, `synchronize`) | `contents: read`, `pull-requests: write`, `issues: read` | Excludes meta/test dirs from scan; passes `FINDING_DETAIL` via `env` to `actions/github-script@v7` to prevent expression injection. |
| `waiver-expiry.yml` | `schedule` (`0 2 * * *`), `workflow_dispatch` | `contents: read`, `issues: write` | Removes `status:approved` conditionally only if present before closing. |
| `break-glass-deploy.yml` | `workflow_dispatch` | `contents: read`, `issues: write` | Gates `Append Audit Record` on `steps.validate.outcome == 'success'` and applies `deployed` only when `steps.deploy.outcome == 'success'`. |
| `post-change-review-reminder.yml` | `schedule` (`0 8 * * 1-5`), `workflow_dispatch` | `contents: read`, `issues: write` | Deduplicates alerts via the `review:overdue` label. |
| `ci-tests.yml` | `push` (`main`), `pull_request` | `contents: read` | Runs `pytest -v` to verify policy logic and workflow YAML integrity. |

---

## Policy & SLA Matrix

| Policy | Value / Rule | Enforcement Point |
| --- | --- | --- |
| Waiver expiry semantics | Expires at `00:00 UTC` on `Expiry Date` | `validate_waiver_issue` & `is_waiver_expired` |
| Maximum waiver duration | `14` calendar days from issue `createdAt` | `validate_waiver_issue` (`MAX_WAIVER_DAYS`) |
| Required waiver labels | `gate-waiver` + `status:approved` (and not `status:expired`) | `validate_waiver_issue` |
| Break-glass authorization | `OPEN` issue with `break-glass` label | `validate_break_glass_issue` |
| Post-change review SLA | `48` hours after last update/deployment | `is_review_overdue` (`POST_CHANGE_REVIEW_SLA_HOURS`) |
