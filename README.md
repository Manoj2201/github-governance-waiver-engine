# GitHub Governance Waiver Engine

A GitHub-native **CI/CD Quality Gate Waiver** and **Break-Glass Emergency Deployment** governance engine built on GitHub Issue Forms, GitHub Actions, and a Python policy evaluation module.

It provides auditable, time-bounded exception handling when a blocking CI/CD security or quality gate blocks a pull request, as well as a controlled emergency bypass path for active P1/P2 production incidents with automated 48-hour post-change review SLA tracking.

---

## Core Capabilities

- **Structured Exception Intake**: Standardized GitHub Issue Forms for [Gate Waiver Requests](.github/ISSUE_TEMPLATE/gate-waiver.yml) and [Break-Glass Incident Records](.github/ISSUE_TEMPLATE/break-glass.yml).
- **Automated PR Gate Enforcement**: [PR Gate Validation](.github/workflows/waiver-validation.yml) scans pull requests for blocking findings (`SIMULATE_GATE_FAILURE` in demo mode) and verifies an open, approved, unexpired waiver (`Waiver: #<issue_number>`) before allowing the check to pass.
- **14-Day Maximum Waiver Window**: [governance_engine.py](src/governance_engine.py) validates `YYYY-MM-DD` expiry dates against both the current UTC date and the 14-day maximum window from issue creation.
- **Automated Waiver Expiry**: [Waiver Expiry Management](.github/workflows/waiver-expiry.yml) runs daily at `02:00 UTC`, labels expired waivers `status:expired`, removes `status:approved`, posts an audit comment, and closes the ticket.
- **Audited Break-Glass Deployments**: [Break-Glass Emergency Deployment](.github/workflows/break-glass-deploy.yml) verifies an open `break-glass` issue before executing deployment, appends a tamper-evident audit comment (actor, environment, commit SHA, run link, UTC timestamp), and applies the `deployed` label on success.
- **48-Hour Post-Change Review SLA**: [Break-Glass Post-Change Review Reminder](.github/workflows/post-change-review-reminder.yml) runs weekdays at `08:00 UTC` to flag deployed break-glass issues open longer than 48 hours with `review:overdue`.

---

## Repository Structure

```text
.
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── break-glass.yml                  # Emergency P1/P2 incident form
│   │   └── gate-waiver.yml                  # Time-bound gate waiver request form
│   └── workflows/
│       ├── break-glass-deploy.yml           # Manual emergency deployment + audit log
│       ├── ci-tests.yml                     # Automated pytest validation on push & PR
│       ├── post-change-review-reminder.yml  # 48-hour SLA reminder cron
│       ├── waiver-expiry.yml                # Daily waiver expiration cron
│       └── waiver-validation.yml            # PR gate & waiver verification workflow
├── docs/
│   └── architecture.md                      # System design, lifecycles, and policy matrix
├── src/
│   ├── __init__.py
│   └── governance_engine.py                 # Policy engine & GitHub Actions CLI
├── tests/
│   └── test_governance.py                   # Unit & workflow structural tests
├── .gitignore
├── pyproject.toml
└── README.md
```

---

## Repository Setup

### 1. Create Required GitHub Labels

The workflows expect the following labels to exist in the target repository. Create them once with the GitHub CLI:

```bash
gh label create "gate-waiver"           --color "0052CC" --description "Quality gate waiver request"
gh label create "status:pending-review" --color "FBCA04" --description "Awaiting security or engineering lead approval"
gh label create "status:approved"       --color "0E8A16" --description "Approved temporary quality gate waiver"
gh label create "status:expired"        --color "B60205" --description "Waiver expired and closed automatically"
gh label create "break-glass"           --color "D93F0B" --description "Emergency P1/P2 break-glass authorization"
gh label create "review:pending"        --color "FBCA04" --description "Post-change review pending"
gh label create "deployed"              --color "5319E7" --description "Break-glass deployment executed"
gh label create "review:overdue"        --color "B60205" --description "Post-change review SLA (>48h) breached"
```

### 2. Configure Branch Protection

In **Settings → Branches**, protect `main` and require the **PR Gate Validation** (`validate-gate`) and **Governance Engine Tests** (`test`) status checks before merging. Restrict who can apply `status:approved` (e.g., Security / Engineering Leads via CODEOWNERS or team review policy).

---

## Usage Walkthroughs

### Quality Gate Waiver Flow

1. A pull request triggers a blocking finding (to simulate one in a test branch, add `SIMULATE_GATE_FAILURE` to a non-test source file).
2. Open a **Gate Waiver Request** issue using `.github/ISSUE_TEMPLATE/gate-waiver.yml` with an expiry date within 14 calendar days.
3. An authorized approver reviews the compensating controls and swaps the label from `status:pending-review` to `status:approved`.
4. Add `Waiver: #<issue_number>` to the PR description and re-run or push to the PR.
5. `waiver-validation.yml` verifies the waiver and posts an audit comment linking the workflow run.

### Break-Glass Emergency Deployment Flow

1. During an active P1/P2 outage, open a **Break-Glass Incident Record** issue (`.github/ISSUE_TEMPLATE/break-glass.yml`).
2. Trigger **Break-Glass Emergency Deployment** (`workflow_dispatch`) with the issue number and target environment (`staging` or `production`).
3. The workflow validates the open `break-glass` issue, executes the deployment step, logs the deployment metadata to the issue, and adds the `deployed` label.
4. Attach the Root Cause Analysis (RCA) and close the issue within 48 hours to avoid a `review:overdue` SLA alert.

---

## Local Testing

Requires Python 3.11+, `pytest`, and `pyyaml`:

```bash
pip install pytest pyyaml
pytest -v
```

See [docs/architecture.md](docs/architecture.md) for architecture diagrams, state transitions, and the complete policy matrix.
