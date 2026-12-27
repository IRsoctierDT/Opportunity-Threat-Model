# Opportunity Threat Model

A cloud security threat modeling specification and interactive multi-cloud IAM posture workbench demonstrating structured adversarial thinking, pre-merge Infrastructure-as-Code policy gates, ephemeral break-glass governance, and continuous compliance verification.

---

## Dashboard Preview

The workbench runs entirely in the browser as a deterministic simulation. To view it, run `npm install` and `npm run dev`, then open http://localhost:3000.

![Threat model and STRIDE workbench](docs/preview/threat-model.png)

![IAM and access](docs/preview/iam-access.png)

![CI/CD policy gates](docs/preview/cicd-gates.png)

---

## 1. What did you build?

I built **Opportunity Threat Model**, a portfolio security engineering application combining a formal written cloud threat model with an interactive remediation and verification workbench:

- **Threat Model & STRIDE Workbench**: An interactive multi-account architecture diagram with four explicit trust boundaries (`TB-1` through `TB-4`), a 9-threat **STRIDE** enumeration matrix ranked by quantitative `Likelihood × Impact (1–25)` scoring, blast-radius attack path visualization, and an exportable written engineering specification (`THREAT_MODEL.md` — a prose document, not a slide deck).
- **Cloud Basics + IAM & Multi-Cloud Normalization**:
  - **Least-Privilege IAM Workbench**: 90-day CloudTrail permission usage auditing, automated least-privilege JSON policy diffs, Terraform HCL remediation export, and a live AWS IAM Policy Simulator evaluating explicit deny precedence.
  - **Access Audit Matrix & Multi-Cloud Identity Normalization**: Effective entitlement auditing across **AWS IAM**, **GCP IAM**, and **Azure RBAC**, mapping disparate cloud roles (`AdministratorAccess` ≡ `roles/owner` ≡ `Azure Owner`) into unified canonical privilege tiers.
  - **Ephemeral Break-Glass Access Workflows**: Peer-approved, ticket-bound temporary elevation (`15m–120m` live countdown TTL), early revocation, and a tamper-evident CSV-exportable approval audit log.
- **Misconfigured S3 Storage Inspector**: Detection and one-click hardening for public ACLs, wildcard bucket policies (`Principal: "*"`), missing SSE-KMS encryption, versioning, and server access logging.
- **CI/CD Terraform Drift Scanning & Policy Gates**: Pre-merge pull request enforcement using **Checkov** static rules and **OPA / Rego** guardrails (`policy/iam_guardrails.rego`), automated HCL patching, and continuous detection of out-of-band cloud console drift.
- **Automated Threat Detection & Compliance Reporting**: Real-time CloudTrail anomaly stream mapped to MITRE ATT&CK techniques, configurable Slack/PagerDuty/SIEM routing, and live compliance evaluation across **CIS AWS v3.0**, **SOC 2 Type II**, **ISO 27001**, and **NIST 800-53** with CSV and JSON evidence exports.

---

## 2. What security problem did it solve?

Cloud breaches rarely stem from a single isolated bug—they happen when **identity over-privilege**, **public storage misconfigurations**, **manual console drift**, and **standing admin credentials** chain together across trust boundaries:

1. **Unmapped Blast Radius**: Teams often track hundreds of disconnected posture alerts without understanding how a public S3 bucket (`TB-4`) and an overly permissive Lambda role (`TB-3`) chain into full AWS account takeover (`TB-2`).
2. **Stale & Standing Privileges Across Multi-Cloud Estates**: Human engineers and service accounts accumulate unused wildcard permissions (`96–99%` unused) across AWS, GCP, and Azure, creating high-impact targets for phishing and credential stuffing.
3. **Late Detection After Deployment**: Catching `acl = "public-read"` or `"Action": "*"` only after deployment leaves an active exploitation window. Enforcing **Checkov + OPA Rego gates** before merge and scanning for out-of-band Terraform drift closes that window.
4. **Unaudited Emergency Access**: Ad-hoc root or admin logins during production incidents break least privilege and fail SOC 2 / ISO 27001 audits. Ticket-linked, time-bound break-glass elevation with immutable approval logs provides emergency velocity without permanent risk.

---

## 3. What tradeoffs did you make?

- **Deterministic Client-Side Simulation vs. Live Cloud Credentials**: To make the portfolio workbench safe, self-contained, and immediately testable by reviewers without requiring live AWS/GCP/Azure IAM credentials or incurring cloud billing, all IAM policy evaluation, Terraform Checkov/OPA checks, break-glass TTL countdowns, and compliance recalculations run deterministically in the browser against realistic production-modeled state.
- **Focused Canonical Privilege Tiers vs. Exhaustive Action Taxonomy**: Multi-cloud normalization maps AWS, GCP, and Azure bindings into five actionable canonical tiers (`Full Admin`, `Privilege Escalation`, `Data Write`, `Secrets Access`, `Read Only`). This dramatically improves cross-cloud auditability at the cost of abstracting fine-grained resource-condition nuances (which remain inspectable in the raw IAM Policy Simulator).
- **Consolidated 5-Domain Workspace vs. Separate Micro-Consoles**: Combining IAM roles, multi-cloud normalization, and break-glass workflows under one unified identity domain reduces navigation fatigue and connects remediations directly to STRIDE residual risk, though very large SOC teams typically separate identity governance from incident response.
- **Readable Likelihood × Impact Matrix (`1–25`) vs. Complex Probabilistic Modeling**: Standard 5×5 scoring paired with live inherent-to-residual risk deltas keeps threat prioritization transparent for both engineering peers and non-technical stakeholders, sacrificing quantitative financial loss distributions (such as FAIR).

---

## 4. What would you improve?

- **Live Multi-Cloud Connectors & Read-Only OIDC Ingestion**: Integrate AWS IAM Access Analyzer, CloudTrail Lake, GCP Cloud Asset Inventory, and Microsoft Entra ID via short-lived OIDC federation to ingest real organizational inventories and compute actual 90-day permission graphs.
- **Backend Persistence & Cryptographic Hash Chaining**: Move the break-glass approval workflow and audit log to a write-once backend ledger (e.g., PostgreSQL + S3 Object Lock WORM storage) with real HMAC/Merkle hash chaining and Slack interactive approval webhooks.
- **Real GitHub App & Terraform Plan Webhook Execution**: Execute actual `terraform plan -json`, `checkov`, and `conftest` (OPA) binaries inside ephemeral runner containers to post inline PR diff comments and block merges natively on GitHub.
- **Automated SOAR Containment Playbooks**: Pair critical threat detections (e.g., `kms:ScheduleKeyDeletion` or bulk anonymous `s3:GetObject`) with optional human-in-the-loop automated Lambda containment runbooks that revoke active STS sessions and apply emergency quarantine SCPs.

---

## System Architecture & Trust Boundaries

```text
+------------------------------------------------------------------------------+
| TB-1: Public Internet & External Principals                                  |
|  [External Clients]   [External Partner Acct 6029-4410-1120]   [Threat Actor]|
+--------------------+----------------------------+----------------------------+
                     | HTTPS / Public ACL         | Cross-Account AssumeRole
=====================|============================|=============================  <-- Trust Boundary Crossing
+--------------------v----------------------------v----------------------------+
| TB-2: Identity & Control Plane (AWS · GCP · Azure Multi-Cloud IAM)           |
|  [Federated SSO / Break-Glass JIT] ---> [IAM Roles & Policies] ---> [KMS]    |
+--------------------+---------------------------------------------------------+
                     | sts:AssumeRole / iam:PassRole
=====================|==========================================================  <-- Trust Boundary Crossing
+--------------------v---------------------------------------------------------+
| TB-3: Workload, Compute & CI/CD Pipeline Plane                               |
|  [Checkov/OPA CI Gate]   [customer-export-lambda]   [analytics-etl-worker]   |
+--------------------+--------------------+-------------------+----------------+
                     | s3:PutObject       | s3:GetObject      | kms:Decrypt
=====================|====================|===================|=================  <-- Trust Boundary Crossing
+--------------------v--------------------v-------------------v----------------+
| TB-4: Data Storage & Security Telemetry Plane                                |
|  [S3: prod-customer-exports (PII)]   [S3: prod-billing-ledger (Financial)]   |
|  [CloudTrail Org Trail] ---> [Automated Threat Detector & Alert Router]      |
+------------------------------------------------------------------------------+
```

---

## Running Locally

```bash
npm install
npm run dev
```

## Testing

Unit tests use [Vitest](https://vitest.dev) and live in `tests/`.

```bash
npm test             # run once
npm run test:watch   # re-run on change
```

`tests/securityEvaluations.test.ts` covers the IAM policy simulator in `src/utils/securityEvaluations.ts`: allow, explicit-deny precedence, implicit deny, and wildcard matching.

### Run/debug configurations

| IDE | Location | Configurations |
|---|---|---|
| VS Code / Cursor | `.vscode/launch.json` | Dev server, Open dashboard in Chrome, Tests (Vitest), Debug current test file |
| PyCharm / WebStorm | `.run/*.run.xml` | Dev server, Tests (Vitest) |
