export type CloudProvider = 'AWS IAM' | 'GCP IAM' | 'Azure RBAC';

export type NormalizedPrivilegeTier =
  | 'Full Admin'
  | 'Privilege Escalation'
  | 'Data Write'
  | 'Secrets Access'
  | 'Read Only';

export interface MultiCloudIdentity {
  id: string;
  canonicalIdentity: string;
  ownerTeam: string;
  provider: CloudProvider;
  accountScope: string;
  nativePrincipal: string;
  nativeRoleBinding: string;
  normalizedTier: NormalizedPrivilegeTier;
  equivalentMappings: {
    aws: string;
    gcp: string;
    azure: string;
  };
  unusedEntitlementPct: number;
  mfaOrWorkloadIdentity: boolean;
  status: 'Over-Privileged' | 'Drift Detected' | 'Normalized';
  recommendedBinding: string;
}

export interface BreakGlassRequest {
  id: string;
  requester: string;
  targetRole: string;
  provider: CloudProvider;
  incidentTicket: string;
  justification: string;
  durationMinutes: number;
  requestedAt: string;
  status: 'Pending Approval' | 'Active' | 'Denied' | 'Revoked' | 'Expired';
  approver?: string;
  expiresAtMs?: number;
}

export interface BreakGlassAuditEntry {
  id: string;
  timestamp: string;
  requestId: string;
  action: 'Requested' | 'Approved' | 'Denied' | 'Revoked Early' | 'Session Expired';
  actor: string;
  targetRole: string;
  incidentTicket: string;
  note: string;
  auditHash: string;
}

export interface PolicyCheckFinding {
  id: string;
  engine: 'Checkov' | 'OPA Rego';
  ruleId: string;
  severity: 'Critical' | 'High' | 'Medium';
  resourceAddress: string;
  message: string;
  passed: boolean;
}

export interface TerraformPrGate {
  id: string;
  prNumber: number;
  title: string;
  author: string;
  branch: string;
  updatedAt: string;
  gateStatus: 'Blocked' | 'Passed';
  terraformFile: string;
  currentHcl: string;
  patchedHcl: string;
  findings: PolicyCheckFinding[];
}

export interface TerraformDriftItem {
  id: string;
  resourceAddress: string;
  provider: CloudProvider;
  account: string;
  attribute: string;
  gitExpected: string;
  liveActual: string;
  changedBy: string;
  detectedAt: string;
  severity: 'Critical' | 'High' | 'Medium';
  status: 'Drifted' | 'Reconciled';
}

export const INITIAL_TERRAFORM_PRS: TerraformPrGate[] = [
  {
    id: 'pr-418',
    prNumber: 418,
    title: 'Provision customer export bucket and Lambda execution policy',
    author: 'd.patel',
    branch: 'feat/customer-export-v2',
    updatedAt: '14 min ago',
    gateStatus: 'Blocked',
    terraformFile: 'infra/prod/customer_export.tf',
    currentHcl: `resource "aws_s3_bucket_acl" "customer_exports" {
  bucket = aws_s3_bucket.customer_exports.id
  acl    = "public-read"
}

resource "aws_iam_role_policy" "export_lambda" {
  name = "export-lambda-inline"
  role = aws_iam_role.export_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*", "sts:AssumeRole"]
      Resource = "*"
    }]
  })
}`,
    patchedHcl: `resource "aws_s3_bucket_public_access_block" "customer_exports" {
  bucket                  = aws_s3_bucket.customer_exports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "customer_exports" {
  bucket = aws_s3_bucket.customer_exports.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.pii_master.arn
    }
  }
}

resource "aws_iam_role_policy" "export_lambda" {
  name = "export-lambda-scoped"
  role = aws_iam_role.export_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:PutObject", "s3:GetObject"]
      Resource = "\${aws_s3_bucket.customer_exports.arn}/reports/*"
    }]
  })
}`,
    findings: [
      {
        id: 'f-1',
        engine: 'Checkov',
        ruleId: 'CKV_AWS_20',
        severity: 'Critical',
        resourceAddress: 'aws_s3_bucket_acl.customer_exports',
        message: 'S3 bucket ACL permits public-read access to AllUsers.',
        passed: false,
      },
      {
        id: 'f-2',
        engine: 'Checkov',
        ruleId: 'CKV_AWS_19',
        severity: 'High',
        resourceAddress: 'aws_s3_bucket.customer_exports',
        message: 'Missing server-side encryption configuration with customer-managed KMS key.',
        passed: false,
      },
      {
        id: 'f-3',
        engine: 'OPA Rego',
        ruleId: 'iam.deny_wildcard_actions',
        severity: 'Critical',
        resourceAddress: 'aws_iam_role_policy.export_lambda',
        message: 'Wildcard Action "s3:*" and unrestricted "sts:AssumeRole" on Resource "*" violate least-privilege gate.',
        passed: false,
      },
    ],
  },
  {
    id: 'pr-415',
    prNumber: 415,
    title: 'Add cross-account vendor diagnostics trust policy',
    author: 'k.rodriguez',
    branch: 'ops/vendor-support-trust',
    updatedAt: '1 hr ago',
    gateStatus: 'Blocked',
    terraformFile: 'infra/shared/vendor_iam.tf',
    currentHcl: `resource "aws_iam_role" "vendor_support" {
  name = "vendor-support-cross-acct"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::602944101120:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}`,
    patchedHcl: `resource "aws_iam_role" "vendor_support" {
  name                 = "vendor-support-cross-acct"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::602944101120:role/support-bot" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "sts:ExternalId" = var.vendor_external_id }
        Bool         = { "aws:MultiFactorAuthPresent" = "true" }
      }
    }]
  })
}`,
    findings: [
      {
        id: 'f-4',
        engine: 'OPA Rego',
        ruleId: 'iam.require_external_id_cross_account',
        severity: 'High',
        resourceAddress: 'aws_iam_role.vendor_support',
        message: 'Cross-account trust policy omits sts:ExternalId condition (confused deputy risk).',
        passed: false,
      },
      {
        id: 'f-5',
        engine: 'Checkov',
        ruleId: 'CKV_AWS_61',
        severity: 'Medium',
        resourceAddress: 'aws_iam_role.vendor_support',
        message: 'Trust policy grants assumption to entire external root account instead of a scoped role.',
        passed: false,
      },
    ],
  },
  {
    id: 'pr-411',
    prNumber: 411,
    title: 'Enforce KMS key rotation and CloudTrail S3 Object Lock',
    author: 'e.vance',
    branch: 'sec/kms-rotation-object-lock',
    updatedAt: '3 hrs ago',
    gateStatus: 'Passed',
    terraformFile: 'infra/prod/telemetry_kms.tf',
    currentHcl: `resource "aws_kms_key" "cloudtrail_key" {
  description             = "CloudTrail org archive encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}`,
    patchedHcl: `resource "aws_kms_key" "cloudtrail_key" {
  description             = "CloudTrail org archive encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}`,
    findings: [
      {
        id: 'f-6',
        engine: 'Checkov',
        ruleId: 'CKV_AWS_7',
        severity: 'Medium',
        resourceAddress: 'aws_kms_key.cloudtrail_key',
        message: 'KMS automatic annual key rotation enabled.',
        passed: true,
      },
      {
        id: 'f-7',
        engine: 'OPA Rego',
        ruleId: 'kms.min_deletion_window_30d',
        severity: 'High',
        resourceAddress: 'aws_kms_key.cloudtrail_key',
        message: 'KMS deletion window meets 30-day ransomware protection threshold.',
        passed: true,
      },
    ],
  },
];

export const INITIAL_TERRAFORM_DRIFT: TerraformDriftItem[] = [
  {
    id: 'drift-1',
    resourceAddress: 'aws_s3_bucket_public_access_block.prod_billing_ledger',
    provider: 'AWS IAM',
    account: '8429-0192-4410',
    attribute: 'block_public_policy',
    gitExpected: 'true',
    liveActual: 'false (Console click-ops edit)',
    changedBy: 'analytics-etl-worker-role',
    detectedAt: '26 min ago',
    severity: 'Critical',
    status: 'Drifted',
  },
  {
    id: 'drift-2',
    resourceAddress: 'aws_iam_role_policy_attachment.ci_deployer_admin',
    provider: 'AWS IAM',
    account: '8429-0192-4410',
    attribute: 'policy_arn',
    gitExpected: 'arn:aws:iam::842901924410:policy/ci-scoped-deploy',
    liveActual: 'arn:aws:iam::aws:policy/AdministratorAccess',
    changedBy: 'marcus.chen@corp.io',
    detectedAt: '2 hrs ago',
    severity: 'Critical',
    status: 'Drifted',
  },
  {
    id: 'drift-3',
    resourceAddress: 'google_project_iam_member.ml_pipeline_storage',
    provider: 'GCP IAM',
    account: 'gcp-prod-analytics-01',
    attribute: 'role',
    gitExpected: 'roles/storage.objectViewer',
    liveActual: 'roles/storage.admin',
    changedBy: 'svc-airflow@gcp-prod-analytics-01.iam',
    detectedAt: '5 hrs ago',
    severity: 'High',
    status: 'Drifted',
  },
];

export const OPA_REGO_POLICY_SNIPPET = `package terraform.security.iam_guardrails

# Deny any IAM policy statement combining wildcard actions and wildcard resources
deny_wildcard_iam_actions[msg] {
  resource := input.resource_changes[_]
  resource.type == "aws_iam_role_policy"
  doc := json.unmarshal(resource.change.after.policy)
  stmt := doc.Statement[_]
  stmt.Effect == "Allow"
  stmt.Resource == "*"
  some action in to_array(stmt.Action)
  contains(action, "*")
  msg := sprintf("OPA BLOCK: %s grants wildcard action %s on Resource '*'", [resource.address, action])
}

# Deny public S3 ACLs prior to merge
deny_public_s3_acl[msg] {
  resource := input.resource_changes[_]
  resource.type == "aws_s3_bucket_acl"
  resource.change.after.acl == "public-read"
  msg := sprintf("OPA BLOCK: %s exposes S3 bucket via public-read ACL", [resource.address])
}

# Require ExternalId on cross-account assume role policies
require_external_id_cross_account[msg] {
  resource := input.resource_changes[_]
  resource.type == "aws_iam_role"
  trust := json.unmarshal(resource.change.after.assume_role_policy)
  stmt := trust.Statement[_]
  not stmt.Condition.StringEquals["sts:ExternalId"]
  contains(stmt.Principal.AWS, ":root")
  msg := sprintf("OPA BLOCK: %s missing sts:ExternalId on cross-account trust", [resource.address])
}`;

export const GITHUB_ACTIONS_GATE_YAML = `name: Terraform Drift & Policy-as-Code Gate
on:
  pull_request:
    paths: ["infra/**/*.tf"]
  schedule:
    - cron: "*/30 * * * *" # Continuous drift check

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Generate Terraform Plan JSON
        run: |
          terraform init -backend=false
          terraform plan -out=tfplan.binary
          terraform show -json tfplan.binary > tfplan.json

      - name: Run Checkov IaC Security Scan
        uses: bridgecrewio/checkov-action@v12
        with:
          directory: infra/
          framework: terraform
          check: CKV_AWS_18,CKV_AWS_19,CKV_AWS_20,CKV_AWS_61,CKV_AWS_111
          soft_fail: false

      - name: Evaluate OPA / Conftest Rego Guardrails
        run: |
          conftest test tfplan.json --policy policy/iam_guardrails.rego`;

export const INITIAL_MULTICLOUD_IDENTITIES: MultiCloudIdentity[] = [
  {
    id: 'mc-1',
    canonicalIdentity: 'platform-release-pipeline',
    ownerTeam: 'Release Engineering',
    provider: 'AWS IAM',
    accountScope: 'aws:8429-0192-4410 (Prod)',
    nativePrincipal: 'role/prod-ci-cd-deployer',
    nativeRoleBinding: 'AdministratorAccess (Action: *)',
    normalizedTier: 'Full Admin',
    equivalentMappings: {
      aws: 'AdministratorAccess',
      gcp: 'roles/owner',
      azure: 'Owner (Subscription)',
    },
    unusedEntitlementPct: 99.8,
    mfaOrWorkloadIdentity: true,
    status: 'Over-Privileged',
    recommendedBinding: 'Scoped S3 Release + ECS Rollout Policy (14 actions)',
  },
  {
    id: 'mc-2',
    canonicalIdentity: 'ml-feature-pipeline-sa',
    ownerTeam: 'Applied ML',
    provider: 'GCP IAM',
    accountScope: 'gcp:prod-analytics-01',
    nativePrincipal: 'svc-airflow@prod-analytics-01.iam.gserviceaccount.com',
    nativeRoleBinding: 'roles/owner + roles/storage.admin',
    normalizedTier: 'Full Admin',
    equivalentMappings: {
      aws: 'AdministratorAccess + AmazonS3FullAccess',
      gcp: 'roles/owner',
      azure: 'Owner + Storage Blob Data Owner',
    },
    unusedEntitlementPct: 94.2,
    mfaOrWorkloadIdentity: true,
    status: 'Over-Privileged',
    recommendedBinding: 'roles/storage.objectViewer + roles/bigquery.jobUser',
  },
  {
    id: 'mc-3',
    canonicalIdentity: 'corp-enterprise-sso-sre',
    ownerTeam: 'Site Reliability',
    provider: 'Azure RBAC',
    accountScope: 'az:sub-prod-core-0941',
    nativePrincipal: 'AAD Group: SG-Cloud-SRE-Admins',
    nativeRoleBinding: 'Owner + User Access Administrator',
    normalizedTier: 'Privilege Escalation',
    equivalentMappings: {
      aws: 'IAMFullAccess + PowerUserAccess',
      gcp: 'roles/resourcemanager.projectIamAdmin',
      azure: 'User Access Administrator',
    },
    unusedEntitlementPct: 87.5,
    mfaOrWorkloadIdentity: true,
    status: 'Drift Detected',
    recommendedBinding: 'Reader (Standing) + Contributor via PIM Break-Glass (2h)',
  },
  {
    id: 'mc-4',
    canonicalIdentity: 'billing-keyvault-sync',
    ownerTeam: 'Finance Ops',
    provider: 'Azure RBAC',
    accountScope: 'az:rg-prod-billing',
    nativePrincipal: 'spn-billing-ledger-sync',
    nativeRoleBinding: 'Key Vault Administrator',
    normalizedTier: 'Secrets Access',
    equivalentMappings: {
      aws: 'SecretsManagerReadWrite + KMSPowerUser',
      gcp: 'roles/secretmanager.admin',
      azure: 'Key Vault Administrator',
    },
    unusedEntitlementPct: 81.0,
    mfaOrWorkloadIdentity: false,
    status: 'Over-Privileged',
    recommendedBinding: 'Key Vault Secrets User (Scoped to billing-kv-prod)',
  },
  {
    id: 'mc-5',
    canonicalIdentity: 'gcp-cloud-audit-export',
    ownerTeam: 'Security Operations',
    provider: 'GCP IAM',
    accountScope: 'gcp:org-security-logging',
    nativePrincipal: 'svc-siem-reader@org-security.iam.gserviceaccount.com',
    nativeRoleBinding: 'roles/logging.viewer + roles/securitycenter.findingsViewer',
    normalizedTier: 'Read Only',
    equivalentMappings: {
      aws: 'SecurityAudit (Scoped)',
      gcp: 'roles/logging.viewer',
      azure: 'Security Reader',
    },
    unusedEntitlementPct: 6.4,
    mfaOrWorkloadIdentity: true,
    status: 'Normalized',
    recommendedBinding: 'Already meets cross-cloud least-privilege baseline',
  },
  {
    id: 'mc-6',
    canonicalIdentity: 'finops-cost-telemetry',
    ownerTeam: 'FinOps',
    provider: 'AWS IAM',
    accountScope: 'aws:3104-8821-0049 (Shared)',
    nativePrincipal: 'role/finops-cost-explorer-ro',
    nativeRoleBinding: 'FinOpsScopedCostRead',
    normalizedTier: 'Read Only',
    equivalentMappings: {
      aws: 'ce:GetCostAndUsage (RO)',
      gcp: 'roles/billing.viewer',
      azure: 'Cost Management Reader',
    },
    unusedEntitlementPct: 8.3,
    mfaOrWorkloadIdentity: true,
    status: 'Normalized',
    recommendedBinding: 'Already meets cross-cloud least-privilege baseline',
  },
];

export const INITIAL_BREAKGLASS_REQUESTS: BreakGlassRequest[] = [
  {
    id: 'BG-2094',
    requester: 'marcus.chen@corp.io',
    targetRole: 'aws:prod-rds-emergency-admin',
    provider: 'AWS IAM',
    incidentTicket: 'INC-4821',
    justification: 'Primary PostgreSQL failover stuck in read-only replication lag; requires parameter group override.',
    durationMinutes: 60,
    requestedAt: '12:28:14 UTC',
    status: 'Pending Approval',
  },
  {
    id: 'BG-2091',
    requester: 's.nakamura@corp.io',
    targetRole: 'azure:sub-prod-core-0941/Contributor',
    provider: 'Azure RBAC',
    incidentTicket: 'INC-4817',
    justification: 'Emergency WAF rule hotfix to mitigate credential stuffing spike against login gateway.',
    durationMinutes: 30,
    requestedAt: '12:15:02 UTC',
    status: 'Active',
    approver: 'elena.vance@corp.io',
    expiresAtMs: Date.now() + 24 * 60 * 1000,
  },
  {
    id: 'BG-2088',
    requester: 'd.patel@corp.io',
    targetRole: 'gcp:roles/kms.cryptoKeyEncrypterDecrypter',
    provider: 'GCP IAM',
    incidentTicket: 'INC-4803',
    justification: 'Rotate compromised analytics pipeline service account decryption key.',
    durationMinutes: 30,
    requestedAt: '09:42:19 UTC',
    status: 'Expired',
    approver: 'elena.vance@corp.io',
  },
];

export const INITIAL_BREAKGLASS_AUDIT_LOG: BreakGlassAuditEntry[] = [
  {
    id: 'AUD-7741',
    timestamp: '12:28:14 UTC',
    requestId: 'BG-2094',
    action: 'Requested',
    actor: 'marcus.chen@corp.io',
    targetRole: 'aws:prod-rds-emergency-admin',
    incidentTicket: 'INC-4821',
    note: 'Requested 60m ephemeral STS elevation; awaiting dual-control security approval.',
    auditHash: 'sha256:9f2a8c...4b11',
  },
  {
    id: 'AUD-7739',
    timestamp: '12:16:08 UTC',
    requestId: 'BG-2091',
    action: 'Approved',
    actor: 'elena.vance@corp.io',
    targetRole: 'azure:sub-prod-core-0941/Contributor',
    incidentTicket: 'INC-4817',
    note: 'Verified PagerDuty incident INC-4817 & FIDO2 MFA; minted 30m ephemeral PIM token.',
    auditHash: 'sha256:4c1e0d...88a2',
  },
  {
    id: 'AUD-7738',
    timestamp: '12:15:02 UTC',
    requestId: 'BG-2091',
    action: 'Requested',
    actor: 's.nakamura@corp.io',
    targetRole: 'azure:sub-prod-core-0941/Contributor',
    incidentTicket: 'INC-4817',
    note: 'Requested 30m break-glass elevation for WAF hotfix.',
    auditHash: 'sha256:1b77fe...2e09',
  },
  {
    id: 'AUD-7731',
    timestamp: '10:12:19 UTC',
    requestId: 'BG-2088',
    action: 'Session Expired',
    actor: 'system:jit-controller',
    targetRole: 'gcp:roles/kms.cryptoKeyEncrypterDecrypter',
    incidentTicket: 'INC-4803',
    note: 'TTL elapsed; IAM binding automatically detached and session credentials revoked.',
    auditHash: 'sha256:7d80aa...91c4',
  },
];
