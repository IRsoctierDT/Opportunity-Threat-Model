import {
  AccessGrant,
  AttackPath,
  ComplianceControlResult,
  IamRole,
  PolicyDocument,
  PolicySimulationResult,
  S3Bucket,
  ThreatAlert,
} from '../types/security';

export function buildS3BucketPolicyJson(bucket: S3Bucket): string {
  const statements: Record<string, unknown>[] = [];

  if (bucket.hasWildcardBucketPolicy) {
    statements.push({
      Sid: 'UnsafePublicWildcardRead',
      Effect: 'Allow',
      Principal: '*',
      Action: 's3:GetObject',
      Resource: `arn:aws:s3:::${bucket.name}/*`,
    });
  } else {
    statements.push({
      Sid: 'EnforceTlsOnly',
      Effect: 'Deny',
      Principal: '*',
      Action: 's3:*',
      Resource: [
        `arn:aws:s3:::${bucket.name}`,
        `arn:aws:s3:::${bucket.name}/*`,
      ],
      Condition: {
        Bool: { 'aws:SecureTransport': 'false' },
      },
    });
  }

  if (bucket.encryption === 'SSE-KMS') {
    statements.push({
      Sid: 'RequireKmsEncryptionHeader',
      Effect: 'Deny',
      Principal: '*',
      Action: 's3:PutObject',
      Resource: `arn:aws:s3:::${bucket.name}/*`,
      Condition: {
        StringNotEquals: { 's3:x-amz-server-side-encryption': 'aws:kms' },
      },
    });
  }

  return JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: statements,
    },
    null,
    2
  );
}

export function buildS3TerraformSnippet(bucket: S3Bucket): string {
  const safeName = bucket.name.replace(/-/g, '_');
  return `resource "aws_s3_bucket_public_access_block" "${safeName}" {
  bucket                  = "${bucket.name}"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "${safeName}" {
  bucket = "${bucket.name}"
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.cloud_data_key.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "${safeName}" {
  bucket = "${bucket.name}"
  versioning_configuration {
    status = "Enabled"
  }
}`;
}

export function buildIamTerraformSnippet(role: IamRole): string {
  const safeName = role.name.replace(/-/g, '_');
  return `resource "aws_iam_role_policy" "${safeName}_least_privilege" {
  name   = "${role.name}-scoped-policy"
  role   = "${role.name}"
  policy = jsonencode(${JSON.stringify(role.recommendedPolicy, null, 2)
    .split('\n')
    .map((line, i) => (i === 0 ? line : `  ${line}`))
    .join('\n')})
}`;
}

function wildcardMatch(pattern: string, value: string): boolean {
  if (pattern === '*') return true;
  const escaped = pattern
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`, 'i').test(value);
}

function matchesList(field: string | string[], target: string): boolean {
  const list = Array.isArray(field) ? field : [field];
  return list.some((pattern) => wildcardMatch(pattern, target));
}

export function simulateIamPolicy(
  policy: PolicyDocument,
  action: string,
  resource: string
): PolicySimulationResult {
  const cleanAction = action.trim();
  const cleanResource = resource.trim() || '*';

  // Step 1: Explicit Deny always wins in AWS IAM evaluation logic
  for (const stmt of policy.Statement) {
    if (
      stmt.Effect === 'Deny' &&
      matchesList(stmt.Action, cleanAction) &&
      matchesList(stmt.Resource, cleanResource)
    ) {
      return {
        decision: 'Explicit Deny',
        matchedSid: stmt.Sid,
        reason: `Explicitly denied by statement "${stmt.Sid}" matching action "${cleanAction}".`,
      };
    }
  }

  // Step 2: Check Allow statements
  for (const stmt of policy.Statement) {
    if (
      stmt.Effect === 'Allow' &&
      matchesList(stmt.Action, cleanAction) &&
      matchesList(stmt.Resource, cleanResource)
    ) {
      return {
        decision: 'Allowed',
        matchedSid: stmt.Sid,
        reason: `Permitted by statement "${stmt.Sid}" on resource "${cleanResource}".`,
      };
    }
  }

  // Step 3: Default Implicit Deny
  return {
    decision: 'Implicit Deny',
    reason: `No Allow statement matched "${cleanAction}" on "${cleanResource}". Default deny applied.`,
  };
}

export function deriveAttackPaths(
  roles: IamRole[],
  buckets: S3Bucket[],
  grants: AccessGrant[]
): AttackPath[] {
  const exportBucket = buckets.find((b) => b.id === 's3-customer-exports');
  const lambdaRole = roles.find((r) => r.id === 'role-lambda-export');
  const ciRole = roles.find((r) => r.id === 'role-ci-deployer');
  const legacyUser = grants.find((g) => g.id === 'acc-1');
  const billingBucket = buckets.find((b) => b.id === 's3-billing-ledger');

  const path1Resolved =
    exportBucket?.status === 'Hardened' &&
    lambdaRole?.status === 'Least Privilege' &&
    ciRole?.status === 'Least Privilege';

  const path2Resolved =
    (legacyUser?.status === 'Revoked' || legacyUser?.mfaEnabled) &&
    billingBucket?.status === 'Hardened';

  return [
    {
      id: 'path-1',
      title: 'Public S3 Bucket to Production Admin Escalation',
      severity: 'Critical',
      blastRadius: 'Full Production AWS Account (8429-0192-4410)',
      resolved: Boolean(path1Resolved),
      hops: [
        {
          id: 'hop-1a',
          label: 'prod-customer-exports',
          kind: 'Entry',
          detail:
            exportBucket?.status === 'Hardened'
              ? 'Hardened (Public access blocked)'
              : 'Public ACL & Wildcard Policy exposed',
          edgeLabel: 'Triggers Lambda event',
          linkedModule: 's3',
          linkedResourceId: 's3-customer-exports',
        },
        {
          id: 'hop-1b',
          label: 'customer-export-lambda-exec',
          kind: 'Identity',
          detail:
            lambdaRole?.status === 'Least Privilege'
              ? 'Scoped to reports/* prefix'
              : 'Allows sts:AssumeRole & iam:PassRole on *',
          edgeLabel: 'sts:AssumeRole',
          linkedModule: 'iam',
          linkedResourceId: 'role-lambda-export',
        },
        {
          id: 'hop-1c',
          label: 'prod-ci-cd-deployer',
          kind: 'Escalation',
          detail:
            ciRole?.status === 'Least Privilege'
              ? 'Right-sized to S3 & ECS'
              : 'Attached AdministratorAccess (Action: *)',
          edgeLabel: 'Full Control',
          linkedModule: 'iam',
          linkedResourceId: 'role-ci-deployer',
        },
        {
          id: 'hop-1d',
          label: 'prod-db-master-secrets',
          kind: 'Crown Jewel',
          detail: 'Production RDS master credentials & KMS keys',
          linkedModule: 'access',
        },
      ],
    },
    {
      id: 'path-2',
      title: 'Dormant Static Access Key to Financial Ledger Exfiltration',
      severity: 'High',
      blastRadius: '2.15 TB Financial Ledger & Audit Records',
      resolved: Boolean(path2Resolved),
      hops: [
        {
          id: 'hop-2a',
          label: 'svc-legacy-backup',
          kind: 'Entry',
          detail:
            legacyUser?.status === 'Revoked'
              ? 'Access revoked'
              : `No MFA · ${legacyUser?.dormantDays ?? 142}d unrotated static key`,
          edgeLabel: 'Direct Policy',
          linkedModule: 'access',
        },
        {
          id: 'hop-2b',
          label: 'prod-billing-ledger',
          kind: 'Crown Jewel',
          detail:
            billingBucket?.status === 'Hardened'
              ? 'Hardened with SSE-KMS & Block Public Access'
              : 'Wildcard bucket policy & logging disabled',
          linkedModule: 's3',
          linkedResourceId: 's3-billing-ledger',
        },
      ],
    },
  ];
}

export function evaluateComplianceControls(
  roles: IamRole[],
  grants: AccessGrant[],
  buckets: S3Bucket[],
  alerts: ThreatAlert[]
): ComplianceControlResult[] {
  const overPermissiveRoles = roles.filter((r) => r.status !== 'Least Privilege');
  const wildcardAdminRoles = roles.filter((r) => r.privilegeEscalationRisk === 'High');
  const noMfaUsers = grants.filter(
    (g) => g.principalType === 'IAM User' && !g.mfaEnabled && g.status !== 'Revoked'
  );
  const staleGrants = grants.filter((g) => g.status === 'Stale');
  const standingAdmins = grants.filter(
    (g) => g.accessLevel === 'Admin' && g.status === 'Active'
  );
  const publicBuckets = buckets.filter(
    (b) => !b.publicAccessBlock || b.hasPublicAcl || b.hasWildcardBucketPolicy
  );
  const unencryptedBuckets = buckets.filter((b) => b.encryption !== 'SSE-KMS');
  const unloggedBuckets = buckets.filter((b) => !b.accessLoggingEnabled);
  const openCriticalAlerts = alerts.filter(
    (a) => a.severity === 'Critical' && a.status === 'Open'
  );

  return [
    // CIS AWS v3.0
    {
      id: 'cis-1.16',
      framework: 'CIS AWS v3.0',
      controlCode: 'CIS 1.16',
      title: 'Ensure IAM policies do not allow full "*" administrative privileges',
      category: 'IAM & Least Privilege',
      status: wildcardAdminRoles.length === 0 ? 'Passing' : 'Failing',
      affectedCount: wildcardAdminRoles.length,
      totalEvaluated: roles.length,
      linkedModule: 'iam',
      remediationHint: 'Apply least-privilege diffs to eliminate wildcard Action:* and sts:AssumeRole:* statements.',
    },
    {
      id: 'cis-1.10',
      framework: 'CIS AWS v3.0',
      controlCode: 'CIS 1.10',
      title: 'Ensure multi-factor authentication (MFA) is enabled for all IAM users',
      category: 'Access Governance',
      status: noMfaUsers.length === 0 ? 'Passing' : 'Failing',
      affectedCount: noMfaUsers.length,
      totalEvaluated: grants.filter((g) => g.principalType === 'IAM User').length,
      linkedModule: 'access',
      remediationHint: 'Enforce MFA or revoke static IAM user accounts in the Access Audit Matrix.',
    },
    {
      id: 'cis-1.12',
      framework: 'CIS AWS v3.0',
      controlCode: 'CIS 1.12',
      title: 'Ensure credentials unused for 45+ days are disabled or revoked',
      category: 'Access Governance',
      status: staleGrants.length === 0 ? 'Passing' : 'Failing',
      affectedCount: staleGrants.length,
      totalEvaluated: grants.length,
      linkedModule: 'access',
      remediationHint: 'Revoke dormant IAM users and stale vendor cross-account grants.',
    },
    {
      id: 'cis-2.1.4',
      framework: 'CIS AWS v3.0',
      controlCode: 'CIS 2.1.4',
      title: 'Ensure S3 Block Public Access is enabled and public ACLs are removed',
      category: 'S3 Storage Security',
      status: publicBuckets.length === 0 ? 'Passing' : 'Failing',
      affectedCount: publicBuckets.length,
      totalEvaluated: buckets.length,
      linkedModule: 's3',
      remediationHint: 'Enable Block Public Access and strip wildcard bucket policies in S3 Inspector.',
    },
    {
      id: 'cis-2.1.1',
      framework: 'CIS AWS v3.0',
      controlCode: 'CIS 2.1.1',
      title: 'Ensure all S3 buckets enforce customer-managed SSE-KMS encryption',
      category: 'S3 Storage Security',
      status: unencryptedBuckets.length === 0 ? 'Passing' : 'Failing',
      affectedCount: unencryptedBuckets.length,
      totalEvaluated: buckets.length,
      linkedModule: 's3',
      remediationHint: 'Switch unencrypted or SSE-S3 buckets to SSE-KMS default encryption.',
    },
    // SOC 2 Type II
    {
      id: 'soc2-cc6.1',
      framework: 'SOC 2 Type II',
      controlCode: 'CC6.1',
      title: 'Logical access security enforces least privilege across cloud roles',
      category: 'IAM & Least Privilege',
      status: overPermissiveRoles.length === 0 ? 'Passing' : 'Failing',
      affectedCount: overPermissiveRoles.length,
      totalEvaluated: roles.length,
      linkedModule: 'iam',
      remediationHint: 'Right-size all IAM roles with >20% unused 90-day permissions.',
    },
    {
      id: 'soc2-cc6.3',
      framework: 'SOC 2 Type II',
      controlCode: 'CC6.3',
      title: 'Standing administrative access is restricted via Just-in-Time approval',
      category: 'Access Governance',
      status: standingAdmins.length === 0 ? 'Passing' : 'Failing',
      affectedCount: standingAdmins.length,
      totalEvaluated: grants.length,
      linkedModule: 'access',
      remediationHint: 'Convert permanent admin entitlements to time-bound JIT elevation.',
    },
    {
      id: 'soc2-cc6.7',
      framework: 'SOC 2 Type II',
      controlCode: 'CC6.7',
      title: 'Sensitive customer and financial S3 data is encrypted and private',
      category: 'S3 Storage Security',
      status: publicBuckets.length === 0 && unencryptedBuckets.length === 0 ? 'Passing' : 'Failing',
      affectedCount: new Set([...publicBuckets.map((b) => b.id), ...unencryptedBuckets.map((b) => b.id)]).size,
      totalEvaluated: buckets.length,
      linkedModule: 's3',
      remediationHint: 'Harden all exposed and unencrypted storage buckets.',
    },
    {
      id: 'soc2-cc7.2',
      framework: 'SOC 2 Type II',
      controlCode: 'CC7.2',
      title: 'Critical security anomalies are triaged and mitigated within SLA',
      category: 'Threat & Logging',
      status: openCriticalAlerts.length === 0 ? 'Passing' : 'Failing',
      affectedCount: openCriticalAlerts.length,
      totalEvaluated: alerts.length,
      linkedModule: 'threats',
      remediationHint: 'Investigate or mitigate open critical alerts in the Threat Detection feed.',
    },
    // ISO 27001
    {
      id: 'iso-a9.2.3',
      framework: 'ISO 27001',
      controlCode: 'A.9.2.3',
      title: 'Management of privileged access rights restricts escalation vectors',
      category: 'IAM & Least Privilege',
      status: wildcardAdminRoles.length === 0 ? 'Passing' : 'Failing',
      affectedCount: wildcardAdminRoles.length,
      totalEvaluated: roles.length,
      linkedModule: 'iam',
      remediationHint: 'Eliminate iam:PassRole and AdministratorAccess escalation paths.',
    },
    {
      id: 'iso-a12.4.1',
      framework: 'ISO 27001',
      controlCode: 'A.12.4.1',
      title: 'Event logging enabled for all object storage buckets',
      category: 'S3 Storage Security',
      status: unloggedBuckets.length === 0 ? 'Passing' : 'Failing',
      affectedCount: unloggedBuckets.length,
      totalEvaluated: buckets.length,
      linkedModule: 's3',
      remediationHint: 'Enable S3 server access logging and object versioning on all buckets.',
    },
    {
      id: 'iso-a9.4.2',
      framework: 'ISO 27001',
      controlCode: 'A.9.4.2',
      title: 'Secure log-on procedures require MFA for human IAM accounts',
      category: 'Access Governance',
      status: noMfaUsers.length === 0 ? 'Passing' : 'Failing',
      affectedCount: noMfaUsers.length,
      totalEvaluated: grants.filter((g) => g.principalType === 'IAM User').length,
      linkedModule: 'access',
      remediationHint: 'Require MFA on every active IAM user.',
    },
    // NIST 800-53
    {
      id: 'nist-ac6',
      framework: 'NIST 800-53',
      controlCode: 'AC-6',
      title: 'Least Privilege — Employ minimal authorizations required for mission tasks',
      category: 'IAM & Least Privilege',
      status: overPermissiveRoles.length === 0 ? 'Passing' : 'Failing',
      affectedCount: overPermissiveRoles.length,
      totalEvaluated: roles.length,
      linkedModule: 'iam',
      remediationHint: 'Apply CloudTrail-derived least-privilege policies to overly permissive roles.',
    },
    {
      id: 'nist-sc28',
      framework: 'NIST 800-53',
      controlCode: 'SC-28',
      title: 'Protection of Information at Rest — Cryptographic protection on S3 storage',
      category: 'S3 Storage Security',
      status: unencryptedBuckets.length === 0 ? 'Passing' : 'Failing',
      affectedCount: unencryptedBuckets.length,
      totalEvaluated: buckets.length,
      linkedModule: 's3',
      remediationHint: 'Enforce SSE-KMS encryption across all production and staging buckets.',
    },
    {
      id: 'nist-si4',
      framework: 'NIST 800-53',
      controlCode: 'SI-4',
      title: 'System Monitoring — Automated threat detection & timely incident triage',
      category: 'Threat & Logging',
      status: openCriticalAlerts.length === 0 ? 'Passing' : 'Failing',
      affectedCount: openCriticalAlerts.length,
      totalEvaluated: alerts.length,
      linkedModule: 'threats',
      remediationHint: 'Triage and resolve open critical detections in Threat Detection.',
    },
  ];
}

export function downloadFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportComplianceCsv(controls: ComplianceControlResult[]): void {
  const header = [
    'Framework',
    'Control Code',
    'Category',
    'Control Title',
    'Status',
    'Failing Resources',
    'Evaluated Resources',
    'Remediation Guidance',
  ];
  const rows = controls.map((c) => [
    c.framework,
    c.controlCode,
    c.category,
    `"${c.title.replace(/"/g, '""')}"`,
    c.status,
    String(c.affectedCount),
    String(c.totalEvaluated),
    `"${c.remediationHint.replace(/"/g, '""')}"`,
  ]);
  const csv = [header.join(','), ...rows.map((r) => r.join(','))].join('\n');
  downloadFile(
    `opportunity-threat-model-compliance-report-${new Date().toISOString().slice(0, 10)}.csv`,
    csv,
    'text/csv;charset=utf-8;'
  );
}
