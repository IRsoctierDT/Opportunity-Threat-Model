import {
  AccessGrant,
  IamRole,
  S3Bucket,
  StrideThreat,
  ThreatAlert,
  TrustBoundary,
} from '../types/security';

export const TRUST_BOUNDARIES: TrustBoundary[] = [
  {
    id: 'TB-1',
    name: 'Public Internet & External Principals',
    zone: 'External Ingress / Untrusted Network',
    trustLevel: 'Untrusted',
    summary:
      'All unauthenticated internet traffic, external partner AWS accounts (6029-4410-1120), and corporate remote endpoints before identity verification.',
    crossingProtocols: ['HTTPS (TLS 1.3)', 'SAML 2.0 / OIDC', 'Cross-Account sts:AssumeRole'],
    assets: [
      { id: 'n-ext-users', label: 'External Users & Internet', kind: 'Untrusted Actor', linkedModule: 'threats' },
      { id: 'n-partner', label: 'partner-audit-ext-991', kind: 'Cross-Account Principal', linkedModule: 'access' },
      { id: 'n-admin-user', label: 'marcus.chen@corp.io', kind: 'Direct IAM User', linkedModule: 'access' },
    ],
  },
  {
    id: 'TB-2',
    name: 'Identity & Control Plane',
    zone: 'AWS IAM, STS & KMS Control Boundary',
    trustLevel: 'High-Privilege Control',
    summary:
      'Governs authentication, role assumption, policy evaluation, and cryptographic key administration across Production (8429-0192-4410) and Staging (3104-8821-0049).',
    crossingProtocols: ['AWS SigV4 API', 'IAM Policy Evaluation', 'KMS Key Policies'],
    assets: [
      { id: 'n-ci-role', label: 'prod-ci-cd-deployer', kind: 'Over-Permissive Role', linkedModule: 'iam', linkedId: 'role-ci-deployer' },
      { id: 'n-vendor-role', label: 'vendor-support-cross-acct', kind: 'Cross-Account Role', linkedModule: 'iam', linkedId: 'role-support-ro' },
      { id: 'n-kms', label: 'kms/prod-pii-master-key', kind: 'Encryption Root', linkedModule: 'access' },
    ],
  },
  {
    id: 'TB-3',
    name: 'Workload & Compute Plane',
    zone: 'Private VPC & Serverless Execution',
    trustLevel: 'Scoped Compute',
    summary:
      'Application compute workloads (Lambda, Glue ETL workers, EKS nodes, CI runners) that assume IAM execution roles to process customer and financial data.',
    crossingProtocols: ['VPC Endpoints', 'STS Temporary Credentials', 'AWS SDK'],
    assets: [
      { id: 'n-lambda', label: 'customer-export-lambda-exec', kind: 'Serverless Role', linkedModule: 'iam', linkedId: 'role-lambda-export' },
      { id: 'n-etl', label: 'analytics-etl-worker-role', kind: 'Batch ETL Role', linkedModule: 'iam', linkedId: 'role-data-etl' },
      { id: 'n-eks', label: 'staging-eks-worker-node', kind: 'Least-Privilege Role', linkedModule: 'iam', linkedId: 'role-eks-node' },
    ],
  },
  {
    id: 'TB-4',
    name: 'Data Storage & Security Telemetry',
    zone: 'S3 Object Storage, Secrets & CloudTrail',
    trustLevel: 'Restricted Data & Telemetry',
    summary:
      'Crown-jewel S3 buckets holding customer PII and financial ledgers, paired with immutable CloudTrail audit logs and automated threat detection pipelines.',
    crossingProtocols: ['S3 Bucket Policies & ACLs', 'CloudTrail Event Stream', 'SIEM / PagerDuty Webhooks'],
    assets: [
      { id: 'n-s3-pii', label: 'prod-customer-exports', kind: 'S3 · Customer PII', linkedModule: 's3', linkedId: 's3-customer-exports' },
      { id: 'n-s3-fin', label: 'prod-billing-ledger', kind: 'S3 · Financial Ledger', linkedModule: 's3', linkedId: 's3-billing-ledger' },
      { id: 'n-trail', label: 'CloudTrail & Alert Router', kind: 'Detection & Compliance', linkedModule: 'threats' },
    ],
  },
];

export const STRIDE_THREATS: StrideThreat[] = [
  {
    id: 'TM-01',
    stride: 'Information Disclosure',
    title: 'Unauthenticated Customer PII Exfiltration via Public S3 Bucket',
    trustBoundary: 'TB-4',
    boundaryCrossing: 'TB-1 (Public Internet) → TB-4 (S3 Storage)',
    affectedAsset: 's3://prod-customer-exports (148,920 objects · 4.82 TB)',
    attackScenario:
      'Block Public Access is disabled and both an AllUsers READ ACL and wildcard Principal:"*" policy are active. An external adversary enumerates the bucket and bulk-downloads customer export files without authentication.',
    likelihood: 5,
    impact: 5,
    inherentScore: 25,
    mitreReference: 'T1530 · Data from Cloud Storage',
    preventiveMitigation:
      'Enable account- and bucket-level S3 Block Public Access, remove AllUsers ACLs, strip wildcard Principal:"*", and enforce SSE-KMS + aws:SecureTransport TLS policy.',
    detectiveMitigation:
      'Automated anomaly detection alerts on high-volume s3:GetObject calls from external ASNs and real-time S3 ACL/policy drift watchers.',
    correctiveMitigation:
      'Apply Terraform aws_s3_bucket_public_access_block patch and trigger automated incident containment runbook via PagerDuty.',
    linkedModule: 's3',
    linkedResourceId: 's3-customer-exports',
  },
  {
    id: 'TM-02',
    stride: 'Elevation of Privilege',
    title: 'Lateral Privilege Escalation from Serverless Lambda to Account Admin',
    trustBoundary: 'TB-2',
    boundaryCrossing: 'TB-3 (Compute Plane) → TB-2 (IAM Control Plane)',
    affectedAsset: 'customer-export-lambda-exec → prod-ci-cd-deployer',
    attackScenario:
      'The customer-export Lambda execution role holds unrestricted sts:AssumeRole and iam:PassRole on "*". If an attacker compromises the export pipeline, they pivot into prod-ci-cd-deployer (which holds AdministratorAccess) and take over the entire production AWS account.',
    likelihood: 5,
    impact: 5,
    inherentScore: 25,
    mitreReference: 'T1098.003 · Additional Cloud Roles',
    preventiveMitigation:
      'Replace wildcard policies with CloudTrail-derived least-privilege JSON diffs scoped to specific ARNs, and attach an explicit Deny for iam:PassRole, iam:AttachRolePolicy, and sts:AssumeRole.',
    detectiveMitigation:
      'Trigger Critical alerts on iam:CreatePolicyVersion, iam:AttachRolePolicy, or out-of-window sts:AssumeRole chains.',
    correctiveMitigation:
      'Apply right-sized IAM role policies via Terraform HCL and revoke active STS session tokens for compromised roles.',
    linkedModule: 'iam',
    linkedResourceId: 'role-lambda-export',
  },
  {
    id: 'TM-03',
    stride: 'Spoofing',
    title: 'Standing Admin Account Takeover Without Hardware MFA',
    trustBoundary: 'TB-1',
    boundaryCrossing: 'TB-1 (Public Internet) → TB-2 (IAM Control Plane)',
    affectedAsset: 'IAM User marcus.chen@corp.io (AdministratorAccess)',
    attackScenario:
      'A human IAM user with permanent AdministratorAccess authenticates to the AWS Management Console without MFA. Phished or credential-stuffed passwords grant immediate root-equivalent control.',
    likelihood: 4,
    impact: 5,
    inherentScore: 20,
    mitreReference: 'T1078.004 · Cloud Accounts',
    preventiveMitigation:
      'Enforce mandatory FIDO2/hardware MFA on all IAM users, eliminate permanent standing admin entitlements, and require 2-hour Just-in-Time (JIT) approval through federated SSO.',
    detectiveMitigation:
      'Real-time CloudTrail rule firing High/Critical alerts on signin:ConsoleLogin where additionalEventData.MFAUsed = "No" and impossible-travel geolocation anomalies.',
    correctiveMitigation:
      'Enforce MFA login profile immediately, revoke active console sessions, and migrate user into SSO JIT workflow.',
    linkedModule: 'access',
  },
  {
    id: 'TM-04',
    stride: 'Spoofing',
    title: 'Compromise of Dormant Static IAM Access Key (142 Days Unrotated)',
    trustBoundary: 'TB-1',
    boundaryCrossing: 'TB-1 (External / CI Leak) → TB-4 (Financial Ledger S3)',
    affectedAsset: 'svc-legacy-backup → s3://prod-billing-ledger',
    attackScenario:
      'Long-lived static credentials belonging to a legacy backup user remain active without rotation or MFA for 142 days. Leaked keys in old build logs or developer laptops allow silent administrative access to financial ledgers.',
    likelihood: 4,
    impact: 5,
    inherentScore: 20,
    mitreReference: 'T1552.001 · Unsecured Credentials',
    preventiveMitigation:
      'Automatically disable or revoke IAM credentials unused beyond 45 days (CIS 1.12) and replace static access keys with short-lived OIDC workload federation.',
    detectiveMitigation:
      'Behavioral alert triggered immediately when a dormant key (>90d inactive) performs s3:GetBucketPolicy or API reconnaissance.',
    correctiveMitigation:
      'Revoke static IAM access key in the Access Audit Matrix and audit all API events attributed to the key ID.',
    linkedModule: 'access',
  },
  {
    id: 'TM-05',
    stride: 'Tampering',
    title: 'Unauthorized S3 Bucket Policy Drift by Over-Privileged ETL Worker',
    trustBoundary: 'TB-3',
    boundaryCrossing: 'TB-3 (Analytics ETL) → TB-4 (Financial Ledger S3)',
    affectedAsset: 'analytics-etl-worker-role → prod-billing-ledger',
    attackScenario:
      'Because analytics-etl-worker-role carries AmazonS3FullAccess (s3:* on *), a tampered ETL job or poisoned dependency can call s3:PutBucketPolicy to open external access or overwrite financial records across unrelated buckets.',
    likelihood: 4,
    impact: 4,
    inherentScore: 16,
    mitreReference: 'T1562.007 · Modify Cloud Firewall / Policy',
    preventiveMitigation:
      'Restrict analytics-etl-worker-role strictly to s3:GetObject on input prefixes and s3:PutObject on curated parquet output prefixes, removing s3:PutBucketPolicy.',
    detectiveMitigation:
      'Continuous posture evaluation and instant High alert on any s3:PutBucketPolicy or s3:PutBucketAcl event introducing wildcard principals.',
    correctiveMitigation:
      'Apply least-privilege ETL role policy diff and re-apply hardened TLS-only bucket policy on prod-billing-ledger.',
    linkedModule: 'iam',
    linkedResourceId: 'role-data-etl',
  },
  {
    id: 'TM-06',
    stride: 'Repudiation',
    title: 'Audit Trail Evasion via Unlogged S3 Buckets & CloudTrail Tampering',
    trustBoundary: 'TB-4',
    boundaryCrossing: 'TB-3 (Compromised Principal) → TB-4 (Telemetry Plane)',
    affectedAsset: 'prod-customer-exports, prod-billing-ledger & org-master CloudTrail',
    attackScenario:
      'Server access logging and object versioning are disabled on sensitive S3 buckets, and a compromised principal attempts cloudtrail:StopLogging to conceal unauthorized object reads or deletions.',
    likelihood: 4,
    impact: 4,
    inherentScore: 16,
    mitreReference: 'T1562.008 · Disable or Modify Cloud Logs',
    preventiveMitigation:
      'Enable S3 server access logging and object versioning on every bucket, write CloudTrail logs to a dedicated immutable archive bucket with Object Lock, and block StopLogging via Organization SCP.',
    detectiveMitigation:
      'High-priority detection rule monitoring cloudtrail:StopLogging, DeleteTrail, and S3 logging configuration removals.',
    correctiveMitigation:
      'Enable versioning and access logging in S3 Security Inspector and quarantine the offending principal.',
    linkedModule: 's3',
    linkedResourceId: 's3-billing-ledger',
  },
  {
    id: 'TM-07',
    stride: 'Information Disclosure',
    title: 'Cross-Account Vendor Role Exfiltrating Production Secrets',
    trustBoundary: 'TB-2',
    boundaryCrossing: 'TB-1 (Vendor Account) → TB-2 (Secrets Manager & IAM)',
    affectedAsset: 'vendor-support-cross-acct & partner-audit-ext-991',
    attackScenario:
      'An external vendor support role retains broad ReadOnlyAccess plus secretsmanager:GetSecretValue on "*", while a completed audit vendor retains stale cross-account S3 write permissions after engagement close.',
    likelihood: 3,
    impact: 5,
    inherentScore: 15,
    mitreReference: 'T1555 · Credentials from Password Stores',
    preventiveMitigation:
      'Explicitly deny secretsmanager:GetSecretValue and ssm:GetParameter on external support roles, require ExternalId conditions, and auto-expire vendor cross-account trust policies.',
    detectiveMitigation:
      'Detect cross-account iam:ListRoles enumeration spikes and alert on any external principal invoking Secrets Manager.',
    correctiveMitigation:
      'Right-size vendor-support-cross-acct in IAM workbench and revoke partner-audit-ext-991 in Access Audit.',
    linkedModule: 'iam',
    linkedResourceId: 'role-support-ro',
  },
  {
    id: 'TM-08',
    stride: 'Denial of Service',
    title: 'Cloud Ransomware via Malicious KMS Key Deletion & Unversioned S3 Overwrite',
    trustBoundary: 'TB-2',
    boundaryCrossing: 'TB-3 (Compute Plane) → TB-2 (KMS) & TB-4 (S3)',
    affectedAsset: 'kms/prod-pii-master-key & staging-ml-training-cache',
    attackScenario:
      'An attacker with excessive IAM or KMS privileges schedules customer-managed KMS key deletion or deletes objects inside unversioned S3 buckets, rendering terabytes of production data permanently unrecoverable.',
    likelihood: 3,
    impact: 5,
    inherentScore: 15,
    mitreReference: 'T1485 · Data Destruction',
    preventiveMitigation:
      'Separate KMS key administration from workload decryption roles, enforce S3 Object Versioning and MFA Delete on critical buckets, and maintain cross-account immutable backups.',
    detectiveMitigation:
      'Immediate Critical PagerDuty alert on kms:ScheduleKeyDeletion and anomalous bulk s3:DeleteObject volume.',
    correctiveMitigation:
      'Cancel pending KMS key deletion within waiting window, enable S3 versioning, and quarantine active role sessions.',
    linkedModule: 'threats',
  },
  {
    id: 'TM-09',
    stride: 'Elevation of Privilege',
    title: 'CI/CD Pipeline Supply-Chain Compromise Amplified by Wildcard Admin Role',
    trustBoundary: 'TB-3',
    boundaryCrossing: 'TB-3 (CI Runner) → TB-2 (IAM Control Plane)',
    affectedAsset: 'prod-ci-cd-deployer (12,480 granted actions · 99.8% unused)',
    attackScenario:
      'Because the deployment pipeline role has AdministratorAccess instead of scoped ECS/S3 permissions, a single compromised build script can mint backdoor IAM users, alter trust policies, and exfiltrate all accounts.',
    likelihood: 4,
    impact: 5,
    inherentScore: 20,
    mitreReference: 'T1195.002 · Compromise Software Supply Chain',
    preventiveMitigation:
      'Enforce strict least privilege on CI/CD roles (scoped to specific release artifact bucket and ECS service ARN) with an explicit Deny on all iam:* write actions.',
    detectiveMitigation:
      'Alert on any IAM mutation originating from CI/CD runner IPs or outside approved deployment change windows.',
    correctiveMitigation:
      'Apply the 14-action least-privilege policy to prod-ci-cd-deployer and validate with the IAM Policy Simulator.',
    linkedModule: 'iam',
    linkedResourceId: 'role-ci-deployer',
  },
];

export function evaluateThreatMitigationState(
  threat: StrideThreat,
  roles: IamRole[],
  grants: AccessGrant[],
  buckets: S3Bucket[],
  alerts: ThreatAlert[]
): {
  status: 'Open' | 'Partially Mitigated' | 'Mitigated';
  residualScore: number;
  liveEvidence: string;
} {
  const customerBucket = buckets.find((b) => b.id === 's3-customer-exports');
  const billingBucket = buckets.find((b) => b.id === 's3-billing-ledger');
  const mlBucket = buckets.find((b) => b.id === 's3-ml-datasets');
  const lambdaRole = roles.find((r) => r.id === 'role-lambda-export');
  const ciRole = roles.find((r) => r.id === 'role-ci-deployer');
  const etlRole = roles.find((r) => r.id === 'role-data-etl');
  const vendorRole = roles.find((r) => r.id === 'role-support-ro');
  const marcusGrant = grants.find((g) => g.id === 'acc-2');
  const legacyGrant = grants.find((g) => g.id === 'acc-1');
  const partnerGrant = grants.find((g) => g.id === 'acc-4');
  const openCriticalAlerts = alerts.filter((a) => a.severity === 'Critical' && a.status === 'Open');

  switch (threat.id) {
    case 'TM-01': {
      if (customerBucket?.status === 'Hardened') {
        return {
          status: 'Mitigated',
          residualScore: 3,
          liveEvidence: 's3://prod-customer-exports hardened (Block Public Access + SSE-KMS + Logging active).',
        };
      }
      if (customerBucket?.publicAccessBlock && !customerBucket.hasPublicAcl && !customerBucket.hasWildcardBucketPolicy) {
        return {
          status: 'Partially Mitigated',
          residualScore: 8,
          liveEvidence: 'Public access blocked; encryption or access logging still pending hardening.',
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'Public ACL and wildcard bucket policy remain active on prod-customer-exports.',
      };
    }

    case 'TM-02': {
      const lambdaFixed = lambdaRole?.status === 'Least Privilege';
      const ciFixed = ciRole?.status === 'Least Privilege';
      if (lambdaFixed && ciFixed) {
        return {
          status: 'Mitigated',
          residualScore: 3,
          liveEvidence: 'Both customer-export-lambda-exec and prod-ci-cd-deployer enforce least privilege.',
        };
      }
      if (lambdaFixed || ciFixed) {
        return {
          status: 'Partially Mitigated',
          residualScore: 10,
          liveEvidence: 'One hop in escalation chain hardened; second role still holds wildcard permissions.',
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'Lambda role permits sts:AssumeRole:* into AdministratorAccess deployer role.',
      };
    }

    case 'TM-03': {
      const mfaOk = marcusGrant?.mfaEnabled || marcusGrant?.status === 'Revoked';
      const jitOk = marcusGrant?.status === 'JIT Enforced' || marcusGrant?.status === 'Revoked';
      if (mfaOk && jitOk) {
        return {
          status: 'Mitigated',
          residualScore: 3,
          liveEvidence: 'Hardware MFA enforced and standing admin converted to JIT approval.',
        };
      }
      if (mfaOk || jitOk) {
        return {
          status: 'Partially Mitigated',
          residualScore: 9,
          liveEvidence: mfaOk
            ? 'MFA enforced; standing Admin entitlement still requires JIT conversion.'
            : 'JIT enforced; MFA login requirement still pending.',
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'marcus.chen@corp.io holds standing AdministratorAccess without MFA.',
      };
    }

    case 'TM-04': {
      if (legacyGrant?.status === 'Revoked') {
        return {
          status: 'Mitigated',
          residualScore: 2,
          liveEvidence: 'svc-legacy-backup static IAM access revoked and detached.',
        };
      }
      if (legacyGrant?.mfaEnabled) {
        return {
          status: 'Partially Mitigated',
          residualScore: 10,
          liveEvidence: 'MFA enabled, but 142-day dormant account remains active.',
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'Dormant static key (142d unused) retains Admin access on prod-billing-ledger.',
      };
    }

    case 'TM-05': {
      if (etlRole?.status === 'Least Privilege' && billingBucket?.status === 'Hardened') {
        return {
          status: 'Mitigated',
          residualScore: 3,
          liveEvidence: 'ETL worker scoped to warehouse prefixes and billing ledger hardened.',
        };
      }
      if (etlRole?.status === 'Least Privilege' || billingBucket?.status === 'Hardened') {
        return {
          status: 'Partially Mitigated',
          residualScore: 8,
          liveEvidence: 'Partial remediation applied; verify both ETL role and target bucket policy.',
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'analytics-etl-worker-role holds s3:* across all buckets (96.4% unused).',
      };
    }

    case 'TM-06': {
      const allLogged = buckets.every((b) => b.accessLoggingEnabled && b.versioningEnabled);
      if (allLogged) {
        return {
          status: 'Mitigated',
          residualScore: 4,
          liveEvidence: 'All monitored S3 buckets enforce server access logging and versioning.',
        };
      }
      const someFixed = billingBucket?.accessLoggingEnabled || customerBucket?.accessLoggingEnabled;
      if (someFixed) {
        return {
          status: 'Partially Mitigated',
          residualScore: 9,
          liveEvidence: `${buckets.filter((b) => !b.accessLoggingEnabled).length} buckets still missing server access logging.`,
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: `${buckets.filter((b) => !b.accessLoggingEnabled).length} of ${buckets.length} buckets lack S3 access logging.`,
      };
    }

    case 'TM-07': {
      const roleFixed = vendorRole?.status === 'Least Privilege';
      const partnerRevoked = partnerGrant?.status === 'Revoked';
      if (roleFixed && partnerRevoked) {
        return {
          status: 'Mitigated',
          residualScore: 3,
          liveEvidence: 'Vendor support role denies Secrets Manager and stale partner access is revoked.',
        };
      }
      if (roleFixed || partnerRevoked) {
        return {
          status: 'Partially Mitigated',
          residualScore: 8,
          liveEvidence: roleFixed
            ? 'Vendor role scoped; partner-audit-ext-991 cross-account grant still stale.'
            : 'Partner grant revoked; vendor-support-cross-acct still reads Secrets Manager.',
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'External vendor role retains Secrets Manager read and stale cross-account write.',
      };
    }

    case 'TM-08': {
      const mlVersioned = mlBucket?.versioningEnabled && customerBucket?.versioningEnabled;
      if (mlVersioned && openCriticalAlerts.length === 0) {
        return {
          status: 'Mitigated',
          residualScore: 4,
          liveEvidence: 'Object versioning enforced on data buckets and all critical alerts triaged.',
        };
      }
      if (mlVersioned || openCriticalAlerts.length === 0) {
        return {
          status: 'Partially Mitigated',
          residualScore: 9,
          liveEvidence: 'Versioning or critical alert triage partially completed.',
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'Unversioned S3 buckets and active critical detections remain unmitigated.',
      };
    }

    case 'TM-09': {
      if (ciRole?.status === 'Least Privilege') {
        return {
          status: 'Mitigated',
          residualScore: 3,
          liveEvidence: 'prod-ci-cd-deployer right-sized to 14 scoped S3/ECS actions with explicit IAM Deny.',
        };
      }
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'prod-ci-cd-deployer retains AdministratorAccess (99.8% unused permissions).',
      };
    }

    default:
      return {
        status: 'Open',
        residualScore: threat.inherentScore,
        liveEvidence: 'Under continuous evaluation.',
      };
  }
}

export function generateThreatModelMarkdown(
  roles: IamRole[],
  grants: AccessGrant[],
  buckets: S3Bucket[],
  alerts: ThreatAlert[]
): string {
  const dateStr = new Date().toISOString().slice(0, 10);
  const evaluated = STRIDE_THREATS.map((t) => ({
    ...t,
    evalState: evaluateThreatMitigationState(t, roles, grants, buckets, alerts),
  }));

  const openCount = evaluated.filter((e) => e.evalState.status === 'Open').length;
  const mitigatedCount = evaluated.filter((e) => e.evalState.status === 'Mitigated').length;

  const lines: string[] = [
    `# Opportunity Threat Model — Cloud IAM & Storage Security Assessment`,
    ``,
    `**Document Type:** Security Architecture Threat Model Specification  `,
    `**Assessment Date:** ${dateStr}  `,
    `**Scope:** AWS Production (\`8429-0192-4410\`) & Staging (\`3104-8821-0049\`) — IAM, Access Governance, S3 Storage, Automated Threat Detection, and Compliance  `,
    `**Methodology:** Trust Boundary Decomposition + STRIDE Enumeration + Likelihood × Impact Risk Ranking (1–25)  `,
    `**Current Posture:** ${mitigatedCount} of ${evaluated.length} threats fully mitigated (${openCount} open)`,
    ``,
    `---`,
    ``,
    `## 1. Executive Summary & System Scope`,
    ``,
    `The Opportunity Cloud Platform processes sensitive customer PII exports (\`s3://prod-customer-exports\`), financial ledger data (\`s3://prod-billing-ledger\`), and analytics pipelines across two AWS accounts. This threat model systematically identifies where privilege boundaries can fail—specifically focusing on overly permissive IAM roles, stale or un-MFA'd access grants, misconfigured S3 storage controls, and detection blind spots—and maps every threat to preventive, detective, and corrective mitigations.`,
    ``,
    `---`,
    ``,
    `## 2. System Architecture & Trust Boundary Identification`,
    ``,
    `Four primary trust boundaries govern privilege transitions across the platform:`,
    ``,
    ...TRUST_BOUNDARIES.flatMap((tb) => [
      `### ${tb.id}: ${tb.name} (${tb.trustLevel})`,
      `- **Zone:** ${tb.zone}`,
      `- **Security Assumption:** ${tb.summary}`,
      `- **Boundary-Crossing Protocols:** ${tb.crossingProtocols.join(', ')}`,
      `- **Key Assets:** ${tb.assets.map((a) => `\`${a.label}\` (${a.kind})`).join(', ')}`,
      ``,
    ]),
    `---`,
    ``,
    `## 3. STRIDE Threat Enumeration & Risk Ranking`,
    ``,
    `Risk scores are computed as \`Likelihood (1–5) × Impact (1–5)\`: **Critical (20–25)**, **High (12–19)**, **Medium (6–11)**, **Low (1–5)**.`,
    ``,
    `| ID | STRIDE Category | Threat | Boundary | Inherent Risk | Residual Risk | Status |`,
    `| :--- | :--- | :--- | :--- | :---: | :---: | :--- |`,
    ...evaluated
      .sort((a, b) => b.inherentScore - a.inherentScore)
      .map(
        (e) =>
          `| \`${e.id}\` | ${e.stride} | ${e.title} | ${e.trustBoundary} | ${e.inherentScore}/25 | ${e.evalState.residualScore}/25 | ${e.evalState.status} |`
      ),
    ``,
    `---`,
    ``,
    `## 4. Detailed Threat Analysis & Proposed Mitigations`,
    ``,
    ...evaluated.flatMap((e) => [
      `### ${e.id} — ${e.title}`,
      `- **STRIDE Category:** ${e.stride} | **MITRE ATT&CK:** ${e.mitreReference}`,
      `- **Boundary Crossing:** ${e.boundaryCrossing}`,
      `- **Affected Asset:** \`${e.affectedAsset}\``,
      `- **Risk Ranking:** Inherent ${e.inherentScore}/25 (L:${e.likelihood} × I:${e.impact}) → Residual ${e.evalState.residualScore}/25 (${e.evalState.status})`,
      `- **Live Posture Evidence:** ${e.evalState.liveEvidence}`,
      ``,
      `**Attack Scenario:**  `,
      `${e.attackScenario}`,
      ``,
      `**Proposed Mitigations:**`,
      `1. **Preventive:** ${e.preventiveMitigation}`,
      `2. **Detective (Automated Alerts):** ${e.detectiveMitigation}`,
      `3. **Corrective (Remediation):** ${e.correctiveMitigation}`,
      ``,
    ]),
    `---`,
    ``,
    `## 5. Continuous Detection & Compliance Verification`,
    ``,
    `Every mitigation above is verified continuously against **CIS AWS Benchmark v3.0**, **SOC 2 Type II**, **ISO 27001**, and **NIST 800-53**, backed by real-time CloudTrail anomaly detection and automated Slack/PagerDuty/SIEM routing.`,
  ];

  return lines.join('\n');
}
