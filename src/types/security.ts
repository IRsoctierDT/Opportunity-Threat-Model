export type NavSection =
  | 'threat-model'
  | 'overview'
  | 'iam'
  | 'access'
  | 's3'
  | 'cicd'
  | 'threats'
  | 'compliance';

export type StrideCategory =
  | 'Spoofing'
  | 'Tampering'
  | 'Repudiation'
  | 'Information Disclosure'
  | 'Denial of Service'
  | 'Elevation of Privilege';

export interface TrustBoundary {
  id: 'TB-1' | 'TB-2' | 'TB-3' | 'TB-4';
  name: string;
  zone: string;
  trustLevel: 'Untrusted' | 'High-Privilege Control' | 'Scoped Compute' | 'Restricted Data & Telemetry';
  summary: string;
  crossingProtocols: string[];
  assets: { id: string; label: string; kind: string; linkedModule: NavSection; linkedId?: string }[];
}

export interface StrideThreat {
  id: string;
  stride: StrideCategory;
  title: string;
  trustBoundary: TrustBoundary['id'];
  boundaryCrossing: string;
  affectedAsset: string;
  attackScenario: string;
  likelihood: number; // 1-5
  impact: number; // 1-5
  inherentScore: number; // likelihood * impact (1-25)
  mitreReference: string;
  preventiveMitigation: string;
  detectiveMitigation: string;
  correctiveMitigation: string;
  linkedModule: NavSection;
  linkedResourceId?: string;
}

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface PolicyStatement {
  Sid: string;
  Effect: 'Allow' | 'Deny';
  Action: string | string[];
  Resource: string | string[];
  Condition?: Record<string, Record<string, string | boolean>>;
}

export interface PolicyDocument {
  Version: string;
  Statement: PolicyStatement[];
}

export interface IamRole {
  id: string;
  name: string;
  arn: string;
  account: string;
  environment: 'Production' | 'Staging' | 'Shared Services';
  attachedPolicies: string[];
  grantedActionsCount: number;
  usedActionsCount: number;
  unusedPermissionsPct: number;
  privilegeEscalationRisk: 'High' | 'Medium' | 'None';
  escalationVector?: string;
  lastUsed: string;
  boundPrincipals: number;
  status: 'Over-Permissive' | 'Review Needed' | 'Least Privilege';
  currentPolicy: PolicyDocument;
  recommendedPolicy: PolicyDocument;
  observedServices: { service: string; calls90d: number; grantedWildcard: boolean }[];
}

export interface AccessGrant {
  id: string;
  principalName: string;
  principalType: 'IAM User' | 'IAM Role' | 'SSO Group' | 'Service Account';
  department: string;
  mfaEnabled: boolean;
  dormantDays: number;
  resourceName: string;
  resourceType: 'S3' | 'IAM' | 'KMS' | 'RDS' | 'Secrets Manager';
  accessLevel: 'Admin' | 'Write' | 'Read';
  accessPath: 'Direct Policy' | 'Assumed Role' | 'Cross-Account' | 'Resource Policy';
  status: 'Active' | 'Stale' | 'JIT Enforced' | 'Revoked';
  riskNote: string;
}

export interface S3Bucket {
  id: string;
  name: string;
  region: string;
  account: string;
  classification: 'Customer PII' | 'Financial Ledger' | 'Application Logs' | 'ML Artifacts' | 'Backups';
  objectCount: number;
  sizeTb: number;
  publicAccessBlock: boolean;
  hasPublicAcl: boolean;
  hasWildcardBucketPolicy: boolean;
  encryption: 'SSE-KMS' | 'SSE-S3' | 'None';
  versioningEnabled: boolean;
  accessLoggingEnabled: boolean;
  status: 'Exposed' | 'Misconfigured' | 'Hardened';
  findings: string[];
}

export interface ThreatAlert {
  id: string;
  timestamp: string;
  title: string;
  description: string;
  severity: Severity;
  status: 'Open' | 'Investigating' | 'Mitigated';
  mitreTechnique: string;
  sourceIp: string;
  sourceLocation: string;
  actorPrincipal: string;
  affectedResource: string;
  eventName: string;
  recommendedResponse: string;
  linkedModule: NavSection;
}

export interface AlertRoute {
  id: string;
  channel: 'Slack' | 'PagerDuty' | 'SIEM Webhook' | 'Email Digest';
  destination: string;
  minSeverity: Severity;
  enabled: boolean;
  eventsDelivered24h: number;
}

export type ComplianceFramework = 'CIS AWS v3.0' | 'SOC 2 Type II' | 'ISO 27001' | 'NIST 800-53';

export interface ComplianceControlResult {
  id: string;
  framework: ComplianceFramework;
  controlCode: string;
  title: string;
  category: 'IAM & Least Privilege' | 'Access Governance' | 'S3 Storage Security' | 'Threat & Logging';
  status: 'Passing' | 'Failing';
  affectedCount: number;
  totalEvaluated: number;
  linkedModule: NavSection;
  remediationHint: string;
}

export interface AttackPathHop {
  id: string;
  label: string;
  kind: 'Entry' | 'Identity' | 'Escalation' | 'Crown Jewel';
  detail: string;
  edgeLabel?: string;
  linkedModule: NavSection;
  linkedResourceId?: string;
}

export interface AttackPath {
  id: string;
  title: string;
  severity: Severity;
  blastRadius: string;
  resolved: boolean;
  hops: AttackPathHop[];
}

export interface PolicySimulationResult {
  decision: 'Explicit Deny' | 'Allowed' | 'Implicit Deny';
  matchedSid?: string;
  reason: string;
}
