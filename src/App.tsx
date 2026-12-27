import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Menu,
  Moon,
  RefreshCw,
  Sun,
  X,
} from 'lucide-react';
import {
  INITIAL_ACCESS_GRANTS,
  INITIAL_ALERT_ROUTES,
  INITIAL_IAM_ROLES,
  INITIAL_S3_BUCKETS,
  INITIAL_THREAT_ALERTS,
  SIMULATED_THREAT_TEMPLATES,
} from './data/initialSecurityData';
import {
  BreakGlassAuditEntry,
  BreakGlassRequest,
  CloudProvider,
  INITIAL_BREAKGLASS_AUDIT_LOG,
  INITIAL_BREAKGLASS_REQUESTS,
  INITIAL_MULTICLOUD_IDENTITIES,
  INITIAL_TERRAFORM_DRIFT,
  INITIAL_TERRAFORM_PRS,
  MultiCloudIdentity,
  TerraformDriftItem,
  TerraformPrGate,
} from './data/advancedSecurityData';
import {
  AccessGrant,
  AlertRoute,
  IamRole,
  NavSection,
  S3Bucket,
  ThreatAlert,
} from './types/security';
import {
  deriveAttackPaths,
  evaluateComplianceControls,
} from './utils/securityEvaluations';
import { ThreatModelView } from './components/ThreatModelView';
import { IamRolesView } from './components/IamRolesView';
import { AccessAuditView } from './components/AccessAuditView';
import { S3SecurityView } from './components/S3SecurityView';
import { CicdGatesView } from './components/CicdGatesView';
import { ThreatDetectionView } from './components/ThreatDetectionView';
import { ComplianceView } from './components/ComplianceView';

const AVATAR_URL = `${import.meta.env.BASE_URL}src/assets/images/avatar_security_lead_1795724330710.jpg`;

type TopDomain = 'threat-model' | 'identity' | 'storage' | 'cicd' | 'operations';

function recomputeBucketStatus(bucket: S3Bucket): S3Bucket {
  const findings: string[] = [];
  if (!bucket.publicAccessBlock) findings.push('Block Public Access disabled at bucket level');
  if (bucket.hasPublicAcl) findings.push('ACL grants READ to AllUsers group');
  if (bucket.hasWildcardBucketPolicy) findings.push('Bucket policy allows Principal "*"');
  if (bucket.encryption === 'None') findings.push('Server-side encryption disabled');
  if (bucket.encryption === 'SSE-S3') findings.push('Uses SSE-S3 instead of customer-managed SSE-KMS');
  if (!bucket.versioningEnabled) findings.push('Object versioning disabled');
  if (!bucket.accessLoggingEnabled) findings.push('Server access logging disabled');

  const isExposed =
    !bucket.publicAccessBlock || bucket.hasPublicAcl || bucket.hasWildcardBucketPolicy;
  const isHardened =
    !isExposed &&
    bucket.encryption === 'SSE-KMS' &&
    bucket.versioningEnabled &&
    bucket.accessLoggingEnabled;

  return {
    ...bucket,
    findings,
    status: isExposed ? 'Exposed' : isHardened ? 'Hardened' : 'Misconfigured',
  };
}

function makeShortHash(seed: string): string {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const hex = (h >>> 0).toString(16).padStart(8, '0');
  return `sha256:${hex.slice(0, 6)}...${hex.slice(4, 8)}`;
}

export default function App() {
  const [activeDomain, setActiveDomain] = useState<TopDomain>('threat-model');
  const [identitySubView, setIdentitySubView] = useState<'roles' | 'access'>('roles');
  const [operationsSubView, setOperationsSubView] = useState<'threats' | 'compliance'>('threats');
  const [focusResourceId, setFocusResourceId] = useState<string | undefined>(undefined);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Default to high-contrast Obsidian Graphite studio theme (completely distinct from standard white SaaS templates)
  const [darkMode, setDarkMode] = useState(true);
  const [avatarFailed, setAvatarFailed] = useState(false);

  // Live security domain state
  const [roles, setRoles] = useState<IamRole[]>(INITIAL_IAM_ROLES);
  const [grants, setGrants] = useState<AccessGrant[]>(INITIAL_ACCESS_GRANTS);
  const [buckets, setBuckets] = useState<S3Bucket[]>(INITIAL_S3_BUCKETS);
  const [alerts, setAlerts] = useState<ThreatAlert[]>(INITIAL_THREAT_ALERTS);
  const [routes, setRoutes] = useState<AlertRoute[]>(INITIAL_ALERT_ROUTES);

  // CI/CD Drift & Policy Gates, Multi-Cloud Identities, and Break-Glass Workflows state
  const [pullRequests, setPullRequests] = useState<TerraformPrGate[]>(INITIAL_TERRAFORM_PRS);
  const [driftItems, setDriftItems] = useState<TerraformDriftItem[]>(INITIAL_TERRAFORM_DRIFT);
  const [multiCloudIdentities, setMultiCloudIdentities] = useState<MultiCloudIdentity[]>(
    INITIAL_MULTICLOUD_IDENTITIES
  );
  const [breakGlassRequests, setBreakGlassRequests] = useState<BreakGlassRequest[]>(
    INITIAL_BREAKGLASS_REQUESTS
  );
  const [breakGlassAuditLog, setBreakGlassAuditLog] = useState<BreakGlassAuditEntry[]>(
    INITIAL_BREAKGLASS_AUDIT_LOG
  );

  const [streamActive, setStreamActive] = useState(true);
  const [isScanning, setIsScanning] = useState(false);
  const [lastScannedAt, setLastScannedAt] = useState('Just now');
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const simIndexRef = useRef(0);
  const alertCounterRef = useRef(9042);
  const bgCounterRef = useRef(2095);
  const auditCounterRef = useRef(7742);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [darkMode]);

  const showToast = (msg: string) => setToastMessage(msg);

  useEffect(() => {
    if (!toastMessage) return;
    const t = setTimeout(() => setToastMessage(null), 3500);
    return () => clearTimeout(t);
  }, [toastMessage]);

  const injectSimulatedAlert = (notify = false) => {
    const template =
      SIMULATED_THREAT_TEMPLATES[simIndexRef.current % SIMULATED_THREAT_TEMPLATES.length];
    simIndexRef.current += 1;
    const id = `ALT-${alertCounterRef.current}`;
    alertCounterRef.current += 1;
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const nextAlert: ThreatAlert = { ...template, id, timestamp: nowUtc };
    setAlerts((prev) => [nextAlert, ...prev]);
    setRoutes((prev) =>
      prev.map((r) => (r.enabled ? { ...r, eventsDelivered24h: r.eventsDelivered24h + 1 } : r))
    );
    if (notify) {
      showToast(`New ${nextAlert.severity} detection logged (${nextAlert.id}).`);
    }
  };

  useEffect(() => {
    if (!streamActive) return;
    const interval = setInterval(() => {
      setAlerts((current) => {
        if (current.length >= 14) return current;
        const template =
          SIMULATED_THREAT_TEMPLATES[simIndexRef.current % SIMULATED_THREAT_TEMPLATES.length];
        simIndexRef.current += 1;
        const id = `ALT-${alertCounterRef.current}`;
        alertCounterRef.current += 1;
        const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
        return [{ ...template, id, timestamp: nowUtc }, ...current];
      });
    }, 30000);
    return () => clearInterval(interval);
  }, [streamActive]);

  const complianceControls = useMemo(
    () => evaluateComplianceControls(roles, grants, buckets, alerts),
    [roles, grants, buckets, alerts]
  );

  const attackPaths = useMemo(
    () => deriveAttackPaths(roles, buckets, grants),
    [roles, buckets, grants]
  );

  // Unified cross-module navigation bridge
  const handleNavigate = (section: NavSection, resourceId?: string) => {
    setFocusResourceId(resourceId);
    setMobileMenuOpen(false);
    switch (section) {
      case 'threat-model':
      case 'overview':
        setActiveDomain('threat-model');
        break;
      case 'iam':
        setActiveDomain('identity');
        setIdentitySubView('roles');
        break;
      case 'access':
        setActiveDomain('identity');
        setIdentitySubView('access');
        break;
      case 's3':
        setActiveDomain('storage');
        break;
      case 'cicd':
        setActiveDomain('cicd');
        break;
      case 'threats':
        setActiveDomain('operations');
        setOperationsSubView('threats');
        break;
      case 'compliance':
        setActiveDomain('operations');
        setOperationsSubView('compliance');
        break;
    }
  };

  const handleRunPostureScan = () => {
    if (isScanning) return;
    setIsScanning(true);
    setTimeout(() => {
      setIsScanning(false);
      setLastScannedAt(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
      showToast('Multi-cloud posture & Terraform drift scan completed.');
    }, 850);
  };

  // IAM & Access handlers
  const handleApplyLeastPrivilege = (roleId: string) => {
    const target = roles.find((r) => r.id === roleId);
    setRoles((prev) =>
      prev.map((role) =>
        role.id === roleId
          ? {
              ...role,
              currentPolicy: role.recommendedPolicy,
              grantedActionsCount: role.usedActionsCount,
              unusedPermissionsPct: 0,
              privilegeEscalationRisk: 'None',
              escalationVector: undefined,
              status: 'Least Privilege',
              attachedPolicies: [`${role.name}-LeastPrivilege`],
            }
          : role
      )
    );
    if (target) showToast(`Least-privilege policy applied to ${target.name}.`);
  };

  const handleEnforceMfa = (grantId: string) => {
    setGrants((prev) =>
      prev.map((g) =>
        g.id === grantId
          ? { ...g, mfaEnabled: true, riskNote: 'Hardware FIDO2 MFA enforced via IAM login profile' }
          : g
      )
    );
    showToast('Hardware MFA requirement enforced.');
  };

  const handleConvertJit = (grantId: string) => {
    setGrants((prev) =>
      prev.map((g) =>
        g.id === grantId
          ? {
              ...g,
              status: 'JIT Enforced',
              riskNote: 'Standing admin replaced with time-bound Break-Glass JIT approval',
            }
          : g
      )
    );
    showToast('Standing admin entitlement converted to Just-in-Time approval.');
  };

  const handleRevokeGrant = (grantId: string) => {
    const target = grants.find((g) => g.id === grantId);
    setGrants((prev) =>
      prev.map((g) =>
        g.id === grantId
          ? { ...g, status: 'Revoked', riskNote: 'Credentials disabled and effective policy detached' }
          : g
      )
    );
    if (target) showToast(`Revoked access for ${target.principalName}.`);
  };

  const handleNormalizeMultiCloud = (identityId: string) => {
    const target = multiCloudIdentities.find((i) => i.id === identityId);
    setMultiCloudIdentities((prev) =>
      prev.map((item) =>
        item.id === identityId
          ? {
              ...item,
              nativeRoleBinding: item.recommendedBinding,
              normalizedTier: 'Read Only',
              unusedEntitlementPct: 0,
              mfaOrWorkloadIdentity: true,
              status: 'Normalized',
            }
          : item
      )
    );
    if (target) showToast(`Normalized ${target.canonicalIdentity} (${target.provider}) to least privilege.`);
  };

  // Ephemeral Break-Glass handlers
  const appendAudit = (
    requestId: string,
    action: BreakGlassAuditEntry['action'],
    actor: string,
    targetRole: string,
    incidentTicket: string,
    note: string
  ) => {
    const id = `AUD-${auditCounterRef.current}`;
    auditCounterRef.current += 1;
    const timestamp = new Date().toISOString().slice(11, 19) + ' UTC';
    const entry: BreakGlassAuditEntry = {
      id,
      timestamp,
      requestId,
      action,
      actor,
      targetRole,
      incidentTicket,
      note,
      auditHash: makeShortHash(`${id}:${timestamp}:${actor}:${action}:${targetRole}`),
    };
    setBreakGlassAuditLog((prev) => [entry, ...prev]);
  };

  const handleSubmitBreakGlass = (payload: {
    requester: string;
    targetRole: string;
    provider: CloudProvider;
    incidentTicket: string;
    justification: string;
    durationMinutes: number;
  }) => {
    const id = `BG-${bgCounterRef.current}`;
    bgCounterRef.current += 1;
    const requestedAt = new Date().toISOString().slice(11, 19) + ' UTC';
    const next: BreakGlassRequest = {
      id,
      ...payload,
      requestedAt,
      status: 'Pending Approval',
    };
    setBreakGlassRequests((prev) => [next, ...prev]);
    appendAudit(
      id,
      'Requested',
      payload.requester,
      payload.targetRole,
      payload.incidentTicket,
      `Requested ${payload.durationMinutes}m ephemeral elevation (${payload.justification}).`
    );
    showToast(`Break-glass request ${id} submitted for peer security approval.`);
  };

  const handleApproveBreakGlass = (requestId: string) => {
    const target = breakGlassRequests.find((r) => r.id === requestId);
    if (!target) return;
    setBreakGlassRequests((prev) =>
      prev.map((r) =>
        r.id === requestId
          ? {
              ...r,
              status: 'Active',
              approver: 'elena.vance@corp.io',
              expiresAtMs: Date.now() + r.durationMinutes * 60 * 1000,
            }
          : r
      )
    );
    appendAudit(
      requestId,
      'Approved',
      'elena.vance@corp.io',
      target.targetRole,
      target.incidentTicket,
      `Peer-approved ${target.durationMinutes}m ephemeral session; auto-revocation timer armed.`
    );
    showToast(`Approved ${requestId} — ${target.durationMinutes}m ephemeral session active.`);
  };

  const handleDenyBreakGlass = (requestId: string) => {
    const target = breakGlassRequests.find((r) => r.id === requestId);
    if (!target) return;
    setBreakGlassRequests((prev) =>
      prev.map((r) =>
        r.id === requestId
          ? { ...r, status: 'Denied', approver: 'elena.vance@corp.io' }
          : r
      )
    );
    appendAudit(
      requestId,
      'Denied',
      'elena.vance@corp.io',
      target.targetRole,
      target.incidentTicket,
      'Elevation request rejected by security approver; zero credentials minted.'
    );
    showToast(`Denied break-glass request ${requestId}.`);
  };

  const handleRevokeBreakGlass = (requestId: string) => {
    const target = breakGlassRequests.find((r) => r.id === requestId);
    if (!target) return;
    setBreakGlassRequests((prev) =>
      prev.map((r) =>
        r.id === requestId ? { ...r, status: 'Revoked', expiresAtMs: undefined } : r
      )
    );
    appendAudit(
      requestId,
      'Revoked Early',
      'elena.vance@corp.io',
      target.targetRole,
      target.incidentTicket,
      'Active ephemeral credentials terminated early prior to TTL expiration.'
    );
    showToast(`Session ${requestId} revoked immediately and logged.`);
  };

  // S3 remediation handlers
  const handleBlockPublicAccess = (bucketId: string) => {
    setBuckets((prev) =>
      prev.map((b) =>
        b.id === bucketId
          ? recomputeBucketStatus({
              ...b,
              publicAccessBlock: true,
              hasPublicAcl: false,
              hasWildcardBucketPolicy: false,
            })
          : b
      )
    );
    showToast('S3 Block Public Access enabled and wildcard policy stripped.');
  };

  const handleEnforceKms = (bucketId: string) => {
    setBuckets((prev) =>
      prev.map((b) => (b.id === bucketId ? recomputeBucketStatus({ ...b, encryption: 'SSE-KMS' }) : b))
    );
    showToast('Customer-managed SSE-KMS encryption enforced.');
  };

  const handleEnableLoggingVersioning = (bucketId: string) => {
    setBuckets((prev) =>
      prev.map((b) =>
        b.id === bucketId
          ? recomputeBucketStatus({ ...b, versioningEnabled: true, accessLoggingEnabled: true })
          : b
      )
    );
    showToast('Object versioning and server access logging enabled.');
  };

  const handleHardenBucketAll = (bucketId: string) => {
    const target = buckets.find((b) => b.id === bucketId);
    setBuckets((prev) =>
      prev.map((b) =>
        b.id === bucketId
          ? recomputeBucketStatus({
              ...b,
              publicAccessBlock: true,
              hasPublicAcl: false,
              hasWildcardBucketPolicy: false,
              encryption: 'SSE-KMS',
              versioningEnabled: true,
              accessLoggingEnabled: true,
            })
          : b
      )
    );
    if (target) showToast(`All security controls hardened for s3://${target.name}.`);
  };

  // CI/CD Checkov & OPA Policy Gate handlers
  const handlePatchAndRerunPr = (prId: string) => {
    const target = pullRequests.find((p) => p.id === prId);
    setPullRequests((prev) =>
      prev.map((pr) =>
        pr.id === prId
          ? {
              ...pr,
              gateStatus: 'Passed',
              findings: pr.findings.map((f) => ({ ...f, passed: true })),
            }
          : pr
      )
    );
    if (target) {
      showToast(`PR #${target.prNumber} patched and re-verified — Checkov & OPA gates passed.`);
    }
  };

  const handleReconcileDrift = (driftId: string) => {
    const target = driftItems.find((d) => d.id === driftId);
    setDriftItems((prev) =>
      prev.map((d) => (d.id === driftId ? { ...d, status: 'Reconciled' } : d))
    );
    if (target) {
      showToast(`Reconciled live drift on ${target.resourceAddress} to Git Terraform state.`);
    }
  };

  // Threat alert handlers
  const handleUpdateAlertStatus = (alertId: string, status: ThreatAlert['status']) => {
    setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, status } : a)));
    showToast(`Alert ${alertId} marked as ${status}.`);
  };

  const handleToggleRoute = (routeId: string) => {
    setRoutes((prev) =>
      prev.map((r) => (r.id === routeId ? { ...r, enabled: !r.enabled } : r))
    );
  };

  const navLinks: { id: TopDomain; label: string }[] = [
    { id: 'threat-model', label: 'Threat Model' },
    { id: 'identity', label: 'IAM & Access' },
    { id: 'storage', label: 'S3 Storage' },
    { id: 'cicd', label: 'CI/CD Gates' },
    { id: 'operations', label: 'Threats & Audit' },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-[#F6F5F1] dark:bg-[#0B0D10] text-stone-900 dark:text-zinc-100">
      {/* Strict 3-Zone Top Bar Contract: Single Wordmark — 5 Single-Line Text Links — 1 Primary Action */}
      <header className="sticky top-0 z-40 h-16 bg-[#F6F5F1]/95 dark:bg-[#0B0D10]/95 backdrop-blur-sm border-b border-stone-200 dark:border-zinc-800">
        <div className="max-w-[1380px] h-full mx-auto px-4 sm:px-8 flex items-center justify-between gap-8">
          {/* Zone 1: Clean single-line wordmark */}
          <button
            type="button"
            onClick={() => setActiveDomain('threat-model')}
            className="font-display text-base font-bold tracking-tight text-stone-950 dark:text-zinc-50 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500 rounded-sm"
          >
            Opportunity Threat Model
          </button>

          {/* Zone 2: 5 crisp single-line text navigation links */}
          <nav
            aria-label="Primary Navigation"
            className="hidden lg:flex items-center gap-7 h-full"
          >
            {navLinks.map((link) => {
              const isActive = activeDomain === link.id;
              return (
                <button
                  key={link.id}
                  type="button"
                  onClick={() => setActiveDomain(link.id)}
                  className={`relative h-full inline-flex items-center text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'text-stone-950 dark:text-zinc-50'
                      : 'text-stone-500 dark:text-zinc-400 hover:text-stone-900 dark:hover:text-zinc-200'
                  }`}
                >
                  {link.label}
                  {isActive && (
                    <span
                      className="absolute bottom-0 inset-x-0 h-[2px] bg-amber-600 dark:bg-amber-400"
                      aria-hidden="true"
                    />
                  )}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: 1 primary CTA button (+ mobile menu trigger on small screens) */}
          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handleRunPostureScan}
              disabled={isScanning}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white dark:text-zinc-950 bg-stone-950 dark:bg-zinc-100 hover:bg-stone-800 dark:hover:bg-white disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
              {isScanning ? 'Scanning...' : 'Run Posture Scan'}
            </button>
            <button
              type="button"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-label="Toggle mobile navigation"
              className="lg:hidden p-2 text-stone-600 dark:text-zinc-300 hover:text-stone-950 dark:hover:text-zinc-50"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {/* Mobile Nav Drawer */}
        {mobileMenuOpen && (
          <div className="lg:hidden bg-[#F6F5F1] dark:bg-[#11141A] border-b border-stone-200 dark:border-zinc-800 px-4 py-3 flex flex-wrap gap-2">
            {navLinks.map((link) => (
              <button
                key={link.id}
                type="button"
                onClick={() => {
                  setActiveDomain(link.id);
                  setMobileMenuOpen(false);
                }}
                className={`px-3 py-2 text-xs font-medium rounded-md whitespace-nowrap ${
                  activeDomain === link.id
                    ? 'bg-stone-900 text-white dark:bg-amber-500 dark:text-zinc-950'
                    : 'text-stone-600 dark:text-zinc-300 hover:bg-stone-200/70 dark:hover:bg-zinc-800'
                }`}
              >
                {link.label}
              </button>
            ))}
          </div>
        )}
      </header>

      {/* Main Architectural Workspace */}
      <main className="flex-1 w-full max-w-[1380px] mx-auto px-4 sm:px-8 py-8">
        {activeDomain === 'threat-model' && (
          <ThreatModelView
            roles={roles}
            grants={grants}
            buckets={buckets}
            alerts={alerts}
            attackPaths={attackPaths}
            onNavigate={handleNavigate}
          />
        )}

        {activeDomain === 'identity' && (
          <div className="space-y-6">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-stone-200 dark:border-zinc-800">
              <div>
                <p className="font-mono text-xs text-amber-700 dark:text-amber-400">
                  Identity &amp; Entitlement Governance
                </p>
                <h1 className="mt-1 text-2xl sm:text-3xl font-display font-bold tracking-tight text-stone-950 dark:text-zinc-50">
                  IAM, Multi-Cloud Normalization &amp; Break-Glass
                </h1>
                <p className="mt-1.5 text-sm text-stone-600 dark:text-zinc-400 max-w-2xl">
                  Right-size overly permissive roles, audit who has access to what across AWS, GCP, and Azure, and govern time-bound break-glass elevations with tamper-evident approval logs.
                </p>
              </div>

              <div className="flex items-center gap-1 p-1 bg-stone-200/70 dark:bg-zinc-900 border border-stone-200 dark:border-zinc-800 rounded-md self-start shrink-0">
                <button
                  type="button"
                  onClick={() => setIdentitySubView('roles')}
                  className={`px-3.5 py-2 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                    identitySubView === 'roles'
                      ? 'bg-white dark:bg-zinc-800 text-stone-950 dark:text-zinc-50 shadow-xs'
                      : 'text-stone-600 dark:text-zinc-400 hover:text-stone-950 dark:hover:text-zinc-100'
                  }`}
                >
                  IAM Roles &amp; Simulator
                </button>
                <button
                  type="button"
                  onClick={() => setIdentitySubView('access')}
                  className={`px-3.5 py-2 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                    identitySubView === 'access'
                      ? 'bg-white dark:bg-zinc-800 text-stone-950 dark:text-zinc-50 shadow-xs'
                      : 'text-stone-600 dark:text-zinc-400 hover:text-stone-950 dark:hover:text-zinc-100'
                  }`}
                >
                  Access Audit · Multi-Cloud · Break-Glass
                </button>
              </div>
            </div>

            {identitySubView === 'roles' ? (
              <IamRolesView
                roles={roles}
                initialSelectedId={focusResourceId}
                onApplyLeastPrivilege={handleApplyLeastPrivilege}
              />
            ) : (
              <AccessAuditView
                grants={grants}
                multiCloudIdentities={multiCloudIdentities}
                breakGlassRequests={breakGlassRequests}
                breakGlassAuditLog={breakGlassAuditLog}
                onEnforceMfa={handleEnforceMfa}
                onConvertJit={handleConvertJit}
                onRevokeGrant={handleRevokeGrant}
                onNormalizeMultiCloud={handleNormalizeMultiCloud}
                onSubmitBreakGlass={handleSubmitBreakGlass}
                onApproveBreakGlass={handleApproveBreakGlass}
                onDenyBreakGlass={handleDenyBreakGlass}
                onRevokeBreakGlass={handleRevokeBreakGlass}
              />
            )}
          </div>
        )}

        {activeDomain === 'storage' && (
          <div className="space-y-6">
            <div className="pb-6 border-b border-stone-200 dark:border-zinc-800">
              <p className="font-mono text-xs text-amber-700 dark:text-amber-400">
                Object Storage Security
              </p>
              <h1 className="mt-1 text-2xl sm:text-3xl font-display font-bold tracking-tight text-stone-950 dark:text-zinc-50">
                S3 Misconfiguration Inspector
              </h1>
              <p className="mt-1.5 text-sm text-stone-600 dark:text-zinc-400 max-w-2xl">
                Detect public ACLs, wildcard bucket policies, missing SSE-KMS encryption, and unlogged data stores — harden live and export Terraform HCL patches.
              </p>
            </div>
            <S3SecurityView
              buckets={buckets}
              initialSelectedId={focusResourceId}
              onBlockPublicAccess={handleBlockPublicAccess}
              onEnforceKms={handleEnforceKms}
              onEnableLoggingVersioning={handleEnableLoggingVersioning}
              onHardenBucketAll={handleHardenBucketAll}
            />
          </div>
        )}

        {activeDomain === 'cicd' && (
          <div className="space-y-6">
            <div className="pb-6 border-b border-stone-200 dark:border-zinc-800">
              <p className="font-mono text-xs text-amber-700 dark:text-amber-400">
                Shift-Left Policy as Code
              </p>
              <h1 className="mt-1 text-2xl sm:text-3xl font-display font-bold tracking-tight text-stone-950 dark:text-zinc-50">
                CI/CD Terraform Drift &amp; Checkov / OPA Gates
              </h1>
              <p className="mt-1.5 text-sm text-stone-600 dark:text-zinc-400 max-w-2xl">
                Block overly permissive IAM policies and public S3 buckets before merge with Checkov and OPA Rego rules, and reconcile live out-of-band cloud drift back to Git.
              </p>
            </div>
            <CicdGatesView
              pullRequests={pullRequests}
              driftItems={driftItems}
              onPatchAndRerunPr={handlePatchAndRerunPr}
              onReconcileDrift={handleReconcileDrift}
            />
          </div>
        )}

        {activeDomain === 'operations' && (
          <div className="space-y-6">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-stone-200 dark:border-zinc-800">
              <div>
                <p className="font-mono text-xs text-amber-700 dark:text-amber-400">
                  Detection &amp; Continuous Assurance
                </p>
                <h1 className="mt-1 text-2xl sm:text-3xl font-display font-bold tracking-tight text-stone-950 dark:text-zinc-50">
                  Real-Time Threat Detection &amp; Compliance
                </h1>
                <p className="mt-1.5 text-sm text-stone-600 dark:text-zinc-400 max-w-2xl">
                  Triage live CloudTrail security detections mapped to MITRE ATT&amp;CK, configure alert routing, and export CIS AWS, SOC 2, ISO 27001, and NIST 800-53 evidence bundles.
                </p>
              </div>

              <div className="flex items-center gap-1 p-1 bg-stone-200/70 dark:bg-zinc-900 border border-stone-200 dark:border-zinc-800 rounded-md self-start shrink-0">
                <button
                  type="button"
                  onClick={() => setOperationsSubView('threats')}
                  className={`px-3.5 py-2 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                    operationsSubView === 'threats'
                      ? 'bg-white dark:bg-zinc-800 text-stone-950 dark:text-zinc-50 shadow-xs'
                      : 'text-stone-600 dark:text-zinc-400 hover:text-stone-950 dark:hover:text-zinc-100'
                  }`}
                >
                  Threat Detection ({alerts.filter((a) => a.status !== 'Mitigated').length})
                </button>
                <button
                  type="button"
                  onClick={() => setOperationsSubView('compliance')}
                  className={`px-3.5 py-2 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                    operationsSubView === 'compliance'
                      ? 'bg-white dark:bg-zinc-800 text-stone-950 dark:text-zinc-50 shadow-xs'
                      : 'text-stone-600 dark:text-zinc-400 hover:text-stone-950 dark:hover:text-zinc-100'
                  }`}
                >
                  Compliance Reports
                </button>
              </div>
            </div>

            {operationsSubView === 'threats' ? (
              <ThreatDetectionView
                alerts={alerts}
                routes={routes}
                streamActive={streamActive}
                onToggleStream={() => setStreamActive((prev) => !prev)}
                onSimulateAlert={() => injectSimulatedAlert(true)}
                onUpdateAlertStatus={handleUpdateAlertStatus}
                onToggleRoute={handleToggleRoute}
                onNavigate={handleNavigate}
              />
            ) : (
              <ComplianceView controls={complianceControls} onNavigate={handleNavigate} />
            )}
          </div>
        )}
      </main>

      {/* Quiet Editorial Footer with Theme Switch & Author Profile */}
      <footer className="border-t border-stone-200 dark:border-zinc-800 bg-[#F6F5F1] dark:bg-[#0B0D10]">
        <div className="max-w-[1380px] mx-auto px-4 sm:px-8 py-4 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-stone-500 dark:text-zinc-400">
          <div className="flex items-center gap-3">
            {!avatarFailed ? (
              <img
                src={AVATAR_URL}
                alt="Elena Vance, Cloud Security Lead"
                referrerPolicy="no-referrer"
                onError={() => setAvatarFailed(true)}
                className="w-6 h-6 rounded-full object-cover border border-stone-300 dark:border-zinc-700"
              />
            ) : (
              <span className="w-6 h-6 rounded-full bg-stone-200 dark:bg-zinc-800 flex items-center justify-center text-[10px] font-semibold">
                EV
              </span>
            )}
            <span>Elena Vance · Cloud Security Architecture</span>
            <span className="hidden md:inline text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
            <span className="hidden md:inline font-mono tabular-nums">
              AWS 8429-0192-4410 · GCP prod-analytics-01 · Azure sub-prod-core-0941
            </span>
          </div>

          <div className="flex items-center gap-4">
            <span className="font-mono tabular-nums">Last scan: {lastScannedAt}</span>
            <button
              type="button"
              onClick={() => setDarkMode((prev) => !prev)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 font-medium text-stone-700 dark:text-zinc-200 border border-stone-300 dark:border-zinc-700 rounded-md hover:bg-stone-200/60 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap"
            >
              {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              {darkMode ? 'Paper Light' : 'Obsidian Dark'}
            </button>
          </div>
        </div>
      </footer>

      {/* Action Confirmation Toast */}
      {toastMessage && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 max-w-md px-4 py-3 text-xs font-medium bg-stone-950 dark:bg-zinc-100 text-white dark:text-zinc-950 rounded-md shadow-lg border border-stone-800 dark:border-zinc-300 flex items-center justify-between gap-4"
        >
          <span>{toastMessage}</span>
          <button
            type="button"
            onClick={() => setToastMessage(null)}
            aria-label="Dismiss notification"
            className="text-stone-400 hover:text-white dark:text-zinc-500 dark:hover:text-zinc-950"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}
