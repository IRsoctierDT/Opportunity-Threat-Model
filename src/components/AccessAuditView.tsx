import React, { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { AccessGrant } from '../types/security';
import {
  BreakGlassAuditEntry,
  BreakGlassRequest,
  CloudProvider,
  MultiCloudIdentity,
} from '../data/advancedSecurityData';
import { MultiCloudIdentityPanel } from './MultiCloudIdentityPanel';
import { BreakGlassPanel } from './BreakGlassPanel';

interface AccessAuditViewProps {
  grants: AccessGrant[];
  multiCloudIdentities: MultiCloudIdentity[];
  breakGlassRequests: BreakGlassRequest[];
  breakGlassAuditLog: BreakGlassAuditEntry[];
  onEnforceMfa: (grantId: string) => void;
  onConvertJit: (grantId: string) => void;
  onRevokeGrant: (grantId: string) => void;
  onNormalizeMultiCloud: (identityId: string) => void;
  onSubmitBreakGlass: (payload: {
    requester: string;
    targetRole: string;
    provider: CloudProvider;
    incidentTicket: string;
    justification: string;
    durationMinutes: number;
  }) => void;
  onApproveBreakGlass: (requestId: string) => void;
  onDenyBreakGlass: (requestId: string) => void;
  onRevokeBreakGlass: (requestId: string) => void;
}

export const AccessAuditView: React.FC<AccessAuditViewProps> = ({
  grants,
  multiCloudIdentities,
  breakGlassRequests,
  breakGlassAuditLog,
  onEnforceMfa,
  onConvertJit,
  onRevokeGrant,
  onNormalizeMultiCloud,
  onSubmitBreakGlass,
  onApproveBreakGlass,
  onDenyBreakGlass,
  onRevokeBreakGlass,
}) => {
  const [subTab, setSubTab] = useState<'matrix' | 'multicloud' | 'breakglass'>('matrix');
  const [query, setQuery] = useState('');
  const [levelFilter, setLevelFilter] = useState<'All' | AccessGrant['accessLevel']>('All');
  const [onlyRisky, setOnlyRisky] = useState(false);

  const filteredGrants = useMemo(() => {
    return grants.filter((g) => {
      if (levelFilter !== 'All' && g.accessLevel !== levelFilter) return false;
      if (onlyRisky) {
        const isRisky =
          g.status !== 'Revoked' &&
          (g.status === 'Stale' ||
            (!g.mfaEnabled && g.principalType === 'IAM User') ||
            (g.accessLevel === 'Admin' && g.status === 'Active'));
        if (!isRisky) return false;
      }
      const q = query.trim().toLowerCase();
      if (!q) return true;
      return (
        g.principalName.toLowerCase().includes(q) ||
        g.resourceName.toLowerCase().includes(q) ||
        g.department.toLowerCase().includes(q) ||
        g.resourceType.toLowerCase().includes(q)
      );
    });
  }, [grants, query, levelFilter, onlyRisky]);

  const activeAdmins = grants.filter((g) => g.accessLevel === 'Admin' && g.status === 'Active').length;
  const staleCount = grants.filter((g) => g.status === 'Stale').length;
  const noMfaCount = grants.filter(
    (g) => g.principalType === 'IAM User' && !g.mfaEnabled && g.status !== 'Revoked'
  ).length;
  const pendingBreakGlass = breakGlassRequests.filter((r) => r.status === 'Pending Approval').length;
  const overPrivMultiCloud = multiCloudIdentities.filter((m) => m.status !== 'Normalized').length;

  return (
    <div className="space-y-6">
      {/* Compact Access Governance Summary Bar */}
      <div className="grid grid-cols-2 lg:grid-cols-4 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg divide-y lg:divide-y-0 divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Standing Admins</p>
          <p className="mt-1 text-2xl font-display font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
            {activeAdmins}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Dormant / Missing MFA</p>
          <p className="mt-1 text-2xl font-display font-semibold text-red-700 dark:text-red-400 tabular-nums">
            {staleCount + noMfaCount}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Multi-Cloud Over-Privileged</p>
          <p className="mt-1 text-2xl font-display font-semibold text-amber-700 dark:text-amber-400 tabular-nums">
            {overPrivMultiCloud}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Break-Glass Pending</p>
          <p className="mt-1 text-2xl font-display font-semibold text-amber-700 dark:text-amber-400 tabular-nums">
            {pendingBreakGlass}
          </p>
        </div>
      </div>

      {/* Primary Identity Governance Mode Switcher */}
      <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg w-fit max-w-full overflow-x-auto">
        {[
          { id: 'matrix', label: 'Effective Access Matrix' },
          { id: 'multicloud', label: `Multi-Cloud Identities (AWS · GCP · Azure)` },
          { id: 'breakglass', label: `Break-Glass & Audit Log (${breakGlassRequests.length})` },
        ].map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setSubTab(tab.id as typeof subTab)}
            className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              subTab === tab.id
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {subTab === 'matrix' && (
        <>
          {/* Filters */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="relative flex-1 max-w-md">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search principal, resource, department, or service..."
                aria-label="Search access audit entries"
                className="w-full pl-9 pr-3 py-2 text-sm bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
                {(['All', 'Admin', 'Write', 'Read'] as const).map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => setLevelFilter(lvl)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                      levelFilter === lvl
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {lvl}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => setOnlyRisky((prev) => !prev)}
                className={`px-3.5 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 ${
                  onlyRisky
                    ? 'bg-amber-400 text-stone-950 border-amber-400 dark:bg-amber-500 dark:border-amber-500'
                    : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800'
                }`}
              >
                {onlyRisky ? 'Showing High-Risk Only' : 'Filter High-Risk Only'}
              </button>
            </div>
          </div>

          {/* Effective Access Audit Matrix Table */}
          <section className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                    <th className="py-3 px-4">Principal</th>
                    <th className="py-3 px-4">Target Resource</th>
                    <th className="py-3 px-4">Effective Access</th>
                    <th className="py-3 px-4">MFA &amp; Hygiene</th>
                    <th className="py-3 px-4">State</th>
                    <th className="py-3 px-4 text-right">Governance Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {filteredGrants.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-10 px-4 text-center text-slate-500 dark:text-slate-400">
                        No effective access grants match your current filter.
                      </td>
                    </tr>
                  ) : (
                    filteredGrants.map((grant) => (
                      <tr
                        key={grant.id}
                        className={`transition-colors ${
                          grant.status === 'Revoked'
                            ? 'opacity-60 bg-slate-50/40 dark:bg-slate-950/30'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-3.5 px-4">
                          <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {grant.principalName}
                          </p>
                          <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                            {grant.principalType} · {grant.department}
                          </p>
                        </td>
                        <td className="py-3.5 px-4">
                          <p className="font-mono text-slate-900 dark:text-slate-100">
                            {grant.resourceName}
                          </p>
                          <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                            {grant.resourceType} · {grant.accessPath}
                          </p>
                        </td>
                        <td className="py-3.5 px-4">
                          <span
                            className={
                              grant.accessLevel === 'Admin'
                                ? 'text-red-700 dark:text-red-400 font-semibold'
                                : grant.accessLevel === 'Write'
                                  ? 'text-amber-700 dark:text-amber-400 font-medium'
                                  : 'text-slate-700 dark:text-slate-300'
                            }
                          >
                            {grant.accessLevel}
                          </span>
                          <p
                            className="text-slate-500 dark:text-slate-400 mt-0.5 max-w-xs truncate"
                            title={grant.riskNote}
                          >
                            {grant.riskNote}
                          </p>
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <span
                            className={
                              grant.mfaEnabled
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-red-700 dark:text-red-400 font-semibold'
                            }
                          >
                            {grant.mfaEnabled ? 'MFA Verified' : 'MFA Missing'}
                          </span>
                          <span className="block text-slate-500 dark:text-slate-400 tabular-nums mt-0.5">
                            {grant.dormantDays === 0 ? 'Active today' : `${grant.dormantDays}d since use`}
                          </span>
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <span
                            className={
                              grant.status === 'Stale'
                                ? 'text-amber-700 dark:text-amber-400 font-semibold'
                                : grant.status === 'JIT Enforced'
                                  ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                                  : grant.status === 'Revoked'
                                    ? 'text-slate-400 dark:text-slate-500 line-through'
                                    : 'text-slate-800 dark:text-slate-200 font-medium'
                            }
                          >
                            {grant.status}
                          </span>
                        </td>
                        <td className="py-3.5 px-4 text-right whitespace-nowrap">
                          {grant.status === 'Revoked' ? (
                            <span className="text-slate-400 dark:text-slate-500">Access Revoked</span>
                          ) : (
                            <div className="inline-flex items-center gap-2">
                              {!grant.mfaEnabled && grant.principalType === 'IAM User' && (
                                <button
                                  type="button"
                                  onClick={() => onEnforceMfa(grant.id)}
                                  className="px-2.5 py-1.5 font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                                >
                                  Enforce MFA
                                </button>
                              )}
                              {grant.accessLevel === 'Admin' && grant.status === 'Active' && (
                                <button
                                  type="button"
                                  onClick={() => onConvertJit(grant.id)}
                                  className="px-2.5 py-1.5 font-medium text-blue-700 dark:text-blue-400 border border-blue-200 dark:border-blue-800 rounded-md hover:bg-blue-50 dark:hover:bg-blue-950/40 transition-colors whitespace-nowrap"
                                >
                                  Convert to JIT
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => onRevokeGrant(grant.id)}
                                className="px-2.5 py-1.5 font-medium text-red-700 dark:text-red-400 border border-red-200 dark:border-red-900/60 rounded-md hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors whitespace-nowrap"
                              >
                                Revoke
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {subTab === 'multicloud' && (
        <MultiCloudIdentityPanel
          identities={multiCloudIdentities}
          onNormalizeIdentity={onNormalizeMultiCloud}
        />
      )}

      {subTab === 'breakglass' && (
        <BreakGlassPanel
          requests={breakGlassRequests}
          auditLog={breakGlassAuditLog}
          onSubmitRequest={onSubmitBreakGlass}
          onApproveRequest={onApproveBreakGlass}
          onDenyRequest={onDenyBreakGlass}
          onRevokeEarly={onRevokeBreakGlass}
        />
      )}
    </div>
  );
};
