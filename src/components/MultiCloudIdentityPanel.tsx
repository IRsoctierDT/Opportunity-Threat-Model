import React, { useMemo, useState } from 'react';
import { Globe, ShieldCheck } from 'lucide-react';
import {
  CloudProvider,
  MultiCloudIdentity,
  NormalizedPrivilegeTier,
} from '../data/advancedSecurityData';

interface MultiCloudIdentityPanelProps {
  identities: MultiCloudIdentity[];
  onNormalizeIdentity: (identityId: string) => void;
}

export const MultiCloudIdentityPanel: React.FC<MultiCloudIdentityPanelProps> = ({
  identities,
  onNormalizeIdentity,
}) => {
  const [providerFilter, setProviderFilter] = useState<'All' | CloudProvider>('All');
  const [tierFilter, setTierFilter] = useState<'All' | NormalizedPrivilegeTier>('All');
  const [selectedId, setSelectedId] = useState<string>(identities[0]?.id ?? '');

  const filtered = useMemo(() => {
    return identities.filter((item) => {
      if (providerFilter !== 'All' && item.provider !== providerFilter) return false;
      if (tierFilter !== 'All' && item.normalizedTier !== tierFilter) return false;
      return true;
    });
  }, [identities, providerFilter, tierFilter]);

  const selected =
    identities.find((i) => i.id === selectedId) ?? filtered[0] ?? identities[0];

  const tierClass = (tier: NormalizedPrivilegeTier) => {
    switch (tier) {
      case 'Full Admin':
      case 'Privilege Escalation':
        return 'text-red-700 dark:text-red-400 font-semibold';
      case 'Secrets Access':
      case 'Data Write':
        return 'text-amber-700 dark:text-amber-400 font-medium';
      case 'Read Only':
        return 'text-emerald-700 dark:text-emerald-400 font-medium';
    }
  };

  return (
    <div className="space-y-6">
      {/* Provider & Canonical Privilege Filters */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg self-start">
          {(['All', 'AWS IAM', 'GCP IAM', 'Azure RBAC'] as const).map((prov) => (
            <button
              key={prov}
              type="button"
              onClick={() => setProviderFilter(prov)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                providerFilter === prov
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {prov === 'All' ? 'All Clouds' : prov}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg overflow-x-auto max-w-full">
          {(['All', 'Full Admin', 'Privilege Escalation', 'Secrets Access', 'Read Only'] as const).map(
            (tier) => (
              <button
                key={tier}
                type="button"
                onClick={() => setTierFilter(tier)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  tierFilter === tier
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {tier === 'All' ? 'All Privilege Tiers' : tier}
              </button>
            )
          )}
        </div>
      </div>

      {/* Main Split: Unified Multi-Cloud Inventory + Cross-Cloud Role Equivalence Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900 text-slate-500 dark:text-slate-400 font-medium">
                  <th className="py-3 px-4">Canonical Identity &amp; Cloud</th>
                  <th className="py-3 px-4">Native Role Binding</th>
                  <th className="py-3 px-4">Normalized Tier</th>
                  <th className="py-3 px-4 text-right">Unused</th>
                  <th className="py-3 px-4">Posture</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200 dark:divide-zinc-800">
                {filtered.map((item) => {
                  const isSelected = selected?.id === item.id;
                  return (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedId(item.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-amber-50/70 dark:bg-amber-950/20'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-3.5 px-4 align-top">
                        <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {item.canonicalIdentity}
                        </p>
                        <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                          {item.provider} · {item.accountScope}
                        </p>
                      </td>
                      <td className="py-3.5 px-4 align-top">
                        <p className="font-mono text-slate-800 dark:text-slate-200">
                          {item.nativeRoleBinding}
                        </p>
                        <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 truncate max-w-[200px]">
                          {item.nativePrincipal}
                        </p>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap align-top">
                        <span className={tierClass(item.normalizedTier)}>
                          {item.normalizedTier}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums align-top text-slate-800 dark:text-slate-200">
                        {item.unusedEntitlementPct.toFixed(1)}%
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap align-top">
                        <span
                          className={
                            item.status === 'Normalized'
                              ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                              : item.status === 'Drift Detected'
                                ? 'text-amber-700 dark:text-amber-400 font-semibold'
                                : 'text-red-700 dark:text-red-400 font-semibold'
                          }
                        >
                          {item.status}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        {/* Cross-Cloud Equivalence & Normalization Inspector */}
        {selected && (
          <section className="xl:col-span-5 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg p-6">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 text-xs">
                  <Globe className="w-3.5 h-3.5 text-slate-400" />
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    {selected.provider}
                  </span>
                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                  <span className={tierClass(selected.normalizedTier)}>
                    {selected.normalizedTier}
                  </span>
                </div>
                <h3 className="mt-1.5 font-mono text-base font-semibold text-slate-900 dark:text-slate-50">
                  {selected.canonicalIdentity}
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Owner: {selected.ownerTeam} · {selected.accountScope}
                </p>
              </div>

              {selected.status !== 'Normalized' ? (
                <button
                  type="button"
                  onClick={() => onNormalizeIdentity(selected.id)}
                  className="px-3.5 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  Normalize to Least Privilege
                </button>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
                  <ShieldCheck className="w-4 h-4" />
                  Normalized
                </span>
              )}
            </div>

            <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800">
              <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-3">
                Cross-Cloud Privilege Equivalence Map
              </p>
              <dl className="divide-y divide-stone-200 dark:divide-zinc-800 border border-slate-200 dark:border-slate-800 rounded-md text-xs">
                <div className="px-3.5 py-2.5 flex justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400 font-medium">AWS IAM Equivalent</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right">
                    {selected.equivalentMappings.aws}
                  </dd>
                </div>
                <div className="px-3.5 py-2.5 flex justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400 font-medium">GCP IAM Equivalent</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right">
                    {selected.equivalentMappings.gcp}
                  </dd>
                </div>
                <div className="px-3.5 py-2.5 flex justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400 font-medium">Azure RBAC Equivalent</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right">
                    {selected.equivalentMappings.azure}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs space-y-2">
              <p className="font-semibold text-slate-900 dark:text-slate-100">
                Recommended Target Binding
              </p>
              <p className="font-mono text-emerald-700 dark:text-emerald-400">
                {selected.recommendedBinding}
              </p>
              <p className="text-slate-500 dark:text-slate-400">
                Workload Identity / MFA Assurance:{' '}
                <span className="text-slate-800 dark:text-slate-200 font-medium">
                  {selected.mfaOrWorkloadIdentity
                    ? 'OIDC / Hardware MFA Verified'
                    : 'Static Service Principal Secret — Migrate to Workload Identity Federation'}
                </span>
              </p>
            </div>
          </section>
        )}
      </div>
    </div>
  );
};
