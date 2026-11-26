import React, { useMemo, useState } from 'react';
import { Check, Copy, Lock, Search, ShieldCheck } from 'lucide-react';
import { S3Bucket } from '../types/security';
import {
  buildS3BucketPolicyJson,
  buildS3TerraformSnippet,
} from '../utils/securityEvaluations';

interface S3SecurityViewProps {
  buckets: S3Bucket[];
  initialSelectedId?: string;
  onBlockPublicAccess: (bucketId: string) => void;
  onEnforceKms: (bucketId: string) => void;
  onEnableLoggingVersioning: (bucketId: string) => void;
  onHardenBucketAll: (bucketId: string) => void;
}

export const S3SecurityView: React.FC<S3SecurityViewProps> = ({
  buckets,
  initialSelectedId,
  onBlockPublicAccess,
  onEnforceKms,
  onEnableLoggingVersioning,
  onHardenBucketAll,
}) => {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'All' | S3Bucket['status']>('All');
  const [selectedBucketId, setSelectedBucketId] = useState<string>(
    initialSelectedId && buckets.some((b) => b.id === initialSelectedId)
      ? initialSelectedId
      : buckets[0]?.id ?? ''
  );
  const [codeTab, setCodeTab] = useState<'policy' | 'terraform'>('policy');
  const [copiedCode, setCopiedCode] = useState(false);

  const filteredBuckets = useMemo(() => {
    return buckets.filter((b) => {
      if (statusFilter !== 'All' && b.status !== statusFilter) return false;
      const q = search.trim().toLowerCase();
      if (!q) return true;
      return (
        b.name.toLowerCase().includes(q) ||
        b.region.toLowerCase().includes(q) ||
        b.classification.toLowerCase().includes(q)
      );
    });
  }, [buckets, search, statusFilter]);

  const selectedBucket =
    buckets.find((b) => b.id === selectedBucketId) ?? filteredBuckets[0] ?? buckets[0];

  const statusTextClass = (status: S3Bucket['status']) => {
    switch (status) {
      case 'Exposed':
        return 'text-red-700 dark:text-red-400 font-semibold';
      case 'Misconfigured':
        return 'text-amber-700 dark:text-amber-400 font-semibold';
      case 'Hardened':
        return 'text-emerald-700 dark:text-emerald-400 font-medium';
    }
  };

  const handleCopyCode = () => {
    if (!selectedBucket) return;
    const text =
      codeTab === 'policy'
        ? buildS3BucketPolicyJson(selectedBucket)
        : buildS3TerraformSnippet(selectedBucket);
    navigator.clipboard?.writeText(text);
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 1800);
  };

  return (
    <div className="space-y-6">
      {/* Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search bucket name, region, or data classification..."
            aria-label="Search S3 buckets"
            className="w-full pl-9 pr-3 py-2 text-sm bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg self-start">
          {(['All', 'Exposed', 'Misconfigured', 'Hardened'] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setStatusFilter(tab)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                statusFilter === tab
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {tab}
            </button>
          ))}
        </div>
      </div>

      {/* Main Split: S3 Inventory Table + Hardening Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-6 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                  <th className="py-3 px-4">Bucket &amp; Data Class</th>
                  <th className="py-3 px-4">Public Access</th>
                  <th className="py-3 px-4">Encryption</th>
                  <th className="py-3 px-4">Posture</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {filteredBuckets.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-10 px-4 text-center text-slate-500 dark:text-slate-400">
                      No S3 buckets match the active filter.
                    </td>
                  </tr>
                ) : (
                  filteredBuckets.map((bucket) => {
                    const isSelected = selectedBucket?.id === bucket.id;
                    const isPublic =
                      !bucket.publicAccessBlock ||
                      bucket.hasPublicAcl ||
                      bucket.hasWildcardBucketPolicy;
                    return (
                      <tr
                        key={bucket.id}
                        onClick={() => setSelectedBucketId(bucket.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-amber-50/70 dark:bg-amber-950/20'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-3.5 px-4">
                          <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {bucket.name}
                          </p>
                          <p className="text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                            {bucket.classification} · {bucket.region} · {bucket.sizeTb.toFixed(2)} TB
                          </p>
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <span
                            className={
                              isPublic
                                ? 'text-red-700 dark:text-red-400 font-semibold'
                                : 'text-emerald-700 dark:text-emerald-400'
                            }
                          >
                            {isPublic ? 'Public / Unblocked' : 'Blocked'}
                          </span>
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <span
                            className={
                              bucket.encryption === 'None'
                                ? 'text-red-700 dark:text-red-400 font-semibold'
                                : bucket.encryption === 'SSE-S3'
                                  ? 'text-amber-700 dark:text-amber-400 font-medium'
                                  : 'text-emerald-700 dark:text-emerald-400'
                            }
                          >
                            {bucket.encryption}
                          </span>
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <span className={statusTextClass(bucket.status)}>{bucket.status}</span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* Bucket Remediation & Policy Inspector */}
        {selectedBucket && (
          <section className="xl:col-span-6 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg">
            <div className="p-6 border-b border-slate-200 dark:border-slate-800">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className={statusTextClass(selectedBucket.status)}>
                      {selectedBucket.status}
                    </span>
                    <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                    <span className="text-slate-500 dark:text-slate-400">
                      {selectedBucket.classification}
                    </span>
                    <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                    <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      {selectedBucket.objectCount.toLocaleString()} objects
                    </span>
                  </div>
                  <h2 className="mt-1 font-mono text-base font-semibold text-slate-900 dark:text-slate-50">
                    s3://{selectedBucket.name}
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                    Account {selectedBucket.account} · Region {selectedBucket.region}
                  </p>
                </div>

                {selectedBucket.status !== 'Hardened' ? (
                  <button
                    type="button"
                    onClick={() => onHardenBucketAll(selectedBucket.id)}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    <Lock className="w-3.5 h-3.5" />
                    Harden All Controls
                  </button>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
                    <ShieldCheck className="w-4 h-4" />
                    Bucket Hardened
                  </span>
                )}
              </div>

              {/* Control Checklist Rows */}
              <div className="mt-5 divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800 text-xs">
                <div className="py-3 flex items-center justify-between gap-4">
                  <div>
                    <p className="font-medium text-slate-900 dark:text-slate-100">
                      Block Public Access &amp; Strip Wildcard Policies
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {selectedBucket.publicAccessBlock &&
                      !selectedBucket.hasPublicAcl &&
                      !selectedBucket.hasWildcardBucketPolicy
                        ? 'All public ACLs and wildcard principals are blocked.'
                        : 'Public ACL or Principal "*" allows external object reads.'}
                    </p>
                  </div>
                  {selectedBucket.publicAccessBlock &&
                  !selectedBucket.hasPublicAcl &&
                  !selectedBucket.hasWildcardBucketPolicy ? (
                    <span className="text-emerald-700 dark:text-emerald-400 font-medium whitespace-nowrap">
                      Compliant
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onBlockPublicAccess(selectedBucket.id)}
                      className="px-3 py-1.5 font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                    >
                      Block Public Access
                    </button>
                  )}
                </div>

                <div className="py-3 flex items-center justify-between gap-4">
                  <div>
                    <p className="font-medium text-slate-900 dark:text-slate-100">
                      Customer-Managed Encryption (SSE-KMS)
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      Current setting: {selectedBucket.encryption}
                    </p>
                  </div>
                  {selectedBucket.encryption === 'SSE-KMS' ? (
                    <span className="text-emerald-700 dark:text-emerald-400 font-medium whitespace-nowrap">
                      Compliant
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onEnforceKms(selectedBucket.id)}
                      className="px-3 py-1.5 font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                    >
                      Enforce SSE-KMS
                    </button>
                  )}
                </div>

                <div className="py-3 flex items-center justify-between gap-4">
                  <div>
                    <p className="font-medium text-slate-900 dark:text-slate-100">
                      Object Versioning &amp; Server Access Logging
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      Versioning: {selectedBucket.versioningEnabled ? 'Enabled' : 'Disabled'} · Access Logging:{' '}
                      {selectedBucket.accessLoggingEnabled ? 'Enabled' : 'Disabled'}
                    </p>
                  </div>
                  {selectedBucket.versioningEnabled && selectedBucket.accessLoggingEnabled ? (
                    <span className="text-emerald-700 dark:text-emerald-400 font-medium whitespace-nowrap">
                      Compliant
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onEnableLoggingVersioning(selectedBucket.id)}
                      className="px-3 py-1.5 font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                    >
                      Enable Both
                    </button>
                  )}
                </div>
              </div>
            </div>

            {/* Policy JSON & Terraform Viewer */}
            <div className="p-6">
              <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
                <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setCodeTab('policy')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      codeTab === 'policy'
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    Live Bucket Policy JSON
                  </button>
                  <button
                    type="button"
                    onClick={() => setCodeTab('terraform')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      codeTab === 'terraform'
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    Terraform HCL Patch
                  </button>
                </div>

                <button
                  type="button"
                  onClick={handleCopyCode}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                >
                  {copiedCode ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedCode ? 'Copied' : 'Copy Code'}
                </button>
              </div>

              <pre className="p-4 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto text-slate-800 dark:text-slate-200 max-h-72 leading-relaxed">
                {codeTab === 'policy'
                  ? buildS3BucketPolicyJson(selectedBucket)
                  : buildS3TerraformSnippet(selectedBucket)}
              </pre>
            </div>
          </section>
        )}
      </div>
    </div>
  );
};
