import React, { useMemo, useState } from 'react';
import { Check, Copy, Play, Search, ShieldCheck } from 'lucide-react';
import { IamRole, PolicySimulationResult } from '../types/security';
import {
  buildIamTerraformSnippet,
  simulateIamPolicy,
} from '../utils/securityEvaluations';

interface IamRolesViewProps {
  roles: IamRole[];
  initialSelectedId?: string;
  onApplyLeastPrivilege: (roleId: string) => void;
}

export const IamRolesView: React.FC<IamRolesViewProps> = ({
  roles,
  initialSelectedId,
  onApplyLeastPrivilege,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'All' | IamRole['status']>('All');
  const [selectedRoleId, setSelectedRoleId] = useState<string>(
    initialSelectedId && roles.some((r) => r.id === initialSelectedId)
      ? initialSelectedId
      : roles[0]?.id ?? ''
  );
  const [inspectorTab, setInspectorTab] = useState<'diff' | 'usage' | 'terraform' | 'simulator'>('diff');
  const [copiedTf, setCopiedTf] = useState(false);

  // Policy Simulator state
  const [simAction, setSimAction] = useState('iam:AttachRolePolicy');
  const [simResource, setSimResource] = useState('arn:aws:iam::842901924410:role/prod-ci-cd-deployer');
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(null);

  const filteredRoles = useMemo(() => {
    return roles.filter((role) => {
      const matchesStatus = statusFilter === 'All' || role.status === statusFilter;
      const q = searchQuery.trim().toLowerCase();
      const matchesSearch =
        !q ||
        role.name.toLowerCase().includes(q) ||
        role.arn.toLowerCase().includes(q) ||
        role.attachedPolicies.some((p) => p.toLowerCase().includes(q));
      return matchesStatus && matchesSearch;
    });
  }, [roles, searchQuery, statusFilter]);

  const selectedRole =
    roles.find((r) => r.id === selectedRoleId) ?? filteredRoles[0] ?? roles[0];

  const handleRunSimulation = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedRole) return;
    const result = simulateIamPolicy(selectedRole.currentPolicy, simAction, simResource);
    setSimResult(result);
  };

  const handleCopyTerraform = () => {
    if (!selectedRole) return;
    navigator.clipboard?.writeText(buildIamTerraformSnippet(selectedRole));
    setCopiedTf(true);
    setTimeout(() => setCopiedTf(false), 1800);
  };

  const statusTextClass = (status: IamRole['status']) => {
    switch (status) {
      case 'Over-Permissive':
        return 'text-red-700 dark:text-red-400 font-semibold';
      case 'Review Needed':
        return 'text-amber-700 dark:text-amber-400 font-semibold';
      case 'Least Privilege':
        return 'text-emerald-700 dark:text-emerald-400 font-medium';
    }
  };

  return (
    <div className="space-y-6">
      {/* Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search role name, ARN, or attached policy..."
            aria-label="Search IAM roles"
            className="w-full pl-9 pr-3 py-2 text-sm bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg self-start">
          {(['All', 'Over-Permissive', 'Review Needed', 'Least Privilege'] as const).map((tab) => (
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

      {/* Main Split: Roles Data Grid + Least-Privilege Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: IAM Roles Table */}
        <section className="xl:col-span-6 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                  <th className="py-3 px-4">Role &amp; Environment</th>
                  <th className="py-3 px-4 text-right">Unused</th>
                  <th className="py-3 px-4">Escalation</th>
                  <th className="py-3 px-4">Posture</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200 dark:divide-zinc-800 text-sm">
                {filteredRoles.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-10 px-4 text-center text-xs text-slate-500 dark:text-slate-400">
                      No IAM roles match the active search or status filter.
                    </td>
                  </tr>
                ) : (
                  filteredRoles.map((role) => {
                    const isSelected = selectedRole?.id === role.id;
                    return (
                      <tr
                        key={role.id}
                        onClick={() => {
                          setSelectedRoleId(role.id);
                          setSimResult(null);
                        }}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-amber-50/70 dark:bg-amber-950/20'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-3 px-4">
                          <p className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {role.name}
                          </p>
                          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                            {role.environment} · {role.account} · {role.lastUsed}
                          </p>
                        </td>
                        <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-900 dark:text-slate-100">
                          {role.unusedPermissionsPct.toFixed(1)}%
                          <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                            {role.usedActionsCount}/{role.grantedActionsCount}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-xs">
                          <span
                            className={
                              role.privilegeEscalationRisk === 'High'
                                ? 'text-red-700 dark:text-red-400 font-semibold'
                                : role.privilegeEscalationRisk === 'Medium'
                                  ? 'text-amber-700 dark:text-amber-400 font-medium'
                                  : 'text-slate-500 dark:text-slate-400'
                            }
                          >
                            {role.privilegeEscalationRisk}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-xs whitespace-nowrap">
                          <span className={statusTextClass(role.status)}>{role.status}</span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* Right: Policy Inspector, Least-Privilege Diff, Terraform & Simulator */}
        {selectedRole && (
          <section className="xl:col-span-6 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg">
            <div className="p-6 border-b border-slate-200 dark:border-slate-800">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className={statusTextClass(selectedRole.status)}>{selectedRole.status}</span>
                    <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                    <span className="text-slate-500 dark:text-slate-400">
                      {selectedRole.boundPrincipals} bound principals
                    </span>
                  </div>
                  <h2 className="mt-1 font-mono text-base font-semibold text-slate-900 dark:text-slate-50 break-all">
                    {selectedRole.name}
                  </h2>
                  <p className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400 break-all">
                    {selectedRole.arn}
                  </p>
                </div>

                {selectedRole.status !== 'Least Privilege' ? (
                  <button
                    type="button"
                    onClick={() => {
                      onApplyLeastPrivilege(selectedRole.id);
                      setSimResult(null);
                    }}
                    className="px-4 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    Apply Least-Privilege Policy
                  </button>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
                    <ShieldCheck className="w-4 h-4" />
                    Right-Sized Policy Active
                  </span>
                )}
              </div>

              {selectedRole.escalationVector && selectedRole.status !== 'Least Privilege' && (
                <p className="mt-3 text-xs text-red-700 dark:text-red-400">
                  Escalation path detected: {selectedRole.escalationVector}
                </p>
              )}

              {/* Sub-Navigation Tabs */}
              <div className="mt-5 flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg w-fit max-w-full overflow-x-auto">
                {[
                  { id: 'diff', label: 'Policy Diff' },
                  { id: 'usage', label: '90d CloudTrail Usage' },
                  { id: 'simulator', label: 'Policy Simulator' },
                  { id: 'terraform', label: 'Terraform HCL' },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setInspectorTab(tab.id as typeof inspectorTab)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                      inspectorTab === tab.id
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="p-6">
              {inspectorTab === 'diff' && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                        Current Attached Policy
                      </span>
                      <span className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                        {selectedRole.grantedActionsCount} actions
                      </span>
                    </div>
                    <pre className="p-3.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto text-slate-800 dark:text-slate-200 max-h-80 leading-relaxed">
                      {JSON.stringify(selectedRole.currentPolicy, null, 2)}
                    </pre>
                  </div>

                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                        Recommended Least Privilege
                      </span>
                      <span className="text-xs font-mono text-emerald-700 dark:text-emerald-400 tabular-nums">
                        {selectedRole.usedActionsCount} actions
                      </span>
                    </div>
                    <pre className="p-3.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto text-slate-800 dark:text-slate-200 max-h-80 leading-relaxed">
                      {JSON.stringify(selectedRole.recommendedPolicy, null, 2)}
                    </pre>
                  </div>
                </div>
              )}

              {inspectorTab === 'usage' && (
                <div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
                    Observed CloudTrail API telemetry over the trailing 90 days compared against granted wildcard permissions.
                  </p>
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="py-2 pr-4 font-medium">AWS Service</th>
                        <th className="py-2 px-4 font-medium text-right">90d API Calls</th>
                        <th className="py-2 pl-4 font-medium">Wildcard Grant</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-stone-200 dark:divide-zinc-800">
                      {selectedRole.observedServices.map((svc) => (
                        <tr key={svc.service}>
                          <td className="py-3 pr-4 font-medium text-slate-900 dark:text-slate-100">
                            {svc.service}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                            {svc.calls90d.toLocaleString()}
                          </td>
                          <td className="py-3 pl-4">
                            <span
                              className={
                                svc.grantedWildcard && selectedRole.status !== 'Least Privilege'
                                  ? 'text-red-700 dark:text-red-400 font-medium'
                                  : 'text-emerald-700 dark:text-emerald-400'
                              }
                            >
                              {svc.grantedWildcard && selectedRole.status !== 'Least Privilege'
                                ? 'Wildcard (*) Granted'
                                : 'Scoped'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {inspectorTab === 'simulator' && (
                <div className="space-y-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Evaluate an AWS API call against <span className="font-mono text-slate-800 dark:text-slate-200">{selectedRole.name}</span>&apos;s live active policy document using explicit-deny precedence.
                  </p>
                  <form onSubmit={handleRunSimulation} className="space-y-3">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          API Action
                        </label>
                        <input
                          type="text"
                          value={simAction}
                          onChange={(e) => setSimAction(e.target.value)}
                          placeholder="e.g. s3:DeleteBucket"
                          className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          Target Resource ARN
                        </label>
                        <input
                          type="text"
                          value={simResource}
                          onChange={(e) => setSimResource(e.target.value)}
                          placeholder="arn:aws:s3:::prod-billing-ledger/*"
                          className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                        <span>Quick tests:</span>
                        {[
                          { a: 'iam:AttachRolePolicy', r: '*' },
                          { a: 's3:GetObject', r: 'arn:aws:s3:::prod-release-artifacts/build.zip' },
                          { a: 'secretsmanager:GetSecretValue', r: '*' },
                        ].map((preset) => (
                          <button
                            key={preset.a}
                            type="button"
                            onClick={() => {
                              setSimAction(preset.a);
                              setSimResource(preset.r);
                              setSimResult(simulateIamPolicy(selectedRole.currentPolicy, preset.a, preset.r));
                            }}
                            className="font-mono text-[11px] text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                          >
                            {preset.a}
                          </button>
                        ))}
                      </div>
                      <button
                        type="submit"
                        className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
                      >
                        <Play className="w-3.5 h-3.5" />
                        Run Simulation
                      </button>
                    </div>
                  </form>

                  {simResult && (
                    <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950">
                      <div className="flex items-center justify-between text-xs">
                        <span
                          className={
                            simResult.decision === 'Allowed'
                              ? 'text-amber-700 dark:text-amber-400 font-semibold'
                              : 'text-emerald-700 dark:text-emerald-400 font-semibold'
                          }
                        >
                          Decision: {simResult.decision}
                        </span>
                        {simResult.matchedSid && (
                          <span className="font-mono text-slate-500 dark:text-slate-400">
                            Statement: {simResult.matchedSid}
                          </span>
                        )}
                      </div>
                      <p className="mt-1.5 text-xs text-slate-700 dark:text-slate-300">
                        {simResult.reason}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {inspectorTab === 'terraform' && (
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs text-slate-500 dark:text-slate-400">
                      Exportable Infrastructure-as-Code patch for CI/CD policy enforcement
                    </span>
                    <button
                      type="button"
                      onClick={handleCopyTerraform}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                    >
                      {copiedTf ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedTf ? 'Copied HCL' : 'Copy Terraform'}
                    </button>
                  </div>
                  <pre className="p-4 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto text-slate-800 dark:text-slate-200 max-h-80 leading-relaxed">
                    {buildIamTerraformSnippet(selectedRole)}
                  </pre>
                </div>
              )}
            </div>
          </section>
        )}
      </div>
    </div>
  );
};
