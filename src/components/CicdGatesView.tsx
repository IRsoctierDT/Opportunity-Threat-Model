import React, { useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  GitPullRequest,
  RefreshCw,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import {
  GITHUB_ACTIONS_GATE_YAML,
  OPA_REGO_POLICY_SNIPPET,
  TerraformDriftItem,
  TerraformPrGate,
} from '../data/advancedSecurityData';

interface CicdGatesViewProps {
  pullRequests: TerraformPrGate[];
  driftItems: TerraformDriftItem[];
  onPatchAndRerunPr: (prId: string) => void;
  onReconcileDrift: (driftId: string) => void;
}

export const CicdGatesView: React.FC<CicdGatesViewProps> = ({
  pullRequests,
  driftItems,
  onPatchAndRerunPr,
  onReconcileDrift,
}) => {
  const [activeTab, setActiveTab] = useState<'gates' | 'drift' | 'policies'>('gates');
  const [selectedPrId, setSelectedPrId] = useState<string>(pullRequests[0]?.id ?? '');
  const [policyDocTab, setPolicyDocTab] = useState<'rego' | 'github'>('rego');
  const [copiedPolicy, setCopiedPolicy] = useState(false);

  const selectedPr =
    pullRequests.find((pr) => pr.id === selectedPrId) ?? pullRequests[0];

  const blockedPrCount = pullRequests.filter((p) => p.gateStatus === 'Blocked').length;
  const activeDriftCount = driftItems.filter((d) => d.status === 'Drifted').length;
  const totalChecks = pullRequests.reduce((sum, pr) => sum + pr.findings.length, 0);
  const passedChecks = pullRequests.reduce(
    (sum, pr) => sum + pr.findings.filter((f) => f.passed).length,
    0
  );

  const handleCopyPolicy = () => {
    const content =
      policyDocTab === 'rego' ? OPA_REGO_POLICY_SNIPPET : GITHUB_ACTIONS_GATE_YAML;
    navigator.clipboard?.writeText(content);
    setCopiedPolicy(true);
    setTimeout(() => setCopiedPolicy(false), 1800);
  };

  return (
    <div className="space-y-6">
      {/* Top KPI Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-stone-200 dark:divide-zinc-800">
        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Blocked Terraform PRs
          </p>
          <p className="mt-2 text-3xl font-display font-semibold text-red-700 dark:text-red-400 tabular-nums">
            {blockedPrCount}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Prevented before merge via Checkov &amp; OPA
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Active Cloud Drift Items
          </p>
          <p className="mt-2 text-3xl font-display font-semibold text-amber-700 dark:text-amber-400 tabular-nums">
            {activeDriftCount}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Out-of-band console edits diverging from Git
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Policy Gate Pass Rate
          </p>
          <p className="mt-2 text-3xl font-display font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
            {totalChecks > 0 ? Math.round((passedChecks / totalChecks) * 100) : 100}%
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {passedChecks} of {totalChecks} Checkov &amp; OPA checks passing
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Enforced Guardrail Engines
          </p>
          <p className="mt-2 text-base font-display font-semibold text-slate-900 dark:text-slate-50">
            Checkov · OPA / Conftest
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Runs on every PR + 30m scheduled drift scan
          </p>
        </div>
      </section>

      {/* Sub-view Switcher */}
      <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg self-start w-fit max-w-full overflow-x-auto">
        {[
          { id: 'gates', label: `PR Policy Gates (${pullRequests.length})` },
          { id: 'drift', label: `Live Cloud Drift (${activeDriftCount})` },
          { id: 'policies', label: 'OPA Rego & CI Workflow' },
        ].map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id as typeof activeTab)}
            className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              activeTab === tab.id
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1: PRE-MERGE CHECKOV & OPA POLICY GATES */}
      {activeTab === 'gates' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* PR List */}
          <section className="xl:col-span-5 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Terraform Pull Requests
              </span>
              <span className="text-slate-500 dark:text-slate-400">
                Pre-merge enforcement
              </span>
            </div>
            <ul className="divide-y divide-stone-200 dark:divide-zinc-800">
              {pullRequests.map((pr) => {
                const isSelected = selectedPr?.id === pr.id;
                const failingCount = pr.findings.filter((f) => !f.passed).length;
                return (
                  <li key={pr.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedPrId(pr.id)}
                      className={`w-full px-5 py-4 text-left transition-colors ${
                        isSelected
                          ? 'bg-amber-50/70 dark:bg-amber-950/20'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2">
                          <GitPullRequest className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            #{pr.prNumber}
                          </span>
                          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                          <span className="font-mono text-slate-500 dark:text-slate-400 truncate max-w-[160px]">
                            {pr.branch}
                          </span>
                        </div>
                        <span
                          className={
                            pr.gateStatus === 'Passed'
                              ? 'text-emerald-700 dark:text-emerald-400 font-semibold whitespace-nowrap'
                              : 'text-red-700 dark:text-red-400 font-semibold whitespace-nowrap'
                          }
                        >
                          {pr.gateStatus === 'Passed'
                            ? 'Merge Ready'
                            : `Blocked (${failingCount})`}
                        </span>
                      </div>
                      <p className="mt-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                        {pr.title}
                      </p>
                      <p className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {pr.terraformFile} · {pr.author} · {pr.updatedAt}
                      </p>
                    </button>
                  </li>
                );
              })}
            </ul>
          </section>

          {/* PR Gate Findings & HCL Patch Inspector */}
          {selectedPr && (
            <section className="xl:col-span-7 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg">
              <div className="p-6 border-b border-slate-200 dark:border-slate-800">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2 text-xs">
                      <span
                        className={
                          selectedPr.gateStatus === 'Passed'
                            ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                            : 'text-red-700 dark:text-red-400 font-semibold'
                        }
                      >
                        {selectedPr.gateStatus === 'Passed'
                          ? 'Policy Gate Passed'
                          : 'Merge Blocked by Policy Gate'}
                      </span>
                      <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                      <span className="font-mono text-slate-500 dark:text-slate-400">
                        PR #{selectedPr.prNumber} ({selectedPr.terraformFile})
                      </span>
                    </div>
                    <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-50">
                      {selectedPr.title}
                    </h2>
                  </div>

                  {selectedPr.gateStatus === 'Blocked' ? (
                    <button
                      type="button"
                      onClick={() => onPatchAndRerunPr(selectedPr.id)}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 text-stone-950 rounded-md transition-colors whitespace-nowrap shrink-0"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Auto-Patch HCL &amp; Re-Run Gate
                    </button>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
                      <CheckCircle2 className="w-4 h-4" />
                      All Checks Passing
                    </span>
                  )}
                </div>

                {/* Checkov & OPA Rule Breakdown */}
                <ul className="mt-5 divide-y divide-stone-200 dark:divide-zinc-800 border-t border-slate-200 dark:border-slate-800 text-xs">
                  {selectedPr.findings.map((finding) => (
                    <li key={finding.id} className="py-3 flex items-start justify-between gap-4">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {finding.engine} · {finding.ruleId}
                          </span>
                          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                          <span className="font-mono text-slate-500 dark:text-slate-400">
                            {finding.resourceAddress}
                          </span>
                        </div>
                        <p className="mt-1 text-slate-600 dark:text-slate-400">
                          {finding.message}
                        </p>
                      </div>
                      <span
                        className={`whitespace-nowrap shrink-0 font-semibold ${
                          finding.passed
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : finding.severity === 'Critical'
                              ? 'text-red-700 dark:text-red-400'
                              : 'text-amber-700 dark:text-amber-400'
                        }`}
                      >
                        {finding.passed ? 'Passed' : `Failed (${finding.severity})`}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* Active Terraform HCL Preview */}
              <div className="p-6">
                <div className="flex items-center justify-between mb-2 text-xs">
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    {selectedPr.gateStatus === 'Passed'
                      ? 'Compliant Terraform Configuration (Verified)'
                      : 'Submitted Terraform Diff (Violations Detected)'}
                  </span>
                  <span className="font-mono text-slate-500 dark:text-slate-400">
                    {selectedPr.terraformFile}
                  </span>
                </div>
                <pre className="p-4 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto text-slate-800 dark:text-slate-200 max-h-72 leading-relaxed">
                  {selectedPr.gateStatus === 'Passed'
                    ? selectedPr.patchedHcl
                    : selectedPr.currentHcl}
                </pre>
              </div>
            </section>
          )}
        </div>
      )}

      {/* TAB 2: LIVE CLOUD DRIFT DETECTION */}
      {activeTab === 'drift' && (
        <section className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Terraform State vs. Live Cloud Drift
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Detects manual AWS Console or CLI modifications that bypass Git pull request reviews.
              </p>
            </div>
            <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {activeDriftCount} active drifts
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900 text-slate-500 dark:text-slate-400 font-medium">
                  <th className="py-3 px-4">Resource &amp; Provider</th>
                  <th className="py-3 px-4">Git State (Expected)</th>
                  <th className="py-3 px-4">Live Cloud (Actual)</th>
                  <th className="py-3 px-4">Changed By</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200 dark:divide-zinc-800">
                {driftItems.map((item) => (
                  <tr
                    key={item.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-3.5 px-4 align-top">
                      <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {item.resourceAddress}
                      </p>
                      <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                        {item.provider} · {item.account} · attr: <span className="font-mono">{item.attribute}</span>
                      </p>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-emerald-700 dark:text-emerald-400 align-top">
                      {item.gitExpected}
                    </td>
                    <td className="py-3.5 px-4 font-mono align-top">
                      <span
                        className={
                          item.status === 'Reconciled'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-red-700 dark:text-red-400 font-semibold'
                        }
                      >
                        {item.status === 'Reconciled' ? item.gitExpected : item.liveActual}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 align-top">
                      <p className="font-mono text-slate-800 dark:text-slate-200">{item.changedBy}</p>
                      <p className="text-slate-500 dark:text-slate-400 mt-0.5">{item.detectedAt}</p>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap align-top">
                      <span
                        className={
                          item.status === 'Reconciled'
                            ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                            : item.severity === 'Critical'
                              ? 'text-red-700 dark:text-red-400 font-semibold'
                              : 'text-amber-700 dark:text-amber-400 font-semibold'
                        }
                      >
                        {item.status}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap align-top">
                      {item.status === 'Drifted' ? (
                        <button
                          type="button"
                          onClick={() => onReconcileDrift(item.id)}
                          className="px-3 py-1.5 font-medium bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 text-stone-950 rounded-md transition-colors whitespace-nowrap"
                        >
                          Reconcile to Git
                        </button>
                      ) : (
                        <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                          In Sync
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* TAB 3: OPA REGO & GITHUB ACTIONS POLICY CODE */}
      {activeTab === 'policies' && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
          <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
              <button
                type="button"
                onClick={() => setPolicyDocTab('rego')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  policyDocTab === 'rego'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                policy/iam_guardrails.rego
              </button>
              <button
                type="button"
                onClick={() => setPolicyDocTab('github')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  policyDocTab === 'github'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Terminal className="w-3.5 h-3.5" />
                .github/workflows/terraform-security-gate.yml
              </button>
            </div>

            <button
              type="button"
              onClick={handleCopyPolicy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
            >
              {copiedPolicy ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedPolicy ? 'Copied' : 'Copy File'}
            </button>
          </div>

          <pre className="mt-4 p-4 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto text-slate-800 dark:text-slate-200 leading-relaxed">
            {policyDocTab === 'rego' ? OPA_REGO_POLICY_SNIPPET : GITHUB_ACTIONS_GATE_YAML}
          </pre>
        </section>
      )}
    </div>
  );
};
