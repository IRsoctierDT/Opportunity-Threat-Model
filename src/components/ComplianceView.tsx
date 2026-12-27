import React, { useMemo, useState } from 'react';
import { Download, FileText, X } from 'lucide-react';
import {
  ComplianceControlResult,
  ComplianceFramework,
  NavSection,
} from '../types/security';
import {
  downloadFile,
  exportComplianceCsv,
} from '../utils/securityEvaluations';

interface ComplianceViewProps {
  controls: ComplianceControlResult[];
  onNavigate: (section: NavSection) => void;
}

const FRAMEWORKS: ComplianceFramework[] = [
  'CIS AWS v3.0',
  'SOC 2 Type II',
  'ISO 27001',
  'NIST 800-53',
];

export const ComplianceView: React.FC<ComplianceViewProps> = ({
  controls,
  onNavigate,
}) => {
  const [activeFramework, setActiveFramework] = useState<'All' | ComplianceFramework>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | 'Failing' | 'Passing'>('All');
  const [showSummaryModal, setShowSummaryModal] = useState(false);

  const frameworkStats = useMemo(() => {
    return FRAMEWORKS.map((fw) => {
      const items = controls.filter((c) => c.framework === fw);
      const passing = items.filter((c) => c.status === 'Passing').length;
      const pct = items.length > 0 ? Math.round((passing / items.length) * 100) : 100;
      return { framework: fw, passing, total: items.length, pct };
    });
  }, [controls]);

  const filteredControls = useMemo(() => {
    return controls.filter((c) => {
      if (activeFramework !== 'All' && c.framework !== activeFramework) return false;
      if (statusFilter !== 'All' && c.status !== statusFilter) return false;
      return true;
    });
  }, [controls, activeFramework, statusFilter]);

  const handleExportJson = () => {
    const payload = {
      generatedAt: new Date().toISOString(),
      accountScope: ['8429-0192-4410', '3104-8821-0049'],
      frameworkSummaries: frameworkStats,
      controls: filteredControls,
    };
    downloadFile(
      `opportunity-threat-model-evidence-bundle-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(payload, null, 2),
      'application/json'
    );
  };

  const totalPassing = controls.filter((c) => c.status === 'Passing').length;
  const overallPct = controls.length > 0 ? ((totalPassing / controls.length) * 100).toFixed(1) : '100.0';

  return (
    <div className="space-y-6">
      {/* Framework Readiness Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        {frameworkStats.map((fw) => {
          const isSelected = activeFramework === fw.framework;
          return (
            <button
              key={fw.framework}
              type="button"
              onClick={() =>
                setActiveFramework(isSelected ? 'All' : fw.framework)
              }
              className={`p-5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-inset ${
                isSelected
                  ? 'bg-amber-50/70 dark:bg-amber-950/20'
                  : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  {fw.framework}
                </span>
                <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  {fw.passing}/{fw.total}
                </span>
              </div>
              <p className="mt-2 text-2xl font-display font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
                {fw.pct}%
              </p>
              <div className="mt-3 h-1.5 w-full bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                <div
                  style={{ width: `${fw.pct}%` }}
                  className={`h-full transition-all duration-300 ${
                    fw.pct === 100
                      ? 'bg-emerald-600 dark:bg-emerald-500'
                      : fw.pct >= 60
                        ? 'bg-amber-500 dark:bg-amber-400'
                        : 'bg-amber-600 dark:bg-amber-500'
                  }`}
                />
              </div>
            </button>
          );
        })}
      </section>

      {/* Filters & Real Export Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            {(['All', 'Failing', 'Passing'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  statusFilter === st
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {st} Controls
              </button>
            ))}
          </div>

          {activeFramework !== 'All' && (
            <button
              type="button"
              onClick={() => setActiveFramework('All')}
              className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
            >
              Show All Frameworks
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowSummaryModal(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <FileText className="w-3.5 h-3.5" />
            Executive Summary
          </button>
          <button
            type="button"
            onClick={() => exportComplianceCsv(filteredControls)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Download CSV
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export Evidence JSON
          </button>
        </div>
      </div>

      {/* Compliance Control Table */}
      <section className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                <th className="py-3 px-4">Control</th>
                <th className="py-3 px-4">Requirement &amp; Remediation Guidance</th>
                <th className="py-3 px-4 text-right">Failing Assets</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {filteredControls.map((ctrl) => (
                <tr
                  key={ctrl.id}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <td className="py-3.5 px-4 whitespace-nowrap align-top">
                    <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {ctrl.controlCode}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {ctrl.framework}
                    </p>
                  </td>
                  <td className="py-3.5 px-4 align-top">
                    <p className="font-medium text-slate-900 dark:text-slate-100">
                      {ctrl.title}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {ctrl.category} · {ctrl.remediationHint}
                    </p>
                  </td>
                  <td className="py-3.5 px-4 text-right font-mono tabular-nums whitespace-nowrap align-top text-slate-800 dark:text-slate-200">
                    {ctrl.affectedCount} / {ctrl.totalEvaluated}
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap align-top">
                    <span
                      className={
                        ctrl.status === 'Passing'
                          ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                          : 'text-red-700 dark:text-red-400 font-semibold'
                      }
                    >
                      {ctrl.status}
                    </span>
                  </td>
                  <td className="py-3.5 px-4 text-right whitespace-nowrap align-top">
                    <button
                      type="button"
                      onClick={() => onNavigate(ctrl.linkedModule)}
                      className="px-3 py-1.5 font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                    >
                      {ctrl.status === 'Failing' ? 'Remediate' : 'Inspect'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Executive Summary Audit Modal */}
      {showSummaryModal && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="exec-summary-title"
        >
          <div className="w-full max-w-2xl bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div>
                <h2
                  id="exec-summary-title"
                  className="text-base font-semibold text-slate-900 dark:text-slate-50"
                >
                  Executive Cloud Security &amp; Compliance Summary
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Accounts 8429-0192-4410 &amp; 3104-8821-0049 · Generated {new Date().toLocaleDateString()}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowSummaryModal(false)}
                aria-label="Close summary modal"
                className="p-2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 rounded-md"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 space-y-5 text-sm text-slate-700 dark:text-slate-300 max-h-[70vh] overflow-y-auto">
              <div className="flex items-baseline justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
                <span>Aggregate Continuous Compliance Rate</span>
                <span className="text-2xl font-display font-semibold text-slate-900 dark:text-slate-50 tabular-nums">
                  {overallPct}% ({totalPassing}/{controls.length} Passing)
                </span>
              </div>

              <div className="grid grid-cols-2 gap-4 text-xs">
                {frameworkStats.map((fw) => (
                  <div
                    key={fw.framework}
                    className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800"
                  >
                    <p className="font-semibold text-slate-900 dark:text-slate-100">
                      {fw.framework}
                    </p>
                    <p className="mt-1 font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                      {fw.pct}% passing · {fw.total - fw.passing} failing controls
                    </p>
                  </div>
                ))}
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-2">
                  Open Compliance Gaps Requiring Evidence Sign-Off
                </h3>
                {controls.filter((c) => c.status === 'Failing').length === 0 ? (
                  <p className="text-xs text-emerald-700 dark:text-emerald-400">
                    Zero open control failures across all four compliance frameworks. Ready for auditor export.
                  </p>
                ) : (
                  <ul className="space-y-2 text-xs">
                    {controls
                      .filter((c) => c.status === 'Failing')
                      .slice(0, 6)
                      .map((c) => (
                        <li key={c.id} className="text-slate-600 dark:text-slate-400">
                          <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {c.framework} {c.controlCode}
                          </span>{' '}
                          — {c.title} ({c.affectedCount} failing)
                        </li>
                      ))}
                  </ul>
                )}
              </div>
            </div>

            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowSummaryModal(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                Close
              </button>
              <button
                type="button"
                onClick={() => {
                  exportComplianceCsv(controls);
                  setShowSummaryModal(false);
                }}
                className="px-4 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors"
              >
                Download Audit CSV
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
