import React, { useEffect, useState } from 'react';
import { Clock, Download, Plus, ShieldCheck } from 'lucide-react';
import {
  BreakGlassAuditEntry,
  BreakGlassRequest,
  CloudProvider,
} from '../data/advancedSecurityData';
import { downloadFile } from '../utils/securityEvaluations';

interface BreakGlassPanelProps {
  requests: BreakGlassRequest[];
  auditLog: BreakGlassAuditEntry[];
  onSubmitRequest: (payload: {
    requester: string;
    targetRole: string;
    provider: CloudProvider;
    incidentTicket: string;
    justification: string;
    durationMinutes: number;
  }) => void;
  onApproveRequest: (requestId: string) => void;
  onDenyRequest: (requestId: string) => void;
  onRevokeEarly: (requestId: string) => void;
}

function formatRemaining(expiresAtMs: number | undefined, nowMs: number): string {
  if (!expiresAtMs) return '—';
  const diffSec = Math.max(0, Math.floor((expiresAtMs - nowMs) / 1000));
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return `${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
}

export const BreakGlassPanel: React.FC<BreakGlassPanelProps> = ({
  requests,
  auditLog,
  onSubmitRequest,
  onApproveRequest,
  onDenyRequest,
  onRevokeEarly,
}) => {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [showForm, setShowForm] = useState(false);

  const [requester, setRequester] = useState('a.kowalski@corp.io');
  const [provider, setProvider] = useState<CloudProvider>('AWS IAM');
  const [targetRole, setTargetRole] = useState('aws:prod-iam-breakglass-admin');
  const [incidentTicket, setIncidentTicket] = useState('INC-4835');
  const [durationMinutes, setDurationMinutes] = useState(30);
  const [justification, setJustification] = useState('');

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!requester.trim() || !targetRole.trim() || !incidentTicket.trim() || !justification.trim()) {
      return;
    }
    onSubmitRequest({
      requester: requester.trim(),
      targetRole: targetRole.trim(),
      provider,
      incidentTicket: incidentTicket.trim().toUpperCase(),
      justification: justification.trim(),
      durationMinutes,
    });
    setJustification('');
    setShowForm(false);
  };

  const handleExportAuditCsv = () => {
    const header = [
      'Audit ID',
      'Timestamp',
      'Request ID',
      'Action',
      'Actor',
      'Target Role',
      'Incident Ticket',
      'Note',
      'Integrity Hash',
    ];
    const rows = auditLog.map((e) => [
      e.id,
      e.timestamp,
      e.requestId,
      e.action,
      e.actor,
      `"${e.targetRole}"`,
      e.incidentTicket,
      `"${e.note.replace(/"/g, '""')}"`,
      e.auditHash,
    ]);
    downloadFile(
      `breakglass-approval-audit-log-${new Date().toISOString().slice(0, 10)}.csv`,
      [header.join(','), ...rows.map((r) => r.join(','))].join('\n'),
      'text/csv;charset=utf-8;'
    );
  };

  const pendingCount = requests.filter((r) => r.status === 'Pending Approval').length;
  const activeCount = requests.filter((r) => r.status === 'Active').length;

  return (
    <div className="space-y-6">
      {/* Summary & Action Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="text-xs text-slate-600 dark:text-slate-400">
          Dual-control ephemeral elevation eliminates standing cloud admin credentials.{' '}
          <span className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
            {pendingCount} pending · {activeCount} active sessions
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleExportAuditCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export Audit Log (CSV)
          </button>
          <button
            type="button"
            onClick={() => setShowForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            {showForm ? 'Close Request Form' : 'New Break-Glass Request'}
          </button>
        </div>
      </div>

      {/* New Ephemeral Elevation Form */}
      {showForm && (
        <form
          onSubmit={handleSubmit}
          className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg p-6 space-y-4"
        >
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
              Request Time-Bound Break-Glass Elevation
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Requires an active incident ticket and peer security approval before ephemeral STS/PIM credentials are minted.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Requester Email
              </label>
              <input
                type="email"
                required
                value={requester}
                onChange={(e) => setRequester(e.target.value)}
                className="w-full px-3 py-2 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Cloud Provider
              </label>
              <select
                value={provider}
                onChange={(e) => {
                  const next = e.target.value as CloudProvider;
                  setProvider(next);
                  if (next === 'AWS IAM') setTargetRole('aws:prod-iam-breakglass-admin');
                  if (next === 'GCP IAM') setTargetRole('gcp:roles/iam.securityAdmin');
                  if (next === 'Azure RBAC') setTargetRole('azure:sub-prod-core-0941/Owner');
                }}
                className="w-full px-3 py-2 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="AWS IAM">AWS IAM</option>
                <option value="GCP IAM">GCP IAM</option>
                <option value="Azure RBAC">Azure RBAC</option>
              </select>
            </div>

            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Incident Ticket &amp; Session TTL
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  required
                  value={incidentTicket}
                  onChange={(e) => setIncidentTicket(e.target.value)}
                  placeholder="INC-4835"
                  className="flex-1 px-3 py-2 font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
                <select
                  value={durationMinutes}
                  onChange={(e) => setDurationMinutes(Number(e.target.value))}
                  aria-label="Session duration"
                  className="px-2.5 py-2 font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                >
                  <option value={15}>15m</option>
                  <option value={30}>30m</option>
                  <option value={60}>60m</option>
                  <option value={120}>120m</option>
                </select>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Target Privileged Role / Scope
              </label>
              <input
                type="text"
                required
                value={targetRole}
                onChange={(e) => setTargetRole(e.target.value)}
                className="w-full px-3 py-2 font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Operational Justification
              </label>
              <input
                type="text"
                required
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                placeholder="Describe production impact requiring temporary elevation..."
                className="w-full px-3 py-2 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors"
            >
              Submit for Peer Approval
            </button>
          </div>
        </form>
      )}

      {/* Active & Pending Break-Glass Requests */}
      <section className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            Ephemeral Break-Glass Queue
          </span>
          <span className="text-slate-500 dark:text-slate-400">
            Auto-revokes upon TTL expiration
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900 text-slate-500 dark:text-slate-400 font-medium">
                <th className="py-3 px-4">Request &amp; Requester</th>
                <th className="py-3 px-4">Target Scope &amp; Justification</th>
                <th className="py-3 px-4">TTL / Countdown</th>
                <th className="py-3 px-4">State</th>
                <th className="py-3 px-4 text-right">Peer Decision</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-stone-200 dark:divide-zinc-800">
              {requests.map((req) => (
                <tr key={req.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors">
                  <td className="py-3.5 px-4 align-top whitespace-nowrap">
                    <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {req.id} · {req.incidentTicket}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {req.requester} · {req.requestedAt}
                    </p>
                  </td>
                  <td className="py-3.5 px-4 align-top">
                    <p className="font-mono font-medium text-slate-900 dark:text-slate-100">
                      {req.targetRole}{' '}
                      <span className="font-sans font-normal text-slate-500 dark:text-slate-400">
                        ({req.provider})
                      </span>
                    </p>
                    <p className="text-slate-600 dark:text-slate-400 mt-0.5 max-w-md">
                      {req.justification}
                    </p>
                  </td>
                  <td className="py-3.5 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                    {req.status === 'Active' ? (
                      <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400 font-semibold">
                        <Clock className="w-3.5 h-3.5" />
                        {formatRemaining(req.expiresAtMs, nowMs)}
                      </span>
                    ) : (
                      <span className="text-slate-600 dark:text-slate-400">
                        {req.durationMinutes}m window
                      </span>
                    )}
                  </td>
                  <td className="py-3.5 px-4 align-top whitespace-nowrap">
                    <span
                      className={
                        req.status === 'Pending Approval'
                          ? 'text-amber-700 dark:text-amber-400 font-semibold'
                          : req.status === 'Active'
                            ? 'text-blue-700 dark:text-blue-400 font-semibold'
                            : req.status === 'Denied' || req.status === 'Revoked'
                              ? 'text-slate-500 dark:text-slate-400'
                              : 'text-emerald-700 dark:text-emerald-400'
                      }
                    >
                      {req.status}
                    </span>
                    {req.approver && (
                      <span className="block text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        by {req.approver}
                      </span>
                    )}
                  </td>
                  <td className="py-3.5 px-4 align-top text-right whitespace-nowrap">
                    {req.status === 'Pending Approval' && (
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onApproveRequest(req.id)}
                          className="px-3 py-1.5 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap"
                        >
                          Approve ({req.durationMinutes}m)
                        </button>
                        <button
                          type="button"
                          onClick={() => onDenyRequest(req.id)}
                          className="px-3 py-1.5 font-medium text-red-700 dark:text-red-400 border border-red-200 dark:border-red-900/60 rounded-md hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors whitespace-nowrap"
                        >
                          Deny
                        </button>
                      </div>
                    )}
                    {req.status === 'Active' && (
                      <button
                        type="button"
                        onClick={() => onRevokeEarly(req.id)}
                        className="px-3 py-1.5 font-medium text-red-700 dark:text-red-400 border border-red-200 dark:border-red-900/60 rounded-md hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors whitespace-nowrap"
                      >
                        Revoke Session Early
                      </button>
                    )}
                    {req.status !== 'Pending Approval' && req.status !== 'Active' && (
                      <span className="text-slate-400 dark:text-slate-500">Closed</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Immutable Approval Audit Log */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-slate-400" />
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              Tamper-Evident Approval Audit Log
            </span>
          </div>
          <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
            {auditLog.length} immutable entries
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900 text-slate-500 dark:text-slate-400 font-medium">
                <th className="py-2.5 px-4">UTC Time &amp; ID</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-4">Actor &amp; Ticket</th>
                <th className="py-2.5 px-4">Audit Detail</th>
                <th className="py-2.5 px-4 text-right">Integrity Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {auditLog.map((entry) => (
                <tr key={entry.id}>
                  <td className="py-3 px-4 font-mono whitespace-nowrap tabular-nums text-slate-700 dark:text-slate-300">
                    {entry.timestamp}
                    <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                      {entry.id} · {entry.requestId}
                    </span>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap font-medium text-slate-900 dark:text-slate-100">
                    {entry.action}
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <span className="font-mono text-slate-900 dark:text-slate-100">{entry.actor}</span>
                    <span className="block font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {entry.incidentTicket}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-slate-600 dark:text-slate-400">
                    <span className="font-mono text-slate-800 dark:text-slate-200">{entry.targetRole}</span> — {entry.note}
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {entry.auditHash}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
