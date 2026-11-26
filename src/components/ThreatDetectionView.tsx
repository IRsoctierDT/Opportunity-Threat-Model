import React, { useMemo, useState } from 'react';
import { Bell, Pause, Play, Plus, ShieldAlert } from 'lucide-react';
import {
  AlertRoute,
  NavSection,
  Severity,
  ThreatAlert,
} from '../types/security';
import {
  ThreatHeatmap,
  mapAlertToResourceGroup,
} from './ThreatHeatmap';

interface ThreatDetectionViewProps {
  alerts: ThreatAlert[];
  routes: AlertRoute[];
  streamActive: boolean;
  onToggleStream: () => void;
  onSimulateAlert: () => void;
  onUpdateAlertStatus: (alertId: string, status: ThreatAlert['status']) => void;
  onToggleRoute: (routeId: string) => void;
  onNavigate: (section: NavSection) => void;
}

function severityTextClass(severity: Severity): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-700 dark:text-red-400 font-semibold';
    case 'High':
      return 'text-amber-700 dark:text-amber-400 font-semibold';
    case 'Medium':
      return 'text-slate-700 dark:text-slate-300 font-medium';
    case 'Low':
      return 'text-slate-500 dark:text-slate-400';
  }
}

export const ThreatDetectionView: React.FC<ThreatDetectionViewProps> = ({
  alerts,
  routes,
  streamActive,
  onToggleStream,
  onSimulateAlert,
  onUpdateAlertStatus,
  onToggleRoute,
  onNavigate,
}) => {
  const [severityFilter, setSeverityFilter] = useState<'All' | Severity>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | ThreatAlert['status']>('All');
  const [selectedResourceGroup, setSelectedResourceGroup] = useState<string | null>(null);
  const [selectedAlertId, setSelectedAlertId] = useState<string>(alerts[0]?.id ?? '');

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (severityFilter !== 'All' && a.severity !== severityFilter) return false;
      if (statusFilter !== 'All' && a.status !== statusFilter) return false;
      if (selectedResourceGroup && mapAlertToResourceGroup(a) !== selectedResourceGroup) {
        return false;
      }
      return true;
    });
  }, [alerts, severityFilter, statusFilter, selectedResourceGroup]);

  const selectedAlert =
    alerts.find((a) => a.id === selectedAlertId) ?? filteredAlerts[0] ?? alerts[0];

  return (
    <div className="space-y-6">
      {/* D3.js Time-of-Day x Resource Impact Heatmap */}
      <ThreatHeatmap
        alerts={alerts}
        selectedResourceGroup={selectedResourceGroup}
        onSelectResourceGroup={setSelectedResourceGroup}
      />

      {/* Live Stream Controls & Filters */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            {(['All', 'Critical', 'High', 'Medium'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  severityFilter === sev
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            {(['All', 'Open', 'Investigating', 'Mitigated'] as const).map((st) => (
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
                {st}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onToggleStream}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            {streamActive ? (
              <>
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" aria-hidden="true" />
                <Pause className="w-3.5 h-3.5" />
                Pause Live Stream
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" />
                Resume Live Stream
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onSimulateAlert}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            Inject Test Detection
          </button>
        </div>
      </div>

      {/* Main Split: Alert Feed + Triage Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Real-Time Threat Event Stream */}
        <section className="xl:col-span-7 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              CloudTrail &amp; Runtime Detections
            </span>
            <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              {filteredAlerts.length} events shown
            </span>
          </div>

          {filteredAlerts.length === 0 ? (
            <div className="p-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No threat alerts match the active severity or status filters.
            </div>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800">
              {filteredAlerts.map((alert) => {
                const isSelected = selectedAlert?.id === alert.id;
                return (
                  <li key={alert.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedAlertId(alert.id)}
                      className={`w-full px-5 py-4 text-left transition-colors ${
                        isSelected
                          ? 'bg-amber-50/70 dark:bg-amber-950/20'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2">
                          <span className={severityTextClass(alert.severity)}>
                            {alert.severity}
                          </span>
                          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                          <span className="font-mono text-slate-500 dark:text-slate-400">
                            {alert.id}
                          </span>
                          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                          <span
                            className={
                              alert.status === 'Mitigated'
                                ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                                : alert.status === 'Investigating'
                                  ? 'text-blue-700 dark:text-blue-400 font-medium'
                                  : 'text-slate-700 dark:text-slate-300 font-medium'
                            }
                          >
                            {alert.status}
                          </span>
                        </div>
                        <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          {alert.timestamp}
                        </span>
                      </div>

                      <p className="mt-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                        {alert.title}
                      </p>
                      <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400 truncate">
                        {alert.eventName} · {alert.actorPrincipal} · {alert.sourceIp} ({alert.sourceLocation})
                      </p>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* Right: Alert Forensic Details & Routing Channels */}
        <div className="xl:col-span-5 space-y-6">
          {selectedAlert && (
            <section className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg p-6">
              <div className="flex items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-slate-400" />
                  <span className={severityTextClass(selectedAlert.severity)}>
                    {selectedAlert.severity} Alert
                  </span>
                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                  <span className="font-mono text-slate-500 dark:text-slate-400">
                    {selectedAlert.id}
                  </span>
                </div>
                <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  {selectedAlert.timestamp}
                </span>
              </div>

              <h2 className="mt-2 text-base font-semibold text-slate-900 dark:text-slate-50">
                {selectedAlert.title}
              </h2>
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {selectedAlert.description}
              </p>

              <dl className="mt-5 divide-y divide-slate-200 dark:divide-slate-800 border-t border-b border-slate-200 dark:border-slate-800 text-xs">
                <div className="py-2.5 flex justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">MITRE ATT&amp;CK</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right">
                    {selectedAlert.mitreTechnique}
                  </dd>
                </div>
                <div className="py-2.5 flex justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Actor Principal</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right break-all">
                    {selectedAlert.actorPrincipal}
                  </dd>
                </div>
                <div className="py-2.5 flex justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Affected Resource</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right break-all">
                    {selectedAlert.affectedResource}
                  </dd>
                </div>
                <div className="py-2.5 flex justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Source Network</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right">
                    {selectedAlert.sourceIp} · {selectedAlert.sourceLocation}
                  </dd>
                </div>
              </dl>

              <div className="mt-4">
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Recommended Remediation
                </p>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {selectedAlert.recommendedResponse}
                </p>
              </div>

              <div className="mt-5 flex flex-wrap items-center gap-2">
                {selectedAlert.status !== 'Investigating' && selectedAlert.status !== 'Mitigated' && (
                  <button
                    type="button"
                    onClick={() => onUpdateAlertStatus(selectedAlert.id, 'Investigating')}
                    className="px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                  >
                    Mark Investigating
                  </button>
                )}
                {selectedAlert.status !== 'Mitigated' && (
                  <button
                    type="button"
                    onClick={() => onUpdateAlertStatus(selectedAlert.id, 'Mitigated')}
                    className="px-3.5 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap"
                  >
                    Quarantine &amp; Mitigate
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => onNavigate(selectedAlert.linkedModule)}
                  className="px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                >
                  Inspect Resource
                </button>
              </div>
            </section>
          )}

          {/* Real-Time Alert Routing Integrations */}
          <section className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-lg">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Bell className="w-4 h-4 text-slate-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                  Real-Time Alert Routing
                </h3>
              </div>
              <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {routes.filter((r) => r.enabled).length} of {routes.length} active
              </span>
            </div>

            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {routes.map((route) => (
                <li
                  key={route.id}
                  className="px-6 py-3.5 flex items-center justify-between gap-4"
                >
                  <div className="min-w-0">
                    <p className="font-medium text-slate-900 dark:text-slate-100">
                      {route.channel}{' '}
                      <span className="font-normal text-slate-500 dark:text-slate-400">
                        · Min {route.minSeverity}
                      </span>
                    </p>
                    <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {route.destination} · {route.eventsDelivered24h} sent (24h)
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={route.enabled}
                    onClick={() => onToggleRoute(route.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 ${
                      route.enabled
                        ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                        : 'bg-slate-50 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                    }`}
                  >
                    {route.enabled ? 'Enabled' : 'Paused'}
                  </button>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </div>
    </div>
  );
};
