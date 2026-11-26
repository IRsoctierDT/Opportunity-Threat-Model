import React, { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowRight,
  Check,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FileText,
  GitBranch,
  Layers,
  Network,
  ShieldAlert,
} from 'lucide-react';
import {
  AccessGrant,
  AttackPath,
  IamRole,
  NavSection,
  S3Bucket,
  StrideCategory,
  ThreatAlert,
  TrustBoundary,
} from '../types/security';
import {
  STRIDE_THREATS,
  TRUST_BOUNDARIES,
  evaluateThreatMitigationState,
  generateThreatModelMarkdown,
} from '../data/threatModelData';
import { downloadFile } from '../utils/securityEvaluations';
import { AttackSurfaceGraph } from './AttackSurfaceGraph';

interface ThreatModelViewProps {
  roles: IamRole[];
  grants: AccessGrant[];
  buckets: S3Bucket[];
  alerts: ThreatAlert[];
  attackPaths: AttackPath[];
  onNavigate: (section: NavSection, focusId?: string) => void;
}

const STRIDE_CATEGORIES: StrideCategory[] = [
  'Spoofing',
  'Tampering',
  'Repudiation',
  'Information Disclosure',
  'Denial of Service',
  'Elevation of Privilege',
];

function riskBand(score: number): { label: string; className: string } {
  if (score >= 20) {
    return { label: 'Critical', className: 'text-red-600 dark:text-red-400 font-semibold' };
  }
  if (score >= 12) {
    return { label: 'High', className: 'text-amber-700 dark:text-amber-400 font-semibold' };
  }
  if (score >= 6) {
    return { label: 'Medium', className: 'text-stone-700 dark:text-zinc-300 font-medium' };
  }
  return { label: 'Low', className: 'text-emerald-700 dark:text-emerald-400 font-medium' };
}

export const ThreatModelView: React.FC<ThreatModelViewProps> = ({
  roles,
  grants,
  buckets,
  alerts,
  attackPaths,
  onNavigate,
}) => {
  const [activeTab, setActiveTab] = useState<'graph' | 'architecture' | 'stride' | 'paths' | 'document'>('graph');
  const [selectedBoundaryId, setSelectedBoundaryId] = useState<TrustBoundary['id']>('TB-2');
  const [strideFilter, setStrideFilter] = useState<'All' | StrideCategory>('All');
  const [boundaryFilter, setBoundaryFilter] = useState<'All' | TrustBoundary['id']>('All');
  const [selectedThreatId, setSelectedThreatId] = useState<string>(STRIDE_THREATS[0].id);
  const [selectedPathId, setSelectedPathId] = useState<string>(attackPaths[0]?.id ?? 'path-1');
  const [copiedDoc, setCopiedDoc] = useState(false);

  const evaluatedThreats = useMemo(() => {
    return STRIDE_THREATS.map((threat) => ({
      ...threat,
      live: evaluateThreatMitigationState(threat, roles, grants, buckets, alerts),
    })).sort((a, b) => b.live.residualScore - a.live.residualScore || b.inherentScore - a.inherentScore);
  }, [roles, grants, buckets, alerts]);

  const filteredThreats = useMemo(() => {
    return evaluatedThreats.filter((t) => {
      if (strideFilter !== 'All' && t.stride !== strideFilter) return false;
      if (boundaryFilter !== 'All' && t.trustBoundary !== boundaryFilter) return false;
      return true;
    });
  }, [evaluatedThreats, strideFilter, boundaryFilter]);

  const selectedThreat =
    evaluatedThreats.find((t) => t.id === selectedThreatId) ?? filteredThreats[0] ?? evaluatedThreats[0];

  const selectedBoundary =
    TRUST_BOUNDARIES.find((b) => b.id === selectedBoundaryId) ?? TRUST_BOUNDARIES[0];

  const selectedPath =
    attackPaths.find((p) => p.id === selectedPathId) ?? attackPaths[0];

  const boundaryThreats = useMemo(
    () => evaluatedThreats.filter((t) => t.trustBoundary === selectedBoundary.id),
    [evaluatedThreats, selectedBoundary.id]
  );

  const avgInherentRisk = useMemo(
    () => evaluatedThreats.reduce((acc, t) => acc + t.inherentScore, 0) / evaluatedThreats.length,
    [evaluatedThreats]
  );
  const avgResidualRisk = useMemo(
    () => evaluatedThreats.reduce((acc, t) => acc + t.live.residualScore, 0) / evaluatedThreats.length,
    [evaluatedThreats]
  );
  const mitigatedCount = evaluatedThreats.filter((t) => t.live.status === 'Mitigated').length;
  const criticalOpenCount = evaluatedThreats.filter(
    (t) => t.live.residualScore >= 20 && t.live.status !== 'Mitigated'
  ).length;

  const handleDownloadMarkdown = () => {
    const md = generateThreatModelMarkdown(roles, grants, buckets, alerts);
    downloadFile('THREAT_MODEL.md', md, 'text/markdown;charset=utf-8;');
  };

  const handleCopyMarkdown = () => {
    const md = generateThreatModelMarkdown(roles, grants, buckets, alerts);
    navigator.clipboard?.writeText(md);
    setCopiedDoc(true);
    setTimeout(() => setCopiedDoc(false), 1800);
  };

  return (
    <div className="space-y-8">
      {/* Editorial Two-Column Masthead + Horizontal Risk Ledger */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-8 pb-8 border-b border-stone-200 dark:border-zinc-800 items-end">
        <div className="lg:col-span-7 space-y-3">
          <p className="font-mono text-xs text-amber-700 dark:text-amber-400">
            Security Architecture Review · AWS · GCP · Azure
          </p>
          <h1 className="text-3xl sm:text-4xl font-display font-bold tracking-tight text-stone-950 dark:text-zinc-50 leading-tight">
            Opportunity Threat Model
          </h1>
          <p className="text-sm sm:text-base text-stone-600 dark:text-zinc-400 leading-relaxed max-w-2xl">
            Systematic trust boundary analysis, STRIDE threat enumeration, quantitative risk ranking, and live mitigation verification across cloud identity, object storage, and pre-merge IaC policy gates.
          </p>
        </div>

        <div className="lg:col-span-5 grid grid-cols-3 gap-6 pt-2 lg:pt-0 lg:border-l lg:border-stone-200 dark:lg:border-zinc-800 lg:pl-8">
          <div>
            <p className="text-xs text-stone-500 dark:text-zinc-400">Residual Risk</p>
            <p className="mt-1 font-display text-2xl sm:text-3xl font-bold text-stone-950 dark:text-zinc-50 tabular-nums">
              {avgResidualRisk.toFixed(1)}
              <span className="text-xs font-mono font-normal text-stone-400 dark:text-zinc-500">/25</span>
            </p>
            <p className="mt-1 font-mono text-[11px] text-stone-500 dark:text-zinc-400 tabular-nums">
              from {avgInherentRisk.toFixed(1)}
            </p>
          </div>
          <div>
            <p className="text-xs text-stone-500 dark:text-zinc-400">Open Critical</p>
            <p className="mt-1 font-display text-2xl sm:text-3xl font-bold text-red-600 dark:text-red-400 tabular-nums">
              {criticalOpenCount}
            </p>
            <p className="mt-1 font-mono text-[11px] text-stone-500 dark:text-zinc-400 tabular-nums">
              of {evaluatedThreats.length} threats
            </p>
          </div>
          <div>
            <p className="text-xs text-stone-500 dark:text-zinc-400">Mitigated</p>
            <p className="mt-1 font-display text-2xl sm:text-3xl font-bold text-emerald-700 dark:text-emerald-400 tabular-nums">
              {mitigatedCount}/{evaluatedThreats.length}
            </p>
            <p className="mt-1 font-mono text-[11px] text-stone-500 dark:text-zinc-400">
              live verified
            </p>
          </div>
        </div>
      </section>

      {/* Primary View Switcher & Export Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 bg-stone-200/70 dark:bg-zinc-900 border border-stone-200 dark:border-zinc-800 rounded-md self-start overflow-x-auto max-w-full">
          {[
            { id: 'graph', label: 'Attack Surface Graph', icon: Network },
            { id: 'architecture', label: 'Trust Boundaries', icon: Layers },
            { id: 'stride', label: 'STRIDE & Risk Ranking', icon: ShieldAlert },
            { id: 'paths', label: 'Attack Paths', icon: GitBranch },
            { id: 'document', label: 'Written Specification', icon: FileText },
          ].map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id as typeof activeTab)}
                className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-sm transition-colors whitespace-nowrap shrink-0 ${
                  activeTab === tab.id
                    ? 'bg-white dark:bg-zinc-800 text-stone-950 dark:text-zinc-50 shadow-xs'
                    : 'text-stone-600 dark:text-zinc-400 hover:text-stone-950 dark:hover:text-zinc-100'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {tab.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-stone-700 dark:text-zinc-200 bg-white dark:bg-zinc-900 border border-stone-300 dark:border-zinc-700 rounded-md hover:bg-stone-100 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap shrink-0"
          >
            {copiedDoc ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedDoc ? 'Copied Markdown' : 'Copy Markdown'}
          </button>
          <button
            type="button"
            onClick={handleDownloadMarkdown}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Download THREAT_MODEL.md
          </button>
        </div>
      </div>

      {/* TAB 0: D3.JS FORCE-DIRECTED ATTACK SURFACE GRAPH */}
      {activeTab === 'graph' && (
        <AttackSurfaceGraph
          roles={roles}
          grants={grants}
          buckets={buckets}
          onNavigate={onNavigate}
        />
      )}

      {/* TAB 1: ARCHITECTURAL BLUEPRINT & TRUST BOUNDARIES */}
      {activeTab === 'architecture' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <section className="xl:col-span-7 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md p-6 blueprint-grid">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-stone-200 dark:border-zinc-800">
              <div>
                <h2 className="text-base font-semibold text-stone-950 dark:text-zinc-50">
                  Trust Boundary Blueprint
                </h2>
                <p className="text-xs text-stone-500 dark:text-zinc-400 mt-0.5">
                  Select a dashed security perimeter to inspect cross-boundary STRIDE threats or click an asset to jump directly to remediation.
                </p>
              </div>
              <span className="font-mono text-xs text-stone-500 dark:text-zinc-400">
                4 Boundaries · 12 Assets
              </span>
            </div>

            <div className="mt-5 space-y-3">
              {TRUST_BOUNDARIES.map((tb, idx) => {
                const isSelected = selectedBoundary.id === tb.id;
                const openInBoundary = evaluatedThreats.filter(
                  (t) => t.trustBoundary === tb.id && t.live.status !== 'Mitigated'
                ).length;

                return (
                  <React.Fragment key={tb.id}>
                    <div
                      onClick={() => setSelectedBoundaryId(tb.id)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedBoundaryId(tb.id);
                        }
                      }}
                      className={`p-4 rounded-md border border-dashed transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500 ${
                        isSelected
                          ? 'border-amber-600 dark:border-amber-500 bg-amber-50/50 dark:bg-amber-950/15'
                          : 'border-stone-300 dark:border-zinc-700 bg-stone-50/75 dark:bg-zinc-950/60 hover:border-stone-400 dark:hover:border-zinc-500'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-mono font-semibold text-amber-700 dark:text-amber-400">
                            {tb.id}
                          </span>
                          <span className="font-semibold text-stone-950 dark:text-zinc-100">
                            {tb.name}
                          </span>
                          <span className="text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
                          <span className="text-stone-500 dark:text-zinc-400">{tb.trustLevel}</span>
                        </div>
                        <span
                          className={`text-xs font-mono tabular-nums ${
                            openInBoundary > 0
                              ? 'text-red-600 dark:text-red-400 font-semibold'
                              : 'text-emerald-700 dark:text-emerald-400 font-medium'
                          }`}
                        >
                          {openInBoundary > 0 ? `${openInBoundary} open threats` : 'Mitigated'}
                        </span>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                        {tb.assets.map((asset) => (
                          <button
                            key={asset.id}
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onNavigate(asset.linkedModule, asset.linkedId);
                            }}
                            className="p-3 text-left rounded-sm bg-white dark:bg-[#161A22] border border-stone-200 dark:border-zinc-800 hover:border-amber-600 dark:hover:border-amber-500 transition-colors group"
                          >
                            <div className="flex items-center justify-between gap-1">
                              <span className="text-[11px] text-stone-500 dark:text-zinc-400">
                                {asset.kind}
                              </span>
                              <ExternalLink className="w-3 h-3 text-stone-400 group-hover:text-amber-600 dark:group-hover:text-amber-400 shrink-0" />
                            </div>
                            <p className="mt-1 font-mono text-xs font-semibold text-stone-950 dark:text-zinc-100 truncate">
                              {asset.label}
                            </p>
                          </button>
                        ))}
                      </div>
                    </div>

                    {idx < TRUST_BOUNDARIES.length - 1 && (
                      <div className="flex items-center justify-center gap-3 py-0.5 text-[11px] font-mono text-stone-500 dark:text-zinc-400">
                        <ArrowDown className="w-3.5 h-3.5 text-amber-600 dark:text-amber-500" />
                        <span>Crossing: {tb.crossingProtocols.join(' · ')}</span>
                      </div>
                    )}
                  </React.Fragment>
                );
              })}
            </div>
          </section>

          {/* Right: Boundary Dossier */}
          <section className="xl:col-span-5 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md">
            <div className="p-6 border-b border-stone-200 dark:border-zinc-800">
              <div className="flex items-center gap-2 text-xs">
                <span className="font-mono font-semibold text-amber-700 dark:text-amber-400">
                  {selectedBoundary.id}
                </span>
                <span className="text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
                <span className="text-stone-500 dark:text-zinc-400">{selectedBoundary.trustLevel}</span>
              </div>
              <h3 className="mt-1.5 text-lg font-display font-semibold text-stone-950 dark:text-zinc-50">
                {selectedBoundary.name}
              </h3>
              <p className="mt-2 text-sm text-stone-600 dark:text-zinc-300 leading-relaxed">
                {selectedBoundary.summary}
              </p>
              <div className="mt-4 pt-4 border-t border-stone-200 dark:border-zinc-800 text-xs">
                <span className="font-medium text-stone-700 dark:text-zinc-300">Interfaces: </span>
                <span className="font-mono text-stone-600 dark:text-zinc-400">
                  {selectedBoundary.crossingProtocols.join(' / ')}
                </span>
              </div>
            </div>

            <div className="px-6 py-3 border-b border-stone-200 dark:border-zinc-800 bg-stone-50 dark:bg-zinc-950/50 flex items-center justify-between text-xs">
              <span className="font-semibold text-stone-900 dark:text-zinc-100">
                Mapped Threats on {selectedBoundary.id}
              </span>
              <span className="font-mono text-stone-500 dark:text-zinc-400 tabular-nums">
                {boundaryThreats.length} findings
              </span>
            </div>

            <ul className="divide-y divide-stone-200 dark:divide-zinc-800">
              {boundaryThreats.map((threat) => {
                const band = riskBand(threat.live.residualScore);
                return (
                  <li key={threat.id} className="p-5 hover:bg-stone-50 dark:hover:bg-zinc-900/50 transition-colors">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-stone-900 dark:text-zinc-100">
                          {threat.id}
                        </span>
                        <span className="text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
                        <span className="text-stone-600 dark:text-zinc-400">{threat.stride}</span>
                      </div>
                      <span className={`font-mono tabular-nums ${band.className}`}>
                        {threat.live.residualScore}/25 · {threat.live.status}
                      </span>
                    </div>
                    <p className="mt-1.5 text-sm font-medium text-stone-950 dark:text-zinc-100">
                      {threat.title}
                    </p>
                    <p className="mt-1 text-xs text-stone-500 dark:text-zinc-400">
                      {threat.live.liveEvidence}
                    </p>
                    <div className="mt-3 flex items-center gap-3 text-xs">
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedThreatId(threat.id);
                          setActiveTab('stride');
                        }}
                        className="font-medium text-amber-700 dark:text-amber-400 hover:underline"
                      >
                        Inspect Mitigations
                      </button>
                      <span className="text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
                      <button
                        type="button"
                        onClick={() => onNavigate(threat.linkedModule, threat.linkedResourceId)}
                        className="font-medium text-stone-700 dark:text-zinc-300 hover:underline"
                      >
                        Remediate Now
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          </section>
        </div>
      )}

      {/* TAB 2: STRIDE ENUMERATION & RISK RANKING */}
      {activeTab === 'stride' && (
        <div className="space-y-5">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex items-center gap-1 p-1 bg-stone-200/70 dark:bg-zinc-900 border border-stone-200 dark:border-zinc-800 rounded-md overflow-x-auto max-w-full">
              {(['All', ...STRIDE_CATEGORIES] as const).map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setStrideFilter(cat)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-sm transition-colors whitespace-nowrap shrink-0 ${
                    strideFilter === cat
                      ? 'bg-white dark:bg-zinc-800 text-stone-950 dark:text-zinc-50 shadow-xs'
                      : 'text-stone-600 dark:text-zinc-400 hover:text-stone-950 dark:hover:text-zinc-100'
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-1 p-1 bg-stone-200/70 dark:bg-zinc-900 border border-stone-200 dark:border-zinc-800 rounded-md self-start">
              {(['All', 'TB-1', 'TB-2', 'TB-3', 'TB-4'] as const).map((tb) => (
                <button
                  key={tb}
                  type="button"
                  onClick={() => setBoundaryFilter(tb)}
                  className={`px-2.5 py-1.5 text-xs font-mono font-medium rounded-sm transition-colors whitespace-nowrap shrink-0 ${
                    boundaryFilter === tb
                      ? 'bg-white dark:bg-zinc-800 text-stone-950 dark:text-zinc-50 shadow-xs'
                      : 'text-stone-600 dark:text-zinc-400 hover:text-stone-950 dark:hover:text-zinc-100'
                  }`}
                >
                  {tb}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <section className="xl:col-span-7 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-stone-200 dark:border-zinc-800 text-xs font-medium text-stone-500 dark:text-zinc-400 bg-stone-50 dark:bg-zinc-950/50">
                      <th className="py-3 px-4">ID &amp; STRIDE</th>
                      <th className="py-3 px-4">Threat &amp; Boundary</th>
                      <th className="py-3 px-4 text-right">Risk (L×I)</th>
                      <th className="py-3 px-4">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-stone-200 dark:divide-zinc-800 text-xs">
                    {filteredThreats.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-10 px-4 text-center text-stone-500 dark:text-zinc-400">
                          No STRIDE threats match the active filter combination.
                        </td>
                      </tr>
                    ) : (
                      filteredThreats.map((threat) => {
                        const isSelected = selectedThreat?.id === threat.id;
                        const band = riskBand(threat.live.residualScore);
                        return (
                          <tr
                            key={threat.id}
                            onClick={() => setSelectedThreatId(threat.id)}
                            className={`cursor-pointer transition-colors ${
                              isSelected
                                ? 'bg-amber-50/70 dark:bg-amber-950/20'
                                : 'hover:bg-stone-50 dark:hover:bg-zinc-900/50'
                            }`}
                          >
                            <td className="py-3.5 px-4 whitespace-nowrap align-top">
                              <p className="font-mono font-semibold text-stone-950 dark:text-zinc-100">
                                {threat.id}
                              </p>
                              <p className="text-stone-500 dark:text-zinc-400 mt-0.5">
                                {threat.stride}
                              </p>
                            </td>
                            <td className="py-3.5 px-4 align-top">
                              <p className="font-medium text-stone-950 dark:text-zinc-100">
                                {threat.title}
                              </p>
                              <p className="font-mono text-[11px] text-stone-500 dark:text-zinc-400 mt-0.5">
                                {threat.boundaryCrossing}
                              </p>
                            </td>
                            <td className="py-3.5 px-4 text-right font-mono tabular-nums whitespace-nowrap align-top">
                              <span className={band.className}>
                                {threat.live.residualScore}/25
                              </span>
                              <span className="block text-[11px] text-stone-500 dark:text-zinc-400">
                                Inherent {threat.inherentScore} ({threat.likelihood}×{threat.impact})
                              </span>
                            </td>
                            <td className="py-3.5 px-4 whitespace-nowrap align-top">
                              <span
                                className={
                                  threat.live.status === 'Mitigated'
                                    ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                                    : threat.live.status === 'Partially Mitigated'
                                      ? 'text-amber-700 dark:text-amber-400 font-medium'
                                      : 'text-red-600 dark:text-red-400 font-semibold'
                                }
                              >
                                {threat.live.status}
                              </span>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            {selectedThreat && (
              <section className="xl:col-span-5 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md p-6">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-amber-700 dark:text-amber-400">
                      {selectedThreat.id}
                    </span>
                    <span className="text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
                    <span className="text-stone-600 dark:text-zinc-400">{selectedThreat.stride}</span>
                    <span className="text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
                    <span className={riskBand(selectedThreat.live.residualScore).className}>
                      Residual {selectedThreat.live.residualScore}/25
                    </span>
                  </div>
                  <span className="font-mono text-stone-500 dark:text-zinc-400">
                    {selectedThreat.trustBoundary}
                  </span>
                </div>

                <h2 className="mt-2 text-base font-display font-semibold text-stone-950 dark:text-zinc-50">
                  {selectedThreat.title}
                </h2>
                <p className="mt-1 font-mono text-xs text-stone-500 dark:text-zinc-400">
                  {selectedThreat.affectedAsset}
                </p>

                <div className="mt-4 pt-4 border-t border-stone-200 dark:border-zinc-800">
                  <h3 className="text-xs font-semibold text-stone-900 dark:text-zinc-100">
                    Attack Scenario
                  </h3>
                  <p className="mt-1.5 text-sm text-stone-600 dark:text-zinc-300 leading-relaxed">
                    {selectedThreat.attackScenario}
                  </p>
                </div>

                <div className="mt-5 pt-4 border-t border-stone-200 dark:border-zinc-800 space-y-3 text-xs">
                  <h3 className="font-semibold text-stone-900 dark:text-zinc-100">
                    Proposed Mitigations
                  </h3>
                  <div>
                    <p className="font-semibold text-stone-800 dark:text-zinc-200">01. Preventive Control</p>
                    <p className="mt-0.5 text-stone-600 dark:text-zinc-400 leading-relaxed">
                      {selectedThreat.preventiveMitigation}
                    </p>
                  </div>
                  <div>
                    <p className="font-semibold text-stone-800 dark:text-zinc-200">02. Detective Control</p>
                    <p className="mt-0.5 text-stone-600 dark:text-zinc-400 leading-relaxed">
                      {selectedThreat.detectiveMitigation}
                    </p>
                  </div>
                  <div>
                    <p className="font-semibold text-stone-800 dark:text-zinc-200">03. Corrective Control</p>
                    <p className="mt-0.5 text-stone-600 dark:text-zinc-400 leading-relaxed">
                      {selectedThreat.correctiveMitigation}
                    </p>
                  </div>
                </div>

                <div className="mt-5 pt-4 border-t border-stone-200 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-3">
                  <p className="text-xs text-stone-600 dark:text-zinc-400">
                    Live state:{' '}
                    <span className="text-stone-900 dark:text-zinc-100 font-medium">
                      {selectedThreat.live.liveEvidence}
                    </span>
                  </p>
                  <button
                    type="button"
                    onClick={() => onNavigate(selectedThreat.linkedModule, selectedThreat.linkedResourceId)}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    Remediate in Workbench
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </section>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: BLAST RADIUS ATTACK PATHS */}
      {activeTab === 'paths' && (
        <section className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md">
          <div className="p-6 border-b border-stone-200 dark:border-zinc-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-stone-950 dark:text-zinc-50">
                Multi-Hop Escalation &amp; Blast Radius Chains
              </h2>
              <p className="mt-1 text-sm text-stone-500 dark:text-zinc-400">
                Visualizes how exposed storage and overly permissive IAM roles chain into crown-jewel compromise. Click any node to break the chain.
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 bg-stone-200/70 dark:bg-zinc-900 border border-stone-200 dark:border-zinc-800 rounded-md self-start">
              {attackPaths.map((path, index) => (
                <button
                  key={path.id}
                  type="button"
                  onClick={() => setSelectedPathId(path.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-sm transition-colors whitespace-nowrap shrink-0 ${
                    selectedPath?.id === path.id
                      ? 'bg-white dark:bg-zinc-800 text-stone-950 dark:text-zinc-50 shadow-xs'
                      : 'text-stone-600 dark:text-zinc-400 hover:text-stone-950 dark:hover:text-zinc-100'
                  }`}
                >
                  Chain {index + 1} · {path.resolved ? 'Broken' : path.severity}
                </button>
              ))}
            </div>
          </div>

          {selectedPath && (
            <div className="p-6 blueprint-grid">
              <div className="flex flex-wrap items-center gap-2 text-xs mb-6">
                <span
                  className={
                    selectedPath.resolved
                      ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                      : 'text-red-600 dark:text-red-400 font-semibold'
                  }
                >
                  {selectedPath.resolved ? 'Chain Mitigated' : `${selectedPath.severity} Reachable Path`}
                </span>
                <span className="text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
                <span className="font-medium text-stone-950 dark:text-zinc-100">{selectedPath.title}</span>
                <span className="text-stone-300 dark:text-zinc-700" aria-hidden="true">·</span>
                <span className="text-stone-500 dark:text-zinc-400">Blast radius: {selectedPath.blastRadius}</span>
              </div>

              <div className="flex flex-col lg:flex-row lg:items-stretch gap-3 overflow-x-auto pb-2">
                {selectedPath.hops.map((hop, idx) => (
                  <React.Fragment key={hop.id}>
                    <button
                      type="button"
                      onClick={() => onNavigate(hop.linkedModule, hop.linkedResourceId)}
                      className="flex-1 min-w-[210px] p-4 text-left rounded-md border border-stone-200 dark:border-zinc-800 bg-white dark:bg-[#161A22] hover:border-amber-600 dark:hover:border-amber-500 transition-colors group"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs text-stone-500 dark:text-zinc-400">
                        <span className="font-mono font-medium">{hop.kind}</span>
                        <ChevronRight className="w-3.5 h-3.5 text-stone-400 group-hover:text-amber-500 transition-transform group-hover:translate-x-0.5" />
                      </div>
                      <p className="mt-1.5 font-mono text-xs font-semibold text-stone-950 dark:text-zinc-100 truncate">
                        {hop.label}
                      </p>
                      <p className="mt-1 text-xs text-stone-600 dark:text-zinc-400 leading-relaxed">
                        {hop.detail}
                      </p>
                    </button>

                    {idx < selectedPath.hops.length - 1 && (
                      <div className="flex lg:flex-col items-center justify-center gap-1 px-1 py-1 shrink-0">
                        <span className="font-mono text-[11px] text-amber-700 dark:text-amber-400 whitespace-nowrap">
                          {hop.edgeLabel}
                        </span>
                        <ArrowRight className="w-4 h-4 text-stone-400 rotate-90 lg:rotate-0" />
                      </div>
                    )}
                  </React.Fragment>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {/* TAB 4: WRITTEN ENGINEERING SPECIFICATION DOCUMENT */}
      {activeTab === 'document' && (
        <article className="bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md max-w-4xl mx-auto">
          <div className="p-8 sm:p-10 border-b border-stone-200 dark:border-zinc-800">
            <p className="text-xs font-mono text-amber-700 dark:text-amber-400">
              Written Security Specification · RFC-Style Threat Model
            </p>
            <h2 className="mt-2 text-2xl sm:text-3xl font-display font-bold tracking-tight text-stone-950 dark:text-zinc-50">
              Opportunity Threat Model: Multi-Cloud IAM, Storage &amp; CI/CD Controls
            </h2>
            <p className="mt-3 text-sm text-stone-600 dark:text-zinc-400 leading-relaxed max-w-2xl">
              Written engineering specification enumerating trust boundaries, STRIDE attack scenarios, Likelihood × Impact rankings, and live-verified preventive, detective, and corrective mitigations.
            </p>
            <div className="mt-4 flex flex-wrap items-center gap-3 text-xs text-stone-500 dark:text-zinc-400 font-mono">
              <span>Scope: AWS · GCP · Azure</span>
              <span aria-hidden="true">·</span>
              <span>Mitigated: {mitigatedCount}/{evaluatedThreats.length}</span>
              <span aria-hidden="true">·</span>
              <span>Mean Residual Risk: {avgResidualRisk.toFixed(1)}/25</span>
            </div>
          </div>

          <div className="p-8 sm:p-10 space-y-10 text-sm text-stone-700 dark:text-zinc-300 leading-relaxed">
            <section className="space-y-3">
              <h3 className="text-lg font-display font-semibold text-stone-950 dark:text-zinc-50">
                1. Executive Summary &amp; Scope
              </h3>
              <p>
                The Opportunity Cloud Platform processes customer PII exports (<span className="font-mono">s3://prod-customer-exports</span>), financial ledgers (<span className="font-mono">s3://prod-billing-ledger</span>), and cross-cloud analytics pipelines across AWS, GCP, and Azure. This written threat model identifies where trust boundaries fail and validates every mitigation directly against IAM policies, S3 storage rules, Checkov/OPA Terraform gates, and ephemeral break-glass approval logs.
              </p>
            </section>

            <section className="space-y-4">
              <h3 className="text-lg font-display font-semibold text-stone-950 dark:text-zinc-50">
                2. Trust Boundary Identification
              </h3>
              <div className="overflow-x-auto border border-stone-200 dark:border-zinc-800 rounded-md">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-stone-200 dark:border-zinc-800 bg-stone-50 dark:bg-zinc-950 text-stone-500 dark:text-zinc-400">
                      <th className="py-2.5 px-4 font-medium">ID</th>
                      <th className="py-2.5 px-4 font-medium">Trust Boundary</th>
                      <th className="py-2.5 px-4 font-medium">Privilege Assumption &amp; Interfaces</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-stone-200 dark:divide-zinc-800">
                    {TRUST_BOUNDARIES.map((tb) => (
                      <tr key={tb.id}>
                        <td className="py-3 px-4 font-mono font-semibold text-amber-700 dark:text-amber-400 whitespace-nowrap align-top">
                          {tb.id}
                        </td>
                        <td className="py-3 px-4 font-medium text-stone-950 dark:text-zinc-100 align-top">
                          {tb.name}
                          <span className="block font-normal text-stone-500 dark:text-zinc-400 mt-0.5">
                            {tb.trustLevel}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-stone-600 dark:text-zinc-400 align-top">
                          <p>{tb.summary}</p>
                          <p className="mt-1 font-mono text-[11px] text-stone-500 dark:text-zinc-500">
                            {tb.crossingProtocols.join(' · ')}
                          </p>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="space-y-4">
              <h3 className="text-lg font-display font-semibold text-stone-950 dark:text-zinc-50">
                3. STRIDE Enumeration, Risk Ranking &amp; Mitigations
              </h3>
              <div className="space-y-6">
                {evaluatedThreats.map((t) => {
                  const band = riskBand(t.live.residualScore);
                  return (
                    <div key={t.id} className="pt-5 border-t border-stone-200 dark:border-zinc-800 space-y-2">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <h4 className="text-sm font-semibold text-stone-950 dark:text-zinc-50">
                          <span className="font-mono text-amber-700 dark:text-amber-400 mr-2">{t.id}</span>
                          {t.title}
                        </h4>
                        <span className={`font-mono text-xs tabular-nums ${band.className}`}>
                          Inherent {t.inherentScore}/25 → Residual {t.live.residualScore}/25 ({t.live.status})
                        </span>
                      </div>
                      <p className="text-xs font-mono text-stone-500 dark:text-zinc-400">
                        STRIDE: {t.stride} · {t.boundaryCrossing} · {t.mitreReference}
                      </p>
                      <p className="text-sm text-stone-700 dark:text-zinc-300">{t.attackScenario}</p>
                      <ul className="space-y-1 text-xs text-stone-600 dark:text-zinc-400 pl-4 list-disc">
                        <li>
                          <strong className="text-stone-900 dark:text-zinc-200">Preventive:</strong> {t.preventiveMitigation}
                        </li>
                        <li>
                          <strong className="text-stone-900 dark:text-zinc-200">Detective:</strong> {t.detectiveMitigation}
                        </li>
                        <li>
                          <strong className="text-stone-900 dark:text-zinc-200">Corrective:</strong> {t.correctiveMitigation}
                        </li>
                      </ul>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>
        </article>
      )}
    </div>
  );
};
