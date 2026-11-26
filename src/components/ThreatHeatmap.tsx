import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { ThreatAlert } from '../types/security';

interface ThreatHeatmapProps {
  alerts: ThreatAlert[];
  selectedResourceGroup: string | null;
  onSelectResourceGroup: (group: string | null) => void;
}

export type ResourceGroup =
  | 'S3 Storage'
  | 'IAM Roles & Policies'
  | 'Console & SSO Auth'
  | 'KMS & Secrets'
  | 'CloudTrail & Logs';

export const RESOURCE_GROUPS: ResourceGroup[] = [
  'S3 Storage',
  'IAM Roles & Policies',
  'Console & SSO Auth',
  'KMS & Secrets',
  'CloudTrail & Logs',
];

interface HeatmapCell {
  group: ResourceGroup;
  hour: number;
  count: number;
  impactScore: number;
  liveMatches: number;
  patternNote: string;
}

export function mapAlertToResourceGroup(alert: ThreatAlert): ResourceGroup {
  const evt = `${alert.eventName} ${alert.affectedResource} ${alert.title}`.toLowerCase();
  if (evt.includes('s3:') || evt.includes('arn:aws:s3')) return 'S3 Storage';
  if (evt.includes('kms:') || evt.includes('secretsmanager')) return 'KMS & Secrets';
  if (evt.includes('cloudtrail')) return 'CloudTrail & Logs';
  if (evt.includes('consolelogin') || evt.includes('saml') || evt.includes('mfa')) {
    return 'Console & SSO Auth';
  }
  return 'IAM Roles & Policies';
}

function parseAlertHour(timestamp: string): number {
  const match = timestamp.match(/^(\d{2}):/);
  if (!match) return 12;
  const h = Number(match[1]);
  return Number.isFinite(h) && h >= 0 && h < 24 ? h : 12;
}

function severityWeight(severity: ThreatAlert['severity']): number {
  switch (severity) {
    case 'Critical':
      return 5;
    case 'High':
      return 3;
    case 'Medium':
      return 2;
    case 'Low':
      return 1;
  }
}

// 7-day historical incident baseline [group][hour] highlighting realistic off-hours & CI window patterns
const BASELINE_MATRIX: Record<ResourceGroup, number[]> = {
  'S3 Storage': [
    2, 4, 7, 9, 6, 2, 1, 0, 1, 2, 3, 4, 8, 3, 2, 1, 1, 2, 1, 0, 1, 2, 4, 3,
  ],
  'IAM Roles & Policies': [
    1, 2, 3, 5, 3, 1, 0, 1, 3, 4, 4, 7, 6, 4, 3, 2, 2, 1, 1, 1, 2, 3, 5, 2,
  ],
  'Console & SSO Auth': [
    0, 1, 2, 6, 4, 1, 1, 2, 4, 5, 3, 6, 3, 2, 2, 3, 2, 1, 0, 1, 1, 3, 2, 1,
  ],
  'KMS & Secrets': [
    0, 1, 4, 5, 2, 0, 0, 0, 1, 1, 2, 3, 4, 1, 1, 0, 1, 0, 0, 0, 1, 2, 3, 1,
  ],
  'CloudTrail & Logs': [
    0, 2, 3, 4, 2, 1, 0, 0, 0, 1, 2, 1, 2, 1, 0, 0, 1, 0, 0, 0, 1, 2, 2, 1,
  ],
};

function describeCellPattern(group: ResourceGroup, hour: number, count: number): string {
  const isOffHours = hour <= 5 || hour >= 21;
  if (count === 0) return 'Nominal baseline — zero anomalous events detected in this UTC window.';
  if (group === 'S3 Storage' && isOffHours && count >= 6) {
    return 'Off-hours bulk s3:GetObject spike (3.4× normal) — strong indicator of automated exfiltration or scraper.';
  }
  if (group === 'IAM Roles & Policies' && hour >= 11 && hour <= 13 && count >= 6) {
    return 'Midday policy mutation burst aligned with CI/CD runner activity — inspect CreatePolicyVersion events.';
  }
  if (group === 'Console & SSO Auth' && isOffHours && count >= 4) {
    return 'After-hours console & SAML authentication cluster — elevated credential stuffing / impossible travel risk.';
  }
  if (group === 'KMS & Secrets' && count >= 4) {
    return 'Concentrated cryptographic / secret retrieval calls outside standard batch schedule.';
  }
  if (group === 'CloudTrail & Logs' && count >= 3) {
    return 'Repeated telemetry modification attempts — potential defense evasion before lateral movement.';
  }
  if (isOffHours) {
    return 'Low-to-moderate off-hours activity outside normal corporate operating hours (00:00–05:59 / 21:00–23:59 UTC).';
  }
  return 'Standard business-hours security telemetry within expected review threshold.';
}

export const ThreatHeatmap: React.FC<ThreatHeatmapProps> = ({
  alerts,
  selectedResourceGroup,
  onSelectResourceGroup,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  const [metricMode, setMetricMode] = useState<'impact' | 'frequency'>('impact');
  const [hoveredCell, setHoveredCell] = useState<HeatmapCell | null>(null);

  const cells = useMemo<HeatmapCell[]>(() => {
    const map = new Map<string, HeatmapCell>();

    RESOURCE_GROUPS.forEach((group) => {
      for (let hour = 0; hour < 24; hour++) {
        const baseCount = BASELINE_MATRIX[group][hour];
        const offHoursMultiplier = hour <= 5 || hour >= 21 ? 2.4 : 1.7;
        const baseImpact = Math.round(baseCount * offHoursMultiplier);
        map.set(`${group}-${hour}`, {
          group,
          hour,
          count: baseCount,
          impactScore: baseImpact,
          liveMatches: 0,
          patternNote: describeCellPattern(group, hour, baseCount),
        });
      }
    });

    // Fold live alerts into the matrix so new detections visibly spike the heatmap
    alerts.forEach((alert) => {
      const group = mapAlertToResourceGroup(alert);
      const hour = parseAlertHour(alert.timestamp);
      const key = `${group}-${hour}`;
      const existing = map.get(key);
      if (existing) {
        existing.count += 1;
        existing.liveMatches += 1;
        existing.impactScore += severityWeight(alert.severity) * 2;
        existing.patternNote = describeCellPattern(group, hour, existing.count);
      }
    });

    return Array.from(map.values());
  }, [alerts]);

  const peakCell = useMemo(() => {
    return cells.reduce((best, curr) => {
      const currVal = metricMode === 'impact' ? curr.impactScore : curr.count;
      const bestVal = metricMode === 'impact' ? best.impactScore : best.count;
      return currVal > bestVal ? curr : best;
    }, cells[0]);
  }, [cells, metricMode]);

  const offHoursSharePct = useMemo(() => {
    const total = cells.reduce((s, c) => s + c.count, 0);
    if (total === 0) return 0;
    const offHours = cells
      .filter((c) => c.hour <= 5 || c.hour >= 21)
      .reduce((s, c) => s + c.count, 0);
    return Math.round((offHours / total) * 100);
  }, [cells]);

  useEffect(() => {
    const svgEl = svgRef.current;
    const containerEl = containerRef.current;
    if (!svgEl || !containerEl) return;

    const width = Math.max(containerEl.clientWidth || 880, 680);
    const margin = { top: 28, right: 20, bottom: 34, left: 164 };
    const innerWidth = width - margin.left - margin.right;
    const rowHeight = 36;
    const innerHeight = RESOURCE_GROUPS.length * rowHeight;
    const height = innerHeight + margin.top + margin.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

    const hours = d3.range(24).map(String);
    const x = d3.scaleBand().domain(hours).range([0, innerWidth]).padding(0.08);
    const y = d3.scaleBand().domain(RESOURCE_GROUPS).range([0, innerHeight]).padding(0.14);

    const maxVal = Math.max(
      d3.max(cells, (d) => (metricMode === 'impact' ? d.impactScore : d.count)) ?? 1,
      1
    );

    // Subtle off-hours backdrop highlights (00:00–05:59 and 21:00–23:59 UTC)
    const bandStartEarly = x('0') ?? 0;
    const bandEndEarly = (x('5') ?? 0) + x.bandwidth();
    const bandStartLate = x('21') ?? 0;
    const bandEndLate = (x('23') ?? 0) + x.bandwidth();

    [
      { start: bandStartEarly, end: bandEndEarly, label: 'Off-Hours Window (00–05 UTC)' },
      { start: bandStartLate, end: bandEndLate, label: 'Late UTC' },
    ].forEach((zone) => {
      g.append('rect')
        .attr('x', zone.start - 2)
        .attr('y', -18)
        .attr('width', zone.end - zone.start + 4)
        .attr('height', innerHeight + 20)
        .attr('rx', 4)
        .attr('fill', 'rgba(245, 158, 11, 0.06)')
        .attr('stroke', 'rgba(245, 158, 11, 0.22)')
        .attr('stroke-dasharray', '3 3')
        .attr('stroke-width', 1);

      g.append('text')
        .attr('x', zone.start + (zone.end - zone.start) / 2)
        .attr('y', -6)
        .attr('text-anchor', 'middle')
        .attr('fill', '#f59e0b')
        .attr('font-family', 'IBM Plex Mono, monospace')
        .attr('font-size', '9px')
        .text(zone.label);
    });

    // Obsidian -> Amber -> Signal Crimson sequential intensity scale
    const colorScale = d3
      .scaleSequential<string>()
      .domain([0, maxVal])
      .interpolator(
        d3.interpolateRgbBasis(['#161A22', '#2d2417', '#b45309', '#ea580c', '#dc2626'])
      );

    // Draw cells
    g.selectAll<SVGRectElement, HeatmapCell>('rect.heat-cell')
      .data(cells)
      .join('rect')
      .attr('class', 'heat-cell')
      .attr('x', (d) => x(String(d.hour)) ?? 0)
      .attr('y', (d) => y(d.group) ?? 0)
      .attr('width', x.bandwidth())
      .attr('height', y.bandwidth())
      .attr('rx', 3)
      .attr('fill', (d) => {
        const v = metricMode === 'impact' ? d.impactScore : d.count;
        return v === 0 ? '#141820' : colorScale(v);
      })
      .attr('stroke', (d) => {
        if (selectedResourceGroup && d.group === selectedResourceGroup) return '#fbbf24';
        return d.liveMatches > 0 ? 'rgba(251, 191, 36, 0.65)' : 'rgba(39, 39, 42, 0.85)';
      })
      .attr('stroke-width', (d) =>
        selectedResourceGroup && d.group === selectedResourceGroup ? 1.5 : 1
      )
      .attr('opacity', (d) =>
        selectedResourceGroup && d.group !== selectedResourceGroup ? 0.35 : 1
      )
      .style('cursor', 'pointer')
      .on('mouseenter', function (_event, d) {
        d3.select(this).attr('stroke', '#f8fafc').attr('stroke-width', 1.75);
        setHoveredCell(d);
      })
      .on('mouseleave', function (_event, d) {
        d3.select(this)
          .attr(
            'stroke',
            selectedResourceGroup && d.group === selectedResourceGroup
              ? '#fbbf24'
              : d.liveMatches > 0
                ? 'rgba(251, 191, 36, 0.65)'
                : 'rgba(39, 39, 42, 0.85)'
          )
          .attr('stroke-width', selectedResourceGroup && d.group === selectedResourceGroup ? 1.5 : 1);
      })
      .on('click', (_event, d) => {
        onSelectResourceGroup(selectedResourceGroup === d.group ? null : d.group);
      });

    // Cell value labels for significant spikes
    g.selectAll<SVGTextElement, HeatmapCell>('text.cell-val')
      .data(cells.filter((d) => (metricMode === 'impact' ? d.impactScore : d.count) >= maxVal * 0.45))
      .join('text')
      .attr('class', 'cell-val')
      .attr('x', (d) => (x(String(d.hour)) ?? 0) + x.bandwidth() / 2)
      .attr('y', (d) => (y(d.group) ?? 0) + y.bandwidth() / 2)
      .attr('dy', '0.35em')
      .attr('text-anchor', 'middle')
      .attr('pointer-events', 'none')
      .attr('font-family', 'IBM Plex Mono, monospace')
      .attr('font-size', '9.5px')
      .attr('font-weight', '600')
      .attr('fill', '#fafafa')
      .text((d) => (metricMode === 'impact' ? d.impactScore : d.count));

    // X-Axis (every 2 hours)
    const xAxis = d3
      .axisBottom(x)
      .tickValues(hours.filter((h) => Number(h) % 2 === 0))
      .tickFormat((h) => `${h.padStart(2, '0')}:00`)
      .tickSize(0);

    g.append('g')
      .attr('transform', `translate(0,${innerHeight + 6})`)
      .call(xAxis)
      .call((axisG) => axisG.select('.domain').remove())
      .selectAll('text')
      .attr('fill', '#a1a1aa')
      .attr('font-family', 'IBM Plex Mono, monospace')
      .attr('font-size', '10px');

    // Y-Axis (Resource Impact Categories)
    const yAxis = d3.axisLeft(y).tickSize(0);
    g.append('g')
      .attr('transform', 'translate(-10,0)')
      .call(yAxis)
      .call((axisG) => axisG.select('.domain').remove())
      .selectAll('text')
      .attr('fill', (label) =>
        selectedResourceGroup === label ? '#fbbf24' : '#e4e4e7'
      )
      .attr('font-family', 'DM Sans, sans-serif')
      .attr('font-size', '11.5px')
      .attr('font-weight', (label) => (selectedResourceGroup === label ? '600' : '500'))
      .style('cursor', 'pointer')
      .on('click', (_event, label) => {
        const grp = String(label);
        onSelectResourceGroup(selectedResourceGroup === grp ? null : grp);
      });
  }, [cells, metricMode, selectedResourceGroup, onSelectResourceGroup]);

  const activeInspection = hoveredCell ?? peakCell;

  return (
    <section className="bg-[#0E1117] border border-stone-300 dark:border-zinc-800 rounded-md overflow-hidden">
      {/* Header & Controls */}
      <div className="px-5 py-4 border-b border-zinc-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">
            Incident Frequency &amp; Resource Impact Heatmap (24h UTC · D3.js)
          </h2>
          <p className="text-xs text-zinc-400 mt-0.5">
            Reveals off-hours anomalies and recurring resource targeting across 7-day baseline + live detections. Click any row to filter alerts below.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {selectedResourceGroup && (
            <button
              type="button"
              onClick={() => onSelectResourceGroup(null)}
              className="text-xs font-medium text-amber-400 hover:underline whitespace-nowrap"
            >
              Clear Filter ({selectedResourceGroup})
            </button>
          )}
          <div className="flex items-center gap-1 p-0.5 bg-zinc-900 border border-zinc-800 rounded-md">
            <button
              type="button"
              onClick={() => setMetricMode('impact')}
              className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                metricMode === 'impact'
                  ? 'bg-amber-500 text-zinc-950'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Weighted Impact
            </button>
            <button
              type="button"
              onClick={() => setMetricMode('frequency')}
              className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                metricMode === 'frequency'
                  ? 'bg-amber-500 text-zinc-950'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Event Frequency
            </button>
          </div>
        </div>
      </div>

      {/* D3 Heatmap SVG Canvas */}
      <div ref={containerRef} className="px-4 pt-4 pb-2 overflow-x-auto">
        <svg
          ref={svgRef}
          className="w-full min-w-[680px] block select-none"
          role="img"
          aria-label="D3.js heatmap showing security incident frequency and weighted impact by UTC hour and cloud resource category"
        />
      </div>

      {/* Forensic Cell Inspection Readout Bar + Intensity Scale */}
      <div className="px-5 py-3.5 border-t border-zinc-800 bg-zinc-950/60 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs">
        {activeInspection && (
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 font-mono">
              <span className="text-amber-400 font-semibold">
                {hoveredCell ? 'Selected Cell' : 'Peak Hotspot'}
              </span>
              <span className="text-zinc-600" aria-hidden="true">·</span>
              <span className="text-zinc-100 font-semibold">{activeInspection.group}</span>
              <span className="text-zinc-600" aria-hidden="true">·</span>
              <span className="text-zinc-300 tabular-nums">
                {String(activeInspection.hour).padStart(2, '0')}:00–{String(activeInspection.hour).padStart(2, '0')}:59 UTC
              </span>
              <span className="text-zinc-600" aria-hidden="true">·</span>
              <span className="text-zinc-200 tabular-nums">
                {activeInspection.count} incidents (Impact {activeInspection.impactScore})
              </span>
            </div>
            <p className="mt-1 text-zinc-400">{activeInspection.patternNote}</p>
          </div>
        )}

        <div className="flex items-center gap-4 shrink-0 font-mono text-[11px] text-zinc-400">
          <span className="tabular-nums text-amber-400">
            {offHoursSharePct}% off-hours share
          </span>
          <div className="flex items-center gap-1.5">
            <span>Low</span>
            <span className="w-3 h-2.5 rounded-xs bg-[#161A22] border border-zinc-700 inline-block" />
            <span className="w-3 h-2.5 rounded-xs bg-[#2d2417] inline-block" />
            <span className="w-3 h-2.5 rounded-xs bg-[#b45309] inline-block" />
            <span className="w-3 h-2.5 rounded-xs bg-[#ea580c] inline-block" />
            <span className="w-3 h-2.5 rounded-xs bg-[#dc2626] inline-block" />
            <span>Critical</span>
          </div>
        </div>
      </div>
    </section>
  );
};
