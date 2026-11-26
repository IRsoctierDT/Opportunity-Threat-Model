import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  ArrowRight,
  Maximize2,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  AccessGrant,
  IamRole,
  NavSection,
  S3Bucket,
} from '../types/security';

interface AttackSurfaceGraphProps {
  roles: IamRole[];
  grants: AccessGrant[];
  buckets: S3Bucket[];
  onNavigate: (section: NavSection, focusId?: string) => void;
}

type NodeKind = 'external' | 'identity' | 'role' | 's3' | 'secret';
type RiskState = 'Critical' | 'High' | 'Nominal';

interface GraphNode extends d3.SimulationNodeDatum {
  id: string;
  label: string;
  kind: NodeKind;
  tierX: number; // 0.12 -> 0.88 horizontal gravity lane
  boundary: 'TB-1' | 'TB-2' | 'TB-3' | 'TB-4';
  risk: RiskState;
  statusLabel: string;
  detail: string;
  linkedModule: NavSection;
  linkedId?: string;
}

interface GraphLink extends d3.SimulationLinkDatum<GraphNode> {
  id: string;
  source: string | GraphNode;
  target: string | GraphNode;
  action: string;
  risk: RiskState;
  description: string;
}

function getEndpointId(endpoint: string | GraphNode): string {
  return typeof endpoint === 'string' ? endpoint : endpoint.id;
}

function nodeRadius(kind: NodeKind): number {
  switch (kind) {
    case 'external':
      return 18;
    case 'role':
      return 17;
    case 's3':
      return 17;
    case 'secret':
      return 16;
    case 'identity':
      return 15;
  }
}

function nodeStrokeColor(risk: RiskState, kind: NodeKind): string {
  if (risk === 'Critical') return '#ef4444';
  if (risk === 'High') return '#f59e0b';
  if (kind === 's3') return '#10b981';
  if (kind === 'role') return '#64748b';
  return '#71717a';
}

function nodeFillColor(kind: NodeKind, risk: RiskState): string {
  if (risk === 'Critical') return '#2a1215';
  if (risk === 'High') return '#261c0d';
  switch (kind) {
    case 'external':
      return '#1f1618';
    case 'identity':
      return '#181c24';
    case 'role':
      return '#161b26';
    case 's3':
      return '#10211c';
    case 'secret':
      return '#221a12';
  }
}

function kindLabel(kind: NodeKind): string {
  switch (kind) {
    case 'external':
      return 'External Ingress';
    case 'identity':
      return 'Cloud Identity';
    case 'role':
      return 'IAM Role';
    case 's3':
      return 'S3 Bucket';
    case 'secret':
      return 'Secrets / KMS';
  }
}

export const AttackSurfaceGraph: React.FC<AttackSurfaceGraphProps> = ({
  roles,
  grants,
  buckets,
  onNavigate,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const [riskOnly, setRiskOnly] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('role-ci-deployer');
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);

  // Build live graph topology directly from current roles, grants, and buckets state
  const { nodes, links } = useMemo(() => {
    const nodeMap = new Map<string, GraphNode>();
    const rawLinks: GraphLink[] = [];

    const hasExposedS3 = buckets.some((b) => b.status === 'Exposed');

    // External public entry node
    nodeMap.set('ext-internet', {
      id: 'ext-internet',
      label: 'Public Internet',
      kind: 'external',
      tierX: 0.1,
      boundary: 'TB-1',
      risk: hasExposedS3 ? 'Critical' : 'Nominal',
      statusLabel: hasExposedS3 ? 'Exposed Entry' : 'Blocked at Perimeter',
      detail: hasExposedS3
        ? 'Unauthenticated external network actors can reach exposed S3 buckets via public ACLs or wildcard policies.'
        : 'All S3 Block Public Access controls active; no anonymous storage reachability.',
      linkedModule: 's3',
    });

    // Identity nodes from active/non-revoked Access Grants
    grants.forEach((g) => {
      if (g.status === 'Revoked') return;
      if (g.principalType === 'IAM Role') return; // Roles added below
      const id = `id-${g.id}`;
      const isRisky =
        g.status === 'Stale' ||
        (!g.mfaEnabled && g.principalType === 'IAM User') ||
        (g.accessLevel === 'Admin' && g.status === 'Active');
      const risk: RiskState =
        !g.mfaEnabled && g.accessLevel === 'Admin'
          ? 'Critical'
          : isRisky
            ? 'High'
            : 'Nominal';

      nodeMap.set(id, {
        id,
        label: g.principalName,
        kind: 'identity',
        tierX: 0.2,
        boundary: g.accessPath === 'Cross-Account' ? 'TB-1' : 'TB-2',
        risk,
        statusLabel: `${g.principalType} · ${g.status}`,
        detail: g.riskNote,
        linkedModule: 'access',
      });
    });

    // IAM Role nodes
    roles.forEach((r) => {
      const risk: RiskState =
        r.privilegeEscalationRisk === 'High'
          ? 'Critical'
          : r.status !== 'Least Privilege'
            ? 'High'
            : 'Nominal';

      nodeMap.set(r.id, {
        id: r.id,
        label: r.name,
        kind: 'role',
        tierX: 0.5,
        boundary: r.id === 'role-ci-deployer' || r.id === 'role-support-ro' ? 'TB-2' : 'TB-3',
        risk,
        statusLabel: `${r.status} · ${r.unusedPermissionsPct.toFixed(0)}% unused`,
        detail:
          r.escalationVector && r.status !== 'Least Privilege'
            ? `Escalation vector: ${r.escalationVector}`
            : `${r.usedActionsCount} active actions of ${r.grantedActionsCount} granted (${r.environment}).`,
        linkedModule: 'iam',
        linkedId: r.id,
      });
    });

    // S3 Bucket nodes
    buckets.forEach((b) => {
      const risk: RiskState =
        b.status === 'Exposed'
          ? 'Critical'
          : b.status === 'Misconfigured'
            ? 'High'
            : 'Nominal';

      nodeMap.set(b.id, {
        id: b.id,
        label: b.name,
        kind: 's3',
        tierX: 0.85,
        boundary: 'TB-4',
        risk,
        statusLabel: `${b.status} · ${b.encryption}`,
        detail:
          b.findings.length > 0
            ? `${b.classification} (${b.sizeTb.toFixed(2)} TB) — ${b.findings[0]}`
            : `${b.classification} (${b.sizeTb.toFixed(2)} TB) — Hardened with SSE-KMS, versioning, and access logging.`,
        linkedModule: 's3',
        linkedId: b.id,
      });
    });

    // Crown jewel secrets / KMS nodes
    const ciRole = roles.find((r) => r.id === 'role-ci-deployer');
    const vendorRole = roles.find((r) => r.id === 'role-support-ro');
    const secretsExposed =
      ciRole?.status !== 'Least Privilege' || vendorRole?.status !== 'Least Privilege';

    nodeMap.set('sec-db-master', {
      id: 'sec-db-master',
      label: 'prod-db-master-secrets',
      kind: 'secret',
      tierX: 0.87,
      boundary: 'TB-4',
      risk: secretsExposed ? 'Critical' : 'Nominal',
      statusLabel: secretsExposed ? 'Reachable via Wildcard Role' : 'Access Scoped',
      detail: 'Production RDS master credentials and cryptographic API keys in AWS Secrets Manager.',
      linkedModule: 'access',
    });

    nodeMap.set('sec-kms-pii', {
      id: 'sec-kms-pii',
      label: 'kms/prod-pii-master-key',
      kind: 'secret',
      tierX: 0.87,
      boundary: 'TB-2',
      risk: roles.find((r) => r.id === 'role-data-etl')?.status !== 'Least Privilege' ? 'High' : 'Nominal',
      statusLabel: 'Customer-Managed KMS Key',
      detail: 'Primary customer-managed encryption key protecting customer PII and analytics buckets.',
      linkedModule: 'iam',
      linkedId: 'role-data-etl',
    });

    // Build live edges reflecting current posture
    buckets.forEach((b) => {
      if (!b.publicAccessBlock || b.hasPublicAcl || b.hasWildcardBucketPolicy) {
        rawLinks.push({
          id: `ext-to-${b.id}`,
          source: 'ext-internet',
          target: b.id,
          action: b.hasPublicAcl ? 'Public ACL Read' : 'Principal: "*"',
          risk: 'Critical',
          description: `Unauthenticated internet access reaches s3://${b.name}.`,
        });
      }
    });

    // Identity -> Role / Resource links from Access Grants
    grants.forEach((g) => {
      if (g.status === 'Revoked') return;
      const srcId = g.principalType === 'IAM Role' ? 'role-ci-deployer' : `id-${g.id}`;
      if (!nodeMap.has(srcId)) return;

      const matchedBucket = buckets.find((b) => b.name === g.resourceName);
      if (matchedBucket) {
        const edgeRisk: RiskState =
          g.status === 'Stale' || (!g.mfaEnabled && g.accessLevel === 'Admin')
            ? 'Critical'
            : g.accessLevel === 'Write' || g.accessLevel === 'Admin'
              ? 'High'
              : 'Nominal';
        rawLinks.push({
          id: `grant-${g.id}`,
          source: srcId,
          target: matchedBucket.id,
          action: `${g.accessLevel} (${g.accessPath})`,
          risk: edgeRisk,
          description: `${g.principalName} has ${g.accessLevel} access to ${matchedBucket.name}.`,
        });
      } else if (g.resourceType === 'IAM') {
        rawLinks.push({
          id: `grant-${g.id}-ci`,
          source: srcId,
          target: 'role-ci-deployer',
          action: g.mfaEnabled ? 'Admin (MFA)' : 'Admin (No MFA)',
          risk: g.mfaEnabled && g.status === 'JIT Enforced' ? 'Nominal' : 'Critical',
          description: g.riskNote,
        });
      } else if (g.resourceType === 'Secrets Manager') {
        if (ciRole?.status !== 'Least Privilege') {
          rawLinks.push({
            id: `grant-${g.id}-sec`,
            source: 'role-ci-deployer',
            target: 'sec-db-master',
            action: 'Action: *',
            risk: 'Critical',
            description: 'prod-ci-cd-deployer inherits full Secrets Manager read/write via AdministratorAccess.',
          });
        }
      } else if (g.resourceType === 'KMS') {
        rawLinks.push({
          id: `grant-${g.id}-kms`,
          source: srcId,
          target: 'sec-kms-pii',
          action: g.status === 'Stale' ? 'Stale KMS Write' : 'KMS Policy',
          risk: g.status === 'Stale' ? 'High' : 'Nominal',
          description: g.riskNote,
        });
      } else if (g.resourceType === 'RDS') {
        rawLinks.push({
          id: `grant-${g.id}-rds`,
          source: srcId,
          target: 'sec-db-master',
          action: g.status === 'JIT Enforced' ? 'JIT Admin' : 'Standing DB Admin',
          risk: g.status === 'JIT Enforced' ? 'Nominal' : 'High',
          description: g.riskNote,
        });
      }
    });

    // Role -> Role escalation & Role -> S3 / KMS / Secrets edges
    const lambdaRole = roles.find((r) => r.id === 'role-lambda-export');
    if (lambdaRole) {
      rawLinks.push({
        id: 'lambda-to-exports',
        source: 'role-lambda-export',
        target: 's3-customer-exports',
        action: lambdaRole.status === 'Least Privilege' ? 's3:PutObject (scoped)' : 's3:PutBucketAcl / *',
        risk: lambdaRole.status === 'Least Privilege' ? 'Nominal' : 'High',
        description:
          lambdaRole.status === 'Least Privilege'
            ? 'Scoped write access limited to reports/* prefix.'
            : 'Wildcard S3 permissions allow ACL tampering and cross-bucket reads.',
      });
      if (lambdaRole.status !== 'Least Privilege') {
        rawLinks.push({
          id: 'lambda-escalate-ci',
          source: 'role-lambda-export',
          target: 'role-ci-deployer',
          action: 'sts:AssumeRole (*)',
          risk: 'Critical',
          description: 'Privilege escalation path: Lambda role can assume prod-ci-cd-deployer.',
        });
      }
    }

    const etlRole = roles.find((r) => r.id === 'role-data-etl');
    if (etlRole) {
      rawLinks.push({
        id: 'etl-to-warehouse',
        source: 'role-data-etl',
        target: 's3-analytics-warehouse',
        action: etlRole.status === 'Least Privilege' ? 's3:Get/Put (curated)' : 's3:*',
        risk: etlRole.status === 'Least Privilege' ? 'Nominal' : 'High',
        description: 'Analytics ETL pipeline data access.',
      });
      rawLinks.push({
        id: 'etl-to-kms',
        source: 'role-data-etl',
        target: 'sec-kms-pii',
        action: etlRole.status === 'Least Privilege' ? 'kms:Decrypt (scoped)' : 'kms:Decrypt (*)',
        risk: etlRole.status === 'Least Privilege' ? 'Nominal' : 'High',
        description: 'KMS decryption access for analytics datasets.',
      });
      if (etlRole.status !== 'Least Privilege') {
        rawLinks.push({
          id: 'etl-to-billing',
          source: 'role-data-etl',
          target: 's3-billing-ledger',
          action: 's3:PutBucketPolicy',
          risk: 'High',
          description: 'Overly broad AmazonS3FullAccess permits modifying unrelated financial ledger bucket policies.',
        });
      }
    }

    if (vendorRole && vendorRole.status !== 'Least Privilege') {
      rawLinks.push({
        id: 'vendor-to-secrets',
        source: 'role-support-ro',
        target: 'sec-db-master',
        action: 'secretsmanager:GetSecretValue',
        risk: 'High',
        description: 'External vendor role can read production database credentials.',
      });
    }

    if (ciRole && ciRole.status !== 'Least Privilege') {
      rawLinks.push({
        id: 'ci-to-billing',
        source: 'role-ci-deployer',
        target: 's3-billing-ledger',
        action: 'AdministratorAccess (*)',
        risk: 'Critical',
        description: 'Wildcard admin role grants unrestricted access to financial ledger.',
      });
    }

    const filteredLinks = riskOnly
      ? rawLinks.filter((l) => l.risk === 'Critical' || l.risk === 'High')
      : rawLinks;

    const activeNodeIds = new Set<string>();
    if (riskOnly) {
      filteredLinks.forEach((l) => {
        activeNodeIds.add(getEndpointId(l.source));
        activeNodeIds.add(getEndpointId(l.target));
      });
    }

    const allNodes = Array.from(nodeMap.values()).filter((n) =>
      riskOnly ? activeNodeIds.has(n.id) : true
    );

    return {
      nodes: allNodes.map((n) => ({ ...n })),
      links: filteredLinks.map((l) => ({ ...l })),
    };
  }, [roles, grants, buckets, riskOnly]);

  // Run D3 Force Simulation
  useEffect(() => {
    const svgEl = svgRef.current;
    const containerEl = containerRef.current;
    if (!svgEl || !containerEl) return;

    const width = containerEl.clientWidth || 780;
    const height = 520;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    // Arrow markers for semantic edge states
    const defs = svg.append('defs');
    const markerDefs: { id: string; color: string }[] = [
      { id: 'arrow-critical', color: '#ef4444' },
      { id: 'arrow-high', color: '#f59e0b' },
      { id: 'arrow-nominal', color: '#64748b' },
    ];
    markerDefs.forEach(({ id, color }) => {
      defs
        .append('marker')
        .attr('id', id)
        .attr('viewBox', '0 -5 10 10')
        .attr('refX', 26)
        .attr('refY', 0)
        .attr('markerWidth', 6)
        .attr('markerHeight', 6)
        .attr('orient', 'auto')
        .append('path')
        .attr('d', 'M0,-4.5L10,0L0,4.5')
        .attr('fill', color);
    });

    const viewportG = svg.append('g').attr('class', 'graph-viewport');

    // Subtle column tier guide labels inside SVG canvas
    const tierGuides = [
      { label: 'IDENTITIES & INGRESS', x: width * 0.16 },
      { label: 'IAM ROLES & POLICIES', x: width * 0.5 },
      { label: 'S3 STORAGE & SECRETS', x: width * 0.84 },
    ];
    viewportG
      .append('g')
      .selectAll('text')
      .data(tierGuides)
      .join('text')
      .attr('x', (d) => d.x)
      .attr('y', 26)
      .attr('text-anchor', 'middle')
      .attr('fill', '#71717a')
      .attr('font-family', 'IBM Plex Mono, monospace')
      .attr('font-size', '10px')
      .attr('letter-spacing', '0.08em')
      .text((d) => d.label);

    // Zoom & pan
    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.55, 2.4])
      .on('zoom', (event) => {
        viewportG.attr('transform', event.transform);
      });

    zoomBehaviorRef.current = zoom;
    svg.call(zoom);

    const simulation = d3
      .forceSimulation<GraphNode>(nodes)
      .force(
        'link',
        d3
          .forceLink<GraphNode, GraphLink>(links)
          .id((d) => d.id)
          .distance(145)
          .strength(0.55)
      )
      .force('charge', d3.forceManyBody().strength(-420))
      .force('x', d3.forceX<GraphNode>((d) => d.tierX * width).strength(0.65))
      .force('y', d3.forceY<GraphNode>(height / 2 + 12).strength(0.14))
      .force('collide', d3.forceCollide<GraphNode>().radius(46));

    // Directed links
    const linkGroup = viewportG.append('g').attr('class', 'links');
    const linkElements = linkGroup
      .selectAll<SVGLineElement, GraphLink>('line')
      .data(links)
      .join('line')
      .attr('stroke', (d) =>
        d.risk === 'Critical' ? '#ef4444' : d.risk === 'High' ? '#f59e0b' : '#64748b'
      )
      .attr('stroke-width', (d) => (d.risk === 'Critical' ? 2 : d.risk === 'High' ? 1.5 : 1.2))
      .attr('stroke-dasharray', (d) => (d.risk === 'Critical' ? 'none' : d.risk === 'High' ? '4 3' : 'none'))
      .attr('stroke-opacity', (d) => (d.risk === 'Nominal' ? 0.45 : 0.85))
      .attr('marker-end', (d) =>
        d.risk === 'Critical'
          ? 'url(#arrow-critical)'
          : d.risk === 'High'
            ? 'url(#arrow-high)'
            : 'url(#arrow-nominal)'
      );

    // Edge action labels
    const linkLabels = viewportG
      .append('g')
      .selectAll<SVGTextElement, GraphLink>('text')
      .data(links)
      .join('text')
      .attr('font-family', 'IBM Plex Mono, monospace')
      .attr('font-size', '9.5px')
      .attr('text-anchor', 'middle')
      .attr('fill', (d) =>
        d.risk === 'Critical' ? '#f87171' : d.risk === 'High' ? '#fbbf24' : '#94a3b8'
      )
      .attr('pointer-events', 'none')
      .text((d) => d.action);

    // Draggable node groups
    const nodeGroup = viewportG.append('g').attr('class', 'nodes');
    const nodeElements = nodeGroup
      .selectAll<SVGGElement, GraphNode>('g')
      .data(nodes)
      .join('g')
      .attr('cursor', 'grab')
      .on('click', (_event, d) => {
        setSelectedNodeId(d.id);
      })
      .on('mouseenter', (_event, d) => {
        setHoveredNodeId(d.id);
      })
      .on('mouseleave', () => {
        setHoveredNodeId(null);
      })
      .call(
        d3
          .drag<SVGGElement, GraphNode>()
          .on('start', (event, d) => {
            if (!event.active) simulation.alphaTarget(0.25).restart();
            d.fx = d.x;
            d.fy = d.y;
          })
          .on('drag', (event, d) => {
            d.fx = event.x;
            d.fy = event.y;
          })
          .on('end', (event, d) => {
            if (!event.active) simulation.alphaTarget(0);
            d.fx = null;
            d.fy = null;
          })
      );

    // Outer shape per resource category (hexagon for roles, rounded rect for S3, circle for identities/external)
    nodeElements.each(function (d) {
      const g = d3.select(this);
      const r = nodeRadius(d.kind);
      const stroke = nodeStrokeColor(d.risk, d.kind);
      const fill = nodeFillColor(d.kind, d.risk);

      if (d.kind === 's3') {
        g.append('rect')
          .attr('x', -r)
          .attr('y', -r + 2)
          .attr('width', r * 2)
          .attr('height', (r - 2) * 2)
          .attr('rx', 4)
          .attr('fill', fill)
          .attr('stroke', stroke)
          .attr('stroke-width', 1.75);
      } else if (d.kind === 'role') {
        const hexPoints = d3
          .range(6)
          .map((i) => {
            const angle = (Math.PI / 3) * i - Math.PI / 6;
            return `${Math.cos(angle) * r},${Math.sin(angle) * r}`;
          })
          .join(' ');
        g.append('polygon')
          .attr('points', hexPoints)
          .attr('fill', fill)
          .attr('stroke', stroke)
          .attr('stroke-width', 1.75);
      } else if (d.kind === 'secret') {
        const diamond = `0,${-r} ${r},0 0,${r} ${-r},0`;
        g.append('polygon')
          .attr('points', diamond)
          .attr('fill', fill)
          .attr('stroke', stroke)
          .attr('stroke-width', 1.75);
      } else {
        g.append('circle')
          .attr('r', r)
          .attr('fill', fill)
          .attr('stroke', stroke)
          .attr('stroke-width', 1.75);
      }

      // Crisp short glyph inside node
      const glyph =
        d.kind === 'external'
          ? 'EXT'
          : d.kind === 'identity'
            ? 'ID'
            : d.kind === 'role'
              ? 'IAM'
              : d.kind === 's3'
                ? 'S3'
                : 'KEY';

      g.append('text')
        .attr('text-anchor', 'middle')
        .attr('dy', '0.35em')
        .attr('font-family', 'IBM Plex Mono, monospace')
        .attr('font-size', '9px')
        .attr('font-weight', '600')
        .attr('fill', stroke)
        .attr('pointer-events', 'none')
        .text(glyph);

      // Node label underneath
      g.append('text')
        .attr('y', r + 14)
        .attr('text-anchor', 'middle')
        .attr('font-family', 'IBM Plex Mono, monospace')
        .attr('font-size', '10.5px')
        .attr('font-weight', '500')
        .attr('fill', '#e4e4e7')
        .attr('class', 'node-caption')
        .attr('pointer-events', 'none')
        .text(d.label.length > 24 ? `${d.label.slice(0, 22)}…` : d.label);
    });

    simulation.on('tick', () => {
      linkElements
        .attr('x1', (d) => (d.source as GraphNode).x ?? 0)
        .attr('y1', (d) => (d.source as GraphNode).y ?? 0)
        .attr('x2', (d) => (d.target as GraphNode).x ?? 0)
        .attr('y2', (d) => (d.target as GraphNode).y ?? 0);

      linkLabels
        .attr('x', (d) => (((d.source as GraphNode).x ?? 0) + ((d.target as GraphNode).x ?? 0)) / 2)
        .attr('y', (d) => (((d.source as GraphNode).y ?? 0) + ((d.target as GraphNode).y ?? 0)) / 2 - 5);

      nodeElements.attr('transform', (d) => `translate(${d.x ?? 0},${d.y ?? 0})`);
    });

    return () => {
      simulation.stop();
    };
  }, [nodes, links]);

  // Apply neighborhood highlight styling cleanly without restarting physics simulation
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const svg = d3.select(svgEl);
    const activeId = hoveredNodeId ?? selectedNodeId;

    const connected = new Set<string>();
    if (activeId) {
      connected.add(activeId);
      links.forEach((l) => {
        const s = getEndpointId(l.source);
        const t = getEndpointId(l.target);
        if (s === activeId) connected.add(t);
        if (t === activeId) connected.add(s);
      });
    }

    svg
      .selectAll<SVGGElement, GraphNode>('g.nodes > g')
      .transition()
      .duration(150)
      .style('opacity', (d) => (!activeId || connected.has(d.id) ? 1 : 0.25));

    svg
      .selectAll<SVGLineElement, GraphLink>('g.links > line')
      .transition()
      .duration(150)
      .attr('stroke-opacity', (d) => {
        const s = getEndpointId(d.source);
        const t = getEndpointId(d.target);
        if (!activeId) return d.risk === 'Nominal' ? 0.45 : 0.85;
        return s === activeId || t === activeId ? 1 : 0.12;
      });
  }, [hoveredNodeId, selectedNodeId, links]);

  const handleZoom = (factor: number) => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(180)
      .call(zoomBehaviorRef.current.scaleBy, factor);
  };

  const handleResetZoom = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(200)
      .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
  };

  const selectedNode =
    nodes.find((n) => n.id === selectedNodeId) ?? nodes[0] ?? null;

  const inboundLinks = useMemo(() => {
    if (!selectedNode) return [];
    return links.filter((l) => getEndpointId(l.target) === selectedNode.id);
  }, [links, selectedNode]);

  const outboundLinks = useMemo(() => {
    if (!selectedNode) return [];
    return links.filter((l) => getEndpointId(l.source) === selectedNode.id);
  }, [links, selectedNode]);

  const nodeLabelById = (id: string) =>
    nodes.find((n) => n.id === id)?.label ?? id;

  const criticalEdgeCount = links.filter((l) => l.risk === 'Critical').length;

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      {/* Interactive D3 Force-Directed Canvas */}
      <section className="xl:col-span-8 bg-[#0E1117] border border-stone-300 dark:border-zinc-800 rounded-md overflow-hidden">
        {/* Graph Toolbar */}
        <div className="px-5 py-3.5 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">
              Live Cloud Attack Surface Graph (D3 Force-Directed)
            </h2>
            <p className="text-xs text-zinc-400 mt-0.5">
              Drag any node to explore topology · Scroll or use controls to zoom · Click a node to inspect blast radius
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 p-0.5 bg-zinc-900 border border-zinc-800 rounded-md">
              <button
                type="button"
                onClick={() => setRiskOnly(false)}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                  !riskOnly
                    ? 'bg-zinc-800 text-zinc-100'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Full Graph ({nodes.length})
              </button>
              <button
                type="button"
                onClick={() => setRiskOnly(true)}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                  riskOnly
                    ? 'bg-amber-500 text-zinc-950'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Risk Paths Only
              </button>
            </div>

            <div className="flex items-center border border-zinc-800 rounded-md overflow-hidden">
              <button
                type="button"
                onClick={() => handleZoom(1.25)}
                aria-label="Zoom in graph"
                className="p-1.5 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 transition-colors"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => handleZoom(0.8)}
                aria-label="Zoom out graph"
                className="p-1.5 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 border-x border-zinc-800 transition-colors"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={handleResetZoom}
                aria-label="Reset graph zoom"
                className="p-1.5 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 transition-colors"
              >
                <Maximize2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>

        {/* SVG Force Simulation Container */}
        <div ref={containerRef} className="relative w-full h-[520px] blueprint-grid">
          {nodes.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center p-8 text-center">
              <p className="text-sm font-semibold text-emerald-400">
                Zero high-risk or critical attack surface paths remain
              </p>
              <p className="mt-1 text-xs text-zinc-400">
                Switch back to Full Graph to view hardened baseline connections.
              </p>
              <button
                type="button"
                onClick={() => setRiskOnly(false)}
                className="mt-4 px-3.5 py-2 text-xs font-medium text-zinc-950 bg-amber-500 hover:bg-amber-400 rounded-md transition-colors"
              >
                Show Full Graph
              </button>
            </div>
          ) : (
            <svg
              ref={svgRef}
              className="w-full h-full select-none"
              role="img"
              aria-label="Force-directed cloud attack surface graph linking identities, IAM roles, and S3 buckets"
            />
          )}
        </div>

        {/* Compact Shape & Semantic Legend */}
        <div className="px-5 py-3 border-t border-zinc-800 flex flex-wrap items-center justify-between gap-4 text-[11px] font-mono text-zinc-400">
          <div className="flex flex-wrap items-center gap-4">
            <span>Circle: Identity / Ingress</span>
            <span aria-hidden="true">·</span>
            <span>Hexagon: IAM Role</span>
            <span aria-hidden="true">·</span>
            <span>Square: S3 Bucket</span>
            <span aria-hidden="true">·</span>
            <span>Diamond: Secrets / KMS</span>
          </div>
          <div className="flex items-center gap-3 tabular-nums">
            <span className="text-red-400">{criticalEdgeCount} critical edges</span>
            <span aria-hidden="true">·</span>
            <span>{links.length} total links</span>
          </div>
        </div>
      </section>

      {/* Right: Live Selected Node Inspector */}
      <section className="xl:col-span-4 bg-white dark:bg-[#11141A] border border-stone-200 dark:border-zinc-800 rounded-md">
        {selectedNode ? (
          <>
            <div className="p-6 border-b border-stone-200 dark:border-zinc-800">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-mono font-semibold text-amber-700 dark:text-amber-400">
                  {selectedNode.boundary} · {kindLabel(selectedNode.kind)}
                </span>
                <span
                  className={
                    selectedNode.risk === 'Critical'
                      ? 'text-red-600 dark:text-red-400 font-semibold'
                      : selectedNode.risk === 'High'
                        ? 'text-amber-700 dark:text-amber-400 font-semibold'
                        : 'text-emerald-700 dark:text-emerald-400 font-medium'
                  }
                >
                  {selectedNode.risk} Risk
                </span>
              </div>

              <h3 className="mt-2 font-mono text-base font-semibold text-stone-950 dark:text-zinc-50 break-all">
                {selectedNode.label}
              </h3>
              <p className="mt-1 text-xs font-medium text-stone-500 dark:text-zinc-400">
                {selectedNode.statusLabel}
              </p>
              <p className="mt-3 text-sm text-stone-600 dark:text-zinc-300 leading-relaxed">
                {selectedNode.detail}
              </p>

              <button
                type="button"
                onClick={() => onNavigate(selectedNode.linkedModule, selectedNode.linkedId)}
                className="mt-4 w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-stone-950 bg-amber-400 hover:bg-amber-300 dark:bg-amber-500 dark:hover:bg-amber-400 rounded-md transition-colors"
              >
                Inspect &amp; Remediate Resource
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Inbound & Outbound Blast Radius Edges */}
            <div className="p-6 space-y-5 text-xs">
              <div>
                <div className="flex items-center justify-between mb-2">
                  <h4 className="font-semibold text-stone-900 dark:text-zinc-100">
                    Inbound Reachability
                  </h4>
                  <span className="font-mono text-stone-500 dark:text-zinc-400 tabular-nums">
                    {inboundLinks.length}
                  </span>
                </div>
                {inboundLinks.length === 0 ? (
                  <p className="text-stone-500 dark:text-zinc-400">
                    No inbound access edges into this node.
                  </p>
                ) : (
                  <ul className="divide-y divide-stone-200 dark:divide-zinc-800 border-t border-stone-200 dark:border-zinc-800">
                    {inboundLinks.map((l) => {
                      const srcId = getEndpointId(l.source);
                      return (
                        <li key={l.id} className="py-2.5">
                          <button
                            type="button"
                            onClick={() => setSelectedNodeId(srcId)}
                            className="w-full text-left hover:text-amber-600 dark:hover:text-amber-400 transition-colors"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-medium text-stone-900 dark:text-zinc-100 truncate">
                                {nodeLabelById(srcId)}
                              </span>
                              <span
                                className={`font-mono whitespace-nowrap ${
                                  l.risk === 'Critical'
                                    ? 'text-red-600 dark:text-red-400 font-semibold'
                                    : l.risk === 'High'
                                      ? 'text-amber-700 dark:text-amber-400'
                                      : 'text-stone-500 dark:text-zinc-400'
                                }`}
                              >
                                {l.action}
                              </span>
                            </div>
                            <p className="text-stone-500 dark:text-zinc-400 mt-0.5">
                              {l.description}
                            </p>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>

              <div>
                <div className="flex items-center justify-between mb-2">
                  <h4 className="font-semibold text-stone-900 dark:text-zinc-100">
                    Outbound Permissions &amp; Pivots
                  </h4>
                  <span className="font-mono text-stone-500 dark:text-zinc-400 tabular-nums">
                    {outboundLinks.length}
                  </span>
                </div>
                {outboundLinks.length === 0 ? (
                  <p className="text-stone-500 dark:text-zinc-400">
                    Terminal resource — zero outbound privilege edges.
                  </p>
                ) : (
                  <ul className="divide-y divide-stone-200 dark:divide-zinc-800 border-t border-stone-200 dark:border-zinc-800">
                    {outboundLinks.map((l) => {
                      const tgtId = getEndpointId(l.target);
                      return (
                        <li key={l.id} className="py-2.5">
                          <button
                            type="button"
                            onClick={() => setSelectedNodeId(tgtId)}
                            className="w-full text-left hover:text-amber-600 dark:hover:text-amber-400 transition-colors"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-medium text-stone-900 dark:text-zinc-100 truncate">
                                {nodeLabelById(tgtId)}
                              </span>
                              <span
                                className={`font-mono whitespace-nowrap ${
                                  l.risk === 'Critical'
                                    ? 'text-red-600 dark:text-red-400 font-semibold'
                                    : l.risk === 'High'
                                      ? 'text-amber-700 dark:text-amber-400'
                                      : 'text-stone-500 dark:text-zinc-400'
                                }`}
                              >
                                {l.action}
                              </span>
                            </div>
                            <p className="text-stone-500 dark:text-zinc-400 mt-0.5">
                              {l.description}
                            </p>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>
          </>
        ) : (
          <div className="p-6 text-xs text-stone-500 dark:text-zinc-400">
            Select a node on the attack surface graph to inspect its inbound and outbound privilege links.
          </div>
        )}
      </section>
    </div>
  );
};
