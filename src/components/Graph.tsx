import { useMemo, useState } from 'react';
import { Minus, Plus, RotateCcw } from 'lucide-react';
import type { Finding } from '../types';

type Category = 'identity' | 'web' | 'infra' | 'risk' | 'context';

const CATEGORY_COLORS: Record<Category, string> = {
  identity: '#ff9bb5',
  web: '#b9e86a',
  infra: '#61e3d2',
  risk: '#ff5c5c',
  context: '#b8ad95',
};

const CATEGORY_LABELS: Record<Category, string> = {
  identity: 'Identity',
  web: 'Web surface',
  infra: 'Infrastructure',
  risk: 'Exposure',
  context: 'Context',
};

const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const CATEGORY_ORDER: Category[] = ['identity', 'web', 'infra', 'risk', 'context'];

const TYPE_CATEGORY: Record<string, Category> = {
  profile: 'identity', account: 'identity', username: 'identity', avatar: 'identity', email: 'identity',
  phone: 'identity', repository: 'identity', reference: 'identity', breach: 'risk', vulnerability: 'risk',
  subdomain: 'web', domain: 'web', url: 'web', txt: 'web', technology: 'web',
  ip: 'infra', port: 'infra', asn: 'infra', network: 'infra', nameserver: 'infra', mx: 'infra', soa: 'infra', host: 'infra', organization: 'infra', location: 'infra',
};

export function categoryOf(type: string): Category {
  return TYPE_CATEGORY[type] || 'context';
}

function hashString(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return Math.abs(h);
}

function shorten(value: string, max: number): string {
  const s = value.replace(/^https?:\/\/(www\.)?/i, '').replace(/\/$/, '');
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

interface GraphNode {
  id: string;
  x: number;
  y: number;
  r: number;
  cat: Category;
  label: string;
  finding?: Finding;
}

interface Props {
  root: string;
  targetType: string;
  findings: Finding[];
  busy: boolean;
  selectedId: string | null;
  onSelect: (finding: Finding) => void;
  onPivot: (value: string) => void;
}

const CX = 380;
const CY = 250;
const MAX_NODES = 52;

export function SignalGraph({ root, findings, busy, selectedId, onSelect, onPivot }: Props) {
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);

  const nodes = useMemo<GraphNode[]>(() => {
    const picked = [...findings]
      .sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || b.confidence - a.confidence)
      .slice(0, MAX_NODES)
      .sort((a, b) => {
        const ca = CATEGORY_ORDER.indexOf(categoryOf(a.type));
        const cb = CATEGORY_ORDER.indexOf(categoryOf(b.type));
        return ca - cb || b.confidence - a.confidence || a.value.localeCompare(b.value);
      });
    const n = picked.length;
    return picked.map((f, i) => {
      const cat = categoryOf(f.type);
      const angle = -Math.PI / 2 + ((i + 0.35) / Math.max(n, 1)) * Math.PI * 2;
      const jitter = (hashString(f.id) % 18) - 9;
      const ring = 148 + (i % 3) * 29 + jitter;
      return {
        id: f.id,
        x: CX + Math.cos(angle) * ring,
        y: CY + Math.sin(angle) * ring,
        r: 4.2 + (SEVERITY_RANK[f.severity] ?? 0) * 0.85 + (f.confidence / 100) * 1.2,
        cat,
        label: shorten(f.value, 24),
        finding: f,
      };
    });
  }, [findings]);

  const hovered = nodes.find((n) => n.id === hoverId);
  const selected = nodes.find((n) => n.id === selectedId);
  const showAllLabels = nodes.length <= 23;
  const tipNode = hovered || selected;

  return (
    <div className="graph-wrap">
      <div className="graph-legend" aria-hidden="true">
        {CATEGORY_ORDER.map((cat) => (
          <span key={cat}><i style={{ background: CATEGORY_COLORS[cat] }} />{CATEGORY_LABELS[cat]}</span>
        ))}
      </div>
      <div className="graph-zoom">
        <button type="button" onClick={() => setZoom((z) => Math.min(1.6, +(z + 0.15).toFixed(2)))} aria-label="Zoom in"><Plus size={14} /></button>
        <button type="button" onClick={() => setZoom((z) => Math.max(0.7, +(z - 0.15).toFixed(2)))} aria-label="Zoom out"><Minus size={14} /></button>
        <button type="button" onClick={() => setZoom(1)} aria-label="Reset zoom"><RotateCcw size={13} /></button>
      </div>
      <svg viewBox="0 0 760 500" className={`signal-graph ${busy ? 'is-busy' : ''}`} role="img" aria-label={`Signal graph for ${root} with ${nodes.length} linked findings`}>
        <defs>
          <radialGradient id="graph-core" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#ff6534" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#ff6534" stopOpacity="0" />
          </radialGradient>
          <filter id="node-glow" x="-80%" y="-80%" width="260%" height="260%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
        </defs>
        <g transform={`translate(${CX} ${CY}) scale(${zoom}) translate(${-CX} ${-CY})`}>
          <circle cx={CX} cy={CY} r="238" fill="none" stroke="rgba(237,231,218,0.055)" strokeDasharray="1 6" className="graph-spin" />
          <circle cx={CX} cy={CY} r="172" fill="none" stroke="rgba(237,231,218,0.07)" strokeDasharray="3 8" />
          <circle cx={CX} cy={CY} r="112" fill="none" stroke="rgba(237,231,218,0.06)" />
          <line x1={CX - 238} y1={CY} x2={CX + 238} y2={CY} stroke="rgba(237,231,218,0.04)" />
          <line x1={CX} y1={CY - 238} x2={CX} y2={CY + 238} stroke="rgba(237,231,218,0.04)" />

          {nodes.map((n, i) => {
            const dx = n.x - CX, dy = n.y - CY;
            const len = Math.hypot(dx, dy) || 1;
            const curve = ((hashString(n.id) % 2) ? 1 : -1) * (16 + (i % 5) * 4);
            const mx = CX + dx * 0.5 + (-dy / len) * curve;
            const my = CY + dy * 0.5 + (dx / len) * curve;
            const active = selectedId === n.id || hoverId === n.id;
            return (
              <path key={`edge-${n.id}`} d={`M ${CX} ${CY} Q ${mx} ${my} ${n.x} ${n.y}`}
                fill="none" stroke={CATEGORY_COLORS[n.cat]} strokeOpacity={active ? 0.8 : 0.22} strokeWidth={active ? 1.5 : 0.9}
                strokeDasharray={busy ? '4 6' : undefined} className={busy ? 'edge-flow' : 'edge'} />
            );
          })}

          <circle cx={CX} cy={CY} r="118" fill="url(#graph-core)" />
          <g className={busy ? 'core-pulse' : ''}>
            <circle cx={CX} cy={CY} r="32" fill="#0d0f10" stroke="#ff6534" strokeWidth="1.4" />
            <circle cx={CX} cy={CY} r="39" fill="none" stroke="#ff6534" strokeOpacity="0.28" strokeWidth="1" strokeDasharray="2 5" />
            <text x={CX} y={CY - 2} textAnchor="middle" className="graph-root-kicker">TARGET</text>
            <text x={CX} y={CY + 12} textAnchor="middle" className="graph-root-word">ROOT</text>
          </g>

          {nodes.map((n) => {
            const color = CATEGORY_COLORS[n.cat];
            const active = selectedId === n.id || hoverId === n.id;
            const isHigh = n.finding && ['high', 'critical'].includes(n.finding.severity);
            const labelRight = n.x >= CX - 6;
            return (
              <g key={n.id} className={`graph-node ${active ? 'is-active' : ''}`}
                onMouseEnter={() => setHoverId(n.id)} onMouseLeave={() => setHoverId((h) => (h === n.id ? null : h))}
                onClick={() => n.finding && onSelect(n.finding)}
                onDoubleClick={() => n.finding && onPivot(n.finding.value)}
                tabIndex={0} role="button"
                aria-label={`${n.finding?.title}: ${n.finding?.value}`}
                onKeyDown={(e) => { if (e.key === 'Enter' && n.finding) onSelect(n.finding); }}>
                <circle cx={n.x} cy={n.y} r={n.r + 9} fill="transparent" />
                {(isHigh || active) && <circle cx={n.x} cy={n.y} r={n.r + 5} fill={color} opacity="0.15" className="node-ping" />}
                <circle cx={n.x} cy={n.y} r={n.r} fill={color} stroke="#0b0c0d" strokeWidth={active ? 2.2 : 1.4} filter={active || isHigh ? 'url(#node-glow)' : undefined} />
                {(showAllLabels || active || isHigh) && (
                  <text x={labelRight ? n.x + n.r + 6 : n.x - n.r - 6} y={n.y + 3} textAnchor={labelRight ? 'start' : 'end'}
                    className={`graph-label ${active ? 'is-active' : ''}`}>{n.label}</text>
                )}
              </g>
            );
          })}

          {tipNode && tipNode.finding && (
            <g transform={`translate(${Math.min(505, Math.max(8, tipNode.x > CX ? tipNode.x - 230 : tipNode.x + 12))} ${Math.min(414, Math.max(8, tipNode.y - 46))})`} pointerEvents="none">
              <rect width="224" height="78" rx="3" fill="#0b0c0d" fillOpacity="0.96" stroke={CATEGORY_COLORS[tipNode.cat]} strokeOpacity="0.6" />
              <text x="12" y="19" className="graph-tip-kicker" fill={CATEGORY_COLORS[tipNode.cat]}>{tipNode.finding.severity.toUpperCase()} · {tipNode.finding.confidence}% CONFIDENCE</text>
              <text x="12" y="38" className="graph-tip-title">{shorten(tipNode.finding.title, 32)}</text>
              <text x="12" y="54" className="graph-tip-value">{shorten(tipNode.finding.value, 34)}</text>
              <text x="12" y="69" className="graph-tip-hint">Click to inspect · double-click to pivot</text>
            </g>
          )}
        </g>
        {!nodes.length && (
          <text x="380" y="478" textAnchor="middle" className="graph-empty-text">
            {busy ? 'LISTENING FOR THE FIRST SIGNAL…' : 'NO LINKED SIGNALS YET'}
          </text>
        )}
      </svg>
      <div className="graph-root-label" title={root}>{shorten(root, 38)}</div>
    </div>
  );
}
