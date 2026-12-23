import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import {
  AlertTriangle, ArrowRight, ArrowUpRight, AtSign, Ban, Check, CheckCircle2, ChevronDown, Circle, CircleDot,
  Clock, Copy, CornerDownRight, Crosshair, ExternalLink, FileJson, FileText, Fingerprint, Globe2, Hash,
  Layers, Loader2, Mail, Minus, Network, Phone, Printer, Radar as RadarIcon, Search, Server, ShieldCheck,
  Sparkles, Square, Terminal, UserRound, Wrench, X, Zap,
} from 'lucide-react';
import type {
  ClassifyResult, Finding, LogEntry, ModuleState, Pivot, Scan, ScanMode, ScanSummary, Score, Severity, Stats,
  TargetType, ToolDeck, ToolModule,
} from './types';
import {
  cancelScan, classify, copyText, fetchScan, fetchScans, fetchTools, startScan, subscribeToScan,
} from './api';
import { Radar } from './components/Radar';
import { ScoreGauge } from './components/ScoreGauge';
import { categoryOf, SignalGraph } from './components/Graph';

const TYPE_LABEL: Record<TargetType, string> = {
  username: 'Username', email: 'Email', domain: 'Domain', ip: 'IP address', phone: 'Phone number', name: 'Person or org',
};

const MODE_META: Record<ScanMode, { label: string; blurb: string }> = {
  rapid: { label: 'Rapid', blurb: 'Built-in passive checks only. Fast and quiet.' },
  full: { label: 'Full Spectrum', blurb: 'Built-ins plus every installed external tool.' },
  deep: { label: 'Deep Dive', blurb: 'Wider limits and more sites. Can take several minutes.' },
};

const EXAMPLES: Array<{ value: string; type: string; note: string }> = [
  { value: 'torvalds', type: 'Username', note: 'Profiles, GitHub, Bluesky, Keybase proofs' },
  { value: 'example.com', type: 'Domain', note: 'DNS, certs, registry, subdomains, archive, web' },
  { value: '8.8.8.8', type: 'IP address', note: 'Open ports, CVEs, ASN, geolocation' },
  { value: 'alice@example.com', type: 'Email', note: 'Holehe, Gravatar, public commit authors, web' },
  { value: 'Linus Torvalds', type: 'Name', note: 'Web, GitHub, Bluesky, ORCID, Wikipedia' },
  { value: '+14155552671', type: 'Phone', note: 'Carrier metadata, PhoneInfoga, web mentions' },
];

const SEVERITY_WEIGHT: Record<string, number> = { critical: 20, high: 10, medium: 4, low: 1, info: 0 };
const SEVERITY_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const PIVOT_TYPES = new Set(['domain', 'subdomain', 'ip', 'email', 'username', 'host', 'url']);

const FILTERS: Array<{ id: string; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'signal', label: 'High signal' },
  { id: 'identity', label: 'Identity' },
  { id: 'web', label: 'Web surface' },
  { id: 'infra', label: 'Infrastructure' },
  { id: 'risk', label: 'Breach & vulns' },
];

/* ------------------------------- helpers ------------------------------- */

function fmtTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '--:--:--';
  return d.toLocaleTimeString('en-GB', { hour12: false });
}

function fmtDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0.0s';
  if (ms < 60000) return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)}s`;
  return `${Math.floor(ms / 60000)}m ${Math.round((ms % 60000) / 1000)}s`;
}

function relativeTime(iso: string, nowMs: number): string {
  const diff = Math.max(0, nowMs - new Date(iso).getTime());
  if (diff < 60000) return 'just now';
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
  if (diff < 604800000) return `${Math.floor(diff / 86400000)}d ago`;
  return new Date(iso).toLocaleDateString('en-GB', { day: '2-digit', month: 'short' });
}

function shortId(id: string): string {
  return id.replace(/^scan_/, '').slice(-6).toUpperCase();
}

function deriveStats(scan: Scan): Stats {
  const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byType: Record<string, number> = {};
  const byFamily: Record<string, number> = {};
  const seen = new Set<string>();
  let highSignal = 0;
  for (const f of scan.findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byType[f.type] = (byType[f.type] || 0) + 1;
    if (['medium', 'high', 'critical'].includes(f.severity)) highSignal++;
    const v = String(f.value).toLowerCase();
    if (v && v !== scan.target.toLowerCase()) seen.add(`${f.type}:${v}`);
  }
  for (const m of scan.modules) {
    if (m.findingsCount > 0 && m.family) byFamily[m.family] = (byFamily[m.family] || 0) + m.findingsCount;
  }
  return {
    findings: scan.findings.length, bySeverity, byType, byFamily, highSignal, entities: seen.size,
    profiles: scan.findings.filter((f) => f.type === 'profile').length,
    modulesDone: scan.modules.filter((m) => m.status === 'done').length,
    modulesError: scan.modules.filter((m) => m.status === 'error').length,
    modulesSkipped: scan.modules.filter((m) => m.status === 'skipped').length,
    modulesTotal: scan.modules.length, targetType: scan.targetType,
  };
}

function deriveScore(scan: Scan): Score {
  const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of scan.findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  // Same caps as the server: one noisy source cannot max the score by itself.
  const total =
    Math.min(40, counts.critical * SEVERITY_WEIGHT.critical) +
    Math.min(50, counts.high * SEVERITY_WEIGHT.high) +
    Math.min(32, counts.medium * SEVERITY_WEIGHT.medium) +
    Math.min(50, counts.low * SEVERITY_WEIGHT.low);
  const score = Math.max(0, Math.min(100, total));
  const label = score >= 75 ? 'Heavy public footprint' : score >= 45 ? 'Notable public footprint' : score >= 20 ? 'Moderate public footprint' : score >= 5 ? 'Small public footprint' : 'Minimal footprint';
  return { score, label, counts };
}

function derivePivots(scan: Scan): Pivot[] {
  const map = new Map<string, Pivot>();
  const root = scan.target.toLowerCase();
  for (const f of scan.findings) {
    if (!PIVOT_TYPES.has(f.type)) continue;
    let value = f.value.trim();
    if (!value) continue;
    if (f.type === 'url') {
      try {
        value = new URL(value).hostname.replace(/^www\./, '');
        if (!value.includes('.')) continue;
      } catch { continue; }
    }
    if (f.type === 'username') value = value.replace(/^@/, '');
    const key = value.toLowerCase();
    if (key === root || key === `@${root}` || /^(none|null|n\/a)$/i.test(value)) continue;
    const prev = map.get(key);
    if (prev) prev.count += 1;
    else map.set(key, { value, kind: f.type === 'host' ? 'subdomain' : f.type, reason: f.title, module: f.module, confidence: f.confidence, count: 1 });
  }
  const rank: Record<string, number> = { ip: 5, email: 4, username: 4, subdomain: 3, host: 3, domain: 2, url: 1 };
  return [...map.values()]
    .sort((a, b) => (rank[b.kind] || 0) - (rank[a.kind] || 0) || b.confidence - a.confidence)
    .slice(0, 12);
}

function summaryOf(scan: Scan): ScanSummary {
  return {
    id: scan.id, target: scan.target, targetType: scan.targetType, mode: scan.mode, status: scan.status,
    createdAt: scan.createdAt, startedAt: scan.startedAt, finishedAt: scan.finishedAt, error: scan.error,
    score: scan.score, stats: deriveStats(scan), progress: scan.progress,
    moduleCount: scan.modules.length,
    modulesDone: scan.modules.filter((m) => ['done', 'error', 'skipped', 'cancelled'].includes(m.status)).length,
  };
}

function isPivotable(f: Finding): boolean {
  return PIVOT_TYPES.has(f.type) && f.value.length > 0 && f.value.length <= 300;
}

function matchesFilter(f: Finding, id: string): boolean {
  if (id === 'all') return true;
  if (id === 'signal') return ['medium', 'high', 'critical'].includes(f.severity);
  return categoryOf(f.type) === id;
}

function exampleType(label: string): TargetType {
  const l = label.toLowerCase();
  if (l.includes('ip')) return 'ip';
  if (l.includes('mail')) return 'email';
  if (l.includes('domain')) return 'domain';
  if (l.includes('phone')) return 'phone';
  if (l.includes('name')) return 'name';
  return 'username';
}

function manualLinks(target: string, type: TargetType): Array<{ label: string; url: string }> {
  const q = encodeURIComponent(`"${target}"`);
  const links: Array<{ label: string; url: string }> = [
    { label: 'Google', url: `https://www.google.com/search?q=${q}` },
    { label: 'Bing', url: `https://www.bing.com/search?q=${q}` },
    { label: 'DuckDuckGo', url: `https://duckduckgo.com/?q=${q}` },
  ];
  if (type === 'name') {
    links.push(
      { label: 'LinkedIn', url: `https://www.linkedin.com/search/results/people/?keywords=${encodeURIComponent(target)}` },
      { label: 'GitHub people', url: `https://github.com/search?q=${encodeURIComponent(target)}&type=users` },
      { label: 'Wikipedia', url: `https://en.wikipedia.org/w/index.php?search=${encodeURIComponent(target)}` },
    );
  } else if (type === 'username') {
    links.push(
      { label: 'GitHub', url: `https://github.com/${encodeURIComponent(target)}` },
      { label: 'X / Twitter', url: `https://x.com/${encodeURIComponent(target)}` },
      { label: 'Reddit', url: `https://www.reddit.com/search/?q=${encodeURIComponent(target)}` },
    );
  } else if (type === 'email') {
    links.push(
      { label: 'Have I Been Pwned', url: `https://haveibeenpwned.com/Account/${encodeURIComponent(target)}` },
      { label: 'GitHub commits', url: `https://github.com/search?q=${encodeURIComponent(`author-email:"${target}"`)}&type=commits` },
    );
  } else if (type === 'domain') {
    links.push(
      { label: 'crt.sh', url: `https://crt.sh/?q=${encodeURIComponent(`%.${target}`)}` },
      { label: 'Wayback', url: `https://web.archive.org/web/*/${encodeURIComponent(target)}/*` },
      { label: 'urlscan', url: `https://urlscan.io/domain/${encodeURIComponent(target)}` },
      { label: 'VirusTotal', url: `https://www.virustotal.com/gui/domain/${encodeURIComponent(target)}` },
    );
  } else if (type === 'ip') {
    links.push(
      { label: 'Shodan', url: `https://www.shodan.io/host/${encodeURIComponent(target)}` },
      { label: 'AbuseIPDB', url: `https://www.abuseipdb.com/check/${encodeURIComponent(target)}` },
      { label: 'VirusTotal', url: `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(target)}` },
    );
  } else if (type === 'phone') {
    const digits = target.replace(/[^0-9]/g, '');
    const local = digits.length === 11 && digits.startsWith('1') ? digits.slice(1) : digits;
    links.push(
      { label: 'Truecaller', url: `https://www.truecaller.com/search/us/${encodeURIComponent(local || digits)}` },
      { label: 'Local number', url: `https://www.google.com/search?q=${encodeURIComponent(`"${local || digits}"`)}` },
    );
  }
  return links.slice(0, 9);
}

function typeIcon(type: TargetType | string, size = 15): ReactNode {
  switch (type) {
    case 'username': return <AtSign size={size} />;
    case 'email': return <Mail size={size} />;
    case 'domain': return <Globe2 size={size} />;
    case 'ip': return <Server size={size} />;
    case 'phone': return <Phone size={size} />;
    case 'name': return <UserRound size={size} />;
    default: return <CircleDot size={size} />;
  }
}

function StatusDot({ status }: { status: string }) {
  const icon = (() => {
    switch (status) {
      case 'running': return <Loader2 size={12} className="spin" />;
      case 'done': return <Check size={11} />;
      case 'error': return <AlertTriangle size={11} />;
      case 'skipped': return <Minus size={11} />;
      case 'cancelled': return <Ban size={11} />;
      default: return <Circle size={8} />;
    }
  })();
  return <span className={`status-ico st-${status}`} aria-hidden="true">{icon}</span>;
}

function BrandMark({ size = 36 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true" className="brand-svg">
      <circle cx="20" cy="20" r="18.2" stroke="currentColor" strokeWidth="1.2" />
      <circle cx="20" cy="20" r="13.5" stroke="currentColor" strokeOpacity="0.28" strokeWidth="1" strokeDasharray="1.5 3.5" />
      <path d="M20 7.5 L31.5 30 H8.5 Z" stroke="#ff6534" strokeWidth="1.8" strokeLinejoin="round" />
      <circle cx="20" cy="22.2" r="3.4" fill="#ff6534" />
      <path d="M20 2.4 V7" stroke="currentColor" strokeWidth="1.2" />
    </svg>
  );
}

/* --------------------------------- App --------------------------------- */

export default function App() {
  const [deck, setDeck] = useState<ToolDeck | null>(null);
  const [deckOpen, setDeckOpen] = useState(false);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [active, setActive] = useState<Scan | null>(null);
  const [targetInput, setTargetInput] = useState('');
  const [mode, setMode] = useState<ScanMode>('full');
  const [selected, setSelected] = useState<string[] | null>(null);
  const [preview, setPreview] = useState<ClassifyResult | null>(null);
  const [previewError, setPreviewError] = useState('');
  const [formError, setFormError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [bootError, setBootError] = useState('');
  const [cancelling, setCancelling] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<string | null>(null);
  const [filter, setFilter] = useState('all');
  const [query, setQuery] = useState('');
  const [limit, setLimit] = useState(10);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [openingId, setOpeningId] = useState<string | null>(null);

  const streamRef = useRef<(() => void) | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const prevTypeRef = useRef<string | undefined>(undefined);

  const activeBusy = active?.status === 'running' || active?.status === 'queued';

  /* ----- live stream ----- */
  const attach = useCallback((id: string) => {
    streamRef.current?.();
    const unsubscribe = subscribeToScan(id, {
      snapshot: (snap) => {
        if (snap?.id === id) setActive(snap);
      },
      log: (entry) => {
        setActive((prev) => (prev && prev.id === id ? { ...prev, logs: [...prev.logs, entry].slice(-500) } : prev));
      },
      module: (mod) => {
        setActive((prev) => (prev && prev.id === id ? { ...prev, modules: prev.modules.map((m) => (m.id === mod.id ? mod : m)) } : prev));
      },
      finding: (f) => {
        setActive((prev) => {
          if (!prev || prev.id !== id || prev.findings.some((x) => x.id === f.id)) return prev;
          return { ...prev, findings: [...prev.findings, f] };
        });
      },
      progress: (progress) => {
        setActive((prev) => (prev && prev.id === id ? { ...prev, progress } : prev));
      },
      done: (data) => {
        setActive((prev) => {
          if (!prev || prev.id !== id) return prev;
          return {
            ...prev, status: data.status, finishedAt: data.finishedAt || prev.finishedAt, error: data.error ?? prev.error,
            stats: data.stats ?? deriveStats(prev), score: data.score ?? deriveScore(prev),
            pivots: data.pivots ?? derivePivots(prev),
          };
        });
        unsubscribe();
        if (streamRef.current === unsubscribe) streamRef.current = null;
        setCancelling(false);
        setNow(Date.now());
        fetchScans().then((r) => setScans(r.scans)).catch(() => undefined);
      },
    });
    streamRef.current = unsubscribe;
  }, []);

  /* ----- boot ----- */
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [d, s] = await Promise.all([fetchTools(), fetchScans()]);
        if (cancelled) return;
        setDeck(d);
        setScans(s.scans);
        if (s.scans[0]) {
          const full = await fetchScan(s.scans[0].id);
          if (cancelled) return;
          setActive(full);
          if (full.status === 'running' || full.status === 'queued') attach(full.id);
        }
      } catch (err) {
        if (!cancelled) setBootError(err instanceof Error ? err.message : 'Could not reach the ARGUS API.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; streamRef.current?.(); };
  }, [attach]);

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  /* ----- target classification (debounced) ----- */
  useEffect(() => {
    const raw = targetInput.trim();
    setPreviewError('');
    if (!raw) { setPreview(null); return; }
    const ctrl = new AbortController();
    const t = setTimeout(async () => {
      try {
        const r = await classify(raw, ctrl.signal);
        if (!ctrl.signal.aborted) setPreview(r);
      } catch (err) {
        if (ctrl.signal.aborted) return;
        const name = (err as Error).name;
        if (name === 'AbortError') return;
        setPreview(null);
        setPreviewError(err instanceof Error ? err.message : 'Could not classify this target.');
      }
    }, 280);
    return () => { clearTimeout(t); ctrl.abort(); };
  }, [targetInput]);

  const effectivePreview = preview && preview.raw === targetInput.trim() ? preview : null;

  useEffect(() => {
    const type = effectivePreview?.type;
    if (type !== prevTypeRef.current) {
      prevTypeRef.current = type;
      setSelected(null);
    }
  }, [effectivePreview?.type]);

  /* ----- shortcuts ----- */
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && deckOpen) { setDeckOpen(false); return; }
      const el = document.activeElement as HTMLElement | null;
      const typing = !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable);
      if (e.key === '/' && !typing && !deckOpen) {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [deckOpen]);

  /* ----- module loadout ----- */
  const eligible = useMemo<ToolModule[]>(() => {
    if (!effectivePreview) return [];
    return effectivePreview.applicable
      .filter((m) => m.ready && (mode !== 'rapid' || m.kind === 'builtin'))
      .map((m) => deck?.modules.find((x) => x.id === m.id))
      .filter((m): m is ToolModule => Boolean(m));
  }, [effectivePreview, mode, deck]);

  const chosenIds = useMemo(() => {
    if (!eligible.length) return [];
    if (selected === null) return eligible.map((m) => m.id);
    return selected.filter((id) => eligible.some((m) => m.id === id));
  }, [eligible, selected]);

  const offlineApplicable = useMemo(() => {
    if (!effectivePreview) return 0;
    return effectivePreview.applicable.filter((m) => !m.ready && (mode !== 'rapid' || m.kind === 'builtin')).length;
  }, [effectivePreview, mode]);

  const toggleModule = (id: string) => {
    setSelected((prev) => {
      const base = prev === null ? eligible.map((m) => m.id) : prev.filter((x) => eligible.some((m) => m.id === x));
      const next = base.includes(id) ? base.filter((x) => x !== id) : [...base, id];
      const all = eligible.map((m) => m.id);
      return all.every((x) => next.includes(x)) ? null : next;
    });
  };

  const changeMode = (m: ScanMode) => {
    setMode(m);
    setSelected(null);
    setFormError('');
  };

  /* ----- launch / pivot / history ----- */
  const launch = useCallback(async (rawTarget: string, options?: { pivot?: boolean }) => {
    const raw = rawTarget.trim();
    if (!raw) { setFormError('Enter a target first.'); return; }
    if (activeBusy) { setFormError('An operation is still running. Cancel it or wait for it to finish.'); return; }
    setFormError('');
    setSubmitting(true);
    try {
      const modules = options?.pivot ? undefined : chosenIds;
      const scan = await startScan(raw, mode, modules);
      setActive(scan);
      setSelectedFinding(null);
      setFilter('all');
      setQuery('');
      setLimit(10);
      setCancelling(false);
      setScans((prev) => [summaryOf(scan), ...prev.filter((s) => s.id !== scan.id)].slice(0, 40));
      attach(scan.id);
      inputRef.current?.blur();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Could not start the operation.');
    } finally {
      setSubmitting(false);
    }
  }, [activeBusy, chosenIds, mode, attach]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!effectivePreview) return;
    void launch(targetInput);
  };

  const startPivot = (value: string) => {
    if (activeBusy) { setFormError('An operation is still running. Cancel it or wait for it to finish before pivoting.'); return; }
    const clean = value.trim();
    if (!clean) return;
    setTargetInput(clean);
    setSelected(null);
    setPreview(null);
    prevTypeRef.current = undefined;
    setFormError('');
    window.scrollTo({ top: 0, behavior: 'smooth' });
    void launch(clean, { pivot: true });
  };

  const pickExample = (value: string) => {
    setTargetInput(value);
    setFormError('');
    inputRef.current?.focus();
  };

  const newOperation = () => {
    if (activeBusy) return;
    streamRef.current?.();
    streamRef.current = null;
    setActive(null);
    setSelectedFinding(null);
    setTargetInput('');
    setPreview(null);
    setPreviewError('');
    setFormError('');
    setSelected(null);
    setFilter('all');
    setQuery('');
    setLimit(10);
    setTimeout(() => inputRef.current?.focus(), 40);
  };

  const openHistory = async (id: string) => {
    if (id === active?.id) return;
    setOpeningId(id);
    setFormError('');
    try {
      const s = await fetchScan(id);
      streamRef.current?.();
      streamRef.current = null;
      setActive(s);
      setSelectedFinding(null);
      setFilter('all');
      setQuery('');
      setLimit(10);
      setCancelling(false);
      if (s.status === 'running' || s.status === 'queued') attach(s.id);
      fetchScans().then((r) => setScans(r.scans)).catch(() => undefined);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Could not open that operation.');
    } finally {
      setOpeningId(null);
    }
  };

  const cancelActive = async () => {
    if (!active || !activeBusy) return;
    setCancelling(true);
    try {
      await cancelScan(active.id);
    } catch (err) {
      setCancelling(false);
      setFormError(err instanceof Error ? err.message : 'Could not cancel the operation.');
    }
  };

  const handleCopy = async (text: string, key: string) => {
    const ok = await copyText(text);
    if (!ok) return;
    setCopiedId(key);
    window.setTimeout(() => setCopiedId((c) => (c === key ? null : c)), 1400);
  };

  /* ----- derived active-scan data ----- */
  const displayStats = useMemo(() => (active ? deriveStats(active) : null), [active]);
  const displayScore = useMemo(() => (active ? deriveScore(active) : null), [active]);
  const livePivots = useMemo(() => (active ? (active.pivots?.length ? active.pivots : derivePivots(active)) : []), [active]);

  const findings = active?.findings || [];
  const manualLookup = useMemo(() => (active ? manualLinks(active.target, active.targetType) : []), [active]);
  const filteredFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...findings]
      .filter((f) => matchesFilter(f, filter))
      .filter((f) => !q || [f.title, f.value, f.detail || '', f.moduleLabel || '', f.module, f.type, f.tags.join(' ')].join(' ').toLowerCase().includes(q))
      .sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || b.confidence - a.confidence);
  }, [findings, filter, query]);

  const filterCounts = useMemo(() => {
    const counts: Record<string, number> = { all: findings.length, signal: 0, identity: 0, web: 0, infra: 0, risk: 0 };
    for (const f of findings) {
      if (['medium', 'high', 'critical'].includes(f.severity)) counts.signal++;
      const cat = categoryOf(f.type);
      counts[cat] = (counts[cat] || 0) + 1;
    }
    return counts;
  }, [findings]);

  useEffect(() => {
    setLimit(10);
  }, [filter, query, active?.id]);

  const shownFindings = filteredFindings.slice(0, limit);
  const focusFinding = (f: Finding) => {
    setFilter('all');
    setQuery('');
    setLimit(Math.max(limit, 999));
    setSelectedFinding(f.id);
    window.setTimeout(() => {
      document.getElementById(`finding-${f.id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 80);
  };

  const readyCount = deck?.available ?? 0;
  const elapsedMs = active
    ? Math.max(0, (activeBusy ? now : new Date(active.finishedAt || active.createdAt).getTime()) - new Date(active.startedAt || active.createdAt).getTime())
    : 0;
  const canLaunch = Boolean(targetInput.trim()) && Boolean(effectivePreview) && chosenIds.length > 0 && !activeBusy && !submitting;

  /* ----- loading / fatal boot ----- */
  if (loading) {
    return (
      <div className="boot-screen">
        <div className="boot-mark"><BrandMark size={64} /></div>
        <div className="boot-word">ARGUS</div>
        <div className="boot-line"><span />Calibrating passive array<span /></div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <button type="button" className="brand" onClick={newOperation} title="ARGUS home" aria-label="ARGUS home">
          <BrandMark size={34} />
          <span className="brand-text">
            <span className="brand-word">ARGUS<span className="brand-dot">.</span></span>
            <span className="brand-sub">OSINT FUSION CONSOLE</span>
          </span>
        </button>
        <div className="topbar-right">
          <div className="node-status" title={deck?.public ? 'Public ARGUS instance. Each browser gets a private session.' : 'The server listens on localhost only.'}>
            <span className="node-pulse" />
            <span className="node-copy"><b>{deck?.public ? 'LIVE NODE' : 'LOCAL NODE'}</b><small>{deck?.public ? 'public instance · private session' : '127.0.0.1 · private session'}</small></span>
          </div>
          <div className="top-clock" title="Coordinated Universal Time">
            <Clock size={13} />
            <span>{new Date(now).toISOString().slice(11, 19)} <small>UTC</small></span>
          </div>
          <button type="button" className="btn btn-deck" onClick={() => setDeckOpen(true)}>
            <Wrench size={14} />
            <span>Tool Deck</span>
            <span className="deck-count">{readyCount}<i>/{deck?.total ?? 0}</i></span>
          </button>
        </div>
      </header>

      <div className="layout">
        {/* ------------------------------ sidebar ------------------------------ */}
        <aside className="sidebar">
          <form className="target-form" onSubmit={onSubmit}>
            <div className="side-heading">
              <span className="step-num">01</span>
              <div><h2>Target acquisition</h2><p>One clue is enough to begin.</p></div>
            </div>

            <label className="input-label" htmlFor="target-input">Subject <span>/ auto-classified</span></label>
            <div className={`target-field ${effectivePreview ? `has-type type-${effectivePreview.type}` : ''} ${previewError ? 'has-error' : ''}`}>
              <Crosshair size={17} className="target-icon" />
              <input
                id="target-input"
                ref={inputRef}
                type="text"
                value={targetInput}
                onChange={(e) => { setTargetInput(e.target.value); setFormError(''); }}
                placeholder="username, email, domain, IP, phone, name"
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                maxLength={512}
                aria-describedby="classify-status"
              />
              {targetInput && (
                <button type="button" className="input-clear" onClick={() => { setTargetInput(''); setPreview(null); inputRef.current?.focus(); }} aria-label="Clear target">
                  <X size={13} />
                </button>
              )}
              <span className="field-key">/</span>
            </div>
            <div id="classify-status" className="classify-status" aria-live="polite">
              {effectivePreview ? (
                <>
                  <span className={`classify-pill type-${effectivePreview.type}`}>{typeIcon(effectivePreview.type, 12)}{TYPE_LABEL[effectivePreview.type]} identified</span>
                  {effectivePreview.note && <span className="classify-note">{effectivePreview.note}</span>}
                </>
              ) : previewError ? (
                <span className="classify-error"><AlertTriangle size={12} />{previewError}</span>
              ) : (
                <span className="classify-hint">ARGUS detects the target type and picks the right tools.</span>
              )}
            </div>

            <label className="input-label">Sweep profile</label>
            <div className="mode-switch" role="group" aria-label="Sweep profile">
              {(Object.keys(MODE_META) as ScanMode[]).map((m) => (
                <button key={m} type="button" className={`mode-btn ${mode === m ? 'is-active' : ''}`} onClick={() => changeMode(m)} aria-pressed={mode === m}>
                  {m === 'rapid' ? <Zap size={12} /> : m === 'deep' ? <RadarIcon size={12} /> : <Layers size={12} />}
                  {m === 'full' ? 'Full' : m === 'rapid' ? 'Rapid' : 'Deep'}
                </button>
              ))}
            </div>
            <p className="mode-blurb">{MODE_META[mode].blurb}</p>

            <div className="loadout-head">
              <label className="input-label">Module loadout</label>
              <span className="loadout-count">{effectivePreview ? `${chosenIds.length} / ${eligible.length} armed` : 'awaiting target'}</span>
            </div>
            {effectivePreview ? (
              eligible.length ? (
                <div className="loadout-list">
                  {eligible.map((m) => {
                    const on = chosenIds.includes(m.id);
                    return (
                      <button key={m.id} type="button" className={`loadout-row ${on ? 'is-on' : ''}`} onClick={() => toggleModule(m.id)} aria-pressed={on}>
                        <span className={`tick ${on ? 'is-on' : ''}`}>{on && <Check size={11} />}</span>
                        <span className="loadout-name">{m.label}</span>
                        <span className={`kind-chip kind-${m.kind}`} title={m.kind === 'external' ? 'External tool' : 'Built-in'}>
                          {m.kind === 'external' ? 'CLI' : 'CORE'}
                        </span>
                      </button>
                    );
                  })}
                </div>
              ) : (
                <div className="loadout-empty">
                  {mode === 'rapid' ? 'No rapid modules apply to this target. Switch to Full.' : 'No ready module applies to this target.'}
                </div>
              )
            ) : (
              <div className="loadout-placeholder"><span /><span /><span /></div>
            )}
            {offlineApplicable > 0 && (
              <button type="button" className="offline-note" onClick={() => setDeckOpen(true)}>
                <AlertTriangle size={12} />{offlineApplicable} applicable tool{offlineApplicable === 1 ? ' is' : 's are'} offline · open Deck
              </button>
            )}

            {formError && <div className="form-error" role="alert"><AlertTriangle size={13} /><span>{formError}</span></div>}

            <button type="submit" className="launch-btn" disabled={!canLaunch} aria-label="Launch autonomous sweep">
              <span className="launch-main">
                {activeBusy ? <Loader2 size={16} className="spin" /> : submitting ? <Loader2 size={16} className="spin" /> : <Sparkles size={16} />}
                {activeBusy ? 'Operation in progress' : submitting ? 'Acquiring target…' : 'Launch autonomous sweep'}
              </span>
              <span className="launch-side">{submitting || activeBusy ? '···' : <ArrowUpRight size={17} />}</span>
            </button>
            {!effectivePreview && targetInput.trim() && !previewError && (
              <p className="launch-hint">Checking target format…</p>
            )}
            {effectivePreview && chosenIds.length === 0 && eligible.length > 0 && (
              <p className="launch-hint">Select at least one module to launch.</p>
            )}
          </form>

          <div className="side-divider" />

          <section className="recent">
            <div className="side-heading compact">
              <span className="step-num">02</span>
              <div><h2>Recent operations</h2><p>Stored on this machine only.</p></div>
            </div>
            {scans.length ? (
              <div className="recent-list">
                {scans.slice(0, 8).map((s) => (
                  <button key={s.id} type="button" className={`recent-row ${active?.id === s.id ? 'is-active' : ''}`} onClick={() => void openHistory(s.id)} disabled={openingId === s.id} title={`Open ${s.target}`}>
                    <span className={`recent-dot st-${s.status}`} />
                    <span className="recent-main">
                      <span className="recent-target">{s.target}</span>
                      <span className="recent-meta">{s.mode === 'full' ? 'Full' : s.mode === 'rapid' ? 'Rapid' : 'Deep'} · {relativeTime(s.createdAt, now)}{s.status === 'running' ? ' · sweeping' : ''}</span>
                    </span>
                    <span className="recent-side">
                      {openingId === s.id ? <Loader2 size={12} className="spin" /> : s.status === 'done' || s.status === 'cancelled' ? <b>{s.score?.score ?? 0}</b> : s.status === 'error' ? <AlertTriangle size={12} /> : <Loader2 size={12} className="spin" />}
                      <small>{TYPE_LABEL[s.targetType] || s.targetType}</small>
                    </span>
                  </button>
                ))}
              </div>
            ) : (
              <div className="recent-empty">
                <RadarIcon size={20} />
                <p>No operations yet.</p>
                <span>Your first sweep will appear here, saved locally.</span>
              </div>
            )}
          </section>

          <div className="side-footer">
            <ShieldCheck size={14} />
            <p>Public sources only. Use for lawful, authorised research. Leads need verification.</p>
          </div>
        </aside>

        {/* ------------------------------- main ------------------------------- */}
        <main className="main">
          {!active ? (
            <IdleHome deck={deck} onPick={pickExample} onOpenDeck={() => setDeckOpen(true)} />
          ) : (
            <div className="operation">
              <section className="op-header">
                <div className="op-title">
                  <div className="eyebrow-row">
                    <span className="eyebrow">OPERATION // {shortId(active.id)}</span>
                    <span className="eyebrow-sep" />
                    <span className={`status-badge st-${active.status}`}><i />{active.status === 'running' ? 'SWEEPING' : active.status === 'queued' ? 'QUEUED' : active.status === 'done' ? 'COMPLETE' : active.status === 'cancelled' ? 'CANCELLED' : 'FAILED'}</span>
                  </div>
                  <h1 className="op-target" title={active.target}>{active.target}</h1>
                  <div className="op-meta">
                    <span className={`type-chip type-${active.targetType}`}>{typeIcon(active.targetType, 13)}{TYPE_LABEL[active.targetType]}</span>
                    <span className="meta-item"><Layers size={12} />{MODE_META[active.mode].label}</span>
                    <span className="meta-item"><Clock size={12} />{fmtDuration(elapsedMs)}</span>
                    <span className="meta-item"><Terminal size={12} />{active.id.slice(-6)}</span>
                    {activeBusy && <span className="meta-item sweep-live"><i />LIVE</span>}
                  </div>
                </div>
                <div className="op-actions">
                  {activeBusy ? (
                    <button type="button" className="btn btn-danger" onClick={() => void cancelActive()} disabled={cancelling}>
                      {cancelling ? <Loader2 size={13} className="spin" /> : <Square size={12} fill="currentColor" />}
                      {cancelling ? 'Stopping…' : 'Cancel sweep'}
                    </button>
                  ) : (
                    <>
                      <a className="btn btn-ghost" href={`/api/scans/${active.id}/export?format=json`} download title="Download structured JSON"><FileJson size={13} /><span>JSON</span></a>
                      <a className="btn btn-ghost" href={`/api/scans/${active.id}/export?format=md`} download title="Download Markdown dossier"><FileText size={13} /><span>Markdown</span></a>
                      <a className="btn btn-accent-outline" href={`/api/scans/${active.id}/export?format=pdf`} target="_blank" rel="noreferrer" title="Open a print-ready dossier. Use your browser's Print → Save as PDF."><Printer size={13} /><span>Print / PDF</span></a>
                      <button type="button" className="btn btn-soft" onClick={newOperation}><Crosshair size={13} /><span>New target</span></button>
                    </>
                  )}
                </div>
              </section>

              {active.error && (
                <div className="op-banner is-error"><AlertTriangle size={15} /><div><b>Operation issue</b><span>{active.error}</span></div></div>
              )}
              {active.status === 'cancelled' && (
                <div className="op-banner is-warn"><Ban size={15} /><div><b>Operation cancelled</b><span>Partial findings were kept. Run a new sweep when you are ready.</span></div></div>
              )}

              <section className="progress-row" aria-label="Sweep progress">
                <div className="progress-track"><span style={{ width: `${active.status === 'done' ? 100 : active.progress?.percent ?? 0}%` }} /></div>
                <div className="progress-copy">
                  <span>{active.progress?.done ?? 0} of {active.progress?.total ?? active.modules.length} modules settled</span>
                  <b>{active.status === 'done' ? 100 : active.progress?.percent ?? 0}%</b>
                </div>
              </section>

              <section className="metric-grid">
                <div className="metric-card metric-score">
                  <ScoreGauge score={displayScore?.score ?? 0} />
                  <div className="metric-score-copy">
                    <span className="metric-label">Exposure score</span>
                    <strong>{displayScore?.label}</strong>
                    <p>Heuristic signal weight for triage. Not a risk verdict.</p>
                  </div>
                </div>
                <MetricCard label="Findings fused" value={displayStats?.findings ?? 0} sub={`${displayStats?.bySeverity.high ?? 0} high · ${displayStats?.bySeverity.critical ?? 0} critical`} tone="orange" />
                <MetricCard label="High-signal items" value={displayStats?.highSignal ?? 0} sub="Medium severity or higher" tone="pink" />
                <MetricCard label="Unique entities" value={displayStats?.entities ?? 0} sub={`${displayStats?.profiles ?? 0} profiles detected`} tone="cyan" />
                <MetricCard label="Module coverage" value={`${displayStats?.modulesDone ?? 0}/${displayStats?.modulesTotal ?? 0}`} sub={`${displayStats?.modulesError ?? 0} failed · ${displayStats?.modulesSkipped ?? 0} skipped`} tone="lime" />
              </section>

              <section className="module-strip" aria-label="Module status">
                {active.modules.map((m) => (
                  <div key={m.id} className={`module-pill st-${m.status}`} title={`${m.label} — ${m.error || m.summary || m.reason || m.description}${m.durationMs ? ` (${fmtDuration(m.durationMs)})` : ''}`}>
                    <StatusDot status={m.status} />
                    <span className="module-name">{m.short}</span>
                    {m.findingsCount > 0 && <b>{m.findingsCount}</b>}
                    {m.status === 'error' && <span className="module-flag">ERROR</span>}
                    {m.status === 'skipped' && <span className="module-flag">OFF</span>}
                  </div>
                ))}
              </section>

              <section className="workspace-grid">
                <div className="panel graph-panel">
                  <div className="panel-head">
                    <div>
                      <span className="eyebrow">RELATIONSHIP MAP</span>
                      <h2>Signal graph</h2>
                    </div>
                    <span className="panel-note">{Math.min(findings.length, 52)} of {findings.length} findings plotted</span>
                  </div>
                  <SignalGraph
                    root={active.target}
                    targetType={active.targetType}
                    findings={findings}
                    busy={activeBusy}
                    selectedId={selectedFinding}
                    onSelect={focusFinding}
                    onPivot={(v) => startPivot(v)}
                  />
                </div>

                <div className="panel console-panel">
                  <ConsolePanel logs={active.logs || []} modules={active.modules} busy={activeBusy} onCopy={(text, key) => void handleCopy(text, key)} copied={copiedId === 'logs'} />
                </div>
              </section>

              {active.status === 'error' && !findings.length ? (
                <div className="empty-findings">
                  <AlertTriangle size={22} />
                  <h3>The sweep stopped before it could gather signal.</h3>
                  <p>{active.error || 'Check the tool deck and try again.'}</p>
                  <button type="button" className="btn btn-soft" onClick={() => void launch(active.target)}><Zap size={13} />Retry sweep</button>
                </div>
              ) : (
                <section className="lower-grid">
                  <div className="panel findings-panel">
                    <div className="panel-head findings-head">
                      <div>
                        <span className="eyebrow">FUSED INTELLIGENCE</span>
                        <h2>Findings <small>{filteredFindings.length === findings.length ? findings.length : `${filteredFindings.length} of ${findings.length}`}</small></h2>
                      </div>
                      <div className="finding-search">
                        <Search size={14} />
                        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by term, source, tag…" aria-label="Filter findings" />
                        {query && <button type="button" onClick={() => setQuery('')} aria-label="Clear finding search"><X size={12} /></button>}
                      </div>
                    </div>

                    <div className="filter-row" role="tablist" aria-label="Finding groups">
                      {FILTERS.map((f) => (
                        <button key={f.id} type="button" role="tab" aria-selected={filter === f.id} className={`filter-chip ${filter === f.id ? 'is-active' : ''}`} onClick={() => setFilter(f.id)}>
                          {f.label}<span>{filterCounts[f.id] ?? 0}</span>
                        </button>
                      ))}
                    </div>

                    {shownFindings.length ? (
                      <div className="findings-list">
                        {shownFindings.map((f) => (
                          <FindingCard
                            key={f.id}
                            f={f}
                            selected={selectedFinding === f.id}
                            copied={copiedId === f.id}
                            onCopy={() => void handleCopy(f.value, f.id)}
                            onPivot={isPivotable(f) ? () => startPivot(f.value) : undefined}
                            pivotDisabled={activeBusy}
                          />
                        ))}
                        {filteredFindings.length > shownFindings.length && (
                          <button type="button" className="show-more" onClick={() => setLimit((l) => l + 20)}>
                            Show {Math.min(20, filteredFindings.length - shownFindings.length)} more of {filteredFindings.length - shownFindings.length} remaining
                            <ChevronDown size={14} />
                          </button>
                        )}
                      </div>
                    ) : (
                      <div className="findings-empty">
                        {findings.length === 0 && activeBusy ? (
                          <>
                            <div className="sonar"><span /><span /><span /></div>
                            <h3>Listening for public signal…</h3>
                            <p>Findings appear here as each module returns. The graph and terminal are live.</p>
                          </>
                        ) : findings.length === 0 ? (
                          <>
                            <Search size={22} />
                            <h3>No direct hits from these sources.</h3>
                            <p>Each source below reported its outcome. A very small or private footprint can return zero. Try a stronger clue such as an email, handle or domain, or open the manual lookup links on the right.</p>
                            <ul className="zero-report">
                              {active.modules.map((m) => (
                                <li key={m.id}>
                                  <StatusDot status={m.status} />
                                  <b>{m.short}</b>
                                  <span>{m.error || m.summary || m.reason || 'No result returned'}</span>
                                </li>
                              ))}
                            </ul>
                          </>
                        ) : (
                          <>
                            <Search size={22} />
                            <h3>No findings match these filters.</h3>
                            <button type="button" className="btn btn-soft" onClick={() => { setFilter('all'); setQuery(''); }}><X size={13} />Reset filters</button>
                          </>
                        )}
                      </div>
                    )}
                  </div>

                  <aside className="side-stack">
                    <div className="panel pivot-panel">
                      <div className="panel-head">
                        <div>
                          <span className="eyebrow">NEXT MOVES</span>
                          <h2>Pivot board</h2>
                        </div>
                        <CornerDownRight size={16} className="panel-icon" />
                      </div>
                      <p className="pivot-intro">Turn a discovered entity into a fresh operation. One click starts a new sweep with the right tools.</p>
                      {livePivots.length ? (
                        <div className="pivot-list">
                          {livePivots.slice(0, 8).map((p) => (
                            <button key={`${p.kind}:${p.value}`} type="button" className="pivot-row" onClick={() => startPivot(p.value)} disabled={activeBusy} title={activeBusy ? 'Wait for this sweep to finish before pivoting.' : `Pivot on ${p.value}`}>
                              <span className={`pivot-kind k-${p.kind}`}>{typeIcon(p.kind, 13)}</span>
                              <span className="pivot-main">
                                <b>{p.value}</b>
                                <small>{p.reason} · {p.confidence}%</small>
                              </span>
                              <ArrowUpRight size={14} className="pivot-go" />
                            </button>
                          ))}
                        </div>
                      ) : (
                        <div className="pivot-empty">
                          <Network size={20} />
                          <p>{findings.length ? 'No new pivotable entities surfaced.' : 'Pivot candidates appear as findings arrive.'}</p>
                        </div>
                      )}
                      {activeBusy && livePivots.length > 0 && <p className="pivot-wait"><Clock size={12} />Pivots unlock when this sweep ends.</p>}
                    </div>

                    <div className="panel side-note">
                      <span className="eyebrow">ANALYST REMINDER</span>
                      <h3>Correlation is not confirmation.</h3>
                      <p>A username hit or name match shows that a string exists on a site. It does not prove the account belongs to your subject. Open the source and verify before you draw a conclusion.</p>
                    </div>

                    <div className="panel manual-panel">
                      <div className="panel-head">
                        <div>
                          <span className="eyebrow">SECOND SOURCES</span>
                          <h2>Continue manually</h2>
                        </div>
                        <ExternalLink size={15} className="panel-icon" />
                      </div>
                      <p className="manual-intro">Open public lookups for this exact target. Useful when a provider is rate-limited or you want a second source.</p>
                      <div className="manual-links">
                        {manualLookup.map((l) => (
                          <a key={l.label} className="manual-link" href={l.url} target="_blank" rel="noreferrer noopener">
                            <span>{l.label}</span><ExternalLink size={11} />
                          </a>
                        ))}
                      </div>
                    </div>
                  </aside>
                </section>
              )}
            </div>
          )}
        </main>
      </div>

      {deck && <ToolDeckModal open={deckOpen} onClose={() => setDeckOpen(false)} deck={deck} copied={copiedId === 'deck'} onCopy={(text) => void handleCopy(text, 'deck')} />}
      {bootError && (
        <div className="boot-error" role="alert"><AlertTriangle size={14} /><span>{bootError}</span><button type="button" onClick={() => window.location.reload()}>Reload</button></div>
      )}
    </div>
  );
}

/* ----------------------------- subcomponents ---------------------------- */

function MetricCard({ label, value, sub, tone }: { label: string; value: ReactNode; sub: string; tone: 'orange' | 'pink' | 'cyan' | 'lime' }) {
  return (
    <div className={`metric-card tone-${tone}`}>
      <span className="metric-label">{label}</span>
      <div className="metric-value">{value}</div>
      <p>{sub}</p>
    </div>
  );
}

function ConsolePanel({ logs, modules, busy, onCopy, copied }: { logs: LogEntry[]; modules: ModuleState[]; busy: boolean; onCopy: (text: string, key: string) => void; copied: boolean }) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const sources = useMemo(() => {
    const map: Record<string, string> = { argus: 'ARGUS' };
    for (const m of modules) map[m.id] = m.short.toUpperCase();
    return map;
  }, [modules]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [logs.length]);

  const text = logs.map((l) => `[${fmtTime(l.t)}] [${sources[l.module] || l.module.toUpperCase()}] ${l.message}`).join('\n');
  return (
    <>
      <div className="panel-head">
        <div>
          <span className="eyebrow">LIVE TELEMETRY</span>
          <h2>Terminal feed</h2>
        </div>
        <div className="console-tools">
          <span className={`live-pill ${busy ? 'is-live' : ''}`}><i />{busy ? 'LIVE' : 'ARCHIVED'}</span>
          <button type="button" className="icon-btn" onClick={() => onCopy(text, 'logs')} disabled={!logs.length} aria-label="Copy terminal log" title="Copy log">
            {copied ? <Check size={13} /> : <Copy size={13} />}
          </button>
        </div>
      </div>
      <div className="console-body" ref={scrollRef} tabIndex={0} aria-label="Terminal log">
        {logs.length ? logs.map((l, i) => (
          <div key={`${l.t}-${i}`} className={`log-row lvl-${l.level}`}>
            <span className="log-time">{fmtTime(l.t)}</span>
            <span className="log-source">{sources[l.module] || l.module.toUpperCase()}</span>
            <span className="log-msg">{l.message}</span>
          </div>
        )) : (
          <div className="log-row lvl-info"><span className="log-prompt">&gt;</span><span className="log-msg">awaiting target acquisition<span className="caret" /></span></div>
        )}
        {busy && logs.length > 0 && <div className="log-row lvl-info console-cursor"><span className="log-prompt">&gt;</span><span className="caret" /></div>}
      </div>
    </>
  );
}

function FindingCard({ f, selected, copied, onCopy, onPivot, pivotDisabled }: { f: Finding; selected: boolean; copied: boolean; onCopy: () => void; onPivot?: () => void; pivotDisabled: boolean }) {
  return (
    <article id={`finding-${f.id}`} className={`finding-card sev-${f.severity} ${selected ? 'is-selected' : ''}`}>
      <div className="finding-rail" />
      <div className="finding-content">
        <div className="finding-meta">
          <span className={`sev-badge sev-${f.severity}`}>{f.severity}</span>
          <span className="finding-source">{f.moduleLabel || f.module}</span>
          <span className="finding-type">{f.type.replace(/_/g, ' ')}</span>
          <span className="finding-conf"><span className="conf-bar"><i style={{ width: `${f.confidence}%` }} /></span>{f.confidence}% confidence</span>
        </div>
        <h3>{f.title}</h3>
        <div className="finding-value-row">
          <code>{f.value}</code>
          <button type="button" className="icon-btn" onClick={onCopy} aria-label="Copy finding value" title="Copy value">{copied ? <Check size={13} /> : <Copy size={13} />}</button>
        </div>
        {f.detail && <p className="finding-detail">{f.detail}</p>}
        <div className="finding-foot">
          <div className="tag-row">{f.tags.map((t) => <span key={t} className="tag">{t}</span>)}</div>
          <div className="finding-actions">
            {f.url && <a href={f.url} target="_blank" rel="noreferrer noopener" className="finding-link">Open source <ExternalLink size={12} /></a>}
            {onPivot && (
              <button type="button" className="pivot-link" onClick={onPivot} disabled={pivotDisabled} title={pivotDisabled ? 'Pivots unlock when the sweep finishes.' : `Pivot on ${f.value}`}>
                Pivot <CornerDownRight size={12} />
              </button>
            )}
          </div>
        </div>
      </div>
    </article>
  );
}

function IdleHome({ deck, onPick, onOpenDeck }: { deck: ToolDeck | null; onPick: (value: string) => void; onOpenDeck: () => void }) {
  const ready = deck?.modules.filter((m) => m.ready) ?? [];
  return (
    <div className="idle-home">
      <div className="hero-top">
        <div className="hero-copy">
          <span className="eyebrow hero-eyebrow"><Sparkles size={12} />AUTONOMOUS INTELLIGENCE FUSION</span>
          <h1>One clue.<br /><em>Every angle.</em></h1>
          <p className="hero-lede">ARGUS turns a single username, email, domain, IP, phone number or name into an orchestrated public-record sweep. It picks the tools, runs them in parallel, fuses the signal and hands you the next move.</p>
          <div className="hero-points">
            <div><span className="hero-pt-ico"><Crosshair size={15} /></span><div><b>Auto-target</b><small>Type detection and tool matching</small></div></div>
            <div><span className="hero-pt-ico"><Zap size={15} /></span><div><b>Parallel sweep</b><small>Built-ins and real CLIs at once</small></div></div>
            <div><span className="hero-pt-ico"><Network size={15} /></span><div><b>Fused dossier</b><small>Graph, pivots, exports, history</small></div></div>
          </div>
        </div>
        <div className="hero-radar">
          <Radar active />
        </div>
      </div>

      <section className="examples-section">
        <div className="section-head">
          <div>
            <span className="eyebrow">NO TARGET YET?</span>
            <h2>Start with a known clue.</h2>
          </div>
          <span className="section-side">Click one to load it into the console →</span>
        </div>
        <div className="examples-grid">
          {EXAMPLES.map((ex) => (
            <button key={ex.value} type="button" className="example-card" onClick={() => onPick(ex.value)}>
              <span className="example-ico">{typeIcon(exampleType(ex.type), 16)}</span>
              <span className="example-main">
                <b>{ex.value}</b>
                <small>{ex.type} · {ex.note}</small>
              </span>
              <ArrowRight size={15} className="example-go" />
            </button>
          ))}
        </div>
      </section>

      <section className="deck-teaser">
        <div className="deck-teaser-head">
          <div>
            <span className="eyebrow">{deck?.public ? 'LIVE ARSENAL' : 'LOCAL ARSENAL'}</span>
            <h2>{deck?.available ?? 0} modules ready. <em>{Math.max(0, (deck?.total ?? 0) - (deck?.available ?? 0))} optional.</em></h2>
          </div>
          <button type="button" className="btn btn-soft" onClick={onOpenDeck}><Wrench size={13} />Open Tool Deck</button>
        </div>
        <div className="tool-rail" aria-label="Available modules">
          {ready.map((m) => (
            <span key={m.id} className={`tool-chip kind-${m.kind}`} title={m.description}>
              <i />{m.label}
              <small>{m.kind === 'external' ? 'CLI' : 'CORE'}</small>
            </span>
          ))}
        </div>
        <p className="deck-teaser-note"><ShieldCheck size={13} />{deck?.public ? 'Public instance. Each browser gets a private session. Missing tools and unset keys are skipped, never faked.' : 'Everything runs from this machine. No account, no cloud workspace, no stored dossier outside your disk.'}</p>
      </section>
    </div>
  );
}

function ToolDeckModal({ open, onClose, deck, onCopy, copied }: { open: boolean; onClose: () => void; deck: ToolDeck; onCopy: (text: string) => void; copied: boolean }) {
  const [tab, setTab] = useState<'all' | 'ready' | 'offline'>('all');
  useEffect(() => { if (open) setTab('all'); }, [open]);
  if (!open) return null;
  const ready = deck.modules.filter((m) => m.ready).length;
  const offline = deck.total - ready;
  const list = deck.modules.filter((m) => (tab === 'all' ? true : tab === 'ready' ? m.ready : !m.ready));
  const installCmd = 'powershell -ExecutionPolicy Bypass -File scripts/install-tools.ps1';
  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal deck-modal" role="dialog" aria-modal="true" aria-label="Tool deck">
        <div className="modal-head">
          <div>
            <span className="eyebrow">{deck.public ? 'LIVE ARSENAL' : 'LOCAL ARSENAL'} // LIVE STATUS</span>
            <h2>Tool Deck</h2>
            <p>{deck.public ? 'ARGUS runs open-source tools on its host server. Missing tools and unset keys are skipped, never faked.' : 'ARGUS runs open-source tools directly on this machine. Missing tools and unset keys are skipped, never faked.'}</p>
          </div>
          <button type="button" className="icon-btn modal-close" onClick={onClose} aria-label="Close tool deck"><X size={18} /></button>
        </div>
        <div className="deck-tabs" role="tablist" aria-label="Tool status">
          <button type="button" role="tab" aria-selected={tab === 'all'} className={tab === 'all' ? 'is-active' : ''} onClick={() => setTab('all')}>All <span>{deck.total}</span></button>
          <button type="button" role="tab" aria-selected={tab === 'ready'} className={tab === 'ready' ? 'is-active' : ''} onClick={() => setTab('ready')}>Ready <span>{ready}</span></button>
          <button type="button" role="tab" aria-selected={tab === 'offline'} className={tab === 'offline' ? 'is-active' : ''} onClick={() => setTab('offline')}>Offline <span>{offline}</span></button>
        </div>
        <div className="deck-body">
          {list.map((m) => (
            <div key={m.id} className={`deck-row ${m.ready ? 'is-ready' : 'is-offline'}`}>
              <div className="deck-row-top">
                <span className={`deck-dot ${m.ready ? 'is-ready' : m.status === 'needs-key' ? 'is-key' : 'is-missing'}`} />
                <b>{m.label}</b>
                <span className={`kind-chip kind-${m.kind}`}>{m.kind === 'external' ? 'EXTERNAL CLI' : 'BUILT-IN'}</span>
                <span className="deck-family">{m.family}</span>
                <span className={`deck-state ${m.ready ? 'ok' : 'off'}`}>{m.ready ? 'Ready' : m.status === 'needs-key' ? 'Needs key' : 'Missing'}</span>
              </div>
              <p>{m.description}</p>
              <div className="deck-row-foot">
                <span className="deck-types">{m.types.map((t) => <i key={t}>{TYPE_LABEL[t]}</i>)}</span>
                {!m.ready && <small>{m.install || m.reason}</small>}
              </div>
            </div>
          ))}
          {!list.length && <div className="deck-empty">Nothing in this group. Every tool here is live.</div>}
        </div>
        <div className="deck-foot">
          <div className="deck-foot-row">
            <div><b>Install the CLI pack</b><small>Sherlock, Maigret, Holehe, theHarvester, SpiderFoot and PhoneInfoga.</small></div>
            <button type="button" className="btn btn-soft" onClick={() => onCopy(installCmd)}>{copied ? <Check size={13} /> : <Copy size={13} />}{copied ? 'Copied' : 'Copy setup command'}</button>
          </div>
          <div className="deck-env">
            <span><b>EXA_API_KEY</b> optional · reliable Web Pulse search</span>
            <span><b>GITHUB_TOKEN</b> optional · raises GitHub rate limits</span>
            <span><b>HIBP_API_KEY</b> optional · unlocks breach lookup</span>
            <span><b>SpiderFoot</b> optional · passive, keyless modules only</span>
          </div>
        </div>
      </div>
    </div>
  );
}
