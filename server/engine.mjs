import { existsSync, mkdirSync, readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { MODULES, MODULE_BY_ID } from './catalog.mjs';
import { BUILTIN_MODULES } from './modules/builtin.mjs';
import { EXTERNAL_MODULES } from './modules/external.mjs';
import { resolveTool, EXTERNAL_IDS } from './tools.mjs';
import { DATA_DIR, ARTIFACT_DIR, PUBLIC_MODE } from './paths.mjs';
import {
  newId, nowIso, parseTarget, findingDedupeKey, exposureScore, truncate,
} from './lib.mjs';

const HISTORY_FILE = join(DATA_DIR, 'scans.json');
const scans = new Map();
const streams = new Map(); // scanId -> Set of SSE responses
const controllers = new Map(); // scanId -> AbortController
const HISTORY_LIMIT = PUBLIC_MODE ? 80 : 40;
const PUBLIC_CONCURRENCY_LIMIT = 4;

function ensureStorage() {
  mkdirSync(DATA_DIR, { recursive: true });
  mkdirSync(ARTIFACT_DIR, { recursive: true });
}

export function loadHistory() {
  ensureStorage();
  if (!existsSync(HISTORY_FILE)) return;
  try {
    const rows = JSON.parse(readFileSync(HISTORY_FILE, 'utf8'));
    for (const row of Array.isArray(rows) ? rows : []) {
      if (!row?.id) continue;
      // A scan that was running when the previous server stopped cannot resume.
      if (row.status === 'running' || row.status === 'queued') {
        row.status = 'error';
        row.error = 'The server stopped before this scan finished.';
        row.modules = (row.modules || []).map((m) => (m.status === 'running' || m.status === 'queued' ? { ...m, status: 'cancelled', error: 'Interrupted by server stop' } : m));
      }
      scans.set(row.id, row);
    }
  } catch (err) {
    console.warn(`[argus] Could not read scan history: ${err.message}`);
  }
}

function persist() {
  ensureStorage();
  const all = [...scans.values()].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt))).slice(0, HISTORY_LIMIT);
  // Keep the newest scans only; drop old ones from memory too.
  for (const key of [...scans.keys()]) if (!all.some((s) => s.id === key)) scans.delete(key);
  const slim = all.map((s) => ({ ...s, logs: (s.logs || []).slice(-160) }));
  writeFileSync(HISTORY_FILE, JSON.stringify(slim, null, 2));
}

function ownedBy(scan, owner) {
  return !PUBLIC_MODE || (Boolean(owner) && scan.owner === owner);
}

export function listScans(owner) {
  return [...scans.values()]
    .filter((s) => ownedBy(s, owner))
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
    .map((s) => ({
      id: s.id, target: s.target, targetType: s.targetType, mode: s.mode, status: s.status,
      createdAt: s.createdAt, startedAt: s.startedAt, finishedAt: s.finishedAt, error: s.error,
      score: s.score, stats: s.stats, progress: s.progress,
      moduleCount: s.modules?.length || 0,
      modulesDone: (s.modules || []).filter((m) => ['done', 'error', 'skipped', 'cancelled'].includes(m.status)).length,
    }));
}

export function getScan(id, owner) {
  const scan = scans.get(id);
  return scan && ownedBy(scan, owner) ? scan : null;
}

export function getToolDeck() {
  return MODULES.map((m) => {
    let ready = true;
    let status = 'ready';
    let reason = '';
    if (m.kind === 'external') {
      const resolved = resolveTool(m.id);
      if (!resolved) { ready = false; status = 'missing'; reason = m.install ? `Not installed. ${m.install}` : 'Not installed'; }
      else reason = resolved.source === 'system' ? 'Found on system PATH' : 'Ready';
    } else if (m.env && !process.env[m.env]) {
      ready = false; status = 'needs-key'; reason = `Set ${m.env} to enable this module.`;
    }
    return { ...m, ready, status, reason };
  });
}

function skipReason(m) {
  if (m.kind === 'external' && !resolveTool(m.id)) return 'Tool not installed on this machine';
  if (m.env && !process.env[m.env]) return `${m.env} is not set`;
  return '';
}

function moduleState(m, status, reason) {
  return {
    id: m.id, label: m.label, short: m.short, family: m.family, kind: m.kind,
    description: m.description, status, reason: reason || undefined,
    startedAt: null, finishedAt: null, durationMs: null, summary: undefined, error: undefined,
    warnings: [], findingsCount: 0, command: undefined,
  };
}

export function createScan({ target: rawTarget, mode = 'full', modules: requested, owner = null } = {}) {
  ensureStorage();
  if (PUBLIC_MODE) {
    const active = [...scans.values()].filter((s) => s.status === 'running' || s.status === 'queued').length;
    if (active >= PUBLIC_CONCURRENCY_LIMIT) {
      throw Object.assign(new Error('ARGUS is busy with other scans right now. Try again in a minute.'), { statusCode: 429 });
    }
  }
  const parsed = parseTarget(rawTarget);
  const scanMode = mode === 'rapid' || mode === 'deep' ? mode : 'full';
  const requestedIds = Array.isArray(requested) ? requested.filter((id) => MODULE_BY_ID[id]) : null;
  const explicit = requestedIds && requestedIds.length > 0;

  let candidates = MODULES.filter((m) => m.types.includes(parsed.type));
  if (scanMode === 'rapid') candidates = candidates.filter((m) => m.kind === 'builtin');
  if (explicit) candidates = candidates.filter((m) => requestedIds.includes(m.id));

  const modules = candidates.map((m) => {
    const reason = skipReason(m);
    if (reason) return moduleState(m, 'skipped', reason);
    return moduleState(m, 'queued');
  });

  if (!modules.some((m) => m.status === 'queued')) {
    const why = modules.length
      ? 'No selected module can run for this target. Check the tool deck for missing tools or keys.'
      : (scanMode === 'rapid' ? 'No rapid modules apply to this target type. Try Full Spectrum.' : 'No module applies to this target type.');
    throw Object.assign(new Error(why), { statusCode: 400 });
  }

  const id = newId('scan');
  const scan = {
    id, target: parsed.target, rawInput: parsed.raw, note: parsed.note, targetType: parsed.type,
    owner: PUBLIC_MODE ? owner : null,
    mode: scanMode, status: 'queued', createdAt: nowIso(), startedAt: null, finishedAt: null,
    error: null, modules, findings: [], logs: [],
    stats: computeStats([], modules, parsed.target, parsed.type),
    progress: { total: modules.length, done: modules.filter((m) => m.status === 'skipped').length, percent: 0 },
    score: exposureScore([]),
    pivots: [],
  };
  scans.set(id, scan);
  controllers.set(id, new AbortController());
  // Start on the next tick so the POST response reaches the client first.
  setImmediate(() => runScan(scan).catch((err) => failScan(scan, err)));
  return scan;
}

function addLog(scan, level, module, message) {
  const entry = { t: nowIso(), level, module: module || 'argus', message: truncate(message, 800) };
  scan.logs.push(entry);
  if (scan.logs.length > 500) scan.logs.splice(0, scan.logs.length - 500);
  broadcast(scan.id, 'log', entry);
}

function broadcast(id, event, data) {
  const set = streams.get(id);
  if (!set?.size) return;
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of [...set]) {
    try { res.write(payload); } catch { set.delete(res); }
  }
}

function computeStats(findings, modules, target, type) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byType = {};
  const byFamily = {};
  let signal = 0;
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byType[f.type] = (byType[f.type] || 0) + 1;
    if (['high', 'critical', 'medium'].includes(f.severity)) signal += 1;
  }
  for (const m of modules) {
    if (m.findingsCount > 0) byFamily[m.family] = (byFamily[m.family] || 0) + m.findingsCount;
  }
  const seenValues = new Set();
  for (const f of findings) {
    const v = String(f.value).toLowerCase();
    if (v && v !== String(target).toLowerCase()) seenValues.add(`${f.type}:${v}`);
  }
  return {
    findings: findings.length, bySeverity, byType, byFamily, highSignal: signal,
    entities: seenValues.size, profiles: findings.filter((f) => f.type === 'profile').length,
    modulesDone: modules.filter((m) => m.status === 'done').length,
    modulesError: modules.filter((m) => m.status === 'error').length,
    modulesSkipped: modules.filter((m) => m.status === 'skipped').length,
    modulesTotal: modules.length, targetType: type,
  };
}

function updateProgress(scan) {
  const total = scan.modules.length;
  const done = scan.modules.filter((m) => ['done', 'error', 'skipped', 'cancelled'].includes(m.status)).length;
  scan.progress = { total, done, percent: total ? Math.round((done / total) * 100) : 0 };
}

function computePivots(scan) {
  const map = new Map();
  const root = scan.target.toLowerCase();
  const pivotTypes = new Set(['domain', 'subdomain', 'ip', 'email', 'username', 'host', 'url']);
  for (const f of scan.findings) {
    if (!pivotTypes.has(f.type)) continue;
    let value = String(f.value).trim();
    if (!value) continue;
    if (f.type === 'url') {
      try { value = new URL(value).hostname.replace(/^www\./, ''); if (!value.includes('.')) continue; } catch { continue; }
    }
    if (f.type === 'username') value = value.replace(/^@/, '');
    const key = value.toLowerCase();
    if (key === root || key === `@${root}`) continue;
    if (/^(none|null|n\/a)$/i.test(value)) continue;
    // URLs on the same root domain add little; keep distinct hosts and leaves.
    const prev = map.get(key);
    if (!prev) {
      map.set(key, { value, kind: f.type === 'host' ? 'subdomain' : f.type, reason: f.title, module: f.module, confidence: f.confidence, count: 1 });
    } else prev.count += 1;
  }
  const rank = { ip: 5, email: 4, username: 4, subdomain: 3, host: 3, domain: 2, url: 1 };
  scan.pivots = [...map.values()]
    .sort((a, b) => (rank[b.kind] || 0) - (rank[a.kind] || 0) || b.confidence - a.confidence)
    .slice(0, 12);
}

function finishModule(scan, mod, patch) {
  Object.assign(mod, patch, { finishedAt: nowIso() });
  if (mod.startedAt && !mod.durationMs) mod.durationMs = Date.now() - new Date(mod.startedAt).getTime();
  broadcast(scan.id, 'module', mod);
}

async function runModule(scan, mod, signal) {
  const meta = MODULE_BY_ID[mod.id];
  if (scan.cancelled) {
    finishModule(scan, mod, { status: 'cancelled', error: 'Cancelled by operator' });
    updateProgress(scan); return;
  }
  mod.status = 'running';
  mod.startedAt = nowIso();
  broadcast(scan.id, 'module', mod);
  addLog(scan, 'module', mod.id, mod.kind === 'external' ? `Starting external runner: ${meta.label}` : `Starting ${meta.label}`);
  const children = new Map();
  const ctx = {
    scan, target: scan.target, type: scan.targetType, mode: scan.mode, signal,
    artifactDir: join(ARTIFACT_DIR, scan.id),
    log: (level, message) => addLog(scan, level, mod.id, message),
    children,
  };
  try {
    if (signal.aborted) throw new DOMException('Aborted', 'AbortError');
    const runner = mod.kind === 'external' ? EXTERNAL_MODULES[mod.id] : BUILTIN_MODULES[mod.id];
    if (!runner) throw new Error(`No runner is registered for ${mod.id}.`);
    const result = await runner.run(ctx);
    if (scan.cancelled) {
      finishModule(scan, mod, { status: 'cancelled', summary: 'Cancelled by operator', findingsCount: 0 });
      addLog(scan, 'warn', mod.id, 'Cancelled by operator');
      updateProgress(scan); return;
    }
    const findings = Array.isArray(result.findings) ? result.findings : [];
    const existing = new Set(scan.findings.map(findingDedupeKey));
    let added = 0;
    for (const f of findings) {
      const key = findingDedupeKey(f);
      if (existing.has(key)) continue;
      existing.add(key);
      f.moduleLabel = meta.label;
      f.family = meta.family;
      scan.findings.push(f);
      added += 1;
      broadcast(scan.id, 'finding', f);
      // Avoid flooding the log with hundreds of subdomains.
      if (added <= 4) addLog(scan, 'finding', mod.id, `${f.severity.toUpperCase()} · ${f.title}: ${truncate(f.value, 120)}`);
    }
    const warnings = Array.isArray(result.warnings) ? result.warnings : [];
    for (const w of warnings) addLog(scan, 'warn', mod.id, w);
    const child = [...children.values()][0];
    if (child?.command) {
      mod.command = [child.command[0].split(/[\\/]/).pop(), ...child.command.slice(1)].join(' ');
      addLog(scan, 'debug', mod.id, `Command: ${mod.command}`);
    }
    finishModule(scan, mod, {
      status: 'done', summary: result.summary || `${added} new finding${added === 1 ? '' : 's'}`, warnings,
      findingsCount: added, raw: result.raw,
    });
    addLog(scan, 'success', mod.id, `Complete · ${added} new finding${added === 1 ? '' : 's'}${result.summary ? ` · ${result.summary}` : ''}`);
  } catch (err) {
    const cancelled = scan.cancelled || err?.name === 'AbortError' || signal.aborted;
    if (cancelled) {
      finishModule(scan, mod, { status: 'cancelled', error: 'Cancelled by operator', summary: 'Cancelled', findingsCount: 0 });
      addLog(scan, 'warn', mod.id, 'Cancelled by operator');
    } else {
      const message = truncate(err?.message || String(err), 500);
      finishModule(scan, mod, { status: 'error', error: message, summary: message, findingsCount: 0 });
      addLog(scan, 'error', mod.id, message);
    }
  }
  updateProgress(scan);
  broadcast(scan.id, 'progress', scan.progress);
}

async function runQueue(scan, queue, concurrency, signal) {
  let index = 0;
  const workers = Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
    while (index < queue.length) {
      const mod = queue[index++];
      await runModule(scan, mod, signal);
    }
  });
  await Promise.all(workers);
}

async function runScan(scan) {
  const controller = controllers.get(scan.id);
  const signal = controller.signal;
  scan.status = 'running';
  scan.startedAt = nowIso();
  addLog(scan, 'info', 'argus', `Operation ${scan.id} started · ${scan.mode === 'rapid' ? 'Rapid' : scan.mode === 'deep' ? 'Deep Dive' : 'Full Spectrum'} profile`);
  if (scan.note) addLog(scan, 'info', 'argus', scan.note);
  addLog(scan, 'info', 'argus', `Target classified as ${scan.targetType}: ${scan.target} · ${scan.modules.filter((m) => m.status === 'queued').length} modules queued`);
  for (const mod of scan.modules) {
    if (mod.status === 'skipped') addLog(scan, 'warn', mod.id, `Skipped · ${mod.reason}`);
  }
  broadcast(scan.id, 'progress', scan.progress);

  const queued = scan.modules.filter((m) => m.status === 'queued');
  const builtins = queued.filter((m) => m.kind === 'builtin');
  const externals = queued.filter((m) => m.kind === 'external');
  await Promise.all([
    runQueue(scan, builtins, 4, signal),
    runQueue(scan, externals, 2, signal),
  ]);

  scan.finishedAt = nowIso();
  scan.status = scan.cancelled ? 'cancelled' : 'done';
  for (const mod of scan.modules) {
    if (mod.status === 'queued' || mod.status === 'running') {
      finishModule(scan, mod, { status: 'cancelled', error: scan.cancelled ? 'Cancelled by operator' : 'Did not start', summary: 'Not run' });
    }
  }
  updateProgress(scan);
  scan.stats = computeStats(scan.findings, scan.modules, scan.target, scan.targetType);
  scan.score = exposureScore(scan.findings);
  computePivots(scan);
  addLog(scan, scan.cancelled ? 'warn' : 'success', 'argus', scan.cancelled
    ? 'Operation cancelled. Partial findings were kept.'
    : `Operation complete · ${scan.findings.length} findings · exposure score ${scan.score.score}/100`);
  persist();
  controllers.delete(scan.id);
  const payload = {
    id: scan.id, status: scan.status, finishedAt: scan.finishedAt, error: scan.error,
    score: scan.score, stats: scan.stats, progress: scan.progress, pivots: scan.pivots,
  };
  broadcast(scan.id, 'done', payload);
  const set = streams.get(scan.id);
  if (set) {
    setTimeout(() => {
      for (const res of set) { try { res.end(); } catch { /* already closed */ } }
      streams.delete(scan.id);
    }, 600).unref?.();
  }
}

function failScan(scan, err) {
  scan.status = 'error';
  scan.error = truncate(err?.message || String(err), 500);
  scan.finishedAt = nowIso();
  addLog(scan, 'error', 'argus', `Fatal scan error: ${scan.error}`);
  for (const mod of scan.modules) {
    if (mod.status === 'queued' || mod.status === 'running') finishModule(scan, mod, { status: 'error', error: 'Scan stopped before this module finished' });
  }
  updateProgress(scan);
  persist();
  controllers.delete(scan.id);
  broadcast(scan.id, 'done', { id: scan.id, status: scan.status, finishedAt: scan.finishedAt, error: scan.error });
}

export function cancelScan(id, owner) {
  const scan = getScan(id, owner);
  if (!scan) return { ok: false, statusCode: 404, error: 'Scan not found' };
  if (scan.status !== 'running' && scan.status !== 'queued') return { ok: false, statusCode: 409, error: `Scan is already ${scan.status}` };
  scan.cancelled = true;
  controllers.get(id)?.abort();
  return { ok: true };
}

export function attachStream(id, res) {
  const scan = scans.get(id);
  if (!scan) return false;
  if (!streams.has(id)) streams.set(id, new Set());
  streams.get(id).add(res);
  res.write(`event: snapshot\ndata: ${JSON.stringify(scan)}\n\n`);
  if (['done', 'error', 'cancelled'].includes(scan.status)) {
    res.write(`event: done\ndata: ${JSON.stringify({ id: scan.id, status: scan.status, score: scan.score, stats: scan.stats, pivots: scan.pivots })}\n\n`);
    setTimeout(() => { try { res.end(); } catch { /* closed */ } }, 100).unref?.();
  }
  return true;
}

export function detachStream(id, res) {
  const set = streams.get(id);
  if (!set) return;
  set.delete(res);
  if (!set.size) streams.delete(id);
}

export function shutdown() {
  for (const [id, controller] of controllers) {
    const scan = scans.get(id);
    if (scan && (scan.status === 'running' || scan.status === 'queued')) {
      scan.cancelled = true;
      controller.abort();
    }
  }
}

export { scanDirExists };
function scanDirExists(id) { return existsSync(join(ARTIFACT_DIR, id)); }
