import express from 'express';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, PUBLIC_MODE } from './paths.mjs';
import { MODULES, TYPE_LABELS } from './catalog.mjs';
import {
  loadHistory, listScans, getScan, createScan, cancelScan, attachStream, detachStream,
  getToolDeck, shutdown,
} from './engine.mjs';
import { parseTarget } from './lib.mjs';
import { toMarkdown, toHtml, exportName } from './export.mjs';

// Optional local config: GITHUB_TOKEN, HIBP_API_KEY, PORT. Values never leave this machine.
const envFile = join(ROOT, '.env');
if (existsSync(envFile) && typeof process.loadEnvFile === 'function') {
  try { process.loadEnvFile(envFile); } catch (err) { console.warn(`[argus] Could not read .env: ${err.message}`); }
}

loadHistory();

const app = express();
const PORT = Number(process.env.ARGUS_PORT) || (Number(process.env.PORT) > 0 ? Number(process.env.PORT) : 8787);
const HOST = process.env.ARGUS_HOST || (PUBLIC_MODE ? '0.0.0.0' : '127.0.0.1');
const DIST = join(ROOT, 'dist');
const SESSION_COOKIE = 'argus_sid';

app.disable('x-powered-by');
if (PUBLIC_MODE) app.set('trust proxy', 1);
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  // The UI is fully local. Inline styles are used by React and the exported dossier.
  res.setHeader('Content-Security-Policy', "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
  next();
});

function accessGuard(req, res, next) {
  const host = String(req.headers.host || '').split(':')[0].replace(/^\[|\]$/g, '');
  const origin = req.headers.origin;
  if (!PUBLIC_MODE) {
    if (host && !['127.0.0.1', 'localhost', '::1'].includes(host)) return res.status(403).json({ error: 'Host not allowed' });
    if (req.method !== 'GET' && req.method !== 'HEAD' && origin) {
      try {
        const u = new URL(origin);
        if (!['127.0.0.1', 'localhost'].includes(u.hostname)) return res.status(403).json({ error: 'Origin not allowed' });
      } catch {
        return res.status(403).json({ error: 'Origin not allowed' });
      }
    }
    return next();
  }
  // Public mode: writes must come from the same host. No CORS, no cross-site POSTs.
  if (req.method !== 'GET' && req.method !== 'HEAD' && origin) {
    try {
      const u = new URL(origin);
      if (u.host !== String(req.headers.host || '')) return res.status(403).json({ error: 'Origin not allowed' });
    } catch {
      return res.status(403).json({ error: 'Origin not allowed' });
    }
  }
  next();
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* ignore malformed cookie */ }
  }
  return out;
}

// In public mode each browser gets an anonymous session cookie. History and
// scans are visible only to the session that created them.
function sessionMiddleware(req, res, next) {
  if (!PUBLIC_MODE) { req.argusSid = null; return next(); }
  let sid = parseCookies(req.headers.cookie || '')[SESSION_COOKIE];
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(sid || ''))) {
    sid = randomUUID();
    res.append('Set-Cookie', `${SESSION_COOKIE}=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${req.secure ? '; Secure' : ''}`);
  }
  req.argusSid = sid;
  res.setHeader('Cache-Control', 'no-store');
  next();
}

const rateBuckets = new Map();
function takeToken(key, max, windowMs) {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (bucket.count >= max) return false;
  bucket.count += 1;
  return true;
}

function scanRateLimit(req, res, next) {
  if (!PUBLIC_MODE) return next();
  const now = Date.now();
  if (rateBuckets.size > 5000) {
    for (const [key, bucket] of rateBuckets) if (bucket.resetAt <= now) rateBuckets.delete(key);
  }
  const sidOk = takeToken(`sid:${req.argusSid}`, 6, 10 * 60 * 1000);
  const ipOk = takeToken(`ip:${req.ip}`, 24, 10 * 60 * 1000);
  if (!sidOk || !ipOk) {
    res.setHeader('Retry-After', '600');
    return res.status(429).json({ error: 'Rate limit reached for new scans. Wait about 10 minutes and try again.' });
  }
  return next();
}

app.use('/api', accessGuard);
app.use('/api', sessionMiddleware);
app.use(express.json({ limit: '64kb' }));

app.get('/api/health', (req, res) => {
  res.json({ ok: true, name: 'ARGUS', time: new Date().toISOString(), version: '1.1.0', public: PUBLIC_MODE });
});

app.get('/api/tools', (req, res) => {
  const modules = getToolDeck();
  res.json({
    modules,
    available: modules.filter((m) => m.ready).length,
    total: modules.length,
    targetTypes: Object.entries(TYPE_LABELS).map(([id, label]) => ({ id, label })),
    integrations: {
      githubToken: Boolean(process.env.GITHUB_TOKEN),
      hibpKey: Boolean(process.env.HIBP_API_KEY),
      exaKey: Boolean(process.env.EXA_API_KEY),
      searxng: process.env.SEARXNG_URL || 'https://searxng.world',
    },
    public: PUBLIC_MODE,
    offline: false,
  });
});

app.post('/api/classify', (req, res) => {
  try {
    const parsed = parseTarget(req.body?.target);
    const applicable = getToolDeck().filter((m) => m.types.includes(parsed.type));
    res.json({ ...parsed, applicable: applicable.map((m) => ({ id: m.id, label: m.label, kind: m.kind, ready: m.ready, reason: m.reason })) });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get('/api/scans', (req, res) => res.json({ scans: listScans(req.argusSid) }));

app.post('/api/scans', scanRateLimit, (req, res) => {
  try {
    const scan = createScan({ target: req.body?.target, mode: req.body?.mode, modules: req.body?.modules, owner: req.argusSid });
    res.status(201).json(scan);
  } catch (err) {
    res.status(err.statusCode || 400).json({ error: err.message });
  }
});

app.get('/api/scans/:id', (req, res) => {
  const scan = getScan(req.params.id, req.argusSid);
  if (!scan) return res.status(404).json({ error: 'Scan not found' });
  res.json(scan);
});

app.post('/api/scans/:id/cancel', (req, res) => {
  const result = cancelScan(req.params.id, req.argusSid);
  if (!result.ok) return res.status(result.statusCode).json({ error: result.error });
  res.json({ ok: true, message: 'Cancellation requested' });
});

app.get('/api/scans/:id/events', (req, res) => {
  if (!getScan(req.params.id, req.argusSid)) return res.status(404).json({ error: 'Scan not found' });
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  res.write(': connected\n\n');
  const ok = attachStream(req.params.id, res);
  if (!ok) { res.write('event: error\ndata: {"error":"Scan not found"}\n\n'); res.end(); return; }
  const heartbeat = setInterval(() => { try { res.write(': ping\n\n'); } catch { /* closed */ } }, 15000);
  heartbeat.unref?.();
  req.on('close', () => { clearInterval(heartbeat); detachStream(req.params.id, res); });
});

app.get('/api/scans/:id/export', (req, res) => {
  const scan = getScan(req.params.id, req.argusSid);
  if (!scan) return res.status(404).json({ error: 'Scan not found' });
  const format = String(req.query.format || 'json').toLowerCase();
  const safeTarget = scan.target.replace(/[^a-z0-9._-]/gi, '_').slice(0, 24) || 'target';
  if (format === 'json') {
    const body = { generator: 'ARGUS OSINT Fusion Console', generatedAt: new Date().toISOString(), disclaimer: 'Leads from public sources. Not proof of identity, ownership or location. Use only for lawful, authorised research.', scan };
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${exportName(scan, 'json')}"`);
    return res.send(JSON.stringify(body, null, 2));
  }
  if (format === 'md' || format === 'markdown') {
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${exportName(scan, 'md')}"`);
    return res.send(toMarkdown(scan));
  }
  if (format === 'html' || format === 'pdf') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    if (format === 'html') res.setHeader('Content-Disposition', `attachment; filename="argus-${scan.id}-${safeTarget}.html"`);
    return res.send(toHtml(scan));
  }
  res.status(400).json({ error: 'Unsupported format. Use json, md, html or pdf.' });
});

// API 404s stay JSON.
app.use('/api', (req, res) => res.status(404).json({ error: 'API route not found' }));

// Serve the built UI when it exists. During development Vite serves the UI on :5173.
if (existsSync(DIST)) {
  app.use(express.static(DIST, { index: 'index.html', maxAge: 0 }));
  app.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next();
    if (/\.(?:js|css|map|svg|png|ico|woff2?|json)$/i.test(req.path)) return next();
    res.sendFile(join(DIST, 'index.html'));
  });
} else {
  app.get('/', (req, res) => {
    res.type('text/plain').send('ARGUS API is running on :8787. Start the UI with "npm run dev" (Vite on :5173), or build it with "npm run build".');
  });
}

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err?.type === 'entity.too.large' ? 413 : 500;
  console.error('[argus] request error:', err?.message || err);
  res.status(status).json({ error: status === 413 ? 'Request body is too large.' : 'Internal server error.' });
});

const server = app.listen(PORT, HOST, () => {
  console.log(`\n  ARGUS API  →  http://${HOST === '0.0.0.0' ? '127.0.0.1' : HOST}:${PORT}${PUBLIC_MODE ? '  (public mode: session-scoped history + rate limits)' : ''}`);
  console.log(`  UI (dev)   →  http://127.0.0.1:5173\n`);
});

function stop() {
  shutdown();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2500).unref();
}
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
