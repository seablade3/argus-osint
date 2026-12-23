import net from 'node:net';
import { createHash, randomBytes } from 'node:crypto';

export const UA = 'ARGUS-OSINT/1.0 (local passive research console)';

export function newId(prefix = 'op') {
  return `${prefix}_${Date.now().toString(36)}_${randomBytes(3).toString('hex')}`;
}

export function nowIso() {
  return new Date().toISOString();
}

export function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException('Aborted', 'AbortError'));
    const t = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => {
      clearTimeout(t);
      reject(new DOMException('Aborted', 'AbortError'));
    }, { once: true });
  });
}

export function truncate(value, max = 500) {
  const s = String(value ?? '');
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export function cleanHost(value) {
  return String(value || '').trim().toLowerCase().replace(/\.$/, '');
}

/**
 * Turn raw operator input into a typed target. Validation is deliberately strict:
 * every value later passed to a command line is checked here first.
 */
export function parseTarget(rawInput) {
  const raw = String(rawInput ?? '').trim();
  if (!raw) throw new Error('Enter a target first.');
  if (raw.length > 512) throw new Error('Target is too long.');

  let input = raw;
  let note;

  // A URL is a pointer to a domain, not a separate target type.
  if (/^https?:\/\//i.test(input)) {
    try {
      const u = new URL(input);
      input = u.hostname;
      note = `Read hostname from URL: ${u.hostname}`;
    } catch {
      throw new Error('That URL is not valid.');
    }
  }

  if (net.isIP(input)) {
    return { raw, target: input, type: 'ip', note };
  }

  const domain = cleanHost(input);
  if (
    domain.length >= 4 &&
    domain.length <= 253 &&
    /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/.test(domain) &&
    /[a-z]{2,24}$|^xn--/.test(domain.split('.').pop() || '')
  ) {
    return { raw, target: domain, type: 'domain', note };
  }

  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(input) && input.length <= 254) {
    return { raw, target: input.toLowerCase(), type: 'email', note };
  }

  const compactPhone = input.replace(/[\s().-]/g, '');
  if (/^\+?[0-9]{7,15}$/.test(compactPhone)) {
    return { raw, target: compactPhone, type: 'phone', note };
  }

  const handle = input.replace(/^@/, '');
  if (/^[A-Za-z0-9][A-Za-z0-9_.-]{1,38}$/.test(handle) && !/\s/.test(handle)) {
    return { raw, target: handle, type: 'username', note };
  }

  if (/^[\p{L}][\p{L} .'&-]{1,78}$/u.test(input) && input.trim().includes(' ')) {
    return { raw, target: input.replace(/\s+/g, ' ').trim(), type: 'name', note };
  }

  throw new Error('Could not identify the target. Try a username, email, domain, IP, phone number or full name.');
}

const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
export { SEVERITY_RANK };

export function makeFinding(module, data) {
  const value = String(data.value ?? '').trim();
  const type = data.type || 'metadata';
  const title = data.title || type;
  const id = `${module}_${createHash('sha1').update(`${type}|${value}|${title}`).digest('hex').slice(0, 12)}`;
  return {
    id,
    module,
    type,
    title,
    value: truncate(value, 600),
    detail: data.detail ? truncate(data.detail, 1200) : undefined,
    url: data.url || undefined,
    severity: data.severity || 'info',
    confidence: Math.max(0, Math.min(100, Number(data.confidence ?? 70))),
    tags: Array.isArray(data.tags) ? data.tags.slice(0, 8) : [],
    raw: data.raw ?? undefined,
  };
}

export function findingDedupeKey(f) {
  // Fusion: the same entity from two tools is one finding. Use type + value only.
  return `${f.type}|${String(f.value).trim().toLowerCase()}`;
}

/**
 * Heuristic exposure score. It is NOT a risk verdict: it only ranks how much
 * public signal the scan returned, so an operator knows where to look first.
 */
export function exposureScore(findings) {
  const weights = { critical: 20, high: 10, medium: 4, low: 1, info: 0 };
  // Caps stop one noisy source (for example 120 username hits) from maxing the score alone.
  const caps = { critical: 40, high: 50, medium: 32, low: 50 };
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }
  let total = 0;
  for (const key of Object.keys(caps)) total += Math.min(caps[key], counts[key] * weights[key]);
  const score = Math.max(0, Math.min(100, total));
  let label = 'Minimal footprint';
  if (score >= 75) label = 'Heavy public footprint';
  else if (score >= 45) label = 'Notable public footprint';
  else if (score >= 20) label = 'Moderate public footprint';
  else if (score >= 5) label = 'Small public footprint';
  return { score, label, counts };
}

export function stripUndefined(obj) {
  return JSON.parse(JSON.stringify(obj));
}

export function fmtDate(value) {
  if (!value) return '';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value).slice(0, 10);
  return d.toISOString().slice(0, 10);
}
