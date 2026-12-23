import { existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { makeFinding, truncate, fmtDate } from '../lib.mjs';
import { resolveTool, runProcess } from '../tools.mjs';

const F = (module, data) => makeFinding(module, data);

function ensureDir(path) {
  mkdirSync(path, { recursive: true });
  return path;
}

function commandOf(tool, args) {
  return [tool.cmd, ...(tool.prefix || []), ...args];
}

function failMessage(name, result) {
  if (result.timedOut) return `${name} hit the time limit and was stopped.`;
  if (result.aborted) return `${name} was cancelled.`;
  if (result.error) return result.error;
  const tail = (result.stderr || result.stdout || '').split(/\r?\n/).filter((l) => l.trim()).slice(-3).join(' | ');
  return `${name} exited with code ${result.code}${tail ? `: ${truncate(tail, 260)}` : ''}`;
}

function listFiles(dir, pattern) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => pattern.test(f)).map((f) => join(dir, f));
}

function parseUrl(text) {
  const m = String(text).match(/https?:\/\/[^\s"'<>]+/);
  if (!m) return '';
  return m[0].replace(/[).,;]+$/, '');
}

/* ------------------------------------------------------------------ */
/* Sherlock                                                            */
/* ------------------------------------------------------------------ */

export const sherlock = {
  async run(ctx) {
    const tool = resolveTool('sherlock');
    if (!tool) throw new Error('Sherlock is not installed. Run scripts/install-tools.ps1.');
    const { target: username, signal, log, artifactDir, scan } = ctx;
    const dir = ensureDir(join(artifactDir, 'sherlock'));
    const timeout = ctx.mode === 'deep' ? 25 : 12;
    // --json is a site-list loader in Sherlock, NOT an export flag. Use --csv to persist rows.
    const args = ['--print-found', '--no-color', '--timeout', String(timeout), '--csv', '--folderoutput', dir, '--', username];
    if (ctx.children) ctx.children.set('sherlock', { command: commandOf(tool, args) });
    const res = await runProcess({
      command: tool.cmd, args: [...(tool.prefix || []), ...args], cwd: dir,
      timeoutMs: ctx.mode === 'deep' ? 360000 : 210000, signal,
      onLine: (line, stream) => {
        if (stream === 'stderr' || /\[(?:!|x)\]|error|warning/i.test(line)) log('warn', truncate(line, 240));
      },
    });
    if (res.aborted) return { findings: [], summary: 'Cancelled by operator' };
    if (res.timedOut) throw new Error(`Sherlock did not finish within ${Math.round((ctx.mode === 'deep' ? 360 : 210))}s. It checks many slow sites; try again or use Rapid mode.`);

    const findings = [];
    const seen = new Set();
    const csvFiles = listFiles(dir, new RegExp(`^${username.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\.csv$`, 'i'));
    if (csvFiles.length) {
      const text = readFileSync(csvFiles[0], 'utf8');
      const lines = text.split(/\r?\n/).filter(Boolean);
      for (const row of lines.slice(1)) {
        // username,name,url_main,url_user,exists,http_status,response_time_s
        const cols = row.match(/("([^"]|"")*"|[^,]*)(,|$)/g)?.map((c) => c.replace(/,$/, '').replace(/^"|"$/g, '').replace(/""/g, '"')) || [];
        const [user, name, urlMain, urlUser, exists] = cols;
        if (!/^true$/i.test(exists || '') || !urlUser) continue;
        if (seen.has(urlUser)) continue;
        seen.add(urlUser);
        findings.push(F('sherlock', {
          type: 'profile', title: `Sherlock: ${name || 'Profile found'}`, value: urlUser,
          detail: `Account with handle “${user || username}” responded as present on ${name || 'the site'}. Username presence alone is not identity proof.`,
          url: parseUrl(urlUser) || urlUser, confidence: 72, severity: 'low', tags: ['social', 'username', 'sherlock'],
        }));
      }
    }
    // Fallback to stdout: [+] Site: https://…
    if (!findings.length) {
      for (const line of res.stdout.split(/\r?\n/)) {
        const m = line.match(/^\[\+\]\s+(.+?):\s+(https?:\/\/\S+)/);
        if (!m) continue;
        const [, name, url] = m;
        if (seen.has(url)) continue;
        seen.add(url);
        findings.push(F('sherlock', {
          type: 'profile', title: `Sherlock: ${name}`, value: url,
          detail: `Account with handle “${username}” responded as present on ${name}. Username presence alone is not identity proof.`,
          url, confidence: 72, severity: 'low', tags: ['social', 'username', 'sherlock'],
        }));
      }
    }
    const summary = findings.length ? `${findings.length} profile${findings.length === 1 ? '' : 's'} found` : 'No accounts found (or every site blocked the check)';
    return {
      findings, raw: { sitesChecked: 'see Sherlock stdout', found: findings.length, exitCode: res.code },
      summary,
      warnings: !res.ok && !findings.length ? [failMessage('Sherlock', res)] : [],
    };
  },
};

/* ------------------------------------------------------------------ */
/* Maigret                                                             */
/* ------------------------------------------------------------------ */

function parseMaigretNdjson(text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const s = line.trim();
    if (!s || !s.startsWith('{')) continue;
    try { out.push(JSON.parse(s)); } catch { /* skip malformed line */ }
  }
  return out;
}

function walkMaigretRecords(obj, out = []) {
  if (!obj) return out;
  if (Array.isArray(obj)) { for (const x of obj) walkMaigretRecords(x, out); return out; }
  if (typeof obj === 'object') {
    // Current ndjson: one site per line, with a nested `status` object and `url_user`.
    if (obj.status && obj.site && typeof obj.site === 'object') {
      const st = typeof obj.status === 'object' ? obj.status : { status: obj.status };
      const status = String(st.status || '');
      const url = obj.url_user || st.url || obj.site.url;
      if (url && /claimed|found|exists/i.test(status)) {
        out.push({
          site: obj.sitename || st.site_name || obj.site.urlMain || obj.url_main || 'profile',
          username: obj.username || '', status, url,
          ids: (st.ids && typeof st.ids === 'object' && Object.keys(st.ids).length ? st.ids : null) || obj.ids_usernames || null,
          tags: st.tags || obj.site.tags || [], similar: Boolean(obj.is_similar),
        });
      }
      return out;
    }
    // Older wrapped shape: { username: "x", results: { Site: { status: { status: "Claimed", url: ... } } } }
    if (obj.results && typeof obj.results === 'object' && !Array.isArray(obj.results)) {
      const uname = obj.username || '';
      for (const [site, data] of Object.entries(obj.results)) {
        const st = data?.status;
        const status = typeof st === 'object' ? st?.status : st;
        const url = (typeof st === 'object' ? st?.url : null) || data?.url_user || data?.url;
        if (url && /claimed|found|exists/i.test(String(status || 'Claimed'))) {
          out.push({ site, username: uname, status: status || 'Claimed', url, ids: data?.ids || data?.ids_data || data?.extracted || null, tags: data?.tags || [], similar: Boolean(data?.is_similar) });
        }
      }
      return out;
    }
    for (const v of Object.values(obj)) walkMaigretRecords(v, out);
  }
  return out;
}

export const maigret = {
  async run(ctx) {
    const tool = resolveTool('maigret');
    if (!tool) throw new Error('Maigret is not installed. Run scripts/install-tools.ps1.');
    const { target: username, signal, log, artifactDir } = ctx;
    const dir = ensureDir(join(artifactDir, 'maigret'));
    const args = ['-J', 'ndjson', '-fo', dir, '--no-color', '--no-progressbar', '--no-recursion', '--timeout', ctx.mode === 'deep' ? '20' : '10', '--top-sites', ctx.mode === 'deep' ? '500' : '150', username];
    if (ctx.children) ctx.children.set('maigret', { command: commandOf(tool, args) });
    const res = await runProcess({
      command: tool.cmd, args: [...(tool.prefix || []), ...args], cwd: dir,
      timeoutMs: ctx.mode === 'deep' ? 360000 : 240000, signal,
      onLine: (line, stream) => {
        if (stream === 'stderr' || /error|warning|traceback/i.test(line)) log('warn', truncate(line, 240));
      },
    });
    if (res.aborted) return { findings: [], summary: 'Cancelled by operator' };
    if (res.timedOut) throw new Error('Maigret did not finish in time. It scans hundreds of sites; try again or use Rapid mode.');

    const findings = [];
    const seen = new Set();
    const escape = username.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const files = listFiles(dir, new RegExp(`report_${escape}.*ndjson.*\\.json$`, 'i')).concat(listFiles(join(dir, username), /ndjson.*\.json$/i));
    let records = [];
    for (const file of files) {
      try { records.push(...walkMaigretRecords(parseMaigretNdjson(readFileSync(file, 'utf8')))); } catch { /* ignore unreadable report */ }
    }
    // Fallback: stdout lines, optionally with confidence labels.
    if (!records.length) {
      for (const line of res.stdout.split(/\r?\n/)) {
        const m = line.match(/^\[\+\]\s+(?:\[conf\s+(\w+)\]\s+)?(.+?):\s+(https?:\/\/\S+)/i);
        if (m) records.push({ site: m[2], status: 'Claimed', url: m[3], confidence: m[1], username });
      }
    }
    const confMap = { high: 88, medium: 75, low: 58 };
    let extracted = 0;
    const similarCount = records.filter((r) => r.similar).length;
    for (const rec of records) {
      if (!rec.url || seen.has(rec.url)) continue;
      seen.add(rec.url);
      const ids = rec.ids && typeof rec.ids === 'object'
        ? Object.entries(rec.ids).filter(([k, v]) => v && !['_extractor', 'username'].includes(k)).slice(0, 3)
        : [];
      const extra = ids.map(([k, v]) => `${k}: ${typeof v === 'string' ? truncate(v, 60) : 'present'}`).join(' · ');
      if (ids.length && !rec.similar) extracted += 1;
      const conf = rec.confidence ? confMap[String(rec.confidence).toLowerCase()] : undefined;
      findings.push(F('maigret', {
        type: 'profile', title: rec.similar ? `Maigret (similar name): ${rec.site}` : `Maigret: ${rec.site}`, value: rec.url,
        detail: `${rec.similar ? 'Similar-name search matched' : 'Profile matched'} handle “${rec.username || username}”${rec.status ? ` · status ${rec.status}` : ''}${extra ? ` · extracted ${extra}` : ''}. Verify that the profile belongs to your target before treating it as a link.`,
        url: parseUrl(rec.url) || rec.url,
        confidence: rec.similar ? 46 : (conf ?? (extra ? 80 : 74)), severity: rec.similar ? 'info' : extra ? 'medium' : 'low',
        tags: ['social', 'username', 'maigret', ...(rec.similar ? ['similar-name', 'weak-signal'] : []), ...(extra && !rec.similar ? ['extracted-clues'] : [])],
      }));
    }
    const w = (res.stderr || '').match(/error|traceback/i);
    const warnings = [];
    if (similarCount) warnings.push(`${similarCount} similar-name result(s) are marked as weak signals, not confirmed accounts.`);
    if (w && !findings.length) warnings.push(failMessage('Maigret', res));
    return {
      findings, raw: { records: records.length, shown: findings.length, extractedClues: extracted, similarNames: similarCount },
      summary: findings.length ? `${findings.length} profile${findings.length === 1 ? '' : 's'} · ${extracted} with extracted clues${similarCount ? ` · ${similarCount} similar-name` : ''}` : 'No accounts found',
      warnings,
    };
  },
};

/* ------------------------------------------------------------------ */
/* Holehe                                                              */
/* ------------------------------------------------------------------ */

function parseCsv(text) {
  const rows = [];
  let row = [], field = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (ch === '"') quoted = false;
      else field += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { row.push(field); field = ''; }
    else if (ch === '\n') { row.push(field.replace(/\r$/, '')); rows.push(row); row = []; field = ''; }
    else field += ch;
  }
  if (field || row.length) { row.push(field.replace(/\r$/, '')); rows.push(row); }
  return rows.filter((r) => r.some((c) => c.trim()));
}

export const holehe = {
  async run(ctx) {
    const tool = resolveTool('holehe');
    if (!tool) throw new Error('Holehe is not installed. Run scripts/install-tools.ps1.');
    const { target: email, signal, log, artifactDir } = ctx;
    const dir = ensureDir(join(artifactDir, 'holehe'));
    const args = ['--no-color', '--no-clear', '--only-used', '-C', '-T', '12', email];
    if (ctx.children) ctx.children.set('holehe', { command: commandOf(tool, args) });
    const res = await runProcess({
      command: tool.cmd, args: [...(tool.prefix || []), ...args], cwd: dir, timeoutMs: 180000, signal,
      onLine: (line, stream) => {
        if (/error|warning|traceback/i.test(line)) log('warn', truncate(line, 220));
      },
    });
    if (res.aborted) return { findings: [], summary: 'Cancelled by operator' };
    if (res.timedOut) throw new Error('Holehe did not finish within 3 minutes.');

    const findings = [];
    const seen = new Set();
    const csvFiles = listFiles(dir, /^holehe_.*\.csv$/i);
    let parsedCsv = false;
    for (const file of csvFiles) {
      try {
        const rows = parseCsv(readFileSync(file, 'utf8'));
        if (rows.length < 2) continue;
        const header = rows[0].map((h) => h.trim().toLowerCase());
        const col = (name) => header.indexOf(name.toLowerCase());
        const iName = col('name'), iDomain = col('domain'), iExists = col('exists'), iRate = col('rateLimit'), iErr = col('error'), iRec = col('emailrecovery'), iPhone = col('phoneNumber'), iOther = col('others');
        for (const r of rows.slice(1)) {
          if (iExists < 0 || !/^(true|1|yes)$/i.test((r[iExists] || '').trim())) continue;
          const domain = (iDomain >= 0 && r[iDomain]) || '';
          const name = (iName >= 0 && r[iName]) || domain || 'service';
          const key = `${name}|${domain}`;
          if (seen.has(key)) continue;
          seen.add(key);
          parsedCsv = true;
          const extras = [
            iRec >= 0 && r[iRec] && `recovery hint ${r[iRec]}`,
            iPhone >= 0 && r[iPhone] && `phone hint ${r[iPhone]}`,
            iOther >= 0 && r[iOther] && `other ${truncate(r[iOther], 80)}`,
          ].filter(Boolean);
          findings.push(F('holehe', {
            type: 'account', title: `Holehe: account on ${name}`, value: domain || name,
            detail: `Public sign-up or recovery flow responded as if this email is registered${extras.length ? ` · ${extras.join(' · ')}` : ''}. A registered account does not prove who controls it.`,
            url: domain ? `https://${domain.replace(/^https?:\/\//, '')}` : undefined,
            confidence: extras.length ? 88 : 80, severity: extras.length ? 'medium' : 'low', tags: ['account', 'email', 'holehe', ...(extras.length ? ['recovery-hint'] : [])],
          }));
        }
        if (iRate >= 0) {
          const limited = rows.slice(1).filter((r) => /^(true|1|yes)$/i.test((r[iRate] || '').trim())).length;
          if (limited) log('warn', `Holehe: ${limited} sites rate-limited the check and were excluded.`);
        }
      } catch { /* try next CSV */ }
    }

    if (!parsedCsv) {
      for (const line of res.stdout.split(/\r?\n/)) {
        const m = line.match(/^\[\+\]\s+(.+?)\s*$/);
        if (!m) continue;
        const name = m[1].split('(')[0].trim();
        if (!name || seen.has(name)) continue;
        seen.add(name);
        findings.push(F('holehe', {
          type: 'account', title: `Holehe: account on ${name}`, value: name,
          detail: 'Public sign-up or recovery flow responded as if this email is registered. A registered account does not prove who controls it.',
          confidence: 78, severity: 'low', tags: ['account', 'email', 'holehe'],
        }));
      }
    }
    return {
      findings, raw: { findings: findings.length },
      summary: findings.length ? `${findings.length} service${findings.length === 1 ? '' : 's'} recognized this email` : 'No used accounts reported',
      warnings: !res.ok && !findings.length ? [failMessage('Holehe', res)] : [],
    };
  },
};

/* ------------------------------------------------------------------ */
/* theHarvester                                                        */
/* ------------------------------------------------------------------ */

function collectHarvest(obj, buckets) {
  if (!obj) return;
  if (Array.isArray(obj)) { for (const x of obj) collectHarvest(x, buckets); return; }
  if (typeof obj !== 'object') return;
  const add = (key, value) => {
    if (value == null) return;
    const arr = Array.isArray(value) ? value : [value];
    for (const v of arr) if (typeof v === 'string' && v.trim() && v.length < 500) buckets[key].add(v.trim());
  };
  for (const [k, v] of Object.entries(obj)) {
    const low = k.toLowerCase();
    if (typeof v === 'string' || (Array.isArray(v) && v.every((x) => typeof x === 'string'))) {
      if (low === 'hosts' || low === 'hostnames' || low === 'subdomains') add('hosts', v);
      else if (low === 'emails' || low === 'email') add('emails', v);
      else if (low === 'ips' || low === 'ip') add('ips', v);
      else if (low === 'urls' || low === 'url') add('urls', v);
      else if (low === 'asns') add('asns', v);
      else if (low === 'linkedin_people' || low === 'people') add('people', v);
    } else collectHarvest(v, buckets);
  }
}

export const theharvester = {
  async run(ctx) {
    const tool = resolveTool('theharvester');
    if (!tool) throw new Error('theHarvester is not installed. Run scripts/install-tools.ps1.');
    const { target: domain, signal, log, artifactDir } = ctx;
    const dir = ensureDir(join(artifactDir, 'theharvester'));
    const args = ['-d', domain, '-b', 'crtsh,certspotter', '-l', '100', '-f', join(dir, 'harvest'), '-q'];
    if (ctx.children) ctx.children.set('theharvester', { command: commandOf(tool, args) });
    const res = await runProcess({
      command: tool.cmd, args: [...(tool.prefix || []), ...args], cwd: tool.cwd || dir, timeoutMs: 150000, signal,
      onLine: (line, stream) => {
        if (/error|exception|traceback/i.test(line) && stream === 'stderr') log('warn', truncate(line, 220));
      },
    });
    if (res.aborted) return { findings: [], summary: 'Cancelled by operator' };
    if (res.timedOut) throw new Error('theHarvester did not finish within 150s.');

    const buckets = { hosts: new Set(), emails: new Set(), ips: new Set(), urls: new Set(), asns: new Set(), people: new Set() };
    for (const file of ['harvest.json', 'harvest.jsonl']) {
      const p = join(dir, file);
      if (!existsSync(p)) continue;
      try {
        const text = readFileSync(p, 'utf8');
        if (file.endsWith('.jsonl')) {
          const first = text.split(/\r?\n/).find((l) => l.trim().startsWith('{'));
          if (first) collectHarvest(JSON.parse(first), buckets);
        } else collectHarvest(JSON.parse(text), buckets);
      } catch { /* ignore unreadable report */ }
    }
    const findings = [];
    for (const h of [...buckets.hosts].sort()) {
      const host = h.replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
      if (!host || (host !== domain && !host.endsWith(`.${domain}`))) continue;
      findings.push(F('theharvester', {
        type: host === domain ? 'domain' : 'subdomain', title: host === domain ? 'Domain listed by theHarvester' : 'Subdomain from theHarvester', value: host,
        detail: 'Collected from passive public sources (certificate transparency / Cert Spotter). Passive discovery only.',
        confidence: 88, severity: 'low', tags: ['passive', 'harvester', 'subdomain'],
      }));
    }
    for (const e of buckets.emails) findings.push(F('theharvester', {
      type: 'email', title: 'Public email from theHarvester', value: e, detail: 'Found in public sources. Use it for pivoting, not for unsolicited contact.',
      confidence: 75, severity: 'low', tags: ['passive', 'harvester', 'email'],
    }));
    for (const ip of buckets.ips) findings.push(F('theharvester', {
      type: 'ip', title: 'IP from theHarvester', value: ip, detail: 'Collected from passive public sources.', confidence: 75, severity: 'low', tags: ['passive', 'harvester'],
    }));
    for (const u of buckets.urls) findings.push(F('theharvester', {
      type: 'url', title: 'URL from theHarvester', value: truncate(u, 400), detail: 'Collected from passive public sources.', url: u, confidence: 75, severity: 'info', tags: ['passive', 'harvester'],
    }));
    for (const a of buckets.asns) findings.push(F('theharvester', {
      type: 'asn', title: 'ASN from theHarvester', value: a, detail: 'Collected from passive public sources.', confidence: 75, severity: 'info', tags: ['passive', 'harvester'],
    }));
    return {
      findings, raw: Object.fromEntries(Object.entries(buckets).map(([k, v]) => [k, v.size])),
      summary: findings.length ? `${findings.length} passive record${findings.length === 1 ? '' : 's'} (${buckets.hosts.size} hosts, ${buckets.emails.size} emails)` : 'No passive records returned',
      warnings: res.code !== 0 && !findings.length ? [failMessage('theHarvester', res)] : [],
    };
  },
};

/* ------------------------------------------------------------------ */
/* SpiderFoot                                                          */
/* ------------------------------------------------------------------ */

function parseSpiderfootJson(text) {
  const trimmed = text.trim();
  if (!trimmed) return [];
  try { const x = JSON.parse(trimmed); return Array.isArray(x) ? x : [x]; } catch { /* try streaming */ }
  const items = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const s = line.trim().replace(/,$/, '');
    if (!s || s === '[' || s === ']') continue;
    try { const x = JSON.parse(s); if (Array.isArray(x)) items.push(...x); else items.push(x); } catch { /* skip logs */ }
  }
  return items;
}

export const spiderfoot = {
  async run(ctx) {
    const tool = resolveTool('spiderfoot');
    if (!tool) throw new Error('SpiderFoot is not installed. Run scripts/install-tools.ps1 -WithSpiderFoot.');
    const { target, type, signal, log, artifactDir } = ctx;
    if (!['domain', 'ip', 'email'].includes(type)) throw new Error(`SpiderFoot does not support target type ${type} here.`);
    const dir = ensureDir(join(artifactDir, 'spiderfoot'));
    // Explicit keyless modules only. No use-case flag, so no keyed or active modules are pulled in.
    // -t is an EVENT type filter in SpiderFoot, not a target type; the target type is auto-detected from -s.
    const modules = type === 'domain' ? 'sfp_crt,sfp_dnsresolve,sfp_whois' : type === 'ip' ? 'sfp_dnsresolve,sfp_whois' : 'sfp_haveibeenpwned,sfp_gravatar';
    const args = ['-s', target, '-m', modules, '-o', 'json', '-q', '-max-threads', '3'];
    if (ctx.children) ctx.children.set('spiderfoot', { command: commandOf(tool, args) });
    const res = await runProcess({
      // SpiderFoot sometimes leaves background workers alive after writing all events.
      // Stop it after 16s of silence (or 150s total) and keep the events already produced.
      command: tool.cmd, args: [...(tool.prefix || []), ...args], cwd: tool.cwd || dir, timeoutMs: 150000, idleTimeoutMs: 16000, signal,
      onLine: (line, stream) => { if (/error|traceback/i.test(line) && stream === 'stderr') log('warn', truncate(line, 220)); },
    });
    if (res.aborted) return { findings: [], summary: 'Cancelled by operator' };
    // Some SpiderFoot modules leave background workers alive after the events are written.
    // Keep the usable JSON lines if the process had to be stopped, and only fail when nothing came back.
    const items = parseSpiderfootJson(res.stdout);
    if (res.timedOut && !items.length) throw new Error('SpiderFoot did not return usable events within 150s.');
    if (res.timedOut) log('warn', 'SpiderFoot workers did not exit cleanly; using the events that were already written.');
    const findings = [];
    const seen = new Set();
    for (const item of items) {
      // JSON rows look like { type: "Internet Name", data: "...", module: "sfp_crt", source: "..." }.
      const evType = String(item?.type_name || item?.type || item?.[0] || '').toUpperCase().replace(/[^A-Z0-9]+/g, '_');
      const data = String(item?.data ?? item?.[1] ?? '').trim();
      const src = String(item?.module || item?.source || item?.[2] || 'SpiderFoot');
      if (!data || data.length > 600) continue;
      const key = `${evType}|${data}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (/INTERNET_NAME|DOMAIN_NAME/.test(evType)) findings.push(F('spiderfoot', { type: data === target ? 'domain' : 'subdomain', title: `SpiderFoot: ${evType.replace(/_/g, ' ').toLowerCase()}`, value: data, detail: `Reported by ${src}.`, confidence: 82, severity: 'low', tags: ['spiderfoot', 'passive'] }));
      else if (/EMAILADDR/.test(evType)) findings.push(F('spiderfoot', { type: 'email', title: 'SpiderFoot: email address', value: data, detail: `Reported by ${src}.`, confidence: 78, severity: 'low', tags: ['spiderfoot', 'passive'] }));
      else if (/IP_ADDRESS|IPV6/.test(evType)) findings.push(F('spiderfoot', { type: 'ip', title: 'SpiderFoot: IP address', value: data, detail: `Reported by ${src}.`, confidence: 80, severity: 'low', tags: ['spiderfoot', 'passive'] }));
      else if (/ACCOUNT_EXISTS|SOCIAL_MEDIA/.test(evType)) findings.push(F('spiderfoot', { type: 'profile', title: 'SpiderFoot: account signal', value: data, detail: `Reported by ${src}. Verify the profile before linking it to your target.`, url: /^https?:\/\//.test(data) ? data : undefined, confidence: 68, severity: 'low', tags: ['spiderfoot', 'account'] }));
      else if (/HUMAN_NAME/.test(evType)) findings.push(F('spiderfoot', { type: 'reference', title: 'SpiderFoot: name record', value: data, detail: `Reported by ${src}.`, confidence: 45, severity: 'info', tags: ['spiderfoot', 'public-record'] }));
    }
    return {
      findings, raw: { events: items.length, shown: findings.length },
      summary: findings.length ? `${findings.length} correlated event${findings.length === 1 ? '' : 's'}` : 'No passive events returned',
      warnings: res.code !== 0 && !findings.length && !res.timedOut ? [failMessage('SpiderFoot', res)] : [],
    };
  },
};

/* ------------------------------------------------------------------ */
/* PhoneInfoga (optional)                                              */
/* ------------------------------------------------------------------ */

export const phoneinfoga = {
  async run(ctx) {
    const tool = resolveTool('phoneinfoga');
    if (!tool) throw new Error('PhoneInfoga is not installed.');
    const { target, signal, artifactDir } = ctx;
    const dir = ensureDir(join(artifactDir, 'phoneinfoga'));
    const args = ['scan', '-n', target];
    if (ctx.children) ctx.children.set('phoneinfoga', { command: commandOf(tool, args) });
    const res = await runProcess({ command: tool.cmd, args: [...(tool.prefix || []), ...args], cwd: dir, timeoutMs: 90000, signal });
    if (res.aborted) return { findings: [], summary: 'Cancelled by operator' };
    if (res.timedOut) throw new Error('PhoneInfoga did not finish within 90s.');
    const text = res.stdout.replace(/\u001b\[[0-9;]*m/g, '');
    const findings = [];
    const seen = new Set();
    const dorks = [];
    let category = 'General';
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      // PhoneInfoga 2.x prints category headings and then `URL: https://...` dork links.
      if (trimmed && !/^URL:/i.test(trimmed) && /:$/.test(trimmed) && trimmed.length < 60) {
        category = trimmed.replace(/:$/, '').trim() || category;
        continue;
      }
      const urlMatch = trimmed.match(/^URL:\s*(https?:\/\/\S+)\s*$/i);
      if (urlMatch) {
        dorks.push({ category, url: urlMatch[1] });
        continue;
      }
      const pipe = trimmed.match(/^\s*(?:Info|Source|Scanner)\s*\|\s*(.+?)\s*\|\s*(.+?)\s*$/i);
      if (!pipe) continue;
      const key = `${pipe[1]}|${pipe[2]}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(F('phoneinfoga', {
        type: /url/i.test(pipe[1]) ? 'url' : 'metadata', title: `PhoneInfoga: ${pipe[1]}`, value: truncate(pipe[2], 300),
        detail: 'Scanner output from PhoneInfoga. Verify every hit independently.', confidence: 66, severity: 'low', tags: ['phoneinfoga', 'phone'],
        url: /^https?:\/\//.test(pipe[2]) ? pipe[2] : undefined,
      }));
    }
    // Keep the dork links compact and useful: one per category first, then fill up to 8.
    const picked = [];
    const used = new Set();
    for (const d of dorks) {
      if (picked.length >= 8) break;
      const key = `${d.category}|${d.url}`;
      if (used.has(key) || d.url.length > 1200) continue;
      used.add(key);
      picked.push(d);
    }
    for (const d of picked) {
      findings.push(F('phoneinfoga', {
        type: 'url', title: `PhoneInfoga: ${d.category} search`, value: truncate(d.url, 600),
        detail: `OSINT search link generated by PhoneInfoga for this number (category: ${d.category}). Open it to check public mentions, disposable-number lists and scam reports. It is a search link, not a confirmed hit.`,
        url: d.url, confidence: 45, severity: 'info', tags: ['phoneinfoga', 'phone', 'search-link'],
      }));
    }
    const extra = dorks.length - picked.length;
    return {
      findings, raw: { exitCode: res.code, totalDorkLinks: dorks.length, shown: picked.length },
      summary: findings.length
        ? `${findings.length} phone signal${findings.length === 1 ? '' : 's'} · ${picked.length} PhoneInfoga search link${picked.length === 1 ? '' : 's'}${extra > 0 ? ` (${extra} more not shown)` : ''}`
        : 'No scanner signals returned',
      warnings: [
        ...(extra > 0 ? [`PhoneInfoga generated ${dorks.length} search links; the first ${picked.length} are shown.`] : []),
        ...(res.code !== 0 && !findings.length ? [failMessage('PhoneInfoga', res)] : []),
      ],
    };
  },
};

export const EXTERNAL_MODULES = { sherlock, maigret, holehe, theharvester, spiderfoot, phoneinfoga };
