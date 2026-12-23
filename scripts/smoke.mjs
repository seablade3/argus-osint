#!/usr/bin/env node
/**
 * ARGUS smoke check. Starts scans through the public API, waits for them, and
 * checks that the JSON, Markdown and HTML dossier exports respond.
 *
 * Usage:
 *   node scripts/smoke.mjs
 *   node scripts/smoke.mjs '[{"target":"example.com","mode":"full"}]'
 */
const base = process.env.ARGUS_URL || 'http://127.0.0.1:8787';

const defaultJobs = [
  { target: 'example.com', mode: 'rapid' },
  { target: '8.8.8.8', mode: 'rapid' },
  { target: 'torvalds', mode: 'rapid' },
  { target: 'alice@example.com', mode: 'rapid' },
  { target: 'Linus Torvalds', mode: 'rapid' },
  { target: '+14155552671', mode: 'rapid' },
];

const jobs = process.argv[2] ? JSON.parse(process.argv[2]) : defaultJobs;

async function api(path, options) {
  const res = await fetch(`${base}${path}`, options);
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text; }
  if (!res.ok) throw new Error(`${options?.method || 'GET'} ${path} → ${res.status}: ${data?.error || text.slice(0, 200)}`);
  return data;
}

const health = await api('/api/health');
console.log(`ARGUS ${health.version} at ${base}`);

const started = [];
for (const job of jobs) {
  try {
    const scan = await api('/api/scans', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(job),
    });
    started.push(scan);
    console.log(`  started ${scan.id} · ${scan.target} (${scan.mode}, ${scan.targetType}) · ${scan.modules.length} modules`);
  } catch (err) {
    console.error(`  FAILED to start ${job.target}: ${err.message}`);
    process.exitCode = 1;
  }
}

const finished = new Map();
const deadline = Date.now() + Number(process.env.SMOKE_TIMEOUT_MS || 480000);
let lastLine = new Map();

while (finished.size < started.length && Date.now() < deadline) {
  for (const s of started) {
    if (finished.has(s.id)) continue;
    let latest;
    try { latest = await api(`/api/scans/${s.id}`); } catch (err) { console.error(`  poll error: ${err.message}`); continue; }
    const done = latest.modules.filter((m) => ['done', 'error', 'skipped', 'cancelled'].includes(m.status)).length;
    const line = `${done}/${latest.modules.length} modules · ${latest.findings.length} findings · ${latest.status}`;
    if (lastLine.get(s.id) !== line) {
      lastLine.set(s.id, line);
      console.log(`  ${latest.target}: ${line}`);
    }
    if (['done', 'error', 'cancelled'].includes(latest.status)) finished.set(s.id, latest);
  }
  if (finished.size < started.length) await new Promise((r) => setTimeout(r, 1200));
}

console.log('\n=== RESULTS ===');
for (const s of started) {
  const scan = finished.get(s.id);
  if (!scan) {
    console.error(`TIMEOUT  ${s.target} (${s.mode}) after ${Math.round(Number(process.env.SMOKE_TIMEOUT_MS || 480000) / 1000)}s`);
    process.exitCode = 1;
    continue;
  }
  const sev = scan.stats?.bySeverity || {};
  console.log(`\n${scan.target} · ${scan.mode} · ${scan.status} · ${scan.findings.length} findings · score ${scan.score?.score ?? 0}/100`);
  console.log(`  severity: high ${sev.high || 0} · medium ${sev.medium || 0} · low ${sev.low || 0} · info ${sev.info || 0}`);
  for (const m of scan.modules) {
    console.log(`  ${m.status.padEnd(9)} ${m.id.padEnd(13)} ${String(m.findingsCount ?? 0).padStart(3)}  ${(m.summary || m.reason || m.error || '').slice(0, 92)}`);
  }
  if (scan.error) { console.error(`  scan error: ${scan.error}`); process.exitCode = 1; }
  if (scan.status !== 'done' && scan.status !== 'cancelled') process.exitCode = 1;
  if (scan.status === 'done') {
    for (const format of ['json', 'md', 'html']) {
      const res = await fetch(`${base}/api/scans/${scan.id}/export?format=${format}`);
      const text = await res.text();
      if (!res.ok || text.length < 100) { console.error(`  export ${format} failed (${res.status}, ${text.length} bytes)`); process.exitCode = 1; }
      else console.log(`  export ${format.padEnd(4)} OK · ${text.length.toLocaleString()} chars`);
    }
  }
}
console.log(`\n${process.exitCode ? 'SMOKE CHECK FAILED' : 'SMOKE CHECK PASSED'}`);
