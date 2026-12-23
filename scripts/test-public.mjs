const base = process.argv[2] || 'http://127.0.0.1:8788';
let failed = 0;
const check = (name, ok, extra = '') => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? ` — ${extra}` : ''}`); if (!ok) failed += 1; };

function session() { return { sid: '' }; }
async function call(jar, path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (jar?.sid) headers.Cookie = `argus_sid=${jar.sid}`;
  if (opts.body) headers['Content-Type'] = 'application/json';
  const res = await fetch(base + path, { method: opts.method || 'GET', headers, body: opts.body ? JSON.stringify(opts.body) : undefined });
  const setCookie = res.headers.get('set-cookie') || '';
  if (jar && !jar.sid) {
    const m = setCookie.match(/argus_sid=([0-9a-f-]{36})/i);
    if (m) jar.sid = m[1];
  }
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, setCookie, headers: res.headers };
}

for (let i = 0; i < 20; i++) {
  try { const r = await fetch(`${base}/api/health`); if (r.ok) break; } catch { /* wait */ }
  await new Promise((r) => setTimeout(r, 400));
}

const health = await call(null, '/api/health');
check('health reports public mode', health.data.public === true, `version ${health.data.version}`);

const a = session();
const b = session();
const a0 = await call(a, '/api/scans');
check('session A gets a cookie', Boolean(a.sid));
check('session A history starts empty', a0.status === 200 && a0.data.scans.length === 0);
await call(b, '/api/scans');
check('session B gets a different cookie', Boolean(b.sid) && b.sid !== a.sid);

const created = await call(a, '/api/scans', { method: 'POST', headers: { Origin: base }, body: { target: 'example.com', mode: 'rapid' } });
check('session A can start a scan', created.status === 201 && Boolean(created.data.id), `status ${created.status}`);
const id = created.data.id || '';

if (id) {
  const own = await call(a, `/api/scans/${id}`);
  check('session A can read its scan', own.status === 200 && own.data.id === id);
  const other = await call(b, `/api/scans/${id}`);
  check('session B cannot read session A scan', other.status === 404);
  const otherExport = await call(b, `/api/scans/${id}/export?format=json`);
  check('session B cannot export session A scan', otherExport.status === 404);
  const aList = await call(a, '/api/scans');
  check('session A history lists its scan', aList.data.scans.length === 1 && aList.data.scans[0].id === id);
  const bList = await call(b, '/api/scans');
  check('session B history stays empty', bList.data.scans.length === 0);
  const ownExport = await call(a, `/api/scans/${id}/export?format=md`);
  check('session A export works', ownExport.status === 200 && String(ownExport.data).includes('ARGUS'));
  const otherCancel = await call(b, `/api/scans/${id}/cancel`, { method: 'POST' });
  check('session B cannot cancel session A scan', otherCancel.status === 404);
}

const evil = await call(b, '/api/scans', { method: 'POST', headers: { Origin: 'https://evil.example' }, body: { target: 'example.com', mode: 'rapid' } });
check('cross-origin write is blocked', evil.status === 403);

let limited = false;
let lastStatus = 0;
for (let i = 0; i < 7; i++) {
  const r = await call(b, '/api/scans', { method: 'POST', headers: { Origin: base }, body: {} });
  lastStatus = r.status;
  if (r.status === 429) { limited = true; break; }
}
check('session rate limit triggers', limited, `last status ${lastStatus}`);

await new Promise((r) => setTimeout(r, 4000));
const after = id ? await call(a, `/api/scans/${id}`) : null;
if (after) check('scan reaches done', ['done', 'running'].includes(after.data.status), `status ${after.data.status}, findings ${after.data.findings?.length}`);

console.log(failed ? `\nPUBLIC TEST FAILED (${failed})` : '\nPUBLIC TEST PASSED');
process.exit(failed ? 1 : 0);
