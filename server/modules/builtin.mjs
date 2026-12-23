import { createHash } from 'node:crypto';
import { parsePhoneNumberFromString } from 'libphonenumber-js';
import { makeFinding, fmtDate, truncate } from '../lib.mjs';
import { requestJson, requestText, HttpError } from '../http.mjs';

const F = (module, data) => makeFinding(module, data);

function hostOf(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return url;
  }
}

function normalizeUrl(url) {
  if (!url) return undefined;
  const s = String(url).trim();
  if (!/^https?:\/\//i.test(s)) return `https://${s}`;
  return s;
}

function vcardFields(entity) {
  const arr = entity?.vcardArray?.[1];
  if (!Array.isArray(arr)) return {};
  return Object.fromEntries(arr.map((item) => [item[0], item[3]]));
}

function collectEntities(entities, out = []) {
  for (const e of entities || []) {
    out.push(e);
    if (e.entities) collectEntities(e.entities, out);
  }
  return out;
}

function registrarFrom(entities) {
  const all = collectEntities(entities);
  const preferred = all.find((e) => Array.isArray(e.roles) && e.roles.includes('registrar')) || all[0];
  if (!preferred) return {};
  const v = vcardFields(preferred);
  return {
    name: typeof v.fn === 'string' ? v.fn : preferred.handle || '',
    email: Array.isArray(v.email) ? v.email.join(', ') : typeof v.email === 'string' ? v.email : '',
    phone: Array.isArray(v.tel) ? v.tel.join(', ') : typeof v.tel === 'string' ? v.tel : '',
    handle: preferred.handle,
  };
}

/* ------------------------------------------------------------------ */
/* DNS                                                                 */
/* ------------------------------------------------------------------ */

export const dns = {
  async run(ctx) {
    const { target: domain, signal, log } = ctx;
    const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'CAA', 'SOA'];
    const numeric = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };
    const raw = {};
    const findings = [];
    let failed = 0;
    let lastError = '';

    for (const rtype of types) {
      if (signal.aborted) break;
      try {
        const { data } = await requestJson(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${rtype}`,
          { timeoutMs: 12000, accept: 'application/dns-json', signal },
        );
        const answers = (data?.Answer || []).filter((a) => a.type === numeric[rtype]);
        raw[rtype] = answers.map((a) => a.data);
        for (const a of answers) {
          const value = String(a.data).replace(/"/g, '').replace(/\s+/g, ' ').trim();
          if (rtype === 'A' || rtype === 'AAAA') {
            findings.push(F('dns', {
              type: 'ip', title: rtype === 'A' ? 'IPv4 address' : 'IPv6 address', value,
              detail: `${a.name} resolves to ${value} (TTL ${a.TTL}s).`, confidence: 96, severity: 'low', tags: ['dns', rtype],
            }));
          } else if (rtype === 'MX') {
            const [prio, host] = value.split(/\s+/);
            findings.push(F('dns', {
              type: 'mx', title: 'Mail exchanger', value: host, detail: `Priority ${prio}. Receives mail for ${domain}.`,
              confidence: 94, severity: 'low', tags: ['dns', 'email'],
            }));
          } else if (rtype === 'NS') {
            findings.push(F('dns', {
              type: 'nameserver', title: 'Authoritative name server', value, detail: `Hosts DNS answers for ${domain}.`,
              confidence: 94, severity: 'info', tags: ['dns'],
            }));
          } else if (rtype === 'CNAME') {
            findings.push(F('dns', {
              type: 'host', title: 'Canonical name', value, detail: `${domain} is an alias for ${value}.`,
              confidence: 92, severity: 'info', tags: ['dns'],
            }));
          } else if (rtype === 'TXT') {
            let title = 'TXT record';
            let tag = 'txt';
            let hint = value;
            if (/^v=spf1/i.test(value)) { title = 'SPF policy'; tag = 'email-auth'; hint = `SPF record: ${value}`; }
            else if (/^google-site-verification=/i.test(value)) { title = 'Google site verification'; tag = 'verification'; }
            else if (/^MS=/i.test(value)) { title = 'Microsoft 365 verification'; tag = 'verification'; }
            else if (/^v=DMARC1/i.test(value)) { title = 'DMARC policy'; tag = 'email-auth'; hint = `DMARC record: ${value}`; }
            else if (/^apple-domain-verification=/i.test(value)) { title = 'Apple domain verification'; tag = 'verification'; }
            findings.push(F('dns', {
              type: 'txt', title, value: truncate(value, 400), detail: truncate(hint, 600),
              confidence: 92, severity: value.length > 180 ? 'low' : 'info', tags: ['dns', tag],
            }));
          } else if (rtype === 'CAA') {
            findings.push(F('dns', {
              type: 'txt', title: 'Certificate authority rule (CAA)', value, detail: 'Limits which CAs may issue certificates for this domain.',
              confidence: 92, severity: 'info', tags: ['dns', 'tls'],
            }));
          } else if (rtype === 'SOA') {
            findings.push(F('dns', {
              type: 'soa', title: 'Start of authority', value: value.split(/\s+/)[0], detail: `SOA: ${value}`,
              confidence: 92, severity: 'info', tags: ['dns'],
            }));
          }
        }
      } catch (err) {
        failed += 1;
        lastError = err.message;
        log('warn', `DNS ${rtype} lookup failed: ${err.message}`);
      }
    }

    if (failed === types.length) throw new Error(`DNS lookups failed. ${lastError}`);
    const recordCount = Object.values(raw).reduce((n, arr) => n + arr.length, 0);
    return {
      findings, raw,
      summary: recordCount ? `${recordCount} records across ${Object.values(raw).filter((a) => a.length).length} record types` : 'No public records returned',
      warnings: failed ? [`${failed} DNS record types could not be fetched`] : [],
    };
  },
};

/* ------------------------------------------------------------------ */
/* RDAP                                                                */
/* ------------------------------------------------------------------ */

export const rdap = {
  async run(ctx) {
    const { target, type, signal } = ctx;
    const kind = type === 'domain' ? 'domain' : 'ip';
    const { data, notFound } = await requestJson(`https://rdap.org/${kind}/${encodeURIComponent(target)}`, { timeoutMs: 22000, signal });
    if (notFound || !data) return { summary: 'No RDAP registry record found', findings: [] };

    const findings = [];
    if (kind === 'domain') {
      const reg = registrarFrom(data.entities);
      const events = Object.fromEntries((data.events || []).map((e) => [e.eventAction, fmtDate(e.eventDate)]));
      if (reg.name) {
        findings.push(F('rdap', {
          type: 'organization', title: 'Registrar', value: reg.name,
          detail: [reg.email && `Abuse contact: ${reg.email}`, reg.phone && `Phone: ${reg.phone}`, reg.handle && `IANA ID: ${reg.handle}`].filter(Boolean).join(' · '),
          confidence: 96, severity: 'low', tags: ['whois', 'registry'],
        }));
      }
      if (events.registration) {
        findings.push(F('rdap', {
          type: 'registration', title: 'Domain registered', value: events.registration,
          detail: [events['last changed'] && `Last changed ${events['last changed']}`, events['last update of RDAP database'] && `Registry data updated ${events['last update of RDAP database']}`].filter(Boolean).join(' · '),
          confidence: 97, severity: 'low', tags: ['whois', 'timeline'],
        }));
      }
      if (events.expiration) {
        findings.push(F('rdap', {
          type: 'expiry', title: 'Registration expires', value: events.expiration,
          detail: 'Registry expiry date. Domains close to expiry can be hijacked or allowed to lapse; check the registrar too.',
          confidence: 96, severity: 'medium', tags: ['whois', 'timeline'],
        }));
      }
      for (const status of data.status || []) {
        findings.push(F('rdap', {
          type: 'metadata', title: 'Registry status', value: String(status).replace(/([a-z])([A-Z])/g, '$1 $2'),
          detail: `EPP status code on ${target}.`, confidence: 96, severity: 'info', tags: ['whois', 'epp'],
        }));
      }
      for (const ns of data.nameservers || []) {
        if (ns.ldhName) findings.push(F('rdap', {
          type: 'nameserver', title: 'Registry name server', value: String(ns.ldhName).toLowerCase(),
          detail: 'Delegated name server recorded in the registry.', confidence: 95, severity: 'info', tags: ['whois', 'dns'],
        }));
      }
    } else {
      const range = data.startAddress && data.endAddress ? `${data.startAddress} – ${data.endAddress}` : '';
      const orgs = collectEntities(data.entities).map((e) => ({ ...vcardFields(e), handle: e.handle, roles: e.roles })).filter((e) => e.fn || e.org);
      if (data.name || orgs[0]?.org || orgs[0]?.fn) {
        findings.push(F('rdap', {
          type: 'organization', title: 'Network owner (registry)', value: orgs[0]?.org || data.name || orgs[0]?.fn,
          detail: [data.name && `Network: ${data.name}`, data.handle && `Handle: ${data.handle}`, range && `Range: ${range}`].filter(Boolean).join(' · '),
          confidence: 92, severity: 'low', tags: ['whois', 'network'],
        }));
      }
      if (range) findings.push(F('rdap', {
        type: 'network', title: 'Allocated IP range', value: range,
        detail: [data.type && `Type: ${data.type}`, data.country && `Country: ${data.country}`, (data.status || []).join(', ') && `Status: ${(data.status || []).join(', ')}`].filter(Boolean).join(' · '),
        confidence: 92, severity: 'info', tags: ['whois', 'network'],
      }));
      if (data.country) findings.push(F('rdap', {
        type: 'location', title: 'Registry country', value: data.country,
        detail: 'Country listed on the network registry record, not a device location.', confidence: 85, severity: 'info', tags: ['whois', 'geolocation'],
      }));
    }

    return {
      findings,
      raw: { handle: data.handle, name: data.name, status: data.status, events: data.events, startAddress: data.startAddress, endAddress: data.endAddress, country: data.country },
      summary: findings.length ? `${findings.length} registry facts` : 'Registry record had no readable fields',
    };
  },
};

/* ------------------------------------------------------------------ */
/* Certificate Transparency (crt.sh)                                   */
/* ------------------------------------------------------------------ */

function collectCtHosts(domain, rows, certSpotter) {
  const hosts = new Map();
  for (const row of rows) {
    const names = certSpotter ? (Array.isArray(row.dns_names) ? row.dns_names : []) : String(row.name_value || '').split(/\n+/);
    const issuer = certSpotter ? String(row.issuer?.friendly_name || row.issuer?.name || '') : String(row.issuer_name || '').split('\n')[0];
    for (let name of names) {
      name = String(name).trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
      if (!name || name.length > 253) continue;
      if (name !== domain && !name.endsWith(`.${domain}`)) continue;
      const prev = hosts.get(name);
      const first = fmtDate(row.not_before || row.tbs_not_before);
      if (!prev) hosts.set(name, { first, issuer, certs: 1 });
      else {
        prev.certs += 1;
        if (first && (!prev.first || first < prev.first)) prev.first = first;
      }
    }
  }
  return hosts;
}

export const crtsh = {
  async run(ctx) {
    const { target: domain, signal, log } = ctx;
    const failures = [];
    let rows = null;
    let provider = 'crt.sh';

    // Primary: crt.sh. It is frequently overloaded (404/502/HTML), so a second
    // certificate-transparency source keeps domain sweeps useful.
    try {
      const res = await requestText(`https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`, { timeoutMs: 30000, signal, accept: 'application/json' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      let parsed;
      try { parsed = JSON.parse(res.text); } catch { throw new Error('returned HTML instead of JSON'); }
      if (!Array.isArray(parsed)) throw new Error('returned an unexpected shape');
      rows = parsed;
    } catch (err) {
      if (signal.aborted) throw err;
      failures.push(`crt.sh: ${err.message}`);
      log('warn', `crt.sh unavailable (${err.message}); trying Cert Spotter`);
    }

    if (rows === null) {
      try {
        const r = await requestJson(
          `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer&expand=not_before`,
          { timeoutMs: 30000, signal },
        );
        if (!Array.isArray(r.data)) throw new Error('unexpected response shape');
        rows = r.data;
        provider = 'Cert Spotter';
      } catch (err) {
        if (signal.aborted) throw err;
        failures.push(`Cert Spotter: ${err.message}`);
        throw new Error(`Certificate transparency sources failed. ${failures.join(' · ')}`);
      }
    }

    const certSpotter = provider === 'Cert Spotter';
    const hosts = collectCtHosts(domain, rows, certSpotter);
    const sorted = [...hosts.entries()].sort((a, b) => a[0].localeCompare(b[0]));
    const capped = sorted.slice(0, 250);
    const findings = capped.map(([host, meta]) => F('crtsh', {
      type: host === domain ? 'domain' : 'subdomain',
      title: host === domain ? 'Domain seen in certificate log' : 'Subdomain discovered',
      value: host,
      detail: `Observed in ${meta.certs} certificate${meta.certs === 1 ? '' : 's'} · earliest ${meta.first || 'unknown'}${meta.issuer ? ` · issuer ${truncate(meta.issuer, 120)}` : ''} · source ${provider}`,
      confidence: 90, severity: 'low', tags: ['ct', 'passive', 'subdomain', certSpotter ? 'certspotter' : 'crtsh'],
    }));
    const wildcardNote = rows.some((r) => (certSpotter ? (r.dns_names || []).some((n) => String(n).includes('*.')) : String(r.name_value || '').includes('*.')));
    const warnings = [];
    if (failures.length) warnings.push('crt.sh was unavailable; results came from the Cert Spotter fallback.');
    if (sorted.length > 250) warnings.push(`${sorted.length - 250} additional hostnames were not listed.`);
    return {
      findings,
      raw: { provider, certificates: rows.length, uniqueHosts: sorted.length, cappedAt: 250, wildcardCertificatesSeen: wildcardNote },
      summary: `${sorted.length} unique hostname${sorted.length === 1 ? '' : 's'} from ${rows.length} certificate${rows.length === 1 ? '' : 's'} · ${provider}${sorted.length > 250 ? ' (top 250 shown)' : ''}`,
      warnings,
    };
  },
};

/* ------------------------------------------------------------------ */
/* Wayback Archive                                                     */
/* ------------------------------------------------------------------ */

export const wayback = {
  async run(ctx) {
    const { target: domain, signal, log } = ctx;
    const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(`${domain}/*`)}&output=json&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&filter=statuscode:200&limit=60`;
    let rows = null;
    let cdxError = '';
    const warnings = [];

    // Primary: the CDX index gives many historical pages. It can be slow or
    // unavailable, so fall back to the lighter archive.org availability API.
    try {
      const res = await requestText(url, { timeoutMs: 30000, signal, accept: 'application/json' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      let parsed;
      try { parsed = JSON.parse(res.text); } catch { throw new Error('unexpected response'); }
      if (!Array.isArray(parsed)) throw new Error('unexpected response');
      rows = parsed;
    } catch (err) {
      if (signal.aborted) throw err;
      cdxError = err.message;
      log('warn', `CDX index unavailable (${err.message}); trying the archive.org availability endpoint`);
    }

    if (rows && rows.length > 1) {
      const seen = new Set();
      const findings = [];
      for (const row of rows.slice(1)) {
        const [original, ts, status, mime] = row;
        if (!original || seen.has(original)) continue;
        seen.add(original);
        const date = ts ? `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}` : 'unknown';
        findings.push(F('wayback', {
          type: 'url', title: 'Archived page', value: truncate(original, 400),
          detail: `Captured ${date} · HTTP ${status} · ${mime || 'unknown type'} · source CDX index`,
          url: `https://web.archive.org/web/${ts}/${original}`,
          confidence: 86, severity: 'low', tags: ['archive', 'historic', 'web'],
        }));
        if (findings.length >= 40) break;
      }
      return {
        findings, raw: { provider: 'cdx', rows: rows.length - 1, shown: findings.length },
        summary: `${findings.length} archived page${findings.length === 1 ? '' : 's'} returned`,
      };
    }

    try {
      const r = await requestJson(`https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`, { timeoutMs: 15000, signal });
      const snap = r.data?.archived_snapshots?.closest;
      if (snap?.available && snap.url) {
        const ts = String(snap.timestamp || '');
        const date = ts.length >= 8 ? `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}` : 'unknown';
        warnings.push('The CDX index was unavailable; only the latest snapshot is shown.');
        return {
          findings: [F('wayback', {
            type: 'url', title: 'Latest archived snapshot', value: domain,
            detail: `Captured ${date} · HTTP ${snap.status || 'unknown'} · source archive.org availability API`,
            url: String(snap.url).replace(/^http:\/\//, 'https://'),
            confidence: 84, severity: 'low', tags: ['archive', 'historic', 'web'],
          })],
          raw: { provider: 'availability', timestamp: snap.timestamp, cdxError: cdxError || 'no CDX rows' },
          summary: `Latest snapshot ${date} · CDX index unavailable`, warnings,
        };
      }
      return {
        findings: [], raw: { provider: 'availability', cdxError: cdxError || 'no CDX rows' },
        summary: 'No archived pages found',
        warnings: cdxError ? [`CDX index unavailable (${cdxError}); the availability API found no snapshot.`] : [],
      };
    } catch (err) {
      if (signal.aborted) throw err;
      throw new Error(`Wayback sources failed. CDX: ${cdxError || 'no usable rows'}; availability: ${err.message}`);
    }
  },
};

/* ------------------------------------------------------------------ */
/* GitHub                                                              */
/* ------------------------------------------------------------------ */

function githubHeaders() {
  const h = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
  if (process.env.GITHUB_TOKEN) h.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  return h;
}

function ghError(err) {
  if (err instanceof HttpError && (err.status === 403 || err.status === 429)) {
    return new Error('GitHub API rate limit reached. Add GITHUB_TOKEN to raise the limit.');
  }
  return err;
}

export const github = {
  async run(ctx) {
    const { target, type, signal, log } = ctx;
    const headers = githubHeaders();
    const findings = [];

    if (type === 'username') {
      if (!/^[A-Za-z0-9-]{1,39}$/.test(target)) {
        return { findings: [], summary: 'Handle has characters GitHub does not allow; profile lookup skipped' };
      }
      let user;
      try {
        const r = await requestJson(`https://api.github.com/users/${encodeURIComponent(target)}`, { headers, timeoutMs: 15000, signal });
        if (r.notFound) return { findings: [], summary: `No GitHub account named @${target}` };
        user = r.data;
      } catch (err) { throw ghError(err); }

      const repoWord = `${user.public_repos} public repo${user.public_repos === 1 ? '' : 's'}`;
      findings.push(F('github', {
        type: 'profile', title: 'GitHub profile', value: `@${user.login}`,
        detail: [user.name, repoWord, `${user.followers} followers`, user.company, user.created_at && `joined ${fmtDate(user.created_at)}`].filter(Boolean).join(' · '),
        url: user.html_url, confidence: 99, severity: 'low', tags: ['social', 'code', 'profile'],
      }));
      if (user.blog) findings.push(F('github', {
        type: 'url', title: 'Linked website on GitHub', value: normalizeUrl(user.blog),
        detail: 'Website listed on the public GitHub profile.', url: normalizeUrl(user.blog), confidence: 70, severity: 'info', tags: ['social', 'link'],
      }));
      if (user.company) findings.push(F('github', {
        type: 'organization', title: 'Company listed on GitHub', value: String(user.company).replace(/^@/, ''),
        detail: `Self-reported on @${user.login}.`, confidence: 60, severity: 'info', tags: ['social', 'self-reported'],
      }));
      if (user.location) findings.push(F('github', {
        type: 'location', title: 'Location listed on GitHub', value: user.location,
        detail: 'Self-reported profile location. Not a verified or live location.', confidence: 45, severity: 'info', tags: ['social', 'self-reported'],
      }));
      if (user.twitter_username) findings.push(F('github', {
        type: 'username', title: 'X / Twitter handle listed on GitHub', value: `@${user.twitter_username}`,
        detail: 'Self-reported on the GitHub profile.', url: `https://x.com/${user.twitter_username}`, confidence: 60, severity: 'info', tags: ['social', 'pivot'],
      }));

      if (ctx.mode !== 'rapid') {
        try {
          const repos = await requestJson(`https://api.github.com/users/${encodeURIComponent(target)}/repos?per_page=100&sort=pushed`, { headers, timeoutMs: 15000, signal });
          const top = (Array.isArray(repos.data) ? repos.data : []).filter((r) => !r.fork).sort((a, b) => b.stargazers_count - a.stargazers_count).slice(0, 6);
          for (const repo of top) {
            findings.push(F('github', {
              type: 'repository', title: 'Public repository', value: repo.full_name,
              detail: [repo.description, repo.language, `${repo.stargazers_count} star${repo.stargazers_count === 1 ? '' : 's'}`, repo.pushed_at && `last push ${fmtDate(repo.pushed_at)}`].filter(Boolean).join(' · '),
              url: repo.html_url, confidence: 96, severity: 'info', tags: ['code', 'repository'],
            }));
          }
        } catch (err) {
          log('warn', `Repository list skipped: ${ghError(err).message}`);
        }
      }
      return { findings, raw: { login: user.login, name: user.name, publicRepos: user.public_repos, followers: user.followers, createdAt: user.created_at }, summary: `Profile found · ${repoWord}` };
    }

    if (type === 'email') {
      let data;
      try {
        const r = await requestJson(
          `https://api.github.com/search/commits?q=${encodeURIComponent(`author-email:${target}`)}&per_page=10&sort=author-date&order=desc`,
          { headers, timeoutMs: 16000, signal },
        );
        data = r.data;
      } catch (err) {
        if (err instanceof HttpError && (err.status === 403 || err.status === 422 || err.status === 429)) {
          log('warn', `GitHub commit search unavailable: ${err.message}`);
          return { findings: [], summary: 'GitHub commit search unavailable right now (rate limit or restriction)' };
        }
        throw err;
      }
      const items = Array.isArray(data?.items) ? data.items : [];
      const total = data?.total_count ?? items.length;
      // Shared addresses (example.com, role accounts) appear as commit authors in
      // thousands of unrelated repos. Flag those hits as weak signals, not links.
      const weak = /@(?:example\.(?:com|org|net)|example\.invalid|test\.com)$/i.test(target) || total > 250;
      const profiles = new Map();
      const repos = new Map();
      for (const item of items) {
        const login = item.author?.login;
        const repo = item.repository?.full_name;
        const when = fmtDate(item.commit?.author?.date);
        if (login && !profiles.has(login) && profiles.size < 6) {
          profiles.set(login, true);
          findings.push(F('github', {
            type: 'profile', title: weak ? 'GitHub account using this commit email (weak signal)' : 'GitHub account tied to this email', value: `@${login}`,
            detail: `Authored public commit${when ? ` (${when})` : ''}${repo ? ` in ${repo}` : ''}. GitHub showed this account for the commit email.${weak ? ' This address is shared or very common, so the link is weak.' : ' Check another source before linking it to your subject.'}`,
            url: `https://github.com/${login}`, confidence: weak ? 58 : 88, severity: weak ? 'low' : 'medium', tags: ['social', 'code', 'email-link', ...(weak ? ['weak-signal'] : [])],
          }));
        }
        if (repo && !repos.has(repo) && repos.size < 8) {
          repos.set(repo, true);
          findings.push(F('github', {
            type: 'repository', title: weak ? 'Repository with a matching commit author (weak signal)' : 'Public repository with a matching commit', value: repo,
            detail: `Commit author email matches the target${when ? ` · ${when}` : ''}.${weak ? ' Shared or placeholder addresses can match unrelated authors.' : ''}`,
            url: `https://github.com/${repo}`, confidence: weak ? 55 : 86, severity: 'low', tags: ['code', 'email-link', 'repository', ...(weak ? ['weak-signal'] : [])],
          }));
        }
      }
      const warnings = weak && total ? [`GitHub returned ${total.toLocaleString()} commits for this author-email query. Shared or placeholder addresses can match unrelated people, so treat these hits as weak signals.`] : [];
      return {
        findings, raw: { totalCount: total, sample: items.length, weakSignal: weak }, warnings,
        summary: total ? `${total.toLocaleString()} public commit${total === 1 ? '' : 's'} matched the author-email query${weak ? ' · weak signal (shared address)' : ''}` : 'No public commits matched this email',
      };
    }

    if (type === 'name') {
      let data;
      try {
        const r = await requestJson(`https://api.github.com/search/users?q=${encodeURIComponent(`"${target}"`)}&per_page=6`, { headers, timeoutMs: 15000, signal });
        data = r.data;
      } catch (err) { throw ghError(err); }
      const users = (data?.items || []).slice(0, 5);
      for (const u of users) {
        findings.push(F('github', {
          type: 'username', title: 'Possible GitHub match (name lookup)', value: `@${u.login}`,
          detail: `GitHub name search ranked this profile for “${target}”. A name match is a lead only.`,
          url: u.html_url, confidence: 35, severity: 'info', tags: ['possible-match', 'social'],
        }));
      }
      return { findings, summary: users.length ? `${users.length} possible profile match${users.length === 1 ? '' : 'es'}` : 'No GitHub profiles matched this name', warnings: ['Name matches are unverified leads'] };
    }

    return { findings, summary: 'No GitHub check for this target type' };
  },
};

/* ------------------------------------------------------------------ */
/* Shodan InternetDB                                                   */
/* ------------------------------------------------------------------ */

export const shodan = {
  async run(ctx) {
    const { target: ip, signal } = ctx;
    const { data, notFound } = await requestJson(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, { timeoutMs: 18000, signal });
    if (notFound || !data) return { summary: 'No Shodan InternetDB observations for this IP', findings: [] };
    const findings = [];
    const ports = Array.isArray(data.ports) ? data.ports : [];
    const hostnames = Array.isArray(data.hostnames) ? data.hostnames : [];
    const cpes = Array.isArray(data.cpes) ? data.cpes : [];
    const tags = Array.isArray(data.tags) ? data.tags : [];
    const vulns = Array.isArray(data.vulns) ? data.vulns : Object.keys(data.vulns || {});

    for (const port of ports) {
      findings.push(F('shodan', {
        type: 'port', title: `Open port ${port}`, value: `${ip}:${port}`,
        detail: `Shodan InternetDB observed this port open${hostnames.length ? ` · host ${hostnames.slice(0, 3).join(', ')}` : ''}. Confirm with an authorised scan before acting.`,
        confidence: 86, severity: 'medium', tags: ['attack-surface', 'shodan', 'port'],
      }));
    }
    for (const h of hostnames) findings.push(F('shodan', {
      type: 'host', title: 'Reverse hostname observed by Shodan', value: h,
      detail: `Associated with ${ip} in Shodan InternetDB.`, confidence: 82, severity: 'low', tags: ['shodan', 'host'],
    }));
    for (const tag of tags) findings.push(F('shodan', {
      type: 'metadata', title: 'Shodan tag', value: tag, detail: `Observed service tag for ${ip}.`, confidence: 80, severity: 'info', tags: ['shodan'],
    }));
    for (const cpe of cpes) findings.push(F('shodan', {
      type: 'technology', title: 'Software fingerprint', value: cpe, detail: 'CPE string observed by Shodan. Version may be stale.', confidence: 72, severity: 'low', tags: ['shodan', 'fingerprint'],
    }));
    for (const cve of vulns) findings.push(F('shodan', {
      type: 'vulnerability', title: `Possible known vulnerability: ${cve}`, value: cve,
      detail: 'Listed by Shodan InternetDB for this IP. This is an unverified signal, not a confirmed finding.',
      url: `https://nvd.nist.gov/vuln/detail/${cve}`, confidence: 70, severity: 'high', tags: ['cve', 'needs-verification', 'shodan'],
    }));
    return {
      findings, raw: { ports, hostnames, tags, cpes, vulns },
      summary: `${ports.length} open port${ports.length === 1 ? '' : 's'} · ${vulns.length} CVE signal${vulns.length === 1 ? '' : 's'} · ${hostnames.length} hostname${hostnames.length === 1 ? '' : 's'}`,
    };
  },
};

/* ------------------------------------------------------------------ */
/* ipwho.is                                                            */
/* ------------------------------------------------------------------ */

export const ipwhois = {
  async run(ctx) {
    const { target: ip, signal } = ctx;
    const { data } = await requestJson(
      `https://ipwho.is/${encodeURIComponent(ip)}?fields=success,message,country,country_code,region,city,latitude,longitude,timezone,connection,continent`,
      { timeoutMs: 15000, signal },
    );
    if (!data?.success) throw new Error(data?.message || 'Geolocation provider returned no data.');
    const conn = data.connection || {};
    const findings = [];
    if (conn.org || conn.isp) findings.push(F('ipwhois', {
      type: 'organization', title: 'Network organisation', value: conn.org || conn.isp,
      detail: [conn.isp && conn.isp !== conn.org ? `ISP: ${conn.isp}` : '', conn.domain && `Domain: ${conn.domain}`].filter(Boolean).join(' · '),
      confidence: 82, severity: 'low', tags: ['asn', 'network', 'geolocation'],
    }));
    if (conn.asn) findings.push(F('ipwhois', {
      type: 'asn', title: 'Autonomous system', value: `AS${conn.asn}`,
      detail: [conn.org, conn.domain && `Route: ${conn.domain}`].filter(Boolean).join(' · '), confidence: 82, severity: 'info', tags: ['asn', 'network'],
    }));
    const place = [data.city, data.region, data.country].filter(Boolean).join(', ');
    if (place) findings.push(F('ipwhois', {
      type: 'location', title: 'Approximate IP location', value: place,
      detail: `Approximate ${data.continent ? `${data.continent} · ` : ''}${typeof data.latitude === 'number' ? `${data.latitude.toFixed(3)}, ${data.longitude.toFixed(3)} · ` : ''}${data.timezone?.id ? `timezone ${data.timezone.id} · ` : ''}GeoIP is city-level at best and can be wrong for VPNs, mobile and anycast networks.`,
      url: typeof data.latitude === 'number' ? `https://www.openstreetmap.org/?mlat=${data.latitude}&mlon=${data.longitude}#map=10/${data.latitude}/${data.longitude}` : undefined,
      confidence: 55, severity: 'low', tags: ['geolocation', 'approximate'],
    }));
    return { findings, raw: { asn: conn.asn, org: conn.org, isp: conn.isp, city: data.city, region: data.region, country: data.country }, summary: [conn.org || conn.isp, place].filter(Boolean).join(' · ') || 'No geolocation fields returned' };
  },
};

/* ------------------------------------------------------------------ */
/* Gravatar                                                            */
/* ------------------------------------------------------------------ */

export const gravatar = {
  async run(ctx) {
    const { target: email, signal } = ctx;
    const hash = createHash('md5').update(email.trim().toLowerCase()).digest('hex');
    const url = `https://secure.gravatar.com/avatar/${hash}?d=404&s=160`;
    const res = await requestText(url, { timeoutMs: 12000, signal, accept: 'image/*' });
    if (res.status === 404) return { findings: [], raw: { hash, exists: false }, summary: 'No public Gravatar for this email hash' };
    if (!res.ok) throw new Error(`Gravatar answered HTTP ${res.status}.`);
    const findings = [F('gravatar', {
      type: 'avatar', title: 'Gravatar account image exists', value: `Gravatar:${hash.slice(0, 12)}…`,
      detail: 'Gravatar returned a custom image for the MD5 hash of this email. That is an account-existence signal, not proof of who owns it.',
      url: `https://gravatar.com/${hash}`, confidence: 84, severity: 'low', tags: ['account', 'avatar', 'email-link'],
    })];
    return { findings, raw: { hash, exists: true }, summary: 'Public Gravatar image found' };
  },
};

/* ------------------------------------------------------------------ */
/* Wikipedia                                                           */
/* ------------------------------------------------------------------ */

export const wiki = {
  async run(ctx) {
    const { target: name, signal } = ctx;
    const { data } = await requestJson(
      `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(name)}&srlimit=4&format=json&origin=*`,
      { timeoutMs: 15000, signal },
    );
    const hits = (data?.query?.search || []).slice(0, 4);
    const findings = [];
    for (const hit of hits) {
      if (signal.aborted) break;
      let extract = String(hit.snippet || '').replace(/<[^>]+>/g, '');
      let url = `https://en.wikipedia.org/wiki/${encodeURIComponent(String(hit.title).replace(/ /g, '_'))}`;
      try {
        const s = await requestJson(`https://en.wikipedia.org/api/rest_v1/page/summary/${encodeURIComponent(hit.title.replace(/ /g, '_'))}`, { timeoutMs: 10000, signal });
        if (s.data?.extract) extract = s.data.extract;
        if (s.data?.content_urls?.desktop?.page) url = s.data.content_urls.desktop.page;
      } catch { /* search snippet is enough */ }
      findings.push(F('wiki', {
        type: 'reference', title: 'Possible Wikipedia match (unverified)', value: hit.title,
        detail: truncate(extract, 300), url, confidence: 35, severity: 'info', tags: ['possible-match', 'public-record', 'wikipedia'],
      }));
    }
    return {
      findings, raw: { hits: hits.map((h) => h.title) },
      summary: hits.length ? `${hits.length} public-record lead${hits.length === 1 ? '' : 's'} · name matches are not identity proof` : 'No Wikipedia pages matched',
      warnings: findings.length ? ['A name or organisation match is not proof that the target is this person'] : [],
    };
  },
};

/* ------------------------------------------------------------------ */
/* Phone number metadata                                               */
/* ------------------------------------------------------------------ */

export const phone = {
  async run(ctx) {
    const { target, signal } = ctx;
    if (signal.aborted) return { findings: [], summary: 'Cancelled' };
    const international = target.startsWith('+');
    let parsed;
    try {
      parsed = parsePhoneNumberFromString(target, international ? undefined : 'US');
    } catch {
      parsed = null;
    }
    if (!parsed) throw new Error('Could not parse this number. Use international format, for example +14155552671.');
    const countryName = parsed.country ? new Intl.DisplayNames(['en'], { type: 'region' }).of(parsed.country) : '';
    const kind = String(parsed.getType() || 'unknown').toLowerCase();
    const findings = [];
    if (parsed.isValid()) {
      findings.push(F('phone', {
        type: 'phone', title: 'Valid phone number', value: parsed.number,
        detail: [countryName && `${countryName} (+${parsed.countryCallingCode})`, parsed.country && `region ${parsed.country}`, `line type ${kind}`, `national format ${parsed.formatNational()}`].filter(Boolean).join(' · '),
        confidence: 78, severity: 'info', tags: ['metadata', 'phone', 'e164'],
      }));
      if (countryName) findings.push(F('phone', {
        type: 'location', title: 'Possible region from calling code', value: countryName,
        detail: `Country calling code +${parsed.countryCallingCode} points to ${countryName}. This is not a live location.`,
        confidence: 42, severity: 'info', tags: ['metadata', 'phone', 'approximate'],
      }));
      if (parsed.country && !international) findings.push(F('phone', {
        type: 'metadata', title: 'Country assumed during parsing', value: parsed.country,
        detail: 'The number had no leading +, so ARGUS parsed it with the US default. Add + and the country code for an exact check.',
        confidence: 50, severity: 'info', tags: ['metadata', 'assumption'],
      }));
    }
    return {
      findings, raw: { valid: parsed.isValid(), country: parsed.country || null, callingCode: parsed.countryCallingCode, lineType: kind },
      summary: `${parsed.isValid() ? 'Valid' : 'Invalid'} number · ${countryName || 'unknown region'} · ${kind}`,
      warnings: parsed.isValid() ? [] : ['The number is not valid for the parsed region'],
    };
  },
};

/* ------------------------------------------------------------------ */
/* Have I Been Pwned (optional key)                                    */
/* ------------------------------------------------------------------ */

export const hibp = {
  async run(ctx) {
    const { target: email, signal, log } = ctx;
    const key = process.env.HIBP_API_KEY;
    if (!key) throw new Error('HIBP_API_KEY is not set.');
    let data;
    try {
      const r = await requestJson(
        `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
        { timeoutMs: 18000, signal, headers: { 'hibp-api-key': key } },
      );
      if (r.notFound) return { findings: [], raw: { breaches: 0 }, summary: 'No breaches listed on Have I Been Pwned' };
      data = r.data;
    } catch (err) {
      if (err instanceof HttpError && err.status === 401) {
        log('warn', 'HIBP rejected the API key');
        throw new Error('HIBP rejected HIBP_API_KEY. Check the key and try again.');
      }
      if (err instanceof HttpError && err.status === 429) throw new Error('HIBP rate limit reached. Wait a moment and try again.');
      throw err;
    }
    const breaches = Array.isArray(data) ? data : [];
    const findings = breaches.map((b) => F('hibp', {
      type: 'breach', title: `Breach: ${b.Name}`, value: `${b.Name} · ${fmtDate(b.BreachDate)}`,
      detail: [b.Title, b.PwnCount && `${Number(b.PwnCount).toLocaleString()} accounts`, Array.isArray(b.DataClasses) && `data: ${b.DataClasses.join(', ')}`, b.IsVerified === false && 'unverified breach'].filter(Boolean).join(' · '),
      url: `https://haveibeenpwned.com/Account/${encodeURIComponent(email)}`, confidence: 96, severity: 'high', tags: ['breach', 'credentials', 'hibp'],
    }));
    return { findings, raw: { breaches: breaches.length }, summary: `${breaches.length} known breach${breaches.length === 1 ? '' : 'es'} listed` };
  },
};

/* ------------------------------------------------------------------ */
/* Web Pulse (Exa with DuckDuckGo fallback)                            */
/* ------------------------------------------------------------------ */

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
const WEB_CACHE = new Map();
const WEB_CACHE_TTL = 10 * 60 * 1000;
const WEB_CACHE_MAX = 80;

function cacheGetWeb(key) {
  const hit = WEB_CACHE.get(key);
  if (!hit) return null;
  if (Date.now() - hit.at > WEB_CACHE_TTL) { WEB_CACHE.delete(key); return null; }
  return hit;
}

function cacheSetWeb(key, value) {
  if (WEB_CACHE.size >= WEB_CACHE_MAX) WEB_CACHE.delete(WEB_CACHE.keys().next().value);
  WEB_CACHE.set(key, { ...value, at: Date.now() });
}

function decodeEntities(value) {
  return String(value || '')
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => { try { return String.fromCodePoint(parseInt(hex, 16)); } catch { return ''; } })
    .replace(/&#(\d+);/g, (_, num) => { try { return String.fromCodePoint(Number(num)); } catch { return ''; } })
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#x27;|&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>');
}

function textFromHtml(html) {
  return decodeEntities(String(html || '').replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
}

function realResultUrl(href) {
  try {
    const decoded = decodeEntities(href);
    const u = new URL(decoded, 'https://duckduckgo.com');
    if (u.hostname.endsWith('duckduckgo.com')) {
      const target = u.searchParams.get('uddg');
      return target || '';
    }
    return u.toString();
  } catch {
    return '';
  }
}

function parseDdgHtml(html) {
  const out = [];
  const seen = new Set();
  const blocks = html.split(/<div class="result results_links[^"]*"/i).slice(1);
  for (const block of blocks) {
    if (out.length >= 10) break;
    const anchor = block.match(/<a[^>]+class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/i);
    if (!anchor) continue;
    const url = realResultUrl(anchor[1]);
    if (!/^https?:\/\//i.test(url) || seen.has(url.toLowerCase())) continue;
    const title = textFromHtml(anchor[2]);
    if (!title) continue;
    const snippet = block.match(/class="result__snippet"[^>]*>([\s\S]*?)<\/a>/i);
    seen.add(url.toLowerCase());
    out.push({ title, url, snippet: truncate(textFromHtml(snippet?.[1] || ''), 280) });
  }
  return out;
}

async function ddgSearch(query, signal) {
  const res = await requestText('https://html.duckduckgo.com/html/', {
    method: 'POST',
    timeoutMs: 15000,
    signal,
    headers: {
      'User-Agent': BROWSER_UA,
      'Content-Type': 'application/x-www-form-urlencoded',
      'Accept-Language': 'en-US,en;q=0.9',
      Origin: 'https://html.duckduckgo.com',
      Referer: 'https://html.duckduckgo.com/',
    },
    accept: 'text/html',
    body: `q=${encodeURIComponent(query)}`,
  });
  if (res.status === 202 || /anomaly|challenge|captcha/i.test(res.text.slice(0, 4000))) {
    throw new Error('DuckDuckGo rate-limited this query');
  }
  if (!res.ok) throw new Error(`DuckDuckGo answered HTTP ${res.status}`);
  return parseDdgHtml(res.text);
}

async function exaSearch(query, key, signal) {
  const { data } = await requestJson('https://api.exa.ai/search', {
    method: 'POST',
    timeoutMs: 20000,
    signal,
    headers: { 'x-api-key': key, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      query,
      type: 'auto',
      numResults: 8,
      contents: { text: { maxCharacters: 360 } },
    }),
  });
  const items = Array.isArray(data?.results) ? data.results : [];
  return items.filter((r) => r?.url && /^https?:\/\//i.test(r.url)).map((r) => ({
    title: textFromHtml(r.title || 'Web result'),
    url: String(r.url),
    snippet: truncate(textFromHtml(r.text || r.summary || (Array.isArray(r.highlights) ? r.highlights.join(' ') : '') || ''), 280),
  }));
}

async function searxSearch(query, signal) {
  // A SearXNG instance aggregates several engines and exposes JSON. Set
  // SEARXNG_URL to your own instance for steady production use; the public
  // default is only a keyless fallback and can rate-limit or disappear.
  const base = (process.env.SEARXNG_URL || 'https://searxng.world').replace(/\/+$/, '');
  const { data } = await requestJson(
    `${base}/search?q=${encodeURIComponent(query)}&format=json&language=en-US&safesearch=0`,
    { timeoutMs: 16000, signal, headers: { Accept: 'application/json', 'User-Agent': BROWSER_UA } },
  );
  if (!Array.isArray(data?.results)) throw new Error('unexpected response');
  const seen = new Set();
  const rows = [];
  for (const r of data.results) {
    if (!r?.url || !/^https?:\/\//i.test(r.url)) continue;
    const url = String(r.url);
    if (seen.has(url.toLowerCase())) continue;
    const title = textFromHtml(r.title || '');
    if (!title) continue;
    seen.add(url.toLowerCase());
    rows.push({ title, url, snippet: truncate(textFromHtml(r.content || r.snippet || ''), 280) });
  }
  return rows;
}

function filterRelevantWebRows(rows, target) {
  const needle = String(target).toLowerCase();
  const tokens = needle.split(/[^a-z0-9@._+-]+/).filter((t) => t.length >= 2);
  const keep = [];
  for (const row of rows) {
    const hay = `${row.title} ${row.url} ${row.snippet}`.toLowerCase();
    const exact = hay.includes(needle);
    const allTokens = tokens.length > 0 && tokens.every((t) => hay.includes(t));
    if (exact || allTokens) keep.push(row);
    if (keep.length >= 10) break;
  }
  return keep;
}

export const web = {
  async run(ctx) {
    const { target, type, signal, log } = ctx;
    const clean = type === 'phone' ? target.replace(/^\+/, '') : target;
    const query = `"${clean}"`;
    const cacheKey = `${type}|${target.toLowerCase()}`;
    const cached = cacheGetWeb(cacheKey);
    let rows;
    let provider;
    let fallbackNote = '';

    if (cached) {
      rows = cached.rows;
      provider = cached.provider;
      log('info', `Web Pulse: using cached ${provider} results from the last 10 minutes`);
    } else {
      rows = null;
      const failures = [];
      const key = process.env.EXA_API_KEY;
      if (key) {
        try {
          rows = await exaSearch(query, key, signal);
          provider = 'Exa';
        } catch (err) {
          if (signal.aborted) throw err;
          failures.push(`Exa: ${err.message}`);
          log('warn', `Exa web search failed (${err.message}); trying SearXNG`);
        }
      }
      if (rows === null) {
        try {
          rows = await searxSearch(query, signal);
          provider = 'SearXNG';
          if (failures.length) fallbackNote = 'Exa failed; results came from the SearXNG fallback.';
        } catch (err) {
          if (signal.aborted) throw err;
          failures.push(`SearXNG: ${err.message}`);
          log('warn', `SearXNG fallback failed (${err.message}); trying DuckDuckGo`);
        }
      }
      if (rows === null) {
        try {
          rows = await ddgSearch(query, signal);
          provider = 'DuckDuckGo';
          if (failures.length) fallbackNote = 'Exa and SearXNG failed; results came from the DuckDuckGo fallback.';
        } catch (err) {
          if (signal.aborted) throw err;
          failures.push(`DuckDuckGo: ${err.message}`);
          return {
            findings: [],
            raw: { query, provider: null, error: failures.join('; ') },
            summary: 'Web search unavailable · every web provider failed or was rate-limited',
            warnings: [
              failures.join(' · '),
              'Add EXA_API_KEY or set SEARXNG_URL for reliable web results, or open the manual lookup links with this target.',
            ],
          };
        }
      }
      rows = filterRelevantWebRows(rows, clean);
      cacheSetWeb(cacheKey, { rows, provider });
    }

    const findings = rows.slice(0, 8).map((r, i) => F('web', {
      type: 'url',
      title: truncate(r.title || 'Web result', 140),
      value: r.url,
      detail: [r.snippet, `${provider} result ${i + 1} of ${rows.length}. Public web page; open it and check the date and source before trusting a match.`].filter(Boolean).join(' · '),
      url: r.url,
      confidence: provider === 'Exa' ? 70 : 66,
      severity: 'info',
      tags: ['web', 'search', provider.toLowerCase()],
    }));
    return {
      findings,
      raw: { query, provider, returned: rows.length, shown: findings.length },
      summary: findings.length
        ? `${findings.length} web result${findings.length === 1 ? '' : 's'} via ${provider}${rows.length > findings.length ? ` · ${rows.length} returned, top ${findings.length} shown` : ''}`
        : `No relevant web results via ${provider}`,
      warnings: [
        ...(fallbackNote ? [fallbackNote] : []),
        ...(findings.length ? ['Web results are unverified public pages. Confirm the person or organisation before drawing a conclusion.'] : []),
      ],
    };
  },
};

/* ------------------------------------------------------------------ */
/* Bluesky public actor search                                         */
/* ------------------------------------------------------------------ */

export const bluesky = {
  async run(ctx) {
    const { target, type, signal } = ctx;
    const { data } = await requestJson(`https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=${encodeURIComponent(target)}&limit=10`, { timeoutMs: 12000, signal });
    const actors = Array.isArray(data?.actors) ? data.actors : [];
    const norm = (s) => String(s || '').toLowerCase();
    const compact = (s) => norm(s).replace(/[^a-z0-9]/g, '');
    const tokens = norm(target).split(/[^a-z0-9]+/).filter((t) => t.length >= 2);
    const joined = tokens.join('');
    const findings = [];
    for (const actor of actors) {
      if (!actor?.handle || actor.handle === 'handle.invalid') continue;
      const display = String(actor.displayName || '');
      const description = String(actor.description || '');
      const hay = `${display} ${actor.handle} ${description}`.toLowerCase();
      let matched = false;
      if (type === 'username') {
        const local = norm(actor.handle).split('.')[0];
        matched = local === compact(target) || compact(display) === compact(target);
      } else {
        matched = (tokens.length > 0 && tokens.every((t) => hay.includes(t) || compact(hay).includes(t)))
          || (joined.length >= 4 && compact(hay).includes(joined));
      }
      if (!matched) continue;
      const weak = type === 'name';
      findings.push(F('bluesky', {
        type: 'profile',
        title: weak ? 'Bluesky profile (possible name match)' : 'Bluesky profile',
        value: `@${actor.handle}`,
        detail: [
          display && `Display name: ${display}`,
          description && truncate(description, 180),
          'Matched through the public Bluesky actor search. A handle or name match is a lead, not identity proof.',
        ].filter(Boolean).join(' · '),
        url: `https://bsky.app/profile/${actor.handle}`,
        confidence: weak ? 58 : 80,
        severity: weak ? 'info' : 'low',
        tags: ['social', 'profile', 'bluesky', ...(weak ? ['possible-match', 'weak-signal'] : [])],
      }));
      if (findings.length >= 6) break;
    }
    return {
      findings,
      raw: { scanned: actors.length, matched: findings.length },
      summary: findings.length
        ? `${findings.length} Bluesky profile${findings.length === 1 ? '' : 's'} matched${type === 'name' ? ' (possible name match)' : ''}`
        : 'No close Bluesky profile matched this target',
      warnings: findings.some((f) => f.confidence < 60) ? ['Name matches on Bluesky are unverified leads.'] : [],
    };
  },
};

/* ------------------------------------------------------------------ */
/* Keybase public identity proofs                                      */
/* ------------------------------------------------------------------ */

export const keybase = {
  async run(ctx) {
    const { target, signal } = ctx;
    const { data } = await requestJson(
      `https://keybase.io/_/api/1.0/user/lookup.json?username=${encodeURIComponent(target)}&fields=basics,profile,proofs_summary`,
      { timeoutMs: 12000, signal },
    );
    if (data?.status?.name === 'NOT_FOUND' || !data?.them) {
      return { findings: [], raw: { found: false }, summary: 'No Keybase account with this username' };
    }
    const them = data.them;
    const username = them.basics?.username || target;
    const profile = them.profile || {};
    const proofs = [];
    const groups = them.proofs_summary?.by_presentation_group || {};
    for (const [group, list] of Object.entries(groups)) {
      for (const p of Array.isArray(list) ? list : []) {
        if (p?.service_url || p?.proof_url) proofs.push({ ...p, group });
      }
    }
    const proofLabels = proofs.slice(0, 6).map((p) => `${p.proof_type || p.group}${p.nametag ? `:${p.nametag}` : ''}`);
    const findings = [F('keybase', {
      type: 'profile', title: 'Keybase identity', value: `@${username}`,
      detail: [
        profile.full_name && `Name: ${profile.full_name}`,
        profile.location && `Location: ${profile.location}`,
        profile.bio && truncate(profile.bio, 160),
        proofs.length ? `${proofs.length} linked proof${proofs.length === 1 ? '' : 's'}: ${proofLabels.join(', ')}` : 'No linked social proofs listed',
      ].filter(Boolean).join(' · '),
      url: `https://keybase.io/${username}`,
      confidence: 84, severity: 'low', tags: ['identity', 'keybase', ...(proofs.length ? ['proofs'] : [])],
    })];
    const seenProof = new Set();
    for (const p of proofs) {
      const url = p.service_url || p.proof_url;
      if (!url || seenProof.has(url) || findings.length >= 6) continue;
      seenProof.add(url);
      findings.push(F('keybase', {
        type: 'url', title: `Keybase proof: ${p.proof_type || p.group}${p.nametag ? ` · ${p.nametag}` : ''}`, value: url,
        detail: 'Linked from the Keybase profile. Keybase proofs are signed, but a shared link still does not prove who controls the account today.',
        url, confidence: 78, severity: 'info', tags: ['keybase', 'proof', 'social'],
      }));
    }
    return {
      findings,
      raw: { found: true, username, proofs: proofs.map((p) => ({ type: p.proof_type || p.group, nametag: p.nametag || '', url: p.service_url || p.proof_url })) },
      summary: `Keybase profile found · ${proofs.length} linked proof${proofs.length === 1 ? '' : 's'}`,
    };
  },
};

/* ------------------------------------------------------------------ */
/* ORCID public researcher registry                                    */
/* ------------------------------------------------------------------ */

export const orcid = {
  async run(ctx) {
    const { target, signal } = ctx;
    const { data } = await requestJson(
      `https://pub.orcid.org/v3.0/expanded-search/?q=${encodeURIComponent(`"${target}"`)}&rows=8`,
      { timeoutMs: 15000, signal, headers: { Accept: 'application/json' } },
    );
    const rows = Array.isArray(data?.['expanded-result']) ? data['expanded-result'] : [];
    const tokens = String(target).toLowerCase().split(/\s+/).filter((t) => t.length > 1);
    const findings = [];
    for (const row of rows) {
      const given = row['given-names'] || '';
      const family = row['family-names'] || '';
      const fullName = `${given} ${family}`.trim();
      const hay = fullName.toLowerCase();
      if (!row['orcid-id'] || !tokens.length || !tokens.every((t) => hay.includes(t))) continue;
      const institutions = Array.isArray(row['institution-name']) ? row['institution-name'].slice(0, 4) : [];
      const url = `https://orcid.org/${row['orcid-id']}`;
      findings.push(F('orcid', {
        type: 'profile', title: 'ORCID researcher record', value: url,
        detail: [fullName, institutions.length ? `Institutions: ${institutions.join(', ')}` : '', 'ORCID iD from the public researcher registry. A name match does not prove it is your subject; confirm field and affiliation.'].filter(Boolean).join(' · '),
        url, confidence: 68, severity: 'low', tags: ['researcher', 'orcid', 'public-record', 'possible-match'],
      }));
      if (findings.length >= 5) break;
    }
    return {
      findings,
      raw: { reported: data?.['num-found'] ?? rows.length, scanned: rows.length, matched: findings.length },
      summary: findings.length
        ? `${findings.length} exact-name ORCID record${findings.length === 1 ? '' : 's'}`
        : rows.length ? 'ORCID returned partial-name matches only; none matched the full name' : 'No ORCID record matched this name',
    };
  },
};

export const BUILTIN_MODULES = { dns, rdap, crtsh, wayback, web, github, bluesky, keybase, orcid, shodan, ipwhois, gravatar, wiki, phone, hibp };
