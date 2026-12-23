# ARGUS — OSINT Fusion Console

**One clue. Every angle.** ARGUS puts Sherlock, Maigret, Holehe, theHarvester, SpiderFoot, PhoneInfoga and a set of passive public-record and open-web lookups behind one autonomous console.

Type a username, email, domain, IP address, phone number or full name. ARGUS identifies the target type, picks the applicable modules, runs them in parallel, fuses duplicate entities, draws a relationship graph, logs every step live, suggests pivot targets and exports a dossier.

By default it is a private local console: it listens on `127.0.0.1` and keeps history on your disk. A public-instance mode adds private per-browser sessions and rate limits for hosting it for everyone. No fake demo findings.

```
┌──────────────────────────── ARGUS — local or hosted ───────────────────────────┐
│  target → classify → plan modules → run in parallel → dedupe → fuse → pivot   │
│              │             │                    │              │              │
│         built-ins     real CLIs          live SSE feed    graph + dossier     │
└────────────────────────────────────────────────────────────────────────────────┘
```

## What is in the box

### Autonomous orchestration

- **Target auto-detection** for username, email, domain, IP, phone (international or US 10-digit) and full name. A URL is reduced to its hostname.
- **Three sweep profiles**
  - **Rapid** — built-in passive checks only. Fast and quiet.
  - **Full Spectrum** — built-ins plus every installed external tool that applies.
  - **Deep Dive** — wider limits, more sites and longer per-site waits for Maigret and Sherlock.
- **Editable loadout** — choose exactly which applicable modules run.
- **Parallel engine** — built-ins run four at a time; external CLI tools run two at a time. One slow tool does not block the others.
- **Live telemetry** — server-sent events push module states, findings and logs to the UI as they happen. If every browser tab closes, the scan keeps running.
- **Cancellation** — stop a sweep; running child processes are terminated and partial findings are kept.
- **Fusion** — the same entity from two tools is stored once. Module coverage still shows which tools answered.
- **Pivot board** — one click turns a discovered domain, IP, email or handle into a new operation with a fresh tool plan.
- **History** — stored locally in `data/scans.json`; raw tool artifacts stay in `data/artifacts/<scan-id>/`.
- **Dossiers** — download JSON or Markdown, or open a print-ready HTML brief and use your browser's **Print → Save as PDF**.
- **Web Pulse with fallbacks** — live web results for names, handles, emails, domains and phones. Uses Exa when `EXA_API_KEY` is set, then SearXNG, then DuckDuckGo. When every provider blocks the query, the module says so and the UI shows manual lookup links.
- **Source outcome report** — a zero-hit sweep lists what each source returned instead of showing an empty screen.
- **Manual lookup panel** — curated public links for the exact target (search engines, LinkedIn, GitHub, HIBP, crt.sh, Wayback, Shodan, and more) so a blocked API never stops the investigation.
- **Tool Deck** — shows exactly what is installed, what needs a key and what is optional. Missing tools are skipped, never mocked.
- **Public-instance mode** — optional per-browser session cookies, session-scoped history and exports, scan rate limits and same-origin write checks for hosted deployments.

### Modules

| Module | Kind | Targets | What it returns |
|---|---|---|---|
| DNS Atlas | built-in | domain | A, AAAA, MX, NS, TXT (SPF/verification), CNAME, CAA, SOA |
| RDAP Registry | built-in | domain, IP | Registrar, registration/expiry dates, status, name servers, network owner |
| Certificate Transparency | built-in | domain | Subdomains from crt.sh, with automatic **Cert Spotter** fallback |
| Wayback Archive | built-in | domain | Archived pages from the CDX index; latest-snapshot fallback when CDX is down |
| Web Pulse | built-in | username, email, domain, phone, name | Top relevant public web pages from Exa (with key), SearXNG, or DuckDuckGo |
| Bluesky Search | built-in | username, name | Public Bluesky profiles; name matches are flagged weak |
| Keybase Proofs | built-in | username | Keybase identity plus cryptographically signed linked social proofs |
| ORCID Registry | built-in | name | Exact-name researcher records from the public ORCID registry |
| Shodan InternetDB | built-in | IP | Open ports, reverse hostnames, tags, CPE fingerprints, CVE signals |
| IP Geolocation | built-in | IP | ASN, network organisation, approximate city/country |
| GitHub Public Graph | built-in | username, email, name | Profile, linked site, company, location, top repos; email → public commit authors |
| Gravatar Signal | built-in | email | Whether the email hash has a public account image |
| Wikipedia & Public Record | built-in | name | Possible public-figure references, clearly marked unverified |
| Phone Number Intel | built-in | phone | Validity, region, line type, E.164 and national formats |
| Have I Been Pwned | built-in, optional key | email | Known public breaches, dates and exposed data classes |
| **Sherlock** | external CLI | username | Handle sweep across hundreds of sites |
| **Maigret** | external CLI | username | Profile sweep with extracted clues and similar-name flags |
| **Holehe** | external CLI | email | Services whose public sign-up/recovery flow recognises the email |
| **theHarvester** | external CLI | domain | Passive hosts, emails, IPs and URLs (certificate sources) |
| **SpiderFoot** | external CLI | domain, IP, email | Passive no-key modules: certificate, DNS, whois, Gravatar |
| **PhoneInfoga** | external CLI | phone | Phone scanner metadata plus OSINT search links (Google dorks) generated for the number |

> The tool named "marigret" in the request is **Maigret**.

### Interface

- Dark mission-console design with custom radar, live relationship graph, console log and exposure gauge.
- Finding filters: **All**, **High signal**, **Identity**, **Web surface**, **Infrastructure**, **Breach & vulns**.
- Free-text search, per-finding copy, source links and pivot buttons.
- **Continue manually** panel with public lookup links for the current target.
- Graph nodes are clickable (inspect) and double-clickable (pivot); zoom controls included.
- Keyboard: `/` focuses the target field; `Esc` closes the Tool Deck.
- Responsive layout for desktop, tablet and phone.

## Quick start

Requirements: **Node.js 20+** (tested on 22), **Python 3.13**, and optionally **uv** (recommended; the installer uses it to fetch the extra Python versions that theHarvester and SpiderFoot need).

```powershell
cd argus
npm install
powershell -ExecutionPolicy Bypass -File scripts/install-tools.ps1 -WithSpiderFoot
npm run build
npm start
```

Open **http://127.0.0.1:8787**.

macOS / Linux:

```bash
cd argus
npm install
bash scripts/install-tools.sh --with-spiderfoot
npm run build
npm start
```

Development mode with hot reload:

```bash
npm run dev
# API on http://127.0.0.1:8787, UI on http://127.0.0.1:5173
```

The app works without the external CLI pack: built-ins still run and the missing modules are shown as offline. Install only what you need if you prefer.

### What the installer sets up

| Environment | Python | Contents |
|---|---|---|
| `.tools-venv` | 3.13 | Sherlock, Maigret, Holehe |
| `.tools-harvester-venv` | 3.14 | theHarvester 5.x (its current release requires 3.14) |
| `.tools-spiderfoot-venv` + `tools/spiderfoot` | 3.10 | SpiderFoot 4.0 and its pinned dependencies |
| `tools/bin/phoneinfoga.exe` or `tools/bin/phoneinfoga` | standalone binary | PhoneInfoga 2.11.0 |

If `uv` is not present, the installer falls back to `python -m venv` for the main pack. theHarvester 3.14 and SpiderFoot are skipped if their Python version cannot be created. The installer also downloads the PhoneInfoga 2.11.0 binary into `tools/bin`. Restart `npm start` after installing tools so the Tool Deck picks them up. With the full install, 20 of 21 modules are ready; only Have I Been Pwned waits for a key.

### Optional keys

Copy `.env.example` to `.env`:

```ini
EXA_API_KEY=...               # reliable Web Pulse search (recommended for hosting)
# SEARXNG_URL=https://searxng.world  # own SearXNG instance with JSON output
GITHUB_TOKEN=github_pat_...   # raises GitHub API limits
HIBP_API_KEY=...              # unlocks Have I Been Pwned
# ARGUS_PORT=8787             # local API port
# ARGUS_DATA_DIR=C:/path      # move stored scans
# ARGUS_PUBLIC=1              # hosted/public mode (sessions + rate limits)
# ARGUS_HOST=0.0.0.0          # bind address (default 127.0.0.1, or 0.0.0.0 in public mode)
```

`.env` is git-ignored and read by the server process only.

## Host it publicly

ARGUS has a public-instance mode for sharing it with everyone. Set `ARGUS_PUBLIC=1` (the Docker image does this by default). In public mode:

- The server binds `0.0.0.0` unless `ARGUS_HOST` is set.
- Each browser gets an anonymous, HttpOnly session cookie for 30 days. History, scans, live events, cancellation and exports are visible only to the session that created them.
- New scans are limited to **6 per session** and **24 per IP** every 10 minutes. At most **4 scans** run at once; further starts get HTTP 429.
- Cross-origin API writes are rejected, and the API sends `Cache-Control: no-store`.
- Web Pulse needs a reliable provider on a shared server: set **`EXA_API_KEY`**, or point **`SEARXNG_URL`** at your own SearXNG instance that allows JSON output. The public SearXNG and DuckDuckGo fallbacks can rate-limit busy servers.

### Docker

```bash
docker build -t argus-osint .
docker run --rm -p 8787:8787 -e EXA_API_KEY=... argus-osint
```

The image builds the UI, installs Node dependencies, and installs Sherlock, Maigret, Holehe, theHarvester, SpiderFoot and PhoneInfoga into app-owned environments. Open `http://127.0.0.1:8787`. Platform `PORT` is respected automatically.

### Render

`render.yaml` defines a Docker web service on Render's free plan with a health check at `/api/health`.

1. Push the `argus/` folder to a GitHub or GitLab repository.
2. In Render choose **New → Blueprint** and select the repository (or create a Web Service with runtime **Docker** and root directory `argus`).
3. Add `EXA_API_KEY` and any optional keys as secrets. `GITHUB_TOKEN`, `HIBP_API_KEY` and `SEARXNG_URL` are optional.
4. Deploy. Open the `.onrender.com` URL and check the Tool Deck.

**Free-plan limits to know:** the service sleeps after inactivity, so the first load is slow. The disk is ephemeral, so history resets when Render restarts the service. 512 MB RAM is tight when Sherlock, Maigret and SpiderFoot run together; built-ins and web search are much lighter. Use a paid instance for steady public traffic.

### Test public mode locally

```bash
ARGUS_PUBLIC=1 ARGUS_HOST=127.0.0.1 ARGUS_PORT=8788 node server/index.mjs
node scripts/test-public.mjs http://127.0.0.1:8788
```

The test checks session separation, export isolation, cancellation isolation, same-origin write protection and the scan rate limit.

## Using ARGUS

1. **Enter a target.** Example: `torvalds`, `example.com`, `8.8.8.8`, `alice@example.com`, `+14155552671`, `Linus Torvalds`.
2. Check the auto-detected type and adjust the **loadout** if needed.
3. Pick **Rapid**, **Full** or **Deep**, then **Launch autonomous sweep**.
4. Watch modules settle in the strip above the graph. The terminal feed shows every step.
5. Explore:
   - Click a **graph node** to jump to its finding.
   - Double-click a node or use **Pivot** on a finding to start a new sweep from that entity.
   - Filter or search the fused findings.
   - Export **JSON**, **Markdown** or **Print / PDF**.

### Reading results honestly

ARGUS is built to keep signal strength visible:

- **Username presence is not identity.** Sherlock and Maigret show that a handle exists. Maigret's **similar-name** results are flagged weak, and extracted profile clues (for example a different real name) are shown so you can see when a profile belongs to someone else.
- **Name matches are leads.** GitHub, Wikipedia, Bluesky and ORCID name lookups are lower confidence or flagged `possible-match`. **Web Pulse** results are unverified public pages: check the page, date and source before linking them to your subject.
- **Search links are not findings.** PhoneInfoga mostly generates targeted Google search links for a number. ARGUS labels them as search links, not confirmed hits. Open them manually; Google may ask for a captcha.
- **Shared email addresses are weak signals.** Placeholder addresses such as `alice@example.com` appear as commit authors in thousands of unrelated repositories. ARGUS marks high-volume/shared-address commit hits as weak and warns you.
- **GeoIP is approximate.** VPN, mobile and anycast networks often map to the wrong city.
- **CVE signals from Shodan InternetDB are unverified.** They need confirmation before they mean anything.
- **The exposure score is a triage heuristic.** Severity contributions are capped so one noisy source cannot max the score alone. It is not a risk verdict.
- **A source failing is reported as an error/skip**, not hidden. crt.sh and Wayback have fallbacks; other third-party failures are shown in the module strip and terminal.

## Scope, privacy and limits

- In local mode the server binds **127.0.0.1** only and rejects non-local `Host`/`Origin` values on API writes. Public mode (`ARGUS_PUBLIC=1`) is explicit: it binds `0.0.0.0`, isolates scans by browser session and applies rate limits.
- All modules are **passive and public-source**: public DNS, RDAP, certificate transparency, public archives, public GitHub/Wikipedia/Bluesky/Keybase/ORCID APIs, Gravatar, Shodan InternetDB, ipwho.is, public web search and public tool queries.
- **Web Pulse sends the target as a quoted search query** to Exa (if `EXA_API_KEY` is set), the configured SearXNG instance (`SEARXNG_URL`, default `searxng.world`), or DuckDuckGo. Do not scan targets you cannot send to those third-party providers.
- No logins, no credential use, no brute force, no port scanning, no exploit checks, no private data.
- Targets are validated and passed to child processes as argument arrays with `shell: false`. No target text is interpolated into a shell command.
- API keys stay in the server process environment. Reports and history stay under `data/`. In public mode each browser gets a private 30-day session id; history is scoped to that session.
- Use ARGUS only for lawful research on data you are allowed to collect. You are responsible for respecting site terms, rate limits and local law. If you host a public instance, add your own moderation, logging and abuse policy.

### Known limitations

- crt.sh and the Wayback CDX index are frequently overloaded. When they fail, ARGUS uses Cert Spotter and the archive.org availability endpoint; results differ slightly between providers.
- Sherlock, Maigret and Holehe depend on third-party sites. Some sites block automated checks; results fluctuate.
- SpiderFoot occasionally leaves background workers alive after writing its events. ARGUS stops it after 16 seconds of silence (or 150 seconds total) and keeps the events already produced. SpiderFoot is limited to passive no-key modules, not its full plugin catalogue.
- Web search providers can rate-limit or block automated queries. Exa with an API key is the steady option; SearXNG is the keyless fallback (public instances can disappear); DuckDuckGo is the last resort. When all fail, the module reports the failure and the UI still shows manual lookup links.
- PhoneInfoga 2.11.0 is installed by the script. Its free scanner mainly produces OSINT search links (Google dorks), not live records; Google can also show a captcha. The built-in phone module and Web Pulse always run.
- HTML exports are print-ready; PDF is produced with the browser's Print → Save as PDF.

## API

| Method | Path | Use |
|---|---|---|
| GET | `/api/health` | Health and version |
| GET | `/api/tools` | Tool Deck: readiness, missing reasons, integrations |
| POST | `/api/classify` | Target type and applicable modules |
| POST | `/api/scans` | Start a scan: `{ target, mode, modules? }` |
| GET | `/api/scans` | Operation history summaries |
| GET | `/api/scans/:id` | Full scan state |
| GET | `/api/scans/:id/events` | SSE stream: `snapshot`, `log`, `module`, `finding`, `progress`, `done` |
| POST | `/api/scans/:id/cancel` | Cancel a running scan |
| GET | `/api/scans/:id/export?format=json\|md\|html\|pdf` | Dossier export (`pdf` opens print-ready HTML) |

Local mode has no authentication. In public mode, send the `argus_sid` cookie returned by the first API call; scans are scoped to that session. Starting a scan can return **429** when the session/IP rate limit or concurrency limit is reached.

## Project layout

```
argus/
├─ server/
│  ├─ index.mjs              Express API, SSE, static UI, local-only/public guard, sessions, rate limits
│  ├─ engine.mjs             Scan queue, SSE fan-out, fusion, score, pivots, session-scoped history
│  ├─ catalog.mjs            Module metadata and target types
│  ├─ tools.mjs              CLI resolution and sandboxed child-process runner
│  ├─ lib.mjs                Target parser, findings, dedupe key, exposure score
│  ├─ export.mjs             Markdown and print-ready HTML dossiers
│  └─ modules/
│     ├─ builtin.mjs         Built-in APIs + Web Pulse (Exa/SearXNG/DuckDuckGo)
│     └─ external.mjs        Sherlock, Maigret, Holehe, theHarvester, SpiderFoot, PhoneInfoga
├─ src/
│  ├─ App.tsx                Console UI and live state
│  ├─ components/            Radar, score gauge, SVG signal graph
│  ├─ api.ts, types.ts
│  └─ styles.css             Hand-built responsive design
├─ scripts/                  Tool installers, smoke check, public-mode test
├─ Dockerfile, render.yaml   Public container build and Render blueprint
├─ dist/                     Production UI build (served by the API)
└─ data/                     Runtime history and raw artifacts (git-ignored)
```

## Verification

```bash
# 1. Type-check and build the UI
npm run build

# 2. With the server running, exercise rapid scans for all target types
node scripts/smoke.mjs

# 3. Full sweep for one domain (external tools + exports)
node scripts/smoke.mjs '[{"target":"example.com","mode":"full"}]'

# 4. Public-instance checks against a server started with ARGUS_PUBLIC=1
node scripts/test-public.mjs http://127.0.0.1:8788
```

To reset history and raw artifacts, stop the server and remove `data/`. To reset installed tools, remove `.tools-venv`, `.tools-harvester-venv`, `.tools-spiderfoot-venv` and `tools/`.

## Credits and licences

ARGUS orchestrates these open-source projects and does not bundle their source in git:

- [Sherlock](https://github.com/sherlock-project/sherlock) — MIT
- [Maigret](https://github.com/soxoj/maigret) — MIT
- [Holehe](https://github.com/megadose/holehe) — GPL-3.0
- [theHarvester](https://github.com/laramies/theHarvester) — GPL-2.0
- [SpiderFoot](https://github.com/smicallef/spiderfoot) — MIT
- [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) — GPL-3.0
- Public data providers: Cloudflare DNS, RDAP bootstrap, crt.sh, Cert Spotter, Internet Archive, GitHub, Wikimedia, Gravatar, Shodan InternetDB, ipwho.is, Have I Been Pwned, Bluesky, Keybase, ORCID, Exa, SearXNG, DuckDuckGo.

Each tool keeps its own licence and terms. Review them before redistribution or commercial use.
