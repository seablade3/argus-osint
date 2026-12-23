import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { ROOT } from './paths.mjs';

const IS_WIN = process.platform === 'win32';
const VENV = join(ROOT, '.tools-venv');

function pathFromEnv(...names) {
  for (const n of names) {
    const v = process.env[n];
    if (v) return v;
  }
  return null;
}

/** Resolve a CLI without a shell. All external tools are optional. */
export function resolveTool(id) {
  const m = id.toUpperCase();
  const envVal = pathFromEnv(`ARGUS_${m}_BIN`);
  if (envVal && existsSync(envVal)) return { cmd: envVal, prefix: [], source: 'env' };

  const binDir = join(VENV, IS_WIN ? 'Scripts' : 'bin');
  const py = join(binDir, IS_WIN ? 'python.exe' : 'python');
  const exe = IS_WIN ? '.exe' : '';
  const named = {
    sherlock: ['sherlock'],
    maigret: ['maigret'],
    holehe: ['holehe'],
    theharvester: ['theHarvester', 'theharvester'],
    spiderfoot: ['spiderfoot', 'sf'],
    phoneinfoga: ['phoneinfoga'],
  }[id] || [id];

  for (const name of named) {
    const local = join(binDir, `${name}${exe}`);
    if (existsSync(local)) return { cmd: local, prefix: [], source: 'app-venv' };
  }

  // Standalone binaries such as PhoneInfoga live in tools/bin.
  const toolBin = join(ROOT, 'tools', 'bin');
  for (const name of named) {
    const local = join(toolBin, `${name}${exe}`);
    if (existsSync(local)) return { cmd: local, prefix: [], source: 'app-tools' };
  }

  // theHarvester 5.x needs Python 3.14; it lives in its own small environment.
  if (id === 'theharvester') {
    const hb = join(ROOT, '.tools-harvester-venv', IS_WIN ? 'Scripts' : 'bin');
    for (const name of ['theHarvester', 'theharvester', 'harvest-report']) {
      const p = join(hb, `${name}${exe}`);
      if (existsSync(p) && name !== 'harvest-report') return { cmd: p, prefix: [], source: 'harvester-venv' };
    }
  }

  if (id === 'spiderfoot') {
    const sfPy = join(ROOT, '.tools-spiderfoot-venv', IS_WIN ? 'Scripts' : 'bin', IS_WIN ? 'python.exe' : 'python');
    for (const sf of [join(ROOT, 'tools', 'spiderfoot', 'sf.py'), join(ROOT, 'tools', 'spiderfoot', 'spiderfoot', 'sf.py')]) {
      if (existsSync(sf) && existsSync(sfPy)) return { cmd: sfPy, prefix: [sf], source: 'spiderfoot-venv' };
      if (existsSync(sf) && existsSync(py)) return { cmd: py, prefix: [sf], source: 'app-tools' };
    }
  }
  if (id === 'theharvester') {
    const h = join(ROOT, 'tools', 'theHarvester', 'theHarvester', '__main__.py');
    if (existsSync(h) && existsSync(py)) return { cmd: py, prefix: ['-m', 'theHarvester'], cwd: join(ROOT, 'tools', 'theHarvester'), source: 'app-tools' };
  }

  // Last resort: system PATH. `where` / `which` exit non-zero when absent.
  for (const name of named) {
    const found = spawnSync(IS_WIN ? 'where' : 'which', [name], { encoding: 'utf8', timeout: 3000, windowsHide: true });
    if (found.status === 0) {
      const first = String(found.stdout || '').split(/\r?\n/).map((s) => s.trim()).find(Boolean);
      if (first && existsSync(first)) return { cmd: first, prefix: [], source: 'system' };
    }
  }
  return null;
}

function lineSplitter(onLine, streamName) {
  let buf = '';
  return {
    push(chunk) {
      buf += chunk;
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() || '';
      for (const line of lines) if (line.trim()) onLine?.(cleanAnsi(line), streamName);
    },
    flush() {
      if (buf.trim()) onLine?.(cleanAnsi(buf), streamName);
      buf = '';
    },
  };
}

export function cleanAnsi(s) {
  // eslint-disable-next-line no-control-regex
  return String(s).replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/\r/g, '');
}

function terminate(child) {
  if (!child || child.exitCode !== null) return;
  if (IS_WIN) {
    try {
      spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' }).unref();
    } catch {
      child.kill();
    }
  } else {
    child.kill('SIGTERM');
    setTimeout(() => {
      if (child.exitCode === null) child.kill('SIGKILL');
    }, 1500).unref();
  }
}

/** Run a command with an argument array. Never uses a shell. */
export function runProcess({ command, args = [], cwd, env, timeoutMs = 120000, idleTimeoutMs = 0, signal, onLine }) {
  return new Promise((resolve) => {
    const started = Date.now();
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let aborted = false;
    let spawnError = null;
    let settled = false;
    let idleTimer = null;

    const outSplit = lineSplitter((line, stream) => onLine?.(line, stream), 'stdout');
    const errSplit = lineSplitter((line, stream) => onLine?.(line, stream), 'stderr');

    let child;
    try {
      child = spawn(command, args, {
        cwd,
        env: { ...process.env, ...env, PYTHONUNBUFFERED: '1' },
        windowsHide: true,
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      resolve({ ok: false, code: -1, stdout, stderr, timedOut, aborted, error: err.message, durationMs: 0 });
      return;
    }

    const cap = (current, chunk) => (current.length > 3_000_000 ? current : current + chunk);
    const touchIdle = () => {
      if (!idleTimeoutMs) return;
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        if (settled) return;
        timedOut = true;
        terminate(child);
      }, idleTimeoutMs);
      idleTimer.unref?.();
    };
    touchIdle();
    child.stdout.on('data', (d) => {
      const s = String(d);
      stdout = cap(stdout, s);
      outSplit.push(s);
      touchIdle();
    });
    child.stderr.on('data', (d) => {
      const s = String(d);
      stderr = cap(stderr, s);
      errSplit.push(s);
      touchIdle();
    });

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(idleTimer);
      signal?.removeEventListener('abort', onAbort);
      outSplit.flush();
      errSplit.flush();
      resolve({ ...result, stdout, stderr, timedOut, aborted, error: spawnError, durationMs: Date.now() - started });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      terminate(child);
    }, timeoutMs);
    timer.unref?.();

    const onAbort = () => {
      aborted = true;
      terminate(child);
    };
    if (signal?.aborted) onAbort();
    else signal?.addEventListener('abort', onAbort, { once: true });

    child.on('error', (err) => {
      spawnError = err.code === 'ENOENT' ? `Executable not found: ${command}` : err.message;
      finish({ ok: false, code: -1 });
    });
    child.on('close', (code, sig) => {
      finish({ ok: code === 0 && !timedOut && !aborted && !spawnError, code: code ?? -1, signal: sig });
    });
  });
}

export const EXTERNAL_IDS = ['sherlock', 'maigret', 'holehe', 'theharvester', 'spiderfoot', 'phoneinfoga'];
