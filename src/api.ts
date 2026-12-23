import type { ClassifyResult, Finding, ModuleState, Scan, ScanSummary, ScanMode, ToolDeck } from './types';

async function json<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  return data as T;
}

export async function fetchTools(): Promise<ToolDeck> {
  return json<ToolDeck>(await fetch('/api/tools'));
}

export async function fetchScans(): Promise<{ scans: ScanSummary[] }> {
  return json<{ scans: ScanSummary[] }>(await fetch('/api/scans'));
}

export async function fetchScan(id: string): Promise<Scan> {
  return json<Scan>(await fetch(`/api/scans/${encodeURIComponent(id)}`));
}

export async function classify(target: string, signal?: AbortSignal): Promise<ClassifyResult> {
  const res = await fetch('/api/classify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target }),
    signal,
  });
  return json<ClassifyResult>(res);
}

export async function startScan(target: string, mode: ScanMode, modules?: string[]): Promise<Scan> {
  const res = await fetch('/api/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target, mode, modules: modules && modules.length ? modules : undefined }),
  });
  return json<Scan>(res);
}

export async function cancelScan(id: string): Promise<{ ok: boolean }> {
  const res = await fetch(`/api/scans/${encodeURIComponent(id)}/cancel`, { method: 'POST' });
  return json<{ ok: boolean }>(res);
}

export type ScanEventMap = {
  snapshot: Scan;
  log: { t: string; level: string; module: string; message: string };
  module: ModuleState;
  finding: Finding;
  progress: { total: number; done: number; percent: number };
  done: Partial<Scan> & { status: Scan['status']; finishedAt: string; error?: string | null };
  error: { error?: string };
};

export function subscribeToScan(
  id: string,
  handlers: { [K in keyof ScanEventMap]?: (data: ScanEventMap[K]) => void },
): () => void {
  const es = new EventSource(`/api/scans/${encodeURIComponent(id)}/events`);
  for (const key of Object.keys(handlers) as Array<keyof ScanEventMap>) {
    es.addEventListener(key, (event) => {
      try {
        const data = JSON.parse((event as MessageEvent).data);
        (handlers[key] as ((value: unknown) => void) | undefined)?.(data);
      } catch {
        // Ignore malformed frames; the next snapshot/reload will catch up.
      }
    });
  }
  return () => es.close();
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}
