import { UA } from './lib.mjs';

export class HttpError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
  }
}

function signalFor(timeoutMs, parent) {
  const timeout = AbortSignal.timeout(timeoutMs);
  return parent ? AbortSignal.any([parent, timeout]) : timeout;
}

export async function requestJson(url, options = {}) {
  const { timeoutMs = 18000, signal, headers = {}, accept = 'application/json', method = 'GET', body } = options;
  let res;
  try {
    res = await fetch(url, {
      method,
      body,
      redirect: 'follow',
      signal: signalFor(timeoutMs, signal),
      headers: {
        'User-Agent': UA,
        Accept: accept,
        ...headers,
      },
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
      throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s`);
    }
    throw new Error(`Network error: ${err?.cause?.code || err?.message || 'request failed'}`);
  }
  const text = await res.text();
  if (res.status === 404) {
    return { status: 404, notFound: true, data: null, headers: res.headers, text };
  }
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      if (res.ok) {
        throw new Error('Provider returned a non-JSON response. It may be rate limiting or down.');
      }
    }
  }
  if (!res.ok) {
    const msg = data?.message || data?.error || text.slice(0, 180) || res.statusText;
    throw new HttpError(`HTTP ${res.status}: ${String(msg).replace(/\s+/g, ' ').trim()}`, res.status);
  }
  return { status: res.status, data, headers: res.headers, text };
}

export async function requestText(url, options = {}) {
  const { timeoutMs = 18000, signal, headers = {}, accept = '*/*', method = 'GET', body } = options;
  let res;
  try {
    res = await fetch(url, {
      method,
      body,
      redirect: 'follow',
      signal: signalFor(timeoutMs, signal),
      headers: { 'User-Agent': UA, Accept: accept, ...headers },
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
      throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s`);
    }
    throw new Error(`Network error: ${err?.cause?.code || err?.message || 'request failed'}`);
  }
  const text = await res.text();
  return { status: res.status, ok: res.ok, text, headers: res.headers };
}
