// The only place Mirsad talks to the network.
//
// The rules this module enforces, so no individual check has to remember them:
//   - GET and HEAD only. There is no code path that sends a request body.
//   - A hard timeout on the whole request.
//   - A hard cap on how many bytes are read, so a target cannot stream forever.
//   - Redirects are followed only while the host stays the same, and only a few
//     hops, so a target cannot bounce the scanner into another system.
//   - Nothing about the target is logged; the caller decides what to report.

export class HttpError extends Error {
  /**
   * @param {string} message
   * @param {{code?: string, url?: string, status?: number}} [details]
   */
  constructor(message, details = {}) {
    super(message);
    this.name = 'HttpError';
    this.code = details.code || 'HTTP_ERROR';
    this.url = details.url || '';
    this.status = details.status;
  }
}

export const DEFAULT_USER_AGENT = 'Mirsad/1.0 (read-only security header audit)';

const TEXTUAL = /^(text\/|application\/(json|javascript|xml|xhtml\+xml|ld\+json)|application\/[a-z0-9.+-]*\+json)/i;

/**
 * @param {Uint8Array[]} chunks
 * @returns {Uint8Array}
 */
function concatBytes(chunks) {
  let total = 0;
  for (const chunk of chunks) total += chunk.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Turn a Headers object into a plain object with lower-case keys.
 * set-cookie is kept as an array because it must not be joined.
 * @param {Headers} headers
 * @returns {Record<string, string|string[]>}
 */
export function headersToObject(headers) {
  /** @type {Record<string, string|string[]>} */
  const out = Object.create(null);
  for (const [key, value] of headers.entries()) {
    const name = key.toLowerCase();
    if (name === 'set-cookie') continue;
    out[name] = value;
  }
  const getSetCookie = /** @type {any} */ (headers).getSetCookie;
  const cookies =
    typeof getSetCookie === 'function'
      ? getSetCookie.call(headers)
      : headers.get('set-cookie')
        ? [headers.get('set-cookie')]
        : [];
  if (cookies.length) out['set-cookie'] = cookies;
  return out;
}

/**
 * Read a response body with a byte cap.
 * @param {Response} response
 * @param {number} maxBytes
 * @returns {Promise<{text: string|null, truncated: boolean, bytes: number}>}
 */
async function readCapped(response, maxBytes) {
  const contentType = response.headers.get('content-type') || '';
  if (!response.body || (contentType && !TEXTUAL.test(contentType))) {
    try {
      await response.body?.cancel();
    } catch {
      /* ignore */
    }
    return { text: null, truncated: false, bytes: 0 };
  }

  const reader = response.body.getReader();
  /** @type {Uint8Array[]} */
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        const overflow = total - maxBytes;
        chunks.push(value.subarray(0, Math.max(0, value.byteLength - overflow)));
        truncated = true;
        break;
      }
      chunks.push(value);
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
      /* ignore */
    }
  }

  const bytes = concatBytes(chunks);
  return {
    text: new TextDecoder('utf-8', { fatal: false }).decode(bytes),
    truncated,
    bytes: bytes.byteLength
  };
}

/**
 * One request, no redirect following.
 * @param {string} url
 * @param {{method?: string, headers?: Record<string,string>, timeoutMs?: number, maxBytes?: number, fetchImpl?: typeof fetch}} options
 * @returns {Promise<{url: string, status: number, headers: Record<string,string|string[]>, body: string|null, truncated: boolean, bytes: number, elapsedMs: number}>}
 */
export async function requestOnce(url, options = {}) {
  const {
    method = 'GET',
    headers = {},
    timeoutMs = 10000,
    maxBytes = 512 * 1024,
    fetchImpl = globalThis.fetch
  } = options;

  if (method !== 'GET' && method !== 'HEAD') {
    throw new HttpError('Mirsad sends GET and HEAD only.', { code: 'METHOD_NOT_ALLOWED' });
  }

  const started = Date.now();
  let response;
  try {
    response = await fetchImpl(url, {
      method,
      redirect: 'manual',
      headers: { 'user-agent': DEFAULT_USER_AGENT, accept: '*/*', ...headers },
      signal: AbortSignal.timeout(timeoutMs)
    });
  } catch (error) {
    const name = /** @type {any} */ (error)?.name || '';
    if (name === 'TimeoutError' || name === 'AbortError') {
      throw new HttpError('انتهت مدة الانتظار قبل أن يرد الموقع.', { code: 'TIMEOUT', url });
    }
    throw new HttpError('تعذر الوصول إلى الموقع: ' + (/** @type {any} */ (error)?.message || 'خطأ شبكة'), {
      code: 'NETWORK',
      url
    });
  }

  const result = method === 'HEAD'
    ? { text: null, truncated: false, bytes: 0 }
    : await readCapped(response, maxBytes);

  return {
    url,
    status: response.status,
    headers: headersToObject(response.headers),
    body: result.text,
    truncated: result.truncated,
    bytes: result.bytes,
    elapsedMs: Date.now() - started
  };
}

/**
 * Request with a same-host redirect policy.
 * @param {string} url
 * @param {{
 *   method?: string,
 *   headers?: Record<string,string>,
 *   timeoutMs?: number,
 *   maxBytes?: number,
 *   maxRedirects?: number,
 *   allowCrossHostRedirect?: boolean,
 *   onRedirect?: (from: string, to: string, status: number) => void,
 *   fetchImpl?: typeof fetch
 * }} [options]
 * @returns {Promise<{url: string, finalUrl: string, status: number, headers: Record<string,string|string[]>, body: string|null, truncated: boolean, bytes: number, elapsedMs: number, redirects: {from: string, to: string, status: number}[], downgraded: boolean, blockedRedirect: string|null}>}
 */
export async function safeFetch(url, options = {}) {
  const {
    maxRedirects = 3,
    allowCrossHostRedirect = false,
    onRedirect,
    ...requestOptions
  } = options;

  /** @type {{from: string, to: string, status: number}[]} */
  const redirects = [];
  let current = url;
  let downgraded = false;
  const started = Date.now();

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const response = await requestOnce(current, requestOptions);
    const location = /** @type {string|undefined} */ (response.headers.location);

    if (response.status >= 300 && response.status < 400 && location) {
      let next;
      try {
        next = new URL(String(location), current);
      } catch {
        return {
          ...response,
          finalUrl: current,
          redirects,
          downgraded,
          blockedRedirect: null,
          elapsedMs: Date.now() - started
        };
      }
      if (next.protocol !== 'http:' && next.protocol !== 'https:') {
        return {
          ...response,
          finalUrl: current,
          redirects,
          downgraded,
          blockedRedirect: next.protocol,
          elapsedMs: Date.now() - started
        };
      }
      const sameHost = next.host.toLowerCase() === new URL(current).host.toLowerCase();
      if (!sameHost && !allowCrossHostRedirect) {
        return {
          ...response,
          finalUrl: current,
          redirects,
          downgraded,
          blockedRedirect: next.host,
          elapsedMs: Date.now() - started
        };
      }
      if (new URL(current).protocol === 'https:' && next.protocol === 'http:') downgraded = true;
      redirects.push({ from: current, to: next.toString(), status: response.status });
      onRedirect?.(current, next.toString(), response.status);
      current = next.toString();
      continue;
    }

    return {
      ...response,
      finalUrl: current,
      redirects,
      downgraded,
      blockedRedirect: null,
      elapsedMs: Date.now() - started
    };
  }

  throw new HttpError('عدد التحويلات (redirects) تجاوز الحد المسموح.', { code: 'TOO_MANY_REDIRECTS', url });
}

/**
 * Fetch text (HTML or JS) with the caps used across the scanner.
 * @param {string} url
 * @param {{maxBytes?: number, timeoutMs?: number, headers?: Record<string,string>, fetchImpl?: typeof fetch}} [options]
 */
export async function fetchText(url, options = {}) {
  const { maxBytes = 2 * 1024 * 1024, timeoutMs = 15000, headers = {}, fetchImpl } = options;
  return safeFetch(url, { maxBytes, timeoutMs, headers, fetchImpl });
}
