// The anonymous-read probe.
//
// One request for the table list, then one count-only request per table. No
// session, no cookie, no token beyond the public key the site itself ships.
// Rows are never fetched: every read asks for zero rows and only reads the
// count that comes back in Content-Range.

/**
 * @param {{url: string, key: string}} target
 * @param {{request: (url: string, init: {headers: Record<string,string>}) => Promise<{status: number, headers: Record<string,string>, body: string|null}>, maxTables?: number}} options
 * @returns {Promise<{host: string, checked: number, readable: {name: string, rows: number}[]}>}
 */
export async function probeAnonRead(target, { request, maxTables = 20, names: candidates = [] }) {
  const host = new URL(target.url).host;
  const auth = {
    apikey: target.key,
    authorization: 'Bearer ' + target.key,
    accept: 'application/json'
  };

  const empty = { host, checked: 0, readable: [] };
  /** @type {string[]} */
  let names = (candidates || []).filter((name) => /^[a-z_][a-z0-9_]{0,40}$/.test(name));

  if (!names.length) {
    // Fall back to the store's own table list, which many projects close to the
    // public key. A closed root is not an error: there is simply nothing to ask.
    const root = await request(target.url + '/rest/v1/', { headers: auth });
    if (root.status < 200 || root.status >= 300 || !root.body) return empty;
    try {
      const spec = JSON.parse(root.body);
      names = Object.keys(spec.definitions || spec.components?.schemas || {}).sort();
    } catch {
      return empty;
    }
    names = names.filter((name) => /^[a-z_][a-z0-9_]{0,40}$/.test(name));
  }
  names = [...new Set(names)].slice(0, maxTables);

  const readable = [];
  for (const name of names) {
    const response = await request(target.url + '/rest/v1/' + encodeURIComponent(name) + '?select=*&limit=0', {
      headers: { ...auth, prefer: 'count=exact', range: '0-0' }
    });
    if (response.status < 200 || response.status >= 300) continue;
    const range = String(response.headers['content-range'] || '');
    const total = /\/(\d+)\s*$/.exec(range);
    readable.push({ name, rows: total ? Number(total[1]) : 0 });
  }
  return { host, checked: names.length, readable };
}
