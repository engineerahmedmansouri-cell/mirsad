// What a public data-store key in a shipped bundle lets an anonymous visitor do.
//
// A Supabase "publishable" key is meant to be public: it identifies the project,
// it is not a secret, and the site's own browser uses it. The security decision
// lives on the server, in row level security. When that is set up, an anonymous
// read comes back 401; when it is not, the same key reads the table.
//
// So this module asks one question and nothing else: with the site's own public
// key and no session at all, which tables answer a read, and how many rows does
// each one report? It counts rows with limit=0 and never fetches one.

import { finding } from '../core/findings.js';

const SUPABASE_HOST = /https:\/\/([a-z0-9]{15,40})\.supabase\.co/gi;
const PUBLISHABLE = /\b(sb_publishable_[A-Za-z0-9_-]{10,120})\b/;
const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

/**
 * Decode a JWT payload far enough to say whether it is the public anon key.
 * @param {string} token
 * @returns {string|null} the role, or null when it cannot be read
 */
function jwtRole(token) {
  try {
    const payload = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = payload + '='.repeat((4 - (payload.length % 4)) % 4);
    const decoded = Buffer.from(padded, 'base64').toString('utf8');
    const parsed = JSON.parse(decoded);
    return typeof parsed.role === 'string' ? parsed.role : null;
  } catch {
    return null;
  }
}

/**
 * Find a public data-store target in shipped JavaScript.
 * @param {string} text
 * @returns {{url: string, key: string, host: string}|null}
 */
export function findDataStore(text) {
  const source = String(text || '');
  if (!source) return null;
  const hostMatch = SUPABASE_HOST.exec(source);
  SUPABASE_HOST.lastIndex = 0;
  if (!hostMatch) return null;
  const host = hostMatch[1];
  const url = 'https://' + host + '.supabase.co';

  const publishable = PUBLISHABLE.exec(source);
  if (publishable) return { url, host, key: publishable[1] };

  // An older project ships the anon JWT instead. Only the anon role is public;
  // a service_role key is a different finding, reported by the secrets check.
  for (const token of source.match(JWT) || []) {
    if (jwtRole(token) === 'anon') return { url, host, key: token };
  }
  return null;
}

/**
 * Table names the bundle itself asks for: "/students?select=…" and "/games".
 * The data store's own table list is often closed to the public key (PostgREST
 * answers 401 on the OpenAPI root), while the rows are what the site reads, so
 * the names in the code are the honest starting point.
 * @param {string} text
 * @returns {string[]}
 */
export function findTableNames(text) {
  const source = String(text || '');
  /** @type {Set<string>} */
  const names = new Set();
  const patterns = [
    /\/rest\/v1\/([a-z][a-z0-9_]{1,40})/g,
    /['"`]\/([a-z][a-z0-9_]{2,40})\?/g,
    /['"`]\/([a-z][a-z0-9_]{2,40})['"`]/g
  ];
  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(source))) {
      const name = match[1];
      if (/^(api|rest|rpc|auth|storage|assets|static|fonts|images|js|css|v1|v2)$/.test(name)) continue;
      names.add(name);
    }
  }
  return [...names];
}

/**
 * @typedef {Object} DataStoreProbe
 * @property {string} host
 * @property {number} checked how many tables were asked about
 * @property {{name: string, rows: number}[]} readable tables that answered an anonymous read
 */

// Table names that hold people or money. A name is not proof, which is why the
// finding says what it saw and leaves the judgement to the owner; but a readable
// table called students or payments is worth a much louder line than games.
const SENSITIVE = /(^|_)(student|students|user|users|account|accounts|admin|admins|staff|teacher|teachers|parent|parents|customer|customers|member|members|employee|employees|exam|exams|grade|grades|result|results|submission|submissions|score|scores|attendance|message|messages|chat|chats|conversation|conversations|order|orders|payment|payments|invoice|invoices|phone|phones|contact|contacts|lead|leads|booking|bookings|appointment|appointments|ticket|tickets|session|sessions|token|tokens|secret|secrets|credential|credentials|password|passwords)(_|$)/i;

/**
 * @param {DataStoreProbe} probe
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeDatastore(probe) {
  if (!probe || !probe.readable || !probe.readable.length) return [];
  const findings = [];
  const named = probe.readable.slice(0, 6).map((table) => table.name + ' (' + table.rows + ')');
  const more = probe.readable.length > 6 ? ' و' + (probe.readable.length - 6) + ' غيرهم' : '';
  const refused = Math.max(0, (probe.checked || 0) - probe.readable.length);

  findings.push(
    finding('data.anon-read', probe.host + ' — ' + named.join('، ') + more, {
      host: probe.host,
      tables: probe.readable.length,
      checked: probe.checked || probe.readable.length,
      refused,
      rows: probe.readable.reduce((sum, table) => sum + table.rows, 0),
      names: probe.readable.map((table) => table.name).join('، ')
    })
  );

  const sensitive = probe.readable.filter((table) => SENSITIVE.test(table.name));
  if (sensitive.length) {
    findings.push(
      finding(
        'data.anon-read.sensitive',
        probe.host + ' — ' + sensitive.slice(0, 6).map((table) => table.name + ' (' + table.rows + ')').join('، '),
        {
          host: probe.host,
          tables: sensitive.length,
          names: sensitive.map((table) => table.name + ' (' + table.rows + ')').join('، ')
        }
      )
    );
  }
  return findings;
}
