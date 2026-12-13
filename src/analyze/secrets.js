// Secret detection in shipped JavaScript.
//
// Rules that matter more than the patterns themselves:
//   - The full secret is never returned, logged or written. Only a masked form
//     leaves this module.
//   - Input length is capped by the caller, and every pattern is bounded, so a
//     hostile bundle cannot make the scanner hang.
//   - A JWT is only reported when its payload says role=service_role; a public
//     anon key is not a finding.

import { finding } from '../core/findings.js';
import { maskSecret, cleanText } from '../core/text.js';
import { stripQuery } from '../core/urls.js';

/**
 * @typedef {{id: string, label: string, re: RegExp, test?: (value: string) => boolean}} SecretPattern
 */

/** @type {SecretPattern[]} */
export const PATTERNS = [
  {
    id: 'secrets.anthropic.key',
    label: 'مفتاح Anthropic',
    re: /\bsk-ant-[A-Za-z0-9_-]{20,120}\b/g
  },
  {
    id: 'secrets.openai.key',
    label: 'مفتاح OpenAI',
    re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,120}\b/g,
    test: (value) => !value.startsWith('sk-ant-')
  },
  {
    id: 'secrets.aws.access-key',
    label: 'AWS Access Key ID',
    re: /\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b/g
  },
  {
    id: 'secrets.stripe.secret-key',
    label: 'مفتاح Stripe السري',
    re: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,99}\b/g
  },
  {
    id: 'secrets.stripe.publishable',
    label: 'مفتاح Stripe العام',
    re: /\bpk_live_[0-9A-Za-z]{16,99}\b/g
  },
  {
    id: 'secrets.supabase.publishable',
    label: 'مفتاح Supabase العام',
    re: /\bsb_publishable_[A-Za-z0-9_-]{10,120}\b/g
  },
  {
    id: 'secrets.supabase.secret-key',
    label: 'مفتاح Supabase سري (sb_secret_)',
    re: /\bsb_secret_[A-Za-z0-9_-]{16,120}\b/g
  },
  {
    id: 'secrets.supabase.service-role',
    label: 'مفتاح Supabase بدور service_role',
    re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    test: (value) => {
      try {
        const payload = value.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
        const padded = payload + '='.repeat((4 - (payload.length % 4)) % 4);
        const decoded = atob(padded);
        return /"role"\s*:\s*"service_role"/.test(decoded);
      } catch {
        return false;
      }
    }
  },
  {
    id: 'secrets.github.token',
    label: 'توكن GitHub',
    re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,120}\b|\bgithub_pat_[A-Za-z0-9_]{40,200}\b/g
  },
  {
    id: 'secrets.slack.token',
    label: 'توكن Slack',
    re: /\bxox[abprs]-[A-Za-z0-9-]{10,120}\b/g
  },
  {
    id: 'secrets.google.api-key',
    label: 'مفتاح Google API',
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g
  },
  {
    id: 'secrets.private-key',
    label: 'مفتاح خاص',
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g
  }
];

/**
 * Shannon entropy in bits per character.
 * @param {string} value
 * @returns {number}
 */
export function entropy(value) {
  const text = String(value || '');
  if (!text) return 0;
  /** @type {Record<string, number>} */
  const counts = Object.create(null);
  for (const char of text) counts[char] = (counts[char] || 0) + 1;
  let bits = 0;
  for (const count of Object.values(counts)) {
    const p = count / text.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

const GENERIC_TOKEN = /[A-Za-z0-9+/_=-]{32,120}/g;
const KNOWN_HASH = /^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i;

/**
 * @typedef {Object} SecretHit
 * @property {string} id
 * @property {string} label
 * @property {string} masked
 * @property {string} source
 * @property {number} offset
 */

/**
 * Scan one text blob for secrets.
 * @param {string} text
 * @param {{source?: string, generic?: boolean, limit?: number}} [options]
 * @returns {SecretHit[]}
 */
export function scanSecrets(text, options = {}) {
  const source = stripQuery(options.source || '');
  const generic = options.generic !== false;
  const limit = options.limit ?? 200;
  const input = String(text || '').slice(0, 512 * 1024);
  /** @type {SecretHit[]} */
  const hits = [];
  const seen = new Set();

  const push = (id, label, value, offset) => {
    if (hits.length >= limit) return;
    const masked = maskSecret(value);
    const key = id + '|' + masked;
    if (seen.has(key)) return;
    seen.add(key);
    hits.push({ id, label, masked, source, offset });
  };

  for (const pattern of PATTERNS) {
    pattern.re.lastIndex = 0;
    let match;
    while ((match = pattern.re.exec(input))) {
      const value = match[0];
      if (pattern.test && !pattern.test(value)) continue;
      push(pattern.id, pattern.label, value, match.index);
    }
  }

  if (generic) {
    GENERIC_TOKEN.lastIndex = 0;
    let match;
    while ((match = GENERIC_TOKEN.exec(input))) {
      const value = match[0];
      if (value.length < 32) continue;
      if (KNOWN_HASH.test(value)) continue;
      if (!/[A-Z]/.test(value) || !/[a-z]/.test(value) || !/[0-9]/.test(value)) continue;
      if (entropy(value) < 4.2) continue;
      // Skip strings that are already covered by a named pattern.
      const alreadyNamed = PATTERNS.some((pattern) => {
        pattern.re.lastIndex = 0;
        return pattern.re.test(value);
      });
      if (alreadyNamed) continue;
      push('secrets.generic.high-entropy', 'نص عشوائي طويل يشبه مفتاحاً', value, match.index);
    }
  }

  return hits;
}

/**
 * Turn hits into findings.
 * @param {SecretHit[]} hits
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeSecrets(hits) {
  return hits.map((hit) =>
    finding(hit.id, cleanText(hit.label + ' داخل ' + hit.source + ' — ' + hit.masked), {
      label: hit.label,
      masked: hit.masked,
      source: hit.source
    })
  );
}
