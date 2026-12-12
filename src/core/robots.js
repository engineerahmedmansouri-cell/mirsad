// robots.txt parsing and matching.
//
// Path probing is the one part of Mirsad that looks like crawling, so it asks
// robots.txt first and skips anything the site owner disallowed. Parsing is
// deliberately conservative: when a rule is ambiguous we treat the path as
// disallowed and say so in the report.

/**
 * @typedef {{type: 'allow'|'disallow', pattern: string}} RobotsRule
 * @typedef {{rules: RobotsRule[], sitemaps: string[], crawlDelay: number|null, groups: number, fetched: boolean, error: string|null}} RobotsPolicy
 */

/**
 * @param {string} text
 * @returns {RobotsPolicy}
 */
export function parseRobots(text) {
  const source = String(text || '');
  /** @type {RobotsPolicy} */
  const policy = {
    rules: [],
    sitemaps: [],
    crawlDelay: null,
    groups: 0,
    fetched: true,
    error: null
  };

  let inGroup = false;
  let groupApplies = false;

  for (const rawLine of source.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const field = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (field === 'user-agent') {
      const agent = value.toLowerCase();
      const appliesToUs = agent === '*' || agent.includes('mirsad');
      if (!inGroup) {
        policy.groups += 1;
        inGroup = true;
        groupApplies = appliesToUs;
      } else if (appliesToUs) {
        groupApplies = true;
      } else if (!groupApplies) {
        groupApplies = false;
      }
      continue;
    }

    if (field === 'sitemap') {
      policy.sitemaps.push(value);
      continue;
    }

    if (field === 'crawl-delay' && groupApplies) {
      const delay = Number(value);
      if (Number.isFinite(delay) && delay > 0) policy.crawlDelay = delay;
      continue;
    }

    if ((field === 'allow' || field === 'disallow') && groupApplies) {
      inGroup = true;
      if (!value) continue; // "Disallow:" with no value means "allow everything"
      policy.rules.push({ type: field, pattern: value });
    }
  }

  return policy;
}

/**
 * An empty policy for when robots.txt is missing or unreadable. Mirsad still
 * scans in that case, because robots.txt governs crawling, not auditing; the
 * report states that the file was absent.
 * @param {string|null} error
 * @returns {RobotsPolicy}
 */
export function emptyRobotsPolicy(error = null) {
  return { rules: [], sitemaps: [], crawlDelay: null, groups: 0, fetched: false, error };
}

/**
 * Convert one robots pattern into a matcher.
 * @param {string} pattern
 * @returns {RegExp}
 */
function patternToRegExp(pattern) {
  const anchored = pattern.endsWith('$');
  const body = anchored ? pattern.slice(0, -1) : pattern;
  const escaped = body
    .split('*')
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp('^' + escaped + (anchored ? '$' : ''));
}

/**
 * Longest-match wins, with Allow beating Disallow on a tie (the same rule the
 * major crawlers use).
 * @param {RobotsPolicy} policy
 * @param {string} pathAndQuery
 * @returns {{allowed: boolean, matched: string|null}}
 */
export function isPathAllowed(policy, pathAndQuery) {
  if (!policy || !policy.rules.length) return { allowed: true, matched: null };
  const target = pathAndQuery || '/';
  let best = null;
  let bestLength = -1;
  let bestIsAllow = true;

  for (const rule of policy.rules) {
    const matcher = patternToRegExp(rule.pattern);
    if (!matcher.test(target)) continue;
    const length = rule.pattern.replace(/\$$/, '').length;
    const isAllow = rule.type === 'allow';
    if (length > bestLength || (length === bestLength && isAllow && !bestIsAllow)) {
      best = rule.pattern;
      bestLength = length;
      bestIsAllow = isAllow;
    }
  }

  if (best === null) return { allowed: true, matched: null };
  return { allowed: bestIsAllow, matched: best };
}
