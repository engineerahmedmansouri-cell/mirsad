// Version comparison for CVE range matching.
//
// Handles the shapes that actually show up in Server headers and asset
// filenames: "2.4.49", "8.1.2-0ubuntu1", "3.5.0-beta.2", "1.20.1". Anything it
// cannot parse returns null, and a null never matches a range. A scanner that
// guesses at versions produces false CVEs, which is worse than missing them.

/**
 * @param {string} value
 * @returns {{numbers: number[], prerelease: string}|null}
 */
export function parseVersion(value) {
  const text = String(value || '').trim().replace(/^v/i, '');
  if (!text) return null;
  const match = /^(\d+(?:\.\d+){0,3})(?:[-+~_]([0-9A-Za-z.\-]+))?/.exec(text);
  if (!match) return null;
  const numbers = match[1].split('.').map((part) => Number(part));
  while (numbers.length < 3) numbers.push(0);
  // A suffix only means "prerelease" when it looks like one. Distribution
  // suffixes ("-0ubuntu1", "-1.el9", "-alpine") are the same version, and
  // treating them as older would produce false CVE matches on patched servers.
  const suffix = match[2] || '';
  const prerelease = /^(alpha|beta|rc|pre|preview|dev|snapshot|a\d|b\d)/i.test(suffix) ? suffix : '';
  return { numbers, prerelease };
}

/**
 * @param {string} a
 * @param {string} b
 * @returns {number|null} -1, 0, 1, or null when either side is unparseable
 */
export function compareVersions(a, b) {
  const left = parseVersion(a);
  const right = parseVersion(b);
  if (!left || !right) return null;
  for (let i = 0; i < 3; i += 1) {
    if (left.numbers[i] > right.numbers[i]) return 1;
    if (left.numbers[i] < right.numbers[i]) return -1;
  }
  // A prerelease is older than the release it leads to.
  if (left.prerelease && !right.prerelease) return -1;
  if (!left.prerelease && right.prerelease) return 1;
  if (left.prerelease && right.prerelease) {
    if (left.prerelease === right.prerelease) return 0;
    return left.prerelease > right.prerelease ? 1 : -1;
  }
  return 0;
}

/**
 * @typedef {Object} VersionRange
 * @property {string} [gte]
 * @property {string} [gt]
 * @property {string} [lt]
 * @property {string} [lte]
 */

/**
 * @param {string} version
 * @param {VersionRange} range
 * @returns {boolean}
 */
export function satisfiesRange(version, range) {
  if (!range) return false;
  if (range.gte !== undefined) {
    const result = compareVersions(version, range.gte);
    if (result === null || result < 0) return false;
  }
  if (range.gt !== undefined) {
    const result = compareVersions(version, range.gt);
    if (result === null || result <= 0) return false;
  }
  if (range.lt !== undefined) {
    const result = compareVersions(version, range.lt);
    if (result === null || result >= 0) return false;
  }
  if (range.lte !== undefined) {
    const result = compareVersions(version, range.lte);
    if (result === null || result > 0) return false;
  }
  return true;
}

/**
 * True when the version falls in any of the entry's ranges.
 * @param {string} version
 * @param {VersionRange[]} ranges
 * @returns {boolean}
 */
export function matchesAnyRange(version, ranges) {
  if (!Array.isArray(ranges) || !ranges.length) return false;
  return ranges.some((range) => satisfiesRange(version, range));
}
