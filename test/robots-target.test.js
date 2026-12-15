import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRobots, isPathAllowed, emptyRobotsPolicy } from '../src/core/robots.js';
import { normalizeTarget, isBlockedAddress, parseIPv6, isBlockedHostname, TargetError } from '../src/core/net-address.js';

test('robots: a disallowed prefix is refused, an allowed exception wins', () => {
  const policy = parseRobots('User-agent: *\nDisallow: /admin/\nAllow: /admin/public\n');
  assert.equal(isPathAllowed(policy, '/admin/secret').allowed, false);
  assert.equal(isPathAllowed(policy, '/admin/public/page').allowed, true);
  assert.equal(isPathAllowed(policy, '/blog/post').allowed, true);
});

test('robots: an empty policy allows everything', () => {
  assert.equal(isPathAllowed(emptyRobotsPolicy(), '/anything').allowed, true);
});

test('robots: a rule for another bot is not applied to us', () => {
  const policy = parseRobots('User-agent: BadBot\nDisallow: /\n\nUser-agent: *\nDisallow: /private\n');
  assert.equal(isPathAllowed(policy, '/').allowed, true);
  assert.equal(isPathAllowed(policy, '/private/x').allowed, false);
});

test('private, loopback and link-local addresses are blocked', () => {
  for (const address of ['127.0.0.1', '10.1.2.3', '192.168.1.1', '172.16.0.1', '169.254.169.254', '::1', 'fe80::1', 'fc00::1']) {
    assert.equal(isBlockedAddress(address), true, address + ' should be blocked');
  }
  for (const address of ['93.184.216.34', '8.8.8.8', '2606:2800:220:1:248:1893:25c8:1946']) {
    assert.equal(isBlockedAddress(address), false, address + ' should be allowed');
  }
});

test('IPv6 parsing handles compressed forms and IPv4-mapped addresses', () => {
  assert.deepEqual(parseIPv6('::1'), [0, 0, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual(parseIPv6('::ffff:127.0.0.1'), [0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001]);
});

test('localhost and single-label names are blocked', () => {
  assert.equal(isBlockedHostname('localhost'), true);
  assert.equal(isBlockedHostname('router'), true);
  assert.equal(isBlockedHostname('example.com'), false);
});

test('the target is normalised to https when no scheme is given', () => {
  const target = normalizeTarget('example.com/path?x=1');
  assert.equal(target.origin, 'https://example.com');
  assert.equal(target.hostname, 'example.com');
  assert.equal(target.url.pathname, '/path');
});

test('credentials in the URL are stripped and reported', () => {
  const target = normalizeTarget('https://user:pass@example.com/');
  assert.equal(target.url.username, '');
  assert.ok(target.warnings.length === 1);
});

test('a private IP target is refused unless explicitly allowed', () => {
  assert.throws(() => normalizeTarget('http://127.0.0.1:8080/'), TargetError);
  const allowed = normalizeTarget('http://127.0.0.1:8080/', { allowPrivate: true });
  assert.equal(allowed.port, 8080);
});

test('a non-http scheme is refused', () => {
  assert.throws(() => normalizeTarget('ftp://example.com'), TargetError);
});

test('a target with whitespace or a control character is refused', () => {
  assert.throws(() => normalizeTarget('example.com\nrm -rf /'), TargetError);
});
