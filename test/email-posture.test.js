import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEmail } from '../src/analyze/email.js';
import { catalog } from '../src/content/index.js';

const EMPTY = { ok: true, records: [], error: null };

test('a missing SPF and DMARC on the apex is reported as missing', () => {
  const findings = analyzeEmail({
    domain: 'example.com',
    spf: EMPTY,
    dmarc: EMPTY,
    dkim: { checked: [], found: [] },
    dnssec: { signed: true, error: null }
  });
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('email.spf.missing'));
  assert.ok(ids.includes('email.dmarc.missing'));
});

test('a subdomain under a zone that already has SPF and DMARC gets a note, not a finding', () => {
  const findings = analyzeEmail({
    domain: 'shop.example.com',
    spf: EMPTY,
    dmarc: EMPTY,
    dkim: { checked: [], found: [] },
    dnssec: { signed: true, error: null },
    parent: {
      domain: 'example.com',
      spf: { ok: true, records: ['v=spf1 include:_spf.example.com -all'], error: null },
      dmarc: { ok: true, records: ['v=DMARC1; p=reject'], error: null }
    }
  });
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('email.spf.parent-policy'));
  assert.ok(ids.includes('email.dmarc.parent-policy'));
  assert.ok(!ids.includes('email.spf.missing'));
  assert.ok(!ids.includes('email.dmarc.missing'));
  for (const finding of findings) assert.equal(catalog[finding.id].severity, 'info');
});

test('DKIM absence from guessed selectors is not reported', () => {
  const findings = analyzeEmail({
    domain: 'example.com',
    spf: { ok: true, records: ['v=spf1 -all'], error: null },
    dmarc: { ok: true, records: ['v=DMARC1; p=reject; rua=mailto:d@example.com'], error: null },
    dkim: { checked: ['default', 'google'], found: [] },
    dnssec: { signed: true, error: null }
  });
  assert.ok(!findings.some((finding) => finding.id === 'email.dkim.not-found'));
});

test('every email finding has catalog text', () => {
  const findings = analyzeEmail({
    domain: 'example.com',
    spf: { ok: true, records: ['v=spf1 +all'], error: null },
    dmarc: { ok: true, records: ['v=DMARC1; p=none'], error: null },
    dkim: { checked: [], found: [] },
    dnssec: { signed: false, error: null }
  });
  for (const finding of findings) assert.ok(catalog[finding.id], 'missing catalog entry for ' + finding.id);
});

test('a hostname on a hosting platform gets a note, not a finding it cannot fix', () => {
  const findings = analyzeEmail({
    domain: 'sitr.darknexus.workers.dev',
    spf: EMPTY,
    dmarc: EMPTY,
    dkim: { checked: [], found: [] },
    dnssec: { signed: false, error: null },
    platform: { suffix: 'workers.dev', name: 'workers.dev' }
  });
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('email.spf.platform-managed'));
  assert.ok(ids.includes('email.dmarc.platform-managed'));
  assert.ok(!ids.includes('email.spf.missing'));
  assert.ok(!ids.includes('email.dmarc.missing'));
  const platformFindings = findings.filter((finding) => finding.id.includes('platform-managed'));
  for (const finding of platformFindings) {
    assert.equal(catalog[finding.id].severity, 'info');
    assert.equal(finding.params.platform, 'workers.dev');
  }
});

test('a custom domain is still told when SPF and DMARC are missing', () => {
  const findings = analyzeEmail({
    domain: 'missheba.com',
    spf: EMPTY,
    dmarc: EMPTY,
    dkim: { checked: [], found: [] },
    dnssec: { signed: true, error: null },
    platform: null
  });
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('email.spf.missing'));
  assert.ok(ids.includes('email.dmarc.missing'));
  assert.ok(!ids.includes('email.spf.platform-managed'));
});
