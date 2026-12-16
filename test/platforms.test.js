import test from 'node:test';
import assert from 'node:assert/strict';
import { platformFor } from '../src/core/platforms.js';

test('a platform subdomain is recognised', () => {
  assert.equal(platformFor('sitr.darknexus.workers.dev').suffix, 'workers.dev');
  assert.equal(platformFor('dark-nexus-1982.deed.page').suffix, 'deed.page');
  assert.equal(platformFor('shop.vercel.app').suffix, 'vercel.app');
  assert.equal(platformFor('SITE.GitHub.IO').suffix, 'github.io');
});

test('a custom domain is not a platform, and a lookalike does not match', () => {
  assert.equal(platformFor('missheba.com'), null);
  assert.equal(platformFor('darknexus.dev'), null);
  assert.equal(platformFor('notworkers.dev'), null);
  assert.equal(platformFor(''), null);
});
