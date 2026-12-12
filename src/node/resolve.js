// Node-only DNS resolution, used to confirm a hostname does not point at a
// private address before any request is made.

import { lookup } from 'node:dns/promises';
import { isBlockedAddress } from '../core/net-address.js';

/**
 * Resolve every address a hostname has and report the blocked ones.
 * @param {string} hostname
 * @returns {Promise<{addresses: string[], blocked: string[]}>}
 */
export async function checkResolvedAddresses(hostname) {
  /** @type {{address: string, family: number}[]} */
  let records = [];
  try {
    records = await lookup(hostname, { all: true, verbatim: true });
  } catch {
    return { addresses: [], blocked: [] };
  }
  const addresses = records.map((record) => record.address);
  const blocked = addresses.filter((address) => isBlockedAddress(address));
  return { addresses, blocked };
}
