// What a shipped JavaScript bundle says about its own admin surface.
//
// This is a pointer, not a verdict. A scanner that cannot log in cannot tell
// whether the admin route is protected on the server: that question is answered
// by the server's own authorization check, which no HTTP response shows. What
// the bundle does show is that an admin surface exists and is public enough to
// be read by anyone. On a site where the admin login has no second factor, or
// where the admin functions trust the caller, that is where an attacker starts.
//
// Everything here is severity "info" and says what the reader must check
// themselves. It never claims a vulnerability it did not reproduce.

import { finding } from '../core/findings.js';

/** A hash route such as #/admin or #/admin/users. */
const HASH_ROUTE = /['"`]#\/admin(?:\/[a-z0-9_-]*)?['"`]/gi;
/** A path route such as '/admin' or "/admin/users". */
const PATH_ROUTE = /['"`]\/admin(?:\/[a-z0-9_-]*)?['"`]/gi;
/** Identifiers that name an administrative operation, such as admin_reset_student. */
const ADMIN_IDENTIFIER = /\badmin_[a-z0-9_]{3,}/gi;
/** A client-side role check. */
const ROLE_CHECK = /\b(?:is_?admin|isAdmin)\b|role\s*===?\s*['"`]admin['"`]/g;

/**
 * @param {string} source bundle text
 * @param {string} label the file the text came from, for the evidence line
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function scanAdminSurface(source, label) {
  const text = String(source || '');
  if (!text || text.length > 2 * 1024 * 1024) return [];

  const routes = new Set();
  for (const match of text.match(HASH_ROUTE) || []) routes.add(match.replace(/^['"`]|['"`]$/g, ''));
  for (const match of text.match(PATH_ROUTE) || []) routes.add(match.replace(/^['"`]|['"`]$/g, ''));

  const identifiers = new Set((text.match(ADMIN_IDENTIFIER) || []).map((value) => value.toLowerCase()));
  const roleChecks = (text.match(ROLE_CHECK) || []).length;

  const signals = routes.size + identifiers.size + (roleChecks ? 1 : 0);
  // One string can be a coincidence ("admin" in a comment). Two independent
  // kinds of admin wiring in the same bundle is a surface worth naming.
  if (signals < 2) return [];

  const parts = [];
  if (routes.size) parts.push(routes.size + ' مسار');
  if (identifiers.size) parts.push(identifiers.size + ' دالة إدارية');
  if (roleChecks) parts.push('فحص دور');

  return [
    finding('discovery.admin-surface', label + ' — ' + parts.join('، '), {
      file: label,
      routes: routes.size,
      identifiers: identifiers.size
    })
  ];
}
