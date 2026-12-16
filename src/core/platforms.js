// Hosting platforms whose subdomains are handed out to customers.
//
// A site at <name>.workers.dev or <name>.vercel.app does not own its DNS zone:
// the platform does. The owner cannot publish a TXT record for SPF or DMARC on
// that name, and mail "from" it is not the owner's to authenticate. Reporting
// "SPF missing" there is a finding the owner can never close, which is exactly
// the kind of result this tool exists to avoid.
//
// The list is deliberately short and only holds suffixes that are a platform's
// own domain, not a customer's. A custom domain on any of these platforms is
// not matched: once the site is on its own domain, SPF and DMARC are the
// owner's job again.

const PLATFORM_SUFFIXES = [
  // Cloudflare
  'workers.dev',
  'pages.dev',
  'r2.dev',
  // Vercel, Netlify, Render, Fly, Heroku, Azure
  'vercel.app',
  'now.sh',
  'netlify.app',
  'netlify.com',
  'onrender.com',
  'fly.dev',
  'herokuapp.com',
  'azurewebsites.net',
  'cloudfront.net',
  // Static and code hosting
  'github.io',
  'gitlab.io',
  'pages.github.com',
  'surge.sh',
  'glitch.me',
  'replit.app',
  'repl.co',
  'deno.dev',
  'val.run',
  // Site builders
  'web.app',
  'firebaseapp.com',
  'blogspot.com',
  'wordpress.com',
  'wixsite.com',
  'weebly.com',
  'notion.site',
  'framer.app',
  'webflow.io',
  'carrd.co',
  // The host Ahmed's own sites sit on
  'deed.page'
];

/**
 * The platform that owns the DNS zone for this hostname, if any.
 * @param {string} hostname
 * @returns {{suffix: string, name: string}|null}
 */
export function platformFor(hostname) {
  const host = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
  if (!host) return null;
  for (const suffix of PLATFORM_SUFFIXES) {
    if (host === suffix || host.endsWith('.' + suffix)) {
      return { suffix, name: suffix };
    }
  }
  return null;
}
