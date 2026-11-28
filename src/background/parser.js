/**
 * Streaming-friendly multi-format blocklist parser supporting:
 * - Plain domain lists (Phishing.Database, Phishing Army, URLhaus domains, HaGeZi domains)
 * - Hosts files (`0.0.0.0 domain`, `127.0.0.1 domain`, StevenBlack, MVPS, SomeoneWhoCares)
 * - Wildcard domain lists (`*.domain`, OISD)
 * - Adblock Plus / AdGuard DNS syntax (`||domain^`, `||domain^$modifiers`)
 */

import { isValidDomain, normalizeHost } from '../shared/constants.js';

const MAX_DOMAINS_PER_REPO = 250000;

/**
 * Parse raw text content of a remote blocklist repository into a deduplicated array of domains.
 * Strictly ignores path-specific URL rules, cosmetic rules, regex rules, and allow exceptions (@@)
 * so we never over-block entire legitimate root domains.
 *
 * @param {string} rawText
 * @returns {{ domains: string[], exceptions: string[] }}
 */
export function parseBlocklistText(rawText) {
  if (!rawText || typeof rawText !== 'string') {
    return { domains: [], exceptions: [] };
  }

  const domainSet = new Set();
  const exceptionSet = new Set();
  const len = rawText.length;
  let start = 0;

  while (start < len) {
    let end = rawText.indexOf('\n', start);
    if (end === -1) end = len;

    let line = rawText.slice(start, end).trim();
    start = end + 1;

    if (!line) continue;

    // Skip comments and metadata headers
    const firstChar = line.charCodeAt(0);
    if (
      firstChar === 35 /* # */ ||
      firstChar === 33 /* ! */ ||
      firstChar === 91 /* [ */ ||
      firstChar === 59 /* ; */
    ) {
      continue;
    }

    // Skip cosmetic / scriptlet / HTML filtering rules
    if (
      line.includes('##') ||
      line.includes('#@#') ||
      line.includes('#?#') ||
      line.includes('#$#')
    ) {
      continue;
    }

    // Strip inline hosts comments (`0.0.0.0 bad.com # comment`)
    const hashIdx = line.indexOf('#');
    if (hashIdx > 0) {
      line = line.slice(0, hashIdx).trim();
      if (!line) continue;
    }

    // Skip regex rules
    if (line.startsWith('/') && line.lastIndexOf('/') > 0) {
      continue;
    }

    // Handle Adblock Plus exception rules (`@@||example.com^`)
    let isException = false;
    if (line.startsWith('@@')) {
      isException = true;
      line = line.slice(2).trim();
    }

    // Handle Adblock Plus / AdGuard domain syntax (`||example.com^` or `||example.com^$third-party`)
    if (line.startsWith('||')) {
      let body = line.slice(2);
      const dollarIdx = body.indexOf('$');
      if (dollarIdx !== -1) {
        const modifiers = body.slice(dollarIdx + 1).toLowerCase();
        // Skip rules scoped only to specific paths/badfilter or cosmetic/removeparam rules
        if (modifiers.includes('badfilter') || modifiers.includes('removeparam')) {
          continue;
        }
        body = body.slice(0, dollarIdx);
      }

      // Remove trailing separator `^` or `^|`
      if (body.endsWith('^')) {
        body = body.slice(0, -1);
      } else if (body.endsWith('|')) {
        body = body.slice(0, -1);
      }

      // Skip path-specific rules (`||example.com/ads/banner.js`) or wildcard substrings
      if (!body || body.includes('/') || body.includes('*') || body.includes('?') || body.includes('^')) {
        continue;
      }

      const clean = normalizeHost(body);
      if (isValidDomain(clean)) {
        if (isException) {
          exceptionSet.add(clean);
        } else if (domainSet.size < MAX_DOMAINS_PER_REPO) {
          domainSet.add(clean);
        }
      }
      continue;
    }

    // Skip remaining ABP rule syntaxes that aren't clean domain rules
    if (isException || line.includes('$') || line.includes('*')) {
      // Allow simple wildcard prefix `*.domain.com`
      if (!isException && line.startsWith('*.') && !line.slice(2).includes('*') && !line.includes('/')) {
        const clean = normalizeHost(line.slice(2));
        if (isValidDomain(clean) && domainSet.size < MAX_DOMAINS_PER_REPO) {
          domainSet.add(clean);
        }
      }
      continue;
    }

    // Hosts format (`0.0.0.0 domain.com`, `127.0.0.1 domain.com`, `::1 domain.com`)
    if (
      line.startsWith('0.0.0.0') ||
      line.startsWith('127.0.0.1') ||
      line.startsWith('::1')
    ) {
      const parts = line.split(/\s+/);
      if (parts.length >= 2) {
        for (let i = 1; i < parts.length; i++) {
          const clean = normalizeHost(parts[i]);
          if (isValidDomain(clean) && domainSet.size < MAX_DOMAINS_PER_REPO) {
            domainSet.add(clean);
          }
        }
      }
      continue;
    }

    // Plain domain line (or bare `http(s)://domain` root entry)
    if (line.includes('://')) {
      try {
        const parsed = new URL(line);
        // Only treat as full-domain block if URL points to root (`/` or empty)
        if (parsed.pathname === '/' || parsed.pathname === '') {
          const clean = normalizeHost(parsed.hostname);
          if (isValidDomain(clean) && domainSet.size < MAX_DOMAINS_PER_REPO) {
            domainSet.add(clean);
          }
        }
      } catch {
        // Ignore malformed URL lines
      }
      continue;
    }

    // Reject path lines or whitespace-separated garbage
    if (line.includes('/') || /\s/.test(line)) {
      continue;
    }

    const clean = normalizeHost(line);
    if (isValidDomain(clean) && domainSet.size < MAX_DOMAINS_PER_REPO) {
      domainSet.add(clean);
    }
  }

  // Remove any feed-declared exceptions from parsed domains
  for (const ex of exceptionSet) {
    domainSet.delete(ex);
  }

  return {
    domains: Array.from(domainSet),
    exceptions: Array.from(exceptionSet)
  };
}
