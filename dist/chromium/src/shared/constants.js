/**
 * Shared constants, cross-browser extension API wrapper, and domain utilities
 * for Zi: Web & AD Blocker (Chromium + Firefox MV3).
 */

export const ext = globalThis.browser ?? globalThis.chrome;

export const STORAGE_KEYS = {
  SETTINGS: 'zi_settings',
  SITE_OVERRIDES: 'zi_site_overrides',
  REPOSITORIES: 'zi_repositories',
  CUSTOM_BLOCKLIST: 'zi_custom_blocklist',
  WHITELIST: 'zi_whitelist',
  STATS: 'zi_stats',
  SYNC_META: 'zi_sync_meta',
  TAB_COUNTS: 'zi_tab_counts',
  TEMP_ALLOW: 'zi_temp_allow'
};

export const RULE_ID_RANGES = {
  ALLOWLIST_START: 10000,
  ALLOWLIST_MAX: 900,
  CUSTOM_BLOCK_START: 11000,
  CUSTOM_BLOCK_MAX: 900,
  AGGRESSIVE_START: 12000,
  AGGRESSIVE_MAX: 200,
  DYNAMIC_ADBLOCK_START: 20000,
  DYNAMIC_THREAT_START: 40000
};

export const ALARM_NAMES = {
  AUTO_UPDATE: 'zi_auto_update_repos'
};

export const DEFAULT_SETTINGS = {
  shieldsEnabled: true,
  defaultProtectionLevel: 'standard', // 'standard' | 'aggressive'
  blockAdsAndTrackers: true,
  blockMaliciousSites: true,
  cosmeticFiltering: true,
  aggressiveCosmetics: false,
  stripTrackingParams: true,
  upgradeHttps: false,
  autoUpdateHours: 12 // 6 | 12 | 24 | 0 (manual)
};

export const DEFAULT_STATS = {
  totalAdsBlocked: 0,
  totalThreatsBlocked: 0,
  totalCosmeticHidden: 0,
  totalParamsStripped: 0
};

export const SUBRESOURCE_TYPES = [
  'sub_frame',
  'stylesheet',
  'script',
  'image',
  'font',
  'object',
  'xmlhttprequest',
  'ping',
  'csp_report',
  'media',
  'websocket',
  'other'
];

// Stricter pattern for valid ASCII hostnames (including punycode xn-- labels).
const DOMAIN_REGEX = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Well-known public multi-part suffixes we must never block wholesale if accidentally listed.
const PROTECTED_TOP_DOMAINS = new Set([
  'localhost',
  'localdomain',
  'local',
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'net.br',
  'org.br',
  'com.cn',
  'edu.cn',
  'co.in',
  'com.mx',
  'com.tr',
  'co.za',
  'com.tw',
  'github.io',
  'githubusercontent.com',
  'gitlab.io',
  'pages.dev',
  'workers.dev',
  'herokuapp.com',
  'blogspot.com',
  'wordpress.com',
  'azurewebsites.net',
  'cloudfront.net',
  's3.amazonaws.com'
]);

/**
 * Normalize a raw hostname or URL string to a lowercase domain without port or leading dot.
 */
export function normalizeHost(input) {
  if (!input || typeof input !== 'string') return '';
  let host = input.trim().toLowerCase();
  if (host.includes('://')) {
    try {
      host = new URL(host).hostname.toLowerCase();
    } catch {
      return '';
    }
  }
  // Strip trailing dot, port, and leading wildcard or www.
  host = host.split('/')[0].split(':')[0].replace(/^\*+\./, '').replace(/\.+$/, '');
  return host;
}

/**
 * Validate whether a normalized domain is safe and syntactically valid to index/block.
 */
export function isValidDomain(domain) {
  if (!domain || domain.length < 4 || domain.length > 253) return false;
  if (PROTECTED_TOP_DOMAINS.has(domain)) return false;
  if (isPrivateOrLocalHost(domain)) return false;
  return DOMAIN_REGEX.test(domain);
}

/**
 * Detect localhost, IP literals, and internal hostnames so local dev environments aren't blocked.
 */
export function isPrivateOrLocalHost(host) {
  if (!host) return true;
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host.endsWith('.local') ||
    host.endsWith('.localhost') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa')
  ) {
    return true;
  }
  // Reject IPv4 and IPv6 literals from domain-level rules
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes(':')) return true;
  return false;
}

/**
 * Generate domain lookup chain from most specific to registrable parent:
 * e.g. "a.b.evil.com" -> ["a.b.evil.com", "b.evil.com", "evil.com"]
 */
export function extractDomainCandidates(hostname) {
  const clean = normalizeHost(hostname);
  if (!clean || isPrivateOrLocalHost(clean)) return [];
  const parts = clean.split('.');
  if (parts.length < 2) return [];
  const candidates = [];
  for (let i = 0; i <= parts.length - 2; i++) {
    const candidate = parts.slice(i).join('.');
    if (candidate && !PROTECTED_TOP_DOMAINS.has(candidate)) {
      candidates.push(candidate);
    }
  }
  return candidates;
}

/**
 * Format large counts cleanly for UI badges and counters.
 */
export function formatCount(num) {
  const n = Number(num) || 0;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}K`;
  return n.toLocaleString();
}

/**
 * Human-readable relative time formatter.
 */
export function timeAgo(timestamp) {
  if (!timestamp) return 'Never';
  const diffSec = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (diffSec < 60) return 'Just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDays = Math.floor(diffHr / 24);
  return `${diffDays}d ago`;
}
