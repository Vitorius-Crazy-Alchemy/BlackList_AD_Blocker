/**
 * Declarative Net Request (DNR) compiler & synchronizer for Zi: Web & AD Blocker.
 * Safely chunks large domain lists under Chrome/Firefox's 2KB-per-rule compiled limit
 * and stays within browser dynamic rule caps (`MAX_NUMBER_OF_DYNAMIC_RULES`).
 */

import {
  DEFAULT_SETTINGS,
  ext,
  isValidDomain,
  normalizeHost,
  RULE_ID_RANGES,
  STORAGE_KEYS,
  SUBRESOURCE_TYPES
} from '../shared/constants.js';
import { loadAdblockDomains } from './db.js';
import { getRepositories, getRepoSnapshotSafe } from './repo-sync-helpers.js';

const MAX_BYTES_PER_DNR_RULE = 920; // Keeps compiled DNR rule safely below 2KB limit
const DNR_IPC_BATCH_SIZE = 1000;

/**
 * Group domain strings into chunks whose combined UTF-8 JSON size stays under MAX_BYTES_PER_DNR_RULE.
 */
function chunkDomainsForDnr(domains, maxChunks) {
  const chunks = [];
  let current = [];
  let currentBytes = 0;

  for (const raw of domains) {
    if (chunks.length >= maxChunks) break;
    const d = normalizeHost(raw);
    if (!isValidDomain(d)) continue;

    // Account for quotes and comma separator in JSON representation
    const entryBytes = d.length + 3;
    if (current.length > 0 && currentBytes + entryBytes > MAX_BYTES_PER_DNR_RULE) {
      chunks.push(current);
      current = [d];
      currentBytes = entryBytes;
    } else {
      current.push(d);
      currentBytes += entryBytes;
    }
  }

  if (current.length > 0 && chunks.length < maxChunks) {
    chunks.push(current);
  }

  return chunks;
}

/**
 * Update static bundled rulesets based on global Brave-style shield toggles.
 */
export async function syncStaticRulesets(settings) {
  if (!ext.declarativeNetRequest?.updateEnabledRulesets) return;

  const shieldsOn = settings.shieldsEnabled !== false;
  const enableIds = [];
  const disableIds = [];

  if (shieldsOn && settings.blockAdsAndTrackers) {
    enableIds.push('rules_ads_trackers');
  } else {
    disableIds.push('rules_ads_trackers');
  }

  if (shieldsOn && settings.stripTrackingParams) {
    enableIds.push('rules_privacy_params');
  } else {
    disableIds.push('rules_privacy_params');
  }

  if (shieldsOn && settings.blockMaliciousSites) {
    enableIds.push('rules_malware_seed');
  } else {
    disableIds.push('rules_malware_seed');
  }

  if (shieldsOn && settings.upgradeHttps) {
    enableIds.push('rules_https_upgrade');
  } else {
    disableIds.push('rules_https_upgrade');
  }

  try {
    await ext.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: enableIds,
      disableRulesetIds: disableIds
    });
  } catch (err) {
    console.warn('[Zi] Failed updating static rulesets:', err);
  }
}

/**
 * Apply dynamic DNR rule diffs in safe IPC batch sizes.
 */
async function replaceDynamicRules(newRules) {
  const existing = await ext.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);

  // First remove existing dynamic rules in batches
  for (let i = 0; i < removeRuleIds.length; i += DNR_IPC_BATCH_SIZE) {
    const slice = removeRuleIds.slice(i, i + DNR_IPC_BATCH_SIZE);
    await ext.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: slice,
      addRules: []
    });
  }

  // Then add new dynamic rules in batches with fallback single-rule isolation on error
  for (let i = 0; i < newRules.length; i += DNR_IPC_BATCH_SIZE) {
    const slice = newRules.slice(i, i + DNR_IPC_BATCH_SIZE);
    try {
      await ext.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [],
        addRules: slice
      });
    } catch (err) {
      console.warn('[Zi] Batch rule registration fallback:', err);
      // Fallback: try smaller batches of 50 so one unexpected pattern never breaks the whole batch
      for (let j = 0; j < slice.length; j += 50) {
        const subSlice = slice.slice(j, j + 50);
        try {
          await ext.declarativeNetRequest.updateDynamicRules({
            removeRuleIds: [],
            addRules: subSlice
          });
        } catch {
          // Skip malformed sub-slice
        }
      }
    }
  }
}

/**
 * Build and register all dynamic DNR rules:
 * 1) Site Allowlist (`allowAllRequests`, priority 10000) for whitelisted/Shields-Down sites
 * 2) Custom User Blocklist (priority 5000)
 * 3) Live-synced Ad & Tracker domains from enabled repositories (priority 100)
 * 4) Live-synced Threat subresource domains from enabled repositories (priority 200)
 */
export async function syncDeclarativeRules({ adblockDomains = null, threatDomains = null } = {}) {
  const stored = await ext.storage.local.get([
    STORAGE_KEYS.SETTINGS,
    STORAGE_KEYS.SITE_OVERRIDES,
    STORAGE_KEYS.WHITELIST,
    STORAGE_KEYS.CUSTOM_BLOCKLIST,
    STORAGE_KEYS.TEMP_ALLOW
  ]);

  const settings = { ...DEFAULT_SETTINGS, ...(stored[STORAGE_KEYS.SETTINGS] || {}) };
  await syncStaticRulesets(settings);

  // If global Shields are disabled, clear all dynamic block rules immediately
  if (!settings.shieldsEnabled) {
    await replaceDynamicRules([]);
    return { activeDynamicRules: 0 };
  }

  const maxDynamic = ext.declarativeNetRequest.MAX_NUMBER_OF_DYNAMIC_RULES || 5000;
  // Reserve headroom for allowlist, custom blocklist, and aggressive rules
  const feedRuleBudget = Math.max(500, Math.min(maxDynamic - 2000, 12000));
  const adblockChunkBudget = Math.floor(feedRuleBudget * 0.65);
  const threatChunkBudget = Math.floor(feedRuleBudget * 0.35);

  const rules = [];

  // 1. Collect all allowlisted / Shields-Down domains (`allowAllRequests` priority 10000)
  const allowDomainsSet = new Set();
  const whitelist = Array.isArray(stored[STORAGE_KEYS.WHITELIST]) ? stored[STORAGE_KEYS.WHITELIST] : [];
  for (const d of whitelist) {
    const clean = normalizeHost(d);
    if (isValidDomain(clean)) allowDomainsSet.add(clean);
  }

  const tempAllow = stored[STORAGE_KEYS.TEMP_ALLOW] || {};
  const now = Date.now();
  for (const [domain, expiry] of Object.entries(tempAllow)) {
    if (expiry > now) {
      const clean = normalizeHost(domain);
      if (isValidDomain(clean)) allowDomainsSet.add(clean);
    }
  }

  const overrides = stored[STORAGE_KEYS.SITE_OVERRIDES] || {};
  for (const [domain, ov] of Object.entries(overrides)) {
    if (ov && (ov.shieldsEnabled === false || ov.protectionLevel === 'disabled' || ov.blockAdsAndTrackers === false)) {
      const clean = normalizeHost(domain);
      if (isValidDomain(clean)) allowDomainsSet.add(clean);
    }
  }

  const allowChunks = chunkDomainsForDnr(Array.from(allowDomainsSet), RULE_ID_RANGES.ALLOWLIST_MAX);
  allowChunks.forEach((domains, idx) => {
    rules.push({
      id: RULE_ID_RANGES.ALLOWLIST_START + idx,
      priority: 10000,
      action: { type: 'allowAllRequests' },
      condition: {
        requestDomains: domains,
        resourceTypes: ['main_frame', 'sub_frame']
      }
    });
  });

  // 2. Custom user-defined blocklist rules (priority 5000, subresources; main_frame handled via interstitial)
  const customBlock = Array.isArray(stored[STORAGE_KEYS.CUSTOM_BLOCKLIST])
    ? stored[STORAGE_KEYS.CUSTOM_BLOCKLIST]
    : [];
  const filteredCustomBlock = customBlock.filter((d) => !allowDomainsSet.has(normalizeHost(d)));
  const customChunks = chunkDomainsForDnr(filteredCustomBlock, RULE_ID_RANGES.CUSTOM_BLOCK_MAX);
  customChunks.forEach((domains, idx) => {
    rules.push({
      id: RULE_ID_RANGES.CUSTOM_BLOCK_START + idx,
      priority: 5000,
      action: { type: 'block' },
      condition: {
        requestDomains: domains,
        resourceTypes: SUBRESOURCE_TYPES
      }
    });
  });

  // 3. Dynamic Ad & Tracker rules from synced repositories
  if (settings.blockAdsAndTrackers) {
    const adList = Array.isArray(adblockDomains) ? adblockDomains : await loadAdblockDomains();
    const adChunks = chunkDomainsForDnr(adList, adblockChunkBudget);
    adChunks.forEach((domains, idx) => {
      rules.push({
        id: RULE_ID_RANGES.DYNAMIC_ADBLOCK_START + idx,
        priority: 100,
        action: { type: 'block' },
        condition: {
          requestDomains: domains,
          resourceTypes: SUBRESOURCE_TYPES
        }
      });
    });
  }

  // 4. Dynamic Threat subresource rules from synced blacklist repositories
  if (settings.blockMaliciousSites) {
    const threatList = Array.isArray(threatDomains)
      ? threatDomains
      : await loadCachedThreatDomains();
    const threatChunks = chunkDomainsForDnr(threatList, threatChunkBudget);
    threatChunks.forEach((domains, idx) => {
      rules.push({
        id: RULE_ID_RANGES.DYNAMIC_THREAT_START + idx,
        priority: 200,
        action: { type: 'block' },
        condition: {
          requestDomains: domains,
          resourceTypes: SUBRESOURCE_TYPES
        }
      });
    });
  }

  await replaceDynamicRules(rules);
  return { activeDynamicRules: rules.length };
}

/**
 * Collect threat domains from cached enabled blacklist repositories for DNR subresource blocking.
 */
async function loadCachedThreatDomains() {
  const repos = await getRepositories();
  const seen = new Set();
  for (const repo of repos) {
    if (!repo.enabled) continue;
    if (repo.category !== 'blacklist' && repo.category !== 'both') continue;
    const snap = await getRepoSnapshotSafe(repo.id);
    if (!snap || !snap.domainsText) continue;
    const lines = snap.domainsText.split('\n');
    for (const d of lines) {
      if (d) seen.add(d);
    }
  }
  return Array.from(seen);
}
