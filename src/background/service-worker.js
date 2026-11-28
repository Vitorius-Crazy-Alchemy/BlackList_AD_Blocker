/**
 * Background Service Worker / Event Page for Zi: Web & AD Blocker.
 * Coordinates:
 * - Multi-repository blacklist & adblock updates (5+ safe repositories + custom feeds)
 * - Fast Bloom filter + IndexedDB main-frame malicious URL interception
 * - Brave-inspired Shields per-site & global protection controls
 * - Declarative Net Request dynamic & static rule synchronization
 * - Live per-tab blocked counters & toolbar badge updates
 */

import {
  ALARM_NAMES,
  DEFAULT_SETTINGS,
  DEFAULT_STATS,
  ext,
  extractDomainCandidates,
  isPrivateOrLocalHost,
  isValidDomain,
  normalizeHost,
  STORAGE_KEYS
} from '../shared/constants.js';
import { DEFAULT_REPOSITORIES } from '../shared/repos.js';
import { findThreatMatch, loadThreatBloom } from './db.js';
import { syncDeclarativeRules } from './dnr-sync.js';
import {
  getRepositories,
  rebuildIndexFromCache,
  removeRepositoryById,
  saveRepositories,
  syncAllRepositories
} from './repo-updater.js';

let cachedBloom = null;
let syncInProgress = false;
let syncProgressState = { syncing: false, completed: 0, total: 0, currentName: '' };

// Per-tab blocked breakdown in session/memory (`tabId -> { ads, threats, cosmetic, params }`)
const tabStats = new Map();

function getOrCreateTabStats(tabId) {
  if (!tabStats.has(tabId)) {
    tabStats.set(tabId, { ads: 0, threats: 0, cosmetic: 0, params: 0 });
  }
  return tabStats.get(tabId);
}

async function getSettings() {
  const res = await ext.storage.local.get(STORAGE_KEYS.SETTINGS);
  return { ...DEFAULT_SETTINGS, ...(res[STORAGE_KEYS.SETTINGS] || {}) };
}

async function getStats() {
  const res = await ext.storage.local.get(STORAGE_KEYS.STATS);
  return { ...DEFAULT_STATS, ...(res[STORAGE_KEYS.STATS] || {}) };
}

async function incrementStats(delta) {
  const stats = await getStats();
  if (delta.ads) stats.totalAdsBlocked += delta.ads;
  if (delta.threats) stats.totalThreatsBlocked += delta.threats;
  if (delta.cosmetic) stats.totalCosmeticHidden += delta.cosmetic;
  if (delta.params) stats.totalParamsStripped += delta.params;
  await ext.storage.local.set({ [STORAGE_KEYS.STATS]: stats });
}

/**
 * Configure native DNR badge counter (Chrome) or fallback manual badge updates (Firefox).
 */
async function updateActionBadge(settings, tabId = null) {
  const shieldsOn = settings.shieldsEnabled !== false;
  if (!shieldsOn) {
    try {
      if (ext.declarativeNetRequest?.setExtensionActionOptions) {
        await ext.declarativeNetRequest.setExtensionActionOptions({
          displayActionCountAsBadgeText: false
        });
      }
      await ext.action.setBadgeBackgroundColor({ color: '#64748b' });
      await ext.action.setBadgeText({ text: 'OFF' });
    } catch {
      // Ignore badge errors on restricted tabs
    }
    return;
  }

  try {
    await ext.action.setBadgeBackgroundColor({ color: '#ff5500' });
    if (ext.declarativeNetRequest?.setExtensionActionOptions) {
      await ext.declarativeNetRequest.setExtensionActionOptions({
        displayActionCountAsBadgeText: true
      });
    } else if (tabId != null && tabId >= 0) {
      const counts = tabStats.get(tabId);
      const total = counts ? counts.ads + counts.threats + counts.cosmetic + counts.params : 0;
      await ext.action.setBadgeText({
        tabId,
        text: total > 0 ? String(total > 999 ? '999+' : total) : ''
      });
    } else {
      await ext.action.setBadgeText({ text: '' });
    }
  } catch {
    // Ignore badge API differences across browsers
  }
}

/**
 * Ensure initial defaults exist in storage and schedule periodic repository updates.
 */
async function ensureInitialized() {
  const existing = await ext.storage.local.get([
    STORAGE_KEYS.SETTINGS,
    STORAGE_KEYS.REPOSITORIES,
    STORAGE_KEYS.STATS,
    STORAGE_KEYS.WHITELIST,
    STORAGE_KEYS.CUSTOM_BLOCKLIST
  ]);

  const updates = {};
  if (!existing[STORAGE_KEYS.SETTINGS]) {
    updates[STORAGE_KEYS.SETTINGS] = DEFAULT_SETTINGS;
  }
  if (!Array.isArray(existing[STORAGE_KEYS.REPOSITORIES]) || existing[STORAGE_KEYS.REPOSITORIES].length === 0) {
    updates[STORAGE_KEYS.REPOSITORIES] = DEFAULT_REPOSITORIES;
  }
  if (!existing[STORAGE_KEYS.STATS]) {
    updates[STORAGE_KEYS.STATS] = DEFAULT_STATS;
  }
  if (!Array.isArray(existing[STORAGE_KEYS.WHITELIST])) {
    updates[STORAGE_KEYS.WHITELIST] = [];
  }
  if (!Array.isArray(existing[STORAGE_KEYS.CUSTOM_BLOCKLIST])) {
    updates[STORAGE_KEYS.CUSTOM_BLOCKLIST] = [];
  }

  if (Object.keys(updates).length > 0) {
    await ext.storage.local.set(updates);
  }

  const settings = { ...DEFAULT_SETTINGS, ...(existing[STORAGE_KEYS.SETTINGS] || {}) };
  await configureAutoUpdateAlarm(settings.autoUpdateHours);
  await updateActionBadge(settings);

  if (!cachedBloom) {
    cachedBloom = await loadThreatBloom().catch(() => null);
  }
}

async function configureAutoUpdateAlarm(hours) {
  try {
    await ext.alarms.clear(ALARM_NAMES.AUTO_UPDATE);
    const numHours = Number(hours) || 0;
    if (numHours > 0) {
      await ext.alarms.create(ALARM_NAMES.AUTO_UPDATE, {
        periodInMinutes: Math.max(60, numHours * 60)
      });
    }
  } catch (err) {
    console.warn('[Zi] Alarm setup warning:', err);
  }
}

/**
 * Execute full repository download + DB indexing + DNR synchronization.
 */
async function runFullSync() {
  if (syncInProgress) {
    return { skipped: true, reason: 'Sync already in progress' };
  }
  syncInProgress = true;
  syncProgressState = { syncing: true, completed: 0, total: 0, currentName: 'Initializing...' };

  try {
    const summary = await syncAllRepositories((progress) => {
      syncProgressState = { syncing: true, ...progress };
      ext.runtime
        .sendMessage({ type: 'SYNC_PROGRESS', progress: syncProgressState })
        .catch(() => {});
    });

    cachedBloom = summary.bloom;
    await syncDeclarativeRules({
      adblockDomains: summary.adblockDomains,
      threatDomains: summary.threatSubresourceDomains
    });

    const settings = await getSettings();
    await updateActionBadge(settings);
    return {
      skipped: false,
      threatCount: summary.threatCount,
      adblockCount: summary.adblockCount,
      syncMeta: summary.syncMeta,
      results: summary.results
    };
  } finally {
    syncInProgress = false;
    syncProgressState = { syncing: false, completed: 0, total: 0, currentName: '' };
    ext.runtime
      .sendMessage({ type: 'SYNC_COMPLETE' })
      .catch(() => {});
  }
}

/**
 * Compute effective shield configuration for a specific URL or hostname.
 */
async function getEffectiveSiteState(urlOrHost) {
  let cleanHost = '';
  let isWebPage = false;

  if (typeof urlOrHost === 'string') {
    const trimmed = urlOrHost.trim();
    if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
      isWebPage = true;
      cleanHost = normalizeHost(trimmed);
    } else if (trimmed && !trimmed.includes('://')) {
      cleanHost = normalizeHost(trimmed);
      isWebPage = Boolean(cleanHost);
    }
  }

  const stored = await ext.storage.local.get([
    STORAGE_KEYS.SETTINGS,
    STORAGE_KEYS.SITE_OVERRIDES,
    STORAGE_KEYS.WHITELIST,
    STORAGE_KEYS.TEMP_ALLOW
  ]);

  const settings = { ...DEFAULT_SETTINGS, ...(stored[STORAGE_KEYS.SETTINGS] || {}) };
  const overrides = stored[STORAGE_KEYS.SITE_OVERRIDES] || {};
  const whitelist = Array.isArray(stored[STORAGE_KEYS.WHITELIST]) ? stored[STORAGE_KEYS.WHITELIST] : [];
  const tempAllow = stored[STORAGE_KEYS.TEMP_ALLOW] || {};

  const candidates = cleanHost ? extractDomainCandidates(cleanHost) : [];
  const isWhitelisted = candidates.some((c) => whitelist.includes(c));
  const now = Date.now();
  const isTempAllowed = candidates.some((c) => (tempAllow[c] || 0) > now);

  const siteOverride = cleanHost ? overrides[cleanHost] || {} : {};
  const siteShieldsOn =
    settings.shieldsEnabled &&
    !isWhitelisted &&
    siteOverride.shieldsEnabled !== false &&
    siteOverride.protectionLevel !== 'disabled';

  const protectionLevel = !siteShieldsOn
    ? 'disabled'
    : siteOverride.protectionLevel || settings.defaultProtectionLevel || 'standard';

  return {
    isWebPage,
    hostname: cleanHost,
    globalShieldsOn: settings.shieldsEnabled,
    siteShieldsOn,
    isWhitelisted,
    isTempAllowed,
    protectionLevel,
    aggressive: protectionLevel === 'aggressive',
    blockAdsAndTrackers:
      siteShieldsOn && (siteOverride.blockAdsAndTrackers ?? settings.blockAdsAndTrackers),
    blockMaliciousSites:
      siteShieldsOn && !isTempAllowed && (siteOverride.blockMaliciousSites ?? settings.blockMaliciousSites),
    cosmeticFiltering:
      siteShieldsOn && (siteOverride.cosmeticFiltering ?? settings.cosmeticFiltering),
    aggressiveCosmetics:
      siteShieldsOn &&
      (protectionLevel === 'aggressive' ||
        (siteOverride.aggressiveCosmetics ?? settings.aggressiveCosmetics)),
    stripTrackingParams: settings.shieldsEnabled && settings.stripTrackingParams,
    upgradeHttps: settings.shieldsEnabled && settings.upgradeHttps
  };
}

/**
 * Check if a main-frame URL targets a blacklisted site (from custom blacklist or 5+ threat repos).
 */
async function checkAndBlockMainFrame(tabId, url) {
  if (!url || (!url.startsWith('http://') && !url.startsWith('https://'))) return;
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    return;
  }

  const host = normalizeHost(parsedUrl.hostname);
  if (!host || isPrivateOrLocalHost(host)) return;

  const effective = await getEffectiveSiteState(host);
  if (!effective.blockMaliciousSites) return;

  const candidates = extractDomainCandidates(host);
  if (candidates.length === 0) return;

  // Check user's custom blacklist first
  const customData = await ext.storage.local.get(STORAGE_KEYS.CUSTOM_BLOCKLIST);
  const customList = Array.isArray(customData[STORAGE_KEYS.CUSTOM_BLOCKLIST])
    ? customData[STORAGE_KEYS.CUSTOM_BLOCKLIST]
    : [];

  let matchedDomain = candidates.find((c) => customList.includes(c)) || null;
  let matchedSourceNames = [];

  if (matchedDomain) {
    matchedSourceNames = ['Custom User Blacklist'];
  } else {
    if (!cachedBloom) {
      cachedBloom = await loadThreatBloom().catch(() => null);
    }

    // Fast Bloom filter check (~0.005ms); only query IndexedDB when Bloom indicates possible hit
    const maybeThreat = cachedBloom
      ? candidates.some((c) => cachedBloom.mightContain(c))
      : true;

    if (maybeThreat) {
      const match = await findThreatMatch(candidates).catch(() => null);
      if (match) {
        matchedDomain = match.domain;
        const repos = await getRepositories();
        const repoMap = new Map(repos.map((r) => [r.id, r.name]));
        matchedSourceNames = match.repoIds.map((id) => repoMap.get(id) || id);
      }
    }
  }

  if (!matchedDomain) return;

  const counts = getOrCreateTabStats(tabId);
  counts.threats += 1;
  await incrementStats({ threats: 1 });

  const blockedPage = new URL(ext.runtime.getURL('src/blocked/blocked.html'));
  blockedPage.searchParams.set('url', url);
  blockedPage.searchParams.set('domain', matchedDomain);
  blockedPage.searchParams.set('sources', matchedSourceNames.join(' | '));

  try {
    await ext.tabs.update(tabId, { url: blockedPage.toString() });
  } catch {
    // Tab may have closed mid-navigation
  }
}

// --- Lifecycle & Event Listeners ---

ext.runtime.onInstalled.addListener(async () => {
  await ensureInitialized();
  await syncDeclarativeRules();

  // Trigger automatic initial sync from the 5+ repositories if never synced yet
  const metaRes = await ext.storage.local.get(STORAGE_KEYS.SYNC_META);
  if (!metaRes[STORAGE_KEYS.SYNC_META]?.lastSyncAt) {
    runFullSync().catch((err) => console.warn('[Zi] Initial repo sync error:', err));
  }
});

ext.runtime.onStartup.addListener(async () => {
  await ensureInitialized();
  await syncDeclarativeRules();
});

ext.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAMES.AUTO_UPDATE) {
    runFullSync().catch((err) => console.warn('[Zi] Scheduled sync failed:', err));
  }
});

ext.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0 || details.tabId < 0) return;
  // Reset per-tab counter when top-level page navigates to a normal HTTP(S) URL
  if (details.url.startsWith('http://') || details.url.startsWith('https://')) {
    tabStats.set(details.tabId, { ads: 0, threats: 0, cosmetic: 0, params: 0 });
  }
  checkAndBlockMainFrame(details.tabId, details.url);
});

ext.tabs.onRemoved.addListener((tabId) => {
  tabStats.delete(tabId);
});

// Track matched DNR rules in real time when feedback debug event is available
if (ext.declarativeNetRequest?.onRuleMatchedDebug) {
  ext.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    const tabId = info?.request?.tabId;
    const rule = info?.rule;
    if (!rule || tabId == null || tabId < 0) return;

    const counts = getOrCreateTabStats(tabId);
    if (rule.rulesetId === 'rules_privacy_params' && rule.ruleId === 1) {
      counts.params += 1;
      incrementStats({ params: 1 }).catch(() => {});
    } else if (rule.rulesetId === 'rules_malware_seed' || rule.ruleId >= 40000) {
      counts.threats += 1;
      incrementStats({ threats: 1 }).catch(() => {});
    } else {
      counts.ads += 1;
      incrementStats({ ads: 1 }).catch(() => {});
    }
  });
}

// --- Message API for Popup, Dashboard, Interstitial & Content Script ---

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then((result) => sendResponse({ ok: true, data: result }))
    .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
  return true;
});

async function handleMessage(message, sender) {
  switch (message?.type) {
    case 'GET_POPUP_STATE': {
      const tabId = message.tabId;
      const effective = await getEffectiveSiteState(message.url || '');
      const settings = await getSettings();
      const stats = await getStats();
      const syncRes = await ext.storage.local.get(STORAGE_KEYS.SYNC_META);
      const repos = await getRepositories();

      let tabCounts = tabId >= 0 ? tabStats.get(tabId) : null;
      if (!tabCounts) {
        tabCounts = { ads: 0, threats: 0, cosmetic: 0, params: 0 };
      }

      // Query DNR matched rules count for this tab if feedback API permits
      let dnrMatchedCount = 0;
      if (tabId >= 0 && ext.declarativeNetRequest?.getMatchedRules) {
        try {
          const matched = await ext.declarativeNetRequest.getMatchedRules({ tabId });
          dnrMatchedCount = matched?.rulesMatchedInfo?.length || 0;
        } catch {
          dnrMatchedCount = 0;
        }
      }

      const combinedAds = Math.max(tabCounts.ads, dnrMatchedCount);
      return {
        effective,
        settings,
        stats,
        syncMeta: syncRes[STORAGE_KEYS.SYNC_META] || null,
        syncProgress: syncProgressState,
        enabledRepoCount: repos.filter((r) => r.enabled).length,
        tabCounts: {
          ...tabCounts,
          ads: combinedAds,
          total: combinedAds + tabCounts.threats + tabCounts.cosmetic + tabCounts.params
        }
      };
    }

    case 'SET_SITE_SHIELD': {
      const host = normalizeHost(message.hostname);
      if (!host) throw new Error('Invalid hostname');
      const res = await ext.storage.local.get(STORAGE_KEYS.SITE_OVERRIDES);
      const overrides = res[STORAGE_KEYS.SITE_OVERRIDES] || {};
      overrides[host] = {
        ...(overrides[host] || {}),
        ...message.patch
      };
      await ext.storage.local.set({ [STORAGE_KEYS.SITE_OVERRIDES]: overrides });
      await syncDeclarativeRules();
      return getEffectiveSiteState(host);
    }

    case 'SET_GLOBAL_SETTINGS': {
      const current = await getSettings();
      const next = { ...current, ...(message.patch || {}) };
      await ext.storage.local.set({ [STORAGE_KEYS.SETTINGS]: next });
      if (message.patch?.autoUpdateHours !== undefined) {
        await configureAutoUpdateAlarm(next.autoUpdateHours);
      }
      await syncDeclarativeRules();
      await updateActionBadge(next);
      return next;
    }

    case 'SYNC_REPOS_NOW': {
      return runFullSync();
    }

    case 'GET_FULL_STATE': {
      const [settings, repos, stats, stored, dynamicRules] = await Promise.all([
        getSettings(),
        getRepositories(),
        getStats(),
        ext.storage.local.get([
          STORAGE_KEYS.WHITELIST,
          STORAGE_KEYS.CUSTOM_BLOCKLIST,
          STORAGE_KEYS.SYNC_META,
          STORAGE_KEYS.SITE_OVERRIDES
        ]),
        ext.declarativeNetRequest.getDynamicRules().catch(() => [])
      ]);

      return {
        settings,
        repos,
        stats,
        whitelist: stored[STORAGE_KEYS.WHITELIST] || [],
        customBlocklist: stored[STORAGE_KEYS.CUSTOM_BLOCKLIST] || [],
        syncMeta: stored[STORAGE_KEYS.SYNC_META] || null,
        siteOverrides: stored[STORAGE_KEYS.SITE_OVERRIDES] || {},
        syncProgress: syncProgressState,
        activeDynamicRuleCount: dynamicRules.length
      };
    }

    case 'TOGGLE_REPO': {
      const repos = await getRepositories();
      const target = repos.find((r) => r.id === message.repoId);
      if (!target) throw new Error('Repository not found');
      target.enabled = Boolean(message.enabled);
      target.status = target.enabled ? (target.lastUpdated ? 'synced' : 'pending') : 'disabled';
      await saveRepositories(repos);

      const summary = await rebuildIndexFromCache(repos);
      cachedBloom = summary.bloom;
      await syncDeclarativeRules({
        adblockDomains: summary.adblockDomains,
        threatDomains: summary.threatSubresourceDomains
      });
      return { repos, syncMeta: summary.syncMeta };
    }

    case 'ADD_CUSTOM_REPO': {
      const name = String(message.name || '').trim();
      const urlStr = String(message.url || '').trim();
      const category = ['blacklist', 'adblock', 'both'].includes(message.category)
        ? message.category
        : 'blacklist';

      if (!name) throw new Error('Repository name is required');
      let parsed;
      try {
        parsed = new URL(urlStr);
      } catch {
        throw new Error('Invalid repository URL');
      }
      if (parsed.protocol !== 'https:') {
        throw new Error('Only HTTPS repository URLs are permitted for security');
      }

      const repos = await getRepositories();
      if (repos.some((r) => r.url === parsed.toString())) {
        throw new Error('This repository URL is already configured');
      }

      const id = `custom-${Date.now().toString(36)}`;
      repos.push({
        id,
        name,
        url: parsed.toString(),
        homepage: parsed.origin,
        category,
        description: 'User-added custom HTTPS repository.',
        enabled: true,
        builtin: false,
        status: 'pending',
        entryCount: 0,
        lastUpdated: null,
        etag: null,
        lastError: null
      });
      await saveRepositories(repos);
      return runFullSync();
    }

    case 'REMOVE_REPO': {
      const summary = await removeRepositoryById(message.repoId);
      cachedBloom = summary.bloom;
      await syncDeclarativeRules({
        adblockDomains: summary.adblockDomains,
        threatDomains: summary.threatSubresourceDomains
      });
      return { repos: await getRepositories(), syncMeta: summary.syncMeta };
    }

    case 'WHITELIST_DOMAIN': {
      const clean = normalizeHost(message.domain);
      if (!isValidDomain(clean)) throw new Error('Invalid domain name');
      const res = await ext.storage.local.get(STORAGE_KEYS.WHITELIST);
      const list = Array.isArray(res[STORAGE_KEYS.WHITELIST]) ? res[STORAGE_KEYS.WHITELIST] : [];
      if (!list.includes(clean)) {
        list.push(clean);
        await ext.storage.local.set({ [STORAGE_KEYS.WHITELIST]: list });
        await syncDeclarativeRules();
      }
      return list;
    }

    case 'UNWHITELIST_DOMAIN': {
      const clean = normalizeHost(message.domain);
      const res = await ext.storage.local.get(STORAGE_KEYS.WHITELIST);
      const list = (Array.isArray(res[STORAGE_KEYS.WHITELIST]) ? res[STORAGE_KEYS.WHITELIST] : []).filter(
        (d) => d !== clean
      );
      await ext.storage.local.set({ [STORAGE_KEYS.WHITELIST]: list });
      await syncDeclarativeRules();
      return list;
    }

    case 'ALLOW_TEMP_DOMAIN': {
      const clean = normalizeHost(message.domain);
      if (!isValidDomain(clean)) throw new Error('Invalid domain');
      const res = await ext.storage.local.get(STORAGE_KEYS.TEMP_ALLOW);
      const tempAllow = res[STORAGE_KEYS.TEMP_ALLOW] || {};
      // Allow for 12 hours when user clicks "Proceed Anyway" on threat interstitial
      tempAllow[clean] = Date.now() + 12 * 60 * 60 * 1000;
      await ext.storage.local.set({ [STORAGE_KEYS.TEMP_ALLOW]: tempAllow });
      await syncDeclarativeRules();
      return true;
    }

    case 'ADD_CUSTOM_BLOCK': {
      const clean = normalizeHost(message.domain);
      if (!isValidDomain(clean)) throw new Error('Invalid domain name');
      const res = await ext.storage.local.get(STORAGE_KEYS.CUSTOM_BLOCKLIST);
      const list = Array.isArray(res[STORAGE_KEYS.CUSTOM_BLOCKLIST])
        ? res[STORAGE_KEYS.CUSTOM_BLOCKLIST]
        : [];
      if (!list.includes(clean)) {
        list.push(clean);
        await ext.storage.local.set({ [STORAGE_KEYS.CUSTOM_BLOCKLIST]: list });
        await syncDeclarativeRules();
      }
      return list;
    }

    case 'REMOVE_CUSTOM_BLOCK': {
      const clean = normalizeHost(message.domain);
      const res = await ext.storage.local.get(STORAGE_KEYS.CUSTOM_BLOCKLIST);
      const list = (
        Array.isArray(res[STORAGE_KEYS.CUSTOM_BLOCKLIST]) ? res[STORAGE_KEYS.CUSTOM_BLOCKLIST] : []
      ).filter((d) => d !== clean);
      await ext.storage.local.set({ [STORAGE_KEYS.CUSTOM_BLOCKLIST]: list });
      await syncDeclarativeRules();
      return list;
    }

    case 'GET_COSMETIC_CONFIG': {
      const url = sender?.tab?.url || message.url || '';
      return getEffectiveSiteState(url);
    }

    case 'REPORT_COSMETIC_HIDDEN': {
      const count = Number(message.count) || 0;
      if (count <= 0) return true;
      const tabId = sender?.tab?.id;
      if (tabId != null && tabId >= 0) {
        const stats = getOrCreateTabStats(tabId);
        stats.cosmetic += count;
        const settings = await getSettings();
        await updateActionBadge(settings, tabId);
      }
      await incrementStats({ cosmetic: count });
      return true;
    }

    case 'IMPORT_USER_LISTS': {
      const whitelist = Array.isArray(message.whitelist)
        ? message.whitelist.map(normalizeHost).filter(isValidDomain)
        : [];
      const customBlocklist = Array.isArray(message.customBlocklist)
        ? message.customBlocklist.map(normalizeHost).filter(isValidDomain)
        : [];
      await ext.storage.local.set({
        [STORAGE_KEYS.WHITELIST]: Array.from(new Set(whitelist)),
        [STORAGE_KEYS.CUSTOM_BLOCKLIST]: Array.from(new Set(customBlocklist))
      });
      await syncDeclarativeRules();
      return true;
    }

    default:
      throw new Error(`Unknown message type: ${message?.type}`);
  }
}
