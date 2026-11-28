/**
 * Multi-repository fetcher and index builder for Zi: Web & AD Blocker.
 * Fetches popular & safe blocklist repositories, parses domains across multiple
 * formats, caches snapshots in IndexedDB, and builds unified threat + adblock indexes.
 */

import { ext, STORAGE_KEYS } from '../shared/constants.js';
import { DEFAULT_REPOSITORIES } from '../shared/repos.js';
import { parseBlocklistText } from './parser.js';
import {
  deleteRepoSnapshot,
  getRepoSnapshot,
  persistMergedIndex,
  saveRepoSnapshot
} from './db.js';

const FETCH_TIMEOUT_MS = 25000;

/**
 * Ensure stored repositories include any newly added built-ins while preserving user customizations.
 */
export async function getRepositories() {
  const data = await ext.storage.local.get(STORAGE_KEYS.REPOSITORIES);
  const stored = data[STORAGE_KEYS.REPOSITORIES];
  if (!Array.isArray(stored) || stored.length === 0) {
    await ext.storage.local.set({ [STORAGE_KEYS.REPOSITORIES]: DEFAULT_REPOSITORIES });
    return structuredClone(DEFAULT_REPOSITORIES);
  }
  return stored;
}

export async function saveRepositories(repos) {
  await ext.storage.local.set({ [STORAGE_KEYS.REPOSITORIES]: repos });
}

async function fetchWithTimeout(url, headers = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    return await fetch(url, {
      method: 'GET',
      cache: 'no-cache',
      headers,
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fetch and update all enabled repositories, persist snapshots, and rebuild
 * the merged threat index + adblock domain list.
 *
 * @param {Function} [onProgress] Optional progress callback `{ completed, total, currentName }`
 * @returns {Promise<{ bloom: import('./db.js').BloomFilter, threatCount: number, adblockCount: number, threatSubresourceDomains: string[], adblockDomains: string[], results: any[] }>}
 */
export async function syncAllRepositories(onProgress = null) {
  const repos = await getRepositories();
  const enabledRepos = repos.filter((r) => r.enabled);
  const total = enabledRepos.length;
  let completed = 0;
  const results = [];

  // Fetch repositories concurrently in small batches of 3 to stay fast without spiking RAM
  const BATCH_SIZE = 3;
  for (let i = 0; i < enabledRepos.length; i += BATCH_SIZE) {
    const batch = enabledRepos.slice(i, i + BATCH_SIZE);
    await Promise.all(
      batch.map(async (repo) => {
        if (onProgress) {
          onProgress({ completed, total, currentName: repo.name });
        }
        try {
          const headers = {};
          const existingSnap = await getRepoSnapshot(repo.id);
          if (repo.etag && existingSnap && existingSnap.count > 0) {
            headers['If-None-Match'] = repo.etag;
          }

          const resp = await fetchWithTimeout(repo.url, headers);
          if (resp.status === 304 && existingSnap) {
            repo.status = 'cached';
            repo.lastUpdated = Date.now();
            repo.lastError = null;
            repo.entryCount = existingSnap.count;
            results.push({ id: repo.id, ok: true, count: existingSnap.count, cached: true });
            return;
          }

          if (!resp.ok) {
            throw new Error(`HTTP ${resp.status} ${resp.statusText || ''}`.trim());
          }

          const text = await resp.text();
          const { domains } = parseBlocklistText(text);
          await saveRepoSnapshot(repo.id, repo.category, domains);

          repo.status = 'synced';
          repo.entryCount = domains.length;
          repo.lastUpdated = Date.now();
          repo.etag = resp.headers.get('etag') || null;
          repo.lastError = null;
          results.push({ id: repo.id, ok: true, count: domains.length, cached: false });
        } catch (err) {
          repo.status = 'error';
          repo.lastError = err?.name === 'AbortError' ? 'Request timed out' : String(err?.message || err);
          results.push({ id: repo.id, ok: false, error: repo.lastError });
        } finally {
          completed += 1;
          if (onProgress) {
            onProgress({ completed, total, currentName: repo.name });
          }
        }
      })
    );
  }

  // Mark disabled repos cleanly
  for (const repo of repos) {
    if (!repo.enabled) {
      repo.status = 'disabled';
    }
  }

  await saveRepositories(repos);
  const indexSummary = await rebuildIndexFromCache(repos);
  return { ...indexSummary, results };
}

/**
 * Rebuild merged threat Bloom filter, IndexedDB threat store, and DNR domain lists
 * purely from locally cached repo snapshots (fast after toggle/whitelist changes).
 */
export async function rebuildIndexFromCache(reposInput = null) {
  const repos = reposInput || (await getRepositories());
  const threatDomainSources = new Map(); // domain -> comma-joined repo IDs
  const adblockDomainSet = new Set();

  for (const repo of repos) {
    if (!repo.enabled) continue;
    const snap = await getRepoSnapshot(repo.id);
    if (!snap || !snap.domainsText) continue;
    const domains = snap.domainsText.split('\n').filter(Boolean);

    const isThreat = repo.category === 'blacklist' || repo.category === 'both';
    const isAdblock = repo.category === 'adblock' || repo.category === 'both';

    for (const d of domains) {
      if (isThreat) {
        const prev = threatDomainSources.get(d);
        if (prev) {
          if (!prev.includes(repo.id)) {
            threatDomainSources.set(d, `${prev},${repo.id}`);
          }
        } else {
          threatDomainSources.set(d, repo.id);
        }
      }
      if (isAdblock) {
        adblockDomainSet.add(d);
      }
    }
  }

  const adblockDomains = Array.from(adblockDomainSet);
  const bloom = await persistMergedIndex(threatDomainSources, adblockDomains);

  const threatSubresourceDomains = Array.from(threatDomainSources.keys());

  const syncMeta = {
    lastSyncAt: Date.now(),
    activeRepoCount: repos.filter((r) => r.enabled && (r.status === 'synced' || r.status === 'cached')).length,
    enabledRepoCount: repos.filter((r) => r.enabled).length,
    threatDomainCount: threatDomainSources.size,
    adblockDomainCount: adblockDomains.length
  };
  await ext.storage.local.set({ [STORAGE_KEYS.SYNC_META]: syncMeta });

  return {
    bloom,
    threatCount: threatDomainSources.size,
    adblockCount: adblockDomains.length,
    threatSubresourceDomains,
    adblockDomains,
    syncMeta
  };
}

export async function removeRepositoryById(repoId) {
  const repos = await getRepositories();
  const filtered = repos.filter((r) => r.id !== repoId || r.builtin);
  await saveRepositories(filtered);
  await deleteRepoSnapshot(repoId);
  return rebuildIndexFromCache(filtered);
}
