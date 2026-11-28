/**
 * IndexedDB + Compact Bloom Filter storage engine for Zi: Web & AD Blocker.
 * Enables storing 250,000+ blacklisted domains across 5+ repositories with ~0.005ms
 * negative lookups in memory and exact source-repository attribution on positive matches.
 */

const DB_NAME = 'zi_blocker_db';
const DB_VERSION = 1;

const STORES = {
  REPO_CACHE: 'repo_cache',
  THREATS: 'threats',
  META: 'meta'
};

// 1 MB Bloom filter (8,388,608 bits) with 5 hash probes -> <0.05% FP at 250k domains
const BLOOM_BITS = 1 << 23; // 8,388,608 bits = 1,048,576 bytes
const BLOOM_HASHES = 5;

let dbPromise = null;

function openDB() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORES.REPO_CACHE)) {
        db.createObjectStore(STORES.REPO_CACHE, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORES.THREATS)) {
        db.createObjectStore(STORES.THREATS, { keyPath: 'd' });
      }
      if (!db.objectStoreNames.contains(STORES.META)) {
        db.createObjectStore(STORES.META, { keyPath: 'key' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => {
      dbPromise = null;
      reject(req.error);
    };
  });
  return dbPromise;
}

/**
 * Dual FNV-1a / Murmur-style 32-bit string hash pair for double-hashing Bloom filter.
 */
function hashPair(str) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c + (i << 3);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return [h1 >>> 0, (h2 >>> 0) | 1];
}

export class BloomFilter {
  constructor(bitsArray = null, bitCount = BLOOM_BITS, hashCount = BLOOM_HASHES) {
    this.bitCount = bitCount;
    this.hashCount = hashCount;
    this.bits = bitsArray instanceof Uint8Array ? bitsArray : new Uint8Array(bitCount >>> 3);
  }

  add(str) {
    const [h1, h2] = hashPair(str);
    const mask = this.bitCount - 1;
    for (let i = 0; i < this.hashCount; i++) {
      const bit = (h1 + Math.imul(i, h2)) & mask;
      this.bits[bit >>> 3] |= 1 << (bit & 7);
    }
  }

  mightContain(str) {
    const [h1, h2] = hashPair(str);
    const mask = this.bitCount - 1;
    for (let i = 0; i < this.hashCount; i++) {
      const bit = (h1 + Math.imul(i, h2)) & mask;
      if ((this.bits[bit >>> 3] & (1 << (bit & 7))) === 0) {
        return false;
      }
    }
    return true;
  }
}

export async function saveRepoSnapshot(repoId, category, domains) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORES.REPO_CACHE, 'readwrite');
    tx.objectStore(STORES.REPO_CACHE).put({
      id: repoId,
      category,
      count: domains.length,
      domainsText: domains.join('\n'),
      updatedAt: Date.now()
    });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function getRepoSnapshot(repoId) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORES.REPO_CACHE, 'readonly');
    const req = tx.objectStore(STORES.REPO_CACHE).get(repoId);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
  });
}

export async function deleteRepoSnapshot(repoId) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORES.REPO_CACHE, 'readwrite');
    tx.objectStore(STORES.REPO_CACHE).delete(repoId);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

/**
 * Rebuild merged threat store + Bloom filter from all enabled repository snapshots.
 * Uses chunked write transactions to keep the MV3 service worker responsive.
 *
 * @param {Map<string, string>} threatDomainSources - domain -> comma-joined repo IDs
 * @param {string[]} adblockDomains - deduplicated ad/tracker domain list
 */
export async function persistMergedIndex(threatDomainSources, adblockDomains) {
  const db = await openDB();
  const bloom = new BloomFilter();

  // Clear existing threats store first
  await new Promise((resolve, reject) => {
    const tx = db.transaction(STORES.THREATS, 'readwrite');
    tx.objectStore(STORES.THREATS).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });

  // Insert threat entries in chunks of 20,000 while populating Bloom filter
  const entries = Array.from(threatDomainSources.entries());
  const CHUNK_SIZE = 20000;
  for (let i = 0; i < entries.length; i += CHUNK_SIZE) {
    const slice = entries.slice(i, i + CHUNK_SIZE);
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORES.THREATS, 'readwrite');
      const store = tx.objectStore(STORES.THREATS);
      for (const [d, r] of slice) {
        bloom.add(d);
        store.put({ d, r });
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  // Persist Bloom filter and adblock domain snapshot
  await new Promise((resolve, reject) => {
    const tx = db.transaction(STORES.META, 'readwrite');
    const metaStore = tx.objectStore(STORES.META);
    metaStore.put({
      key: 'threat_bloom',
      bits: bloom.bits.buffer,
      bitCount: bloom.bitCount,
      hashCount: bloom.hashCount,
      threatCount: entries.length,
      updatedAt: Date.now()
    });
    metaStore.put({
      key: 'adblock_domains',
      domainsText: adblockDomains.join('\n'),
      count: adblockDomains.length,
      updatedAt: Date.now()
    });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });

  return bloom;
}

export async function loadThreatBloom() {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORES.META, 'readonly');
    const req = tx.objectStore(STORES.META).get('threat_bloom');
    req.onsuccess = () => {
      const rec = req.result;
      if (!rec || !rec.bits) {
        resolve(null);
        return;
      }
      resolve(new BloomFilter(new Uint8Array(rec.bits), rec.bitCount, rec.hashCount));
    };
    req.onerror = () => reject(req.error);
  });
}

export async function loadAdblockDomains() {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORES.META, 'readonly');
    const req = tx.objectStore(STORES.META).get('adblock_domains');
    req.onsuccess = () => {
      const rec = req.result;
      if (!rec || !rec.domainsText) {
        resolve([]);
        return;
      }
      resolve(rec.domainsText.split('\n').filter(Boolean));
    };
    req.onerror = () => reject(req.error);
  });
}

/**
 * Exact lookup across candidate domains in the IndexedDB threats store.
 * Returns `{ domain, repoIds }` for the first matching domain or null.
 */
export async function findThreatMatch(candidates) {
  if (!candidates || candidates.length === 0) return null;
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORES.THREATS, 'readonly');
    const store = tx.objectStore(STORES.THREATS);
    let idx = 0;

    function checkNext() {
      if (idx >= candidates.length) {
        resolve(null);
        return;
      }
      const candidate = candidates[idx++];
      const req = store.get(candidate);
      req.onsuccess = () => {
        if (req.result) {
          resolve({
            domain: req.result.d,
            repoIds: req.result.r ? req.result.r.split(',') : []
          });
        } else {
          checkNext();
        }
      };
      req.onerror = () => reject(req.error);
    }

    checkNext();
  });
}
