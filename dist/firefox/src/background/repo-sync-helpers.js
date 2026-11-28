/**
 * Lightweight bridge helper to avoid circular imports between dnr-sync and repo-updater.
 */

import { ext, STORAGE_KEYS } from '../shared/constants.js';
import { DEFAULT_REPOSITORIES } from '../shared/repos.js';
import { getRepoSnapshot } from './db.js';

export async function getRepositories() {
  const data = await ext.storage.local.get(STORAGE_KEYS.REPOSITORIES);
  const stored = data[STORAGE_KEYS.REPOSITORIES];
  if (!Array.isArray(stored) || stored.length === 0) {
    return DEFAULT_REPOSITORIES;
  }
  return stored;
}

export async function getRepoSnapshotSafe(repoId) {
  try {
    return await getRepoSnapshot(repoId);
  } catch {
    return null;
  }
}
