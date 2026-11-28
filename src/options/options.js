import { ext, formatCount, timeAgo } from '../shared/constants.js';

const els = {
  selAutoUpdate: document.getElementById('sel-auto-update'),
  btnSyncAll: document.getElementById('btn-sync-all'),
  syncBanner: document.getElementById('sync-banner'),
  syncBannerText: document.getElementById('sync-banner-text'),
  syncProgressFill: document.getElementById('sync-progress-fill'),
  statThreatsIndexed: document.getElementById('stat-threats-indexed'),
  statAdsIndexed: document.getElementById('stat-ads-indexed'),
  statDnrRules: document.getElementById('stat-dnr-rules'),
  statReposActive: document.getElementById('stat-repos-active'),
  statLastSync: document.getElementById('stat-last-sync'),
  statLifetimeTotal: document.getElementById('stat-lifetime-total'),
  statLifetimeBreakdown: document.getElementById('stat-lifetime-breakdown'),
  repoList: document.getElementById('repo-list'),
  formAddRepo: document.getElementById('form-add-repo'),
  inputRepoName: document.getElementById('input-repo-name'),
  inputRepoUrl: document.getElementById('input-repo-url'),
  inputRepoCat: document.getElementById('input-repo-cat'),
  repoFormError: document.getElementById('repo-form-error'),
  optGlobalShields: document.getElementById('opt-global-shields'),
  optProtectionLevel: document.getElementById('opt-protection-level'),
  optBlockAds: document.getElementById('opt-block-ads'),
  optBlockMalware: document.getElementById('opt-block-malware'),
  optCosmetic: document.getElementById('opt-cosmetic'),
  optAggressiveCosmetic: document.getElementById('opt-aggressive-cosmetic'),
  optStripParams: document.getElementById('opt-strip-params'),
  optUpgradeHttps: document.getElementById('opt-upgrade-https'),
  formAddWhitelist: document.getElementById('form-add-whitelist'),
  inputWhitelistDomain: document.getElementById('input-whitelist-domain'),
  listWhitelist: document.getElementById('list-whitelist'),
  formAddBlock: document.getElementById('form-add-block'),
  inputBlockDomain: document.getElementById('input-block-domain'),
  listCustomBlock: document.getElementById('list-custom-block'),
  btnExportLists: document.getElementById('btn-export-lists'),
  inputImportLists: document.getElementById('input-import-lists')
};

async function send(message) {
  const resp = await ext.runtime.sendMessage(message);
  if (!resp?.ok) throw new Error(resp?.error || 'Request failed');
  return resp.data;
}

// Tab switching
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');
  });
});

function categoryLabel(cat) {
  if (cat === 'blacklist') return 'Threat Blacklist';
  if (cat === 'adblock') return 'Ads & Trackers';
  return 'Blacklist + Adblock';
}

function statusLabel(status) {
  switch (status) {
    case 'synced':
      return 'Synced';
    case 'cached':
      return 'Up to date';
    case 'error':
      return 'Sync Error';
    case 'disabled':
      return 'Disabled';
    default:
      return 'Pending';
  }
}

function renderRepos(repos) {
  els.repoList.innerHTML = '';
  for (const repo of repos) {
    const card = document.createElement('article');
    card.className = 'repo-card';

    const top = document.createElement('div');
    top.className = 'repo-top';

    const titleWrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'repo-title';
    title.textContent = repo.name;

    const badges = document.createElement('div');
    badges.className = 'repo-badges';

    const catBadge = document.createElement('span');
    catBadge.className = `cat-badge cat-${repo.category}`;
    catBadge.textContent = categoryLabel(repo.category);

    const statusBadge = document.createElement('span');
    statusBadge.className = `status-badge status-${repo.status || 'pending'}`;
    statusBadge.textContent = statusLabel(repo.status);

    badges.append(catBadge, statusBadge);
    titleWrap.append(title, badges);

    const toggleLabel = document.createElement('label');
    toggleLabel.className = 'switch';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = Boolean(repo.enabled);
    chk.addEventListener('change', async () => {
      chk.disabled = true;
      await send({ type: 'TOGGLE_REPO', repoId: repo.id, enabled: chk.checked });
      await loadState();
    });
    const slider = document.createElement('span');
    slider.className = 'slider';
    toggleLabel.append(chk, slider);

    top.append(titleWrap, toggleLabel);

    const desc = document.createElement('p');
    desc.className = 'repo-desc';
    desc.textContent = repo.description || '';

    const urlBox = document.createElement('div');
    urlBox.className = 'repo-url';
    urlBox.textContent = repo.url;

    const meta = document.createElement('div');
    meta.className = 'repo-meta';

    const leftMeta = document.createElement('span');
    leftMeta.textContent = `${formatCount(repo.entryCount || 0)} domains • ${timeAgo(repo.lastUpdated)}`;

    const rightMeta = document.createElement('div');
    if (repo.homepage) {
      const link = document.createElement('a');
      link.href = repo.homepage;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = 'Source';
      rightMeta.appendChild(link);
    }
    if (!repo.builtin) {
      const rmBtn = document.createElement('button');
      rmBtn.className = 'btn-danger-sm';
      rmBtn.textContent = 'Remove';
      rmBtn.style.marginLeft = '8px';
      rmBtn.addEventListener('click', async () => {
        await send({ type: 'REMOVE_REPO', repoId: repo.id });
        await loadState();
      });
      rightMeta.appendChild(rmBtn);
    }

    meta.append(leftMeta, rightMeta);
    card.append(top, desc, urlBox);

    if (repo.lastError) {
      const errEl = document.createElement('div');
      errEl.className = 'repo-error-msg';
      errEl.textContent = `Error: ${repo.lastError}`;
      card.appendChild(errEl);
    }

    card.appendChild(meta);
    els.repoList.appendChild(card);
  }
}

function renderDomainList(container, domains, removeType) {
  container.innerHTML = '';
  if (!domains || domains.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'empty-msg';
    empty.textContent = 'No domains added yet.';
    container.appendChild(empty);
    return;
  }

  for (const domain of domains) {
    const li = document.createElement('li');
    const span = document.createElement('span');
    span.textContent = domain;

    const btn = document.createElement('button');
    btn.className = 'btn-danger-sm';
    btn.textContent = 'Remove';
    btn.addEventListener('click', async () => {
      await send({ type: removeType, domain });
      await loadState();
    });

    li.append(span, btn);
    container.appendChild(li);
  }
}

function updateProgressBanner(progress) {
  if (progress?.syncing) {
    els.syncBanner.classList.remove('hidden');
    els.btnSyncAll.disabled = true;
    const total = Math.max(1, progress.total || 1);
    const pct = Math.round(((progress.completed || 0) / total) * 100);
    els.syncProgressFill.style.width = `${pct}%`;
    els.syncBannerText.textContent = `Updating repositories (${progress.completed}/${progress.total}): ${progress.currentName || ''}`;
  } else {
    els.syncBanner.classList.add('hidden');
    els.btnSyncAll.disabled = false;
  }
}

async function loadState() {
  const state = await send({ type: 'GET_FULL_STATE' });
  const { settings, repos, stats, whitelist, customBlocklist, syncMeta, syncProgress, activeDynamicRuleCount } = state;

  els.statThreatsIndexed.textContent = formatCount(syncMeta?.threatDomainCount || 0);
  els.statAdsIndexed.textContent = formatCount(syncMeta?.adblockDomainCount || 0);
  els.statDnrRules.textContent = `${formatCount(activeDynamicRuleCount)} dynamic DNR rules active`;

  const enabledCount = repos.filter((r) => r.enabled).length;
  const activeCount = syncMeta?.activeRepoCount ?? enabledCount;
  els.statReposActive.textContent = `${activeCount} / ${enabledCount}`;
  els.statLastSync.textContent = syncMeta?.lastSyncAt ? `Last sync: ${timeAgo(syncMeta.lastSyncAt)}` : 'Last sync: Never';

  const lifetime =
    (stats.totalAdsBlocked || 0) +
    (stats.totalThreatsBlocked || 0) +
    (stats.totalCosmeticHidden || 0) +
    (stats.totalParamsStripped || 0);
  els.statLifetimeTotal.textContent = formatCount(lifetime);
  els.statLifetimeBreakdown.textContent = `${formatCount(stats.totalAdsBlocked)} ads • ${formatCount(stats.totalCosmeticHidden)} hidden • ${formatCount(stats.totalThreatsBlocked)} threats`;

  els.selAutoUpdate.value = String(settings.autoUpdateHours ?? 12);
  els.optGlobalShields.checked = settings.shieldsEnabled !== false;
  els.optProtectionLevel.value = settings.defaultProtectionLevel || 'standard';
  els.optBlockAds.checked = Boolean(settings.blockAdsAndTrackers);
  els.optBlockMalware.checked = Boolean(settings.blockMaliciousSites);
  els.optCosmetic.checked = Boolean(settings.cosmeticFiltering);
  els.optAggressiveCosmetic.checked = Boolean(settings.aggressiveCosmetics);
  els.optStripParams.checked = Boolean(settings.stripTrackingParams);
  els.optUpgradeHttps.checked = Boolean(settings.upgradeHttps);

  updateProgressBanner(syncProgress);
  renderRepos(repos);
  renderDomainList(els.listWhitelist, whitelist, 'UNWHITELIST_DOMAIN');
  renderDomainList(els.listCustomBlock, customBlocklist, 'REMOVE_CUSTOM_BLOCK');
}

async function saveGlobalPatch(patch) {
  await send({ type: 'SET_GLOBAL_SETTINGS', patch });
  await loadState();
}

els.selAutoUpdate.addEventListener('change', (e) => {
  saveGlobalPatch({ autoUpdateHours: Number(e.target.value) });
});

els.btnSyncAll.addEventListener('click', async () => {
  updateProgressBanner({ syncing: true, completed: 0, total: 1, currentName: 'Starting...' });
  try {
    await send({ type: 'SYNC_REPOS_NOW' });
  } finally {
    await loadState();
  }
});

els.formAddRepo.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.repoFormError.textContent = '';
  try {
    await send({
      type: 'ADD_CUSTOM_REPO',
      name: els.inputRepoName.value,
      url: els.inputRepoUrl.value,
      category: els.inputRepoCat.value
    });
    els.inputRepoName.value = '';
    els.inputRepoUrl.value = '';
    await loadState();
  } catch (err) {
    els.repoFormError.textContent = String(err?.message || err);
  }
});

els.optGlobalShields.addEventListener('change', (e) => saveGlobalPatch({ shieldsEnabled: e.target.checked }));
els.optProtectionLevel.addEventListener('change', (e) => saveGlobalPatch({ defaultProtectionLevel: e.target.value }));
els.optBlockAds.addEventListener('change', (e) => saveGlobalPatch({ blockAdsAndTrackers: e.target.checked }));
els.optBlockMalware.addEventListener('change', (e) => saveGlobalPatch({ blockMaliciousSites: e.target.checked }));
els.optCosmetic.addEventListener('change', (e) => saveGlobalPatch({ cosmeticFiltering: e.target.checked }));
els.optAggressiveCosmetic.addEventListener('change', (e) => saveGlobalPatch({ aggressiveCosmetics: e.target.checked }));
els.optStripParams.addEventListener('change', (e) => saveGlobalPatch({ stripTrackingParams: e.target.checked }));
els.optUpgradeHttps.addEventListener('change', (e) => saveGlobalPatch({ upgradeHttps: e.target.checked }));

els.formAddWhitelist.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await send({ type: 'WHITELIST_DOMAIN', domain: els.inputWhitelistDomain.value });
    els.inputWhitelistDomain.value = '';
    await loadState();
  } catch (err) {
    alert(err?.message || 'Invalid domain');
  }
});

els.formAddBlock.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await send({ type: 'ADD_CUSTOM_BLOCK', domain: els.inputBlockDomain.value });
    els.inputBlockDomain.value = '';
    await loadState();
  } catch (err) {
    alert(err?.message || 'Invalid domain');
  }
});

els.btnExportLists.addEventListener('click', async () => {
  const state = await send({ type: 'GET_FULL_STATE' });
  const payload = JSON.stringify(
    {
      exportedAt: new Date().toISOString(),
      whitelist: state.whitelist,
      customBlocklist: state.customBlocklist
    },
    null,
    2
  );
  const blob = new Blob([payload], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'zi-blocker-lists.json';
  a.click();
  URL.revokeObjectURL(url);
});

els.inputImportLists.addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    await send({
      type: 'IMPORT_USER_LISTS',
      whitelist: parsed.whitelist || [],
      customBlocklist: parsed.customBlocklist || []
    });
    await loadState();
  } catch {
    alert('Invalid JSON backup file');
  } finally {
    e.target.value = '';
  }
});

ext.runtime.onMessage.addListener((msg) => {
  if (msg?.type === 'SYNC_PROGRESS') {
    updateProgressBanner(msg.progress);
  } else if (msg?.type === 'SYNC_COMPLETE') {
    loadState().catch(() => {});
  }
});

loadState().catch((err) => {
  console.error('[Zi Dashboard]', err);
});
