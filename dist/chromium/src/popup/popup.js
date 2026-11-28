import { ext, formatCount, timeAgo } from '../shared/constants.js';

const els = {
  globalStatusPill: document.getElementById('global-status-pill'),
  btnGlobalToggle: document.getElementById('btn-global-toggle'),
  btnOpenOptions: document.getElementById('btn-open-options'),
  siteCard: document.getElementById('site-card'),
  siteHostname: document.getElementById('site-hostname'),
  toggleSiteShields: document.getElementById('toggle-site-shields'),
  tabBlockedCount: document.getElementById('tab-blocked-count'),
  countAds: document.getElementById('count-ads'),
  countCosmetic: document.getElementById('count-cosmetic'),
  countParams: document.getElementById('count-params'),
  countThreats: document.getElementById('count-threats'),
  modeButtons: Array.from(document.querySelectorAll('.mode-btn')),
  chkBlockAds: document.getElementById('chk-block-ads'),
  chkBlockMalware: document.getElementById('chk-block-malware'),
  chkCosmetic: document.getElementById('chk-cosmetic'),
  chkStripParams: document.getElementById('chk-strip-params'),
  chkHttpsUpgrade: document.getElementById('chk-https-upgrade'),
  lifetimeBlocked: document.getElementById('lifetime-blocked'),
  repoActiveLabel: document.getElementById('repo-active-label'),
  threatDomainCount: document.getElementById('threat-domain-count'),
  lastSyncLabel: document.getElementById('last-sync-label'),
  btnSyncNow: document.getElementById('btn-sync-now'),
  btnDashboard: document.getElementById('btn-dashboard')
};

let currentTab = null;
let currentState = null;

async function send(message) {
  const resp = await ext.runtime.sendMessage(message);
  if (!resp?.ok) throw new Error(resp?.error || 'Request failed');
  return resp.data;
}

function render(state) {
  currentState = state;
  const { effective, settings, stats, syncMeta, syncProgress, enabledRepoCount, tabCounts } = state;

  // Global status pill
  const globalOn = settings.shieldsEnabled !== false;
  els.globalStatusPill.textContent = globalOn ? 'SHIELDS UP' : 'PAUSED';
  els.globalStatusPill.className = `status-pill ${globalOn ? 'status-active' : 'status-paused'}`;

  // Current site info
  if (!effective.isWebPage) {
    els.siteHostname.textContent = 'Browser System Page';
    els.toggleSiteShields.checked = globalOn;
    els.toggleSiteShields.disabled = true;
    els.modeButtons.forEach((btn) => {
      btn.disabled = true;
      btn.classList.remove('active');
    });
  } else {
    els.siteHostname.textContent = effective.hostname;
    els.toggleSiteShields.disabled = !globalOn;
    els.toggleSiteShields.checked = effective.siteShieldsOn;

    els.modeButtons.forEach((btn) => {
      btn.disabled = !globalOn;
      btn.classList.toggle('active', btn.dataset.mode === effective.protectionLevel);
    });
  }

  els.siteCard.classList.toggle('shields-down', !effective.siteShieldsOn);

  // Blocked counters
  els.tabBlockedCount.textContent = formatCount(tabCounts.total);
  els.countAds.textContent = formatCount(tabCounts.ads);
  els.countCosmetic.textContent = formatCount(tabCounts.cosmetic);
  els.countParams.textContent = formatCount(tabCounts.params);
  els.countThreats.textContent = formatCount(tabCounts.threats);

  const lifetimeTotal =
    (stats.totalAdsBlocked || 0) +
    (stats.totalThreatsBlocked || 0) +
    (stats.totalCosmeticHidden || 0) +
    (stats.totalParamsStripped || 0);
  els.lifetimeBlocked.textContent = formatCount(lifetimeTotal);

  // Controls
  const siteControlsDisabled = !globalOn || (effective.isWebPage && !effective.siteShieldsOn);
  els.chkBlockAds.checked = effective.isWebPage ? effective.blockAdsAndTrackers : settings.blockAdsAndTrackers;
  els.chkBlockMalware.checked = effective.isWebPage ? effective.blockMaliciousSites : settings.blockMaliciousSites;
  els.chkCosmetic.checked = effective.isWebPage ? effective.cosmeticFiltering : settings.cosmeticFiltering;

  els.chkBlockAds.disabled = siteControlsDisabled;
  els.chkBlockMalware.disabled = siteControlsDisabled;
  els.chkCosmetic.disabled = siteControlsDisabled;

  els.chkStripParams.checked = Boolean(settings.stripTrackingParams);
  els.chkStripParams.disabled = !globalOn;
  els.chkHttpsUpgrade.checked = Boolean(settings.upgradeHttps);
  els.chkHttpsUpgrade.disabled = !globalOn;

  // Footer repo sync summary
  const activeCount = syncMeta?.activeRepoCount ?? enabledRepoCount;
  els.repoActiveLabel.textContent = `${activeCount}/${enabledRepoCount} Lists Active`;
  els.threatDomainCount.textContent = `${formatCount(syncMeta?.threatDomainCount || 0)} Blacklisted`;

  if (syncProgress?.syncing) {
    els.btnSyncNow.disabled = true;
    els.btnSyncNow.textContent = `Syncing (${syncProgress.completed}/${syncProgress.total})...`;
    els.lastSyncLabel.textContent = syncProgress.currentName || 'Updating repositories...';
  } else {
    els.btnSyncNow.disabled = false;
    els.btnSyncNow.textContent = 'Update Lists';
    els.lastSyncLabel.textContent = syncMeta?.lastSyncAt
      ? `Updated ${timeAgo(syncMeta.lastSyncAt)}`
      : 'Syncing repositories...';
  }
}

async function refresh() {
  const [tab] = await ext.tabs.query({ active: true, currentWindow: true });
  currentTab = tab || null;
  const state = await send({
    type: 'GET_POPUP_STATE',
    tabId: currentTab?.id ?? -1,
    url: currentTab?.url ?? ''
  });
  render(state);
}

async function patchSite(patch) {
  if (!currentState?.effective?.isWebPage) return;
  const host = currentState.effective.hostname;
  if (currentState.effective.isWhitelisted && patch.shieldsEnabled) {
    await send({ type: 'UNWHITELIST_DOMAIN', domain: host });
  }
  await send({ type: 'SET_SITE_SHIELD', hostname: host, patch });
  await refresh();
}

async function patchGlobal(patch) {
  await send({ type: 'SET_GLOBAL_SETTINGS', patch });
  await refresh();
}

els.btnGlobalToggle.addEventListener('click', () => {
  const currentlyOn = currentState?.settings?.shieldsEnabled !== false;
  patchGlobal({ shieldsEnabled: !currentlyOn });
});

els.toggleSiteShields.addEventListener('change', (e) => {
  const enabled = e.target.checked;
  patchSite({
    shieldsEnabled: enabled,
    protectionLevel: enabled ? 'standard' : 'disabled'
  });
});

els.modeButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    const mode = btn.dataset.mode;
    patchSite({
      shieldsEnabled: mode !== 'disabled',
      protectionLevel: mode
    });
  });
});

els.chkBlockAds.addEventListener('change', (e) => {
  if (currentState?.effective?.isWebPage) {
    patchSite({ blockAdsAndTrackers: e.target.checked });
  } else {
    patchGlobal({ blockAdsAndTrackers: e.target.checked });
  }
});

els.chkBlockMalware.addEventListener('change', (e) => {
  if (currentState?.effective?.isWebPage) {
    patchSite({ blockMaliciousSites: e.target.checked });
  } else {
    patchGlobal({ blockMaliciousSites: e.target.checked });
  }
});

els.chkCosmetic.addEventListener('change', (e) => {
  if (currentState?.effective?.isWebPage) {
    patchSite({ cosmeticFiltering: e.target.checked });
  } else {
    patchGlobal({ cosmeticFiltering: e.target.checked });
  }
});

els.chkStripParams.addEventListener('change', (e) => {
  patchGlobal({ stripTrackingParams: e.target.checked });
});

els.chkHttpsUpgrade.addEventListener('change', (e) => {
  patchGlobal({ upgradeHttps: e.target.checked });
});

els.btnSyncNow.addEventListener('click', async () => {
  els.btnSyncNow.disabled = true;
  els.btnSyncNow.textContent = 'Syncing...';
  try {
    await send({ type: 'SYNC_REPOS_NOW' });
  } finally {
    await refresh();
  }
});

function openDashboard() {
  ext.runtime.openOptionsPage();
}

els.btnOpenOptions.addEventListener('click', openDashboard);
els.btnDashboard.addEventListener('click', openDashboard);

ext.runtime.onMessage.addListener((msg) => {
  if (msg?.type === 'SYNC_PROGRESS' || msg?.type === 'SYNC_COMPLETE') {
    refresh().catch(() => {});
  }
});

refresh().catch((err) => {
  els.siteHostname.textContent = 'Ready';
  els.lastSyncLabel.textContent = String(err?.message || err);
});
