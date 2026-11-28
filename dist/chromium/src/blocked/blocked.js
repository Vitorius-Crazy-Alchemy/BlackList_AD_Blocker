import { ext } from '../shared/constants.js';

const params = new URLSearchParams(location.search);
const targetUrl = params.get('url') || '';
const blockedDomain = params.get('domain') || 'unknown';
const rawSources = params.get('sources') || '';

document.getElementById('blocked-domain').textContent = blockedDomain;
document.getElementById('blocked-url').textContent = targetUrl || blockedDomain;

const sourcesContainer = document.getElementById('blocked-sources');
const sources = rawSources
  .split('|')
  .map((s) => s.trim())
  .filter(Boolean);

if (sources.length === 0) {
  sources.push('Zi Threat Blacklist');
}

for (const src of sources) {
  const tag = document.createElement('span');
  tag.className = 'source-tag';
  tag.textContent = src;
  sourcesContainer.appendChild(tag);
}

document.getElementById('btn-back-safety').addEventListener('click', () => {
  if (history.length > 1) {
    history.back();
  } else {
    window.close();
  }
});

const advPanel = document.getElementById('advanced-panel');
document.getElementById('btn-toggle-advanced').addEventListener('click', () => {
  advPanel.classList.toggle('hidden');
});

async function proceedToOriginalUrl() {
  if (targetUrl.startsWith('http://') || targetUrl.startsWith('https://')) {
    location.replace(targetUrl);
  }
}

document.getElementById('btn-allow-temp').addEventListener('click', async () => {
  await ext.runtime.sendMessage({ type: 'ALLOW_TEMP_DOMAIN', domain: blockedDomain });
  await proceedToOriginalUrl();
});

document.getElementById('btn-whitelist').addEventListener('click', async () => {
  await ext.runtime.sendMessage({ type: 'WHITELIST_DOMAIN', domain: blockedDomain });
  await proceedToOriginalUrl();
});
