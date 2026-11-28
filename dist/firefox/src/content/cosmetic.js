/**
 * Brave-inspired cosmetic ad & annoyance element blocker for Zi: Web & AD Blocker.
 * Classic content script running at document_start across HTTP/HTTPS frames.
 */
(() => {
  'use strict';

  const ext = globalThis.browser ?? globalThis.chrome;
  if (!ext || !ext.storage || !ext.storage.local) return;

  const STYLE_ID = 'zi-cosmetic-shield-style';
  const HIDDEN_ATTR = 'data-zi-hidden';

  const STANDARD_SELECTORS = [
    'ins.adsbygoogle',
    'ins.adsbygoogle[data-ad-status]',
    'div[id^="google_ads_iframe"]',
    'iframe[id^="google_ads_iframe"]',
    'div[id^="div-gpt-ad"]',
    '[data-google-query-id]',
    '[data-ad-slot]',
    '[data-ad-client]',
    '[data-adunit]',
    'amp-ad',
    'amp-embed[type="taboola"]',
    'amp-embed[type="outbrain"]',
    '#taboola-below-article-thumbnails',
    '[id^="taboola-"]',
    '.taboola-widget',
    '.OUTBRAIN',
    '[id^="outbrain_widget"]',
    '.ob-widget',
    '.mgbox',
    '[id*="ScriptRoot"]',
    'iframe[src*="doubleclick.net"]',
    'iframe[src*="googlesyndication.com"]',
    'iframe[src*="adnxs.com"]',
    'iframe[src*="taboola.com"]',
    'iframe[src*="outbrain.com"]',
    'iframe[src*="amazon-adsystem.com"]',
    'iframe[src*="criteo.com"]',
    'iframe[src*="pubmatic.com"]',
    'iframe[src*="rubiconproject.com"]',
    '.ad-banner',
    '.ad-container',
    '.ad-slot',
    '.ad-wrapper',
    '.ad-leaderboard',
    '.ad-sidebar',
    '.advertisement-container',
    '.sponsored-content',
    '.sponsored-post',
    '[aria-label="advertisement" i]',
    '[aria-label="sponsored" i]'
  ];

  const AGGRESSIVE_SELECTORS = [
    '.sticky-ad',
    '.floating-ad',
    '.ad-sticky-footer',
    '.bottom-ad-banner',
    '[id*="cookie-notice"]',
    '[id*="cookie-banner"]',
    '[class*="cookie-consent-banner"]',
    '[class*="newsletter-popup"]',
    '[class*="newsletter-modal"]',
    '.tp-modal',
    '.tp-backdrop'
  ];

  let activeSelectors = [];
  let observer = null;
  let pendingReportCount = 0;
  let reportTimer = null;

  function normalizeHost(hostname) {
    return String(hostname || '').trim().toLowerCase().replace(/\.+$/, '');
  }

  function extractCandidates(host) {
    const parts = host.split('.');
    const list = [];
    for (let i = 0; i <= parts.length - 2; i++) {
      list.push(parts.slice(i).join('.'));
    }
    return list;
  }

  function queueReport(delta) {
    if (delta <= 0) return;
    pendingReportCount += delta;
    if (reportTimer) return;
    reportTimer = setTimeout(() => {
      const count = pendingReportCount;
      pendingReportCount = 0;
      reportTimer = null;
      if (count > 0 && ext.runtime?.sendMessage) {
        ext.runtime.sendMessage({ type: 'REPORT_COSMETIC_HIDDEN', count }).catch(() => {});
      }
    }, 900);
  }

  function injectStyle(selectors) {
    if (!selectors.length) return;
    const css = `${selectors.join(',\n')} {\n  display: none !important;\n  visibility: hidden !important;\n  height: 0 !important;\n  min-height: 0 !important;\n  max-height: 0 !important;\n  overflow: hidden !important;\n}\n`;

    let style = document.getElementById(STYLE_ID);
    if (!style) {
      style = document.createElement('style');
      style.id = STYLE_ID;
      (document.head || document.documentElement).appendChild(style);
    }
    if (style.textContent !== css) {
      style.textContent = css;
    }
  }

  function removeStyle() {
    const style = document.getElementById(STYLE_ID);
    if (style) style.remove();
    if (observer) {
      observer.disconnect();
      observer = null;
    }
  }

  function scanAndCountHidden(root = document) {
    if (!activeSelectors.length || !root || !root.querySelectorAll) return;
    let newlyHidden = 0;
    const combinedSelector = activeSelectors.join(',');
    try {
      const nodes = root.querySelectorAll(combinedSelector);
      for (const node of nodes) {
        if (!node.hasAttribute(HIDDEN_ATTR)) {
          node.setAttribute(HIDDEN_ATTR, '1');
          newlyHidden += 1;
        }
      }
    } catch {
      // Ignore selector edge cases on exotic shadow hosts
    }
    if (newlyHidden > 0) {
      queueReport(newlyHidden);
    }
  }

  function startObserver() {
    if (observer || !document.documentElement) return;
    let scheduled = false;
    observer = new MutationObserver(() => {
      if (scheduled) return;
      scheduled = true;
      setTimeout(() => {
        scheduled = false;
        scanAndCountHidden(document);
      }, 350);
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }

  async function evaluateAndApply() {
    const host = normalizeHost(location.hostname);
    if (!host) return;

    try {
      const res = await ext.storage.local.get([
        'zi_settings',
        'zi_whitelist',
        'zi_site_overrides'
      ]);

      const settings = {
        shieldsEnabled: true,
        defaultProtectionLevel: 'standard',
        cosmeticFiltering: true,
        aggressiveCosmetics: false,
        ...(res.zi_settings || {})
      };

      const whitelist = Array.isArray(res.zi_whitelist) ? res.zi_whitelist : [];
      const overrides = res.zi_site_overrides || {};
      const siteOverride = overrides[host] || {};
      const candidates = extractCandidates(host);
      const isWhitelisted = candidates.some((c) => whitelist.includes(c));

      const siteShieldsOn =
        settings.shieldsEnabled !== false &&
        !isWhitelisted &&
        siteOverride.shieldsEnabled !== false &&
        siteOverride.protectionLevel !== 'disabled';

      const cosmeticEnabled =
        siteShieldsOn && (siteOverride.cosmeticFiltering ?? settings.cosmeticFiltering);

      if (!cosmeticEnabled) {
        activeSelectors = [];
        removeStyle();
        return;
      }

      const level = siteOverride.protectionLevel || settings.defaultProtectionLevel || 'standard';
      const useAggressive =
        level === 'aggressive' || (siteOverride.aggressiveCosmetics ?? settings.aggressiveCosmetics);

      activeSelectors = useAggressive
        ? [...STANDARD_SELECTORS, ...AGGRESSIVE_SELECTORS]
        : [...STANDARD_SELECTORS];

      injectStyle(activeSelectors);
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => {
          scanAndCountHidden(document);
          startObserver();
        }, { once: true });
      } else {
        scanAndCountHidden(document);
        startObserver();
      }
    } catch {
      // Ignore extension context invalidation during reloads
    }
  }

  evaluateAndApply();

  // Live update when user toggles Shields in Popup without requiring reload
  if (ext.storage?.onChanged) {
    ext.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== 'local') return;
      if (changes.zi_settings || changes.zi_whitelist || changes.zi_site_overrides) {
        evaluateAndApply();
      }
    });
  }
})();
