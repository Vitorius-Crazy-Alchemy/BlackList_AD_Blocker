# Zi: Web & AD Blocker

**Zi: Web & AD Blocker** is a cross-browser Manifest V3 privacy, ad-blocking, and malicious-website protection extension inspired by **Brave Shields**. It combines native browser network blocking, Brave-style cosmetic element hiding, URL tracker stripping, optional HTTPS upgrades, and an automated multi-repository threat blacklist engine powered by **7 active open-source security & adblock repositories** out of the box (8 curated repositories included + custom HTTPS repository support).

---

## What This Extension Does

### 1. Three-Layer Protection Architecture

1. **Layer 1 — Native Network Request Blocking (`declarativeNetRequest`)**
   - Blocks third-party ad exchanges, programmatic ad networks, analytics scripts, session-replay trackers, popunders, and cryptojacking scripts **before any network request leaves your browser**.
   - Ships with bundled static rulesets (`rules/*.json`) so ad, tracker, and initial threat protection work **immediately upon installation**, even before the first online list sync completes.
   - Dynamically compiles domains fetched from your enabled repositories into compact `<1 KB` `requestDomains` rule chunks, staying within Chrome/Edge/Brave/Firefox MV3 dynamic rule limits.

2. **Layer 2 — Real-Time Malicious Website Guard (`webNavigation` + Bloom Filter + IndexedDB)**
   - Stores merged blacklisted domains (phishing, malware distribution, command-and-control servers, scams) from your enabled threat repositories in **IndexedDB** (`zi_blocker_db`).
   - Uses a **1 MB in-memory Bloom filter** (`8,388,608` bits, 5 hash probes) for sub-millisecond checks on every top-level navigation (`frameId === 0`), verifying any match—including parent-domain checks such as `sub.bad-site.com` → `bad-site.com`—directly against IndexedDB with zero false positives.
   - When you navigate to a blacklisted site, Zi intercepts the load and redirects the tab to a dedicated safety warning page (`src/blocked/blocked.html`) displaying:
     - The matched domain and full requested URL
     - The exact repositories (or custom blacklist) that flagged the site
     - **Go Back to Safety**
     - **Advanced Options**: **Proceed Once (Allow 12 Hours)** or **Trust & Whitelist Domain Permanently**

3. **Layer 3 — Brave-Style Cosmetic Ad & Annoyance Hiding (`src/content/cosmetic.js`)**
   - Injects high-precision hiding rules at `document_start` (across main frames and sub-frames) to collapse leftover ad placeholders before they flash on screen.
   - **Standard mode** hides Google AdSense (`ins.adsbygoogle`), Google Publisher Tag (`div-gpt-ad`), Taboola, Outbrain, MGID, `amp-ad`, ad iframes, and explicit `.ad-banner` / `.ad-slot` / `.sponsored-content` slots, plus watches dynamically injected ads via `MutationObserver`.
   - **Aggressive mode** additionally hides sticky ad footers, floating ad boxes, newsletter modals, and cookie consent banners/overlays.
   - Updates live when you toggle Shields on/off without needing to reload the extension.

---

### 2. Brave-Inspired Privacy Controls

- **Global & Per-Site Shields Toggle**: Pause or resume protection globally, or flip Shields **Up / Down** per website directly from the toolbar popup (`allowAllRequests` priority `10000` exempts trusted sites cleanly).
- **Per-Site Protection Modes**:
  - **Standard**: Balanced network ad/tracker blocking, blacklist guard, URL tracking cleanup, and standard cosmetic hiding.
  - **Aggressive**: Adds stricter annoyance, sticky ad, newsletter popup, and cookie-overlay cosmetic hiding.
  - **Down**: Disables blocking on the current domain (`Shields Down`).
- **URL Tracking Parameter Stripping**: Automatically removes marketing & click-tracking query parameters on page navigation (`utm_source`, `utm_medium`, `utm_campaign`, `utm_term`, `utm_content`, `utm_id`, `utm_source_platform`, `utm_creative_format`, `utm_marketing_tactic`, `fbclid`, `gclid`, `dclid`, `gbraid`, `wbraid`, `msclkid`, `mc_cid`, `mc_eid`, `igshid`, `igsh`, `_hsenc`, `_hsmi`, `yclid`, `wickedid`, `oly_enc_id`, `oly_anon_id`, `vero_id`, `_openstat`, `mkt_tok`, `ttclid`, `twclid`, `li_fat_id`, `s_kwcid`, `zanpid`) and blocks third-party `ping` / `csp_report` beacons.
- **Upgrade Connections to HTTPS** *(optional toggle)*: Automatically upgrades `http://` requests to `https://` using `upgradeScheme` (automatically excluding `localhost` and `127.0.0.1` so local development servers continue working).
- **Live Blocked Counters**: Tracks blocked ads/trackers, hidden cosmetic elements, stripped URL parameters, and intercepted threats both for the current tab and lifetime totals.

---

### 3. Multi-Repository Blacklist & Adblock Updater

Zi automatically fetches, validates, deduplicates, and indexes blocklists from **popular, safe open-source repositories** (`src/shared/repos.js`):

| # | Repository | Category | Default | Purpose |
|---|------------|----------|---------|---------|
| 1 | **HaGeZi Threat Intelligence Feeds (TIF Mini)** | Threat Blacklist | Enabled | Malware, phishing, C2 servers, scam & cryptojacking domains (`hagezi/dns-blocklists`) |
| 2 | **URLhaus Malware Domains (abuse.ch)** | Threat Blacklist | Enabled | Active malware distribution domains (`malware-filter/urlhaus-filter`) |
| 3 | **Phishing Army Blocklist** | Threat Blacklist | Enabled | Continuously updated community feed of active phishing domains |
| 4 | **Phishing.Database Active Domains** | Threat Blacklist | Enabled | PyFunceble-verified active phishing domains (`Phishing-Database/Phishing.Database`) |
| 5 | **StevenBlack Unified Hosts** | Blacklist + Adblock | Enabled | Consolidated reputable hosts list blocking adware, malware & trackers |
| 6 | **Peter Lowe's Ad & Tracking List** | Ads & Trackers | Enabled | Curated list of known advertisement servers & web tracking hosts |
| 7 | **AdGuard DNS Filter** | Ads & Trackers | Enabled | Official AdGuard filter combining EasyList, EasyPrivacy & tracking rules |
| 8 | **OISD Small Blocklist** | Ads & Trackers | Optional | Lightweight ad-focused list prioritizing zero site breakage |

**Updater & Parser Capabilities:**
- **Multi-Format Parser**: Supports plain domain lists, hosts files (`0.0.0.0` / `127.0.0.1`), wildcard lists (`*.domain`), and Adblock Plus / AdGuard domain rules (`||domain^` and `@@||domain^` exceptions), while skipping path-specific rules (`||site.com/path`) and protecting local/shared infrastructure (`localhost`, IP literals, `.local`, `github.io`, `co.uk`, etc.) from accidental over-blocking.
- **Conditional Sync & Scheduling**: Uses `ETag` (`If-None-Match`) caching, concurrent batch fetching, and `chrome.alarms` auto-updates (`Every 6 Hours`, `Every 12 Hours` default, `Every 24 Hours`, or `Manual Only`), plus a manual **Update Lists** button.
- **Custom HTTPS Repositories**: Add your own `https://` blocklist feed URLs in the Dashboard under `Blacklist`, `Ads & Trackers`, or `Both`.

---

### 4. User Interface Overview

- **Toolbar Popup (`src/popup/popup.html`)**: Brave Shields-style dark card showing the current site's hostname, master site toggle, blocked counts breakdown, `Standard / Aggressive / Down` mode buttons, individual shield toggles, active list sync status, and quick **Update Lists** / **Dashboard** actions.
- **Management Dashboard (`src/options/options.html`)**:
  - **Overview Stats**: Indexed threat domains, ad/tracker domains, active DNR rule count, repository health, and lifetime blocked metrics.
  - **Repositories Tab**: Enable/disable built-in repositories, inspect last sync time/entry counts/errors, trigger full updates, and add or remove custom HTTPS repositories.
  - **Shield Defaults Tab**: Configure global defaults for all Brave-style protections and auto-update cadence.
  - **Whitelist & Custom Blacklist Tab**: Manage Trusted Sites (Shields Down) and Custom Blacklisted domains, plus **Export JSON** / **Import JSON** backup and restore.
- **Blocked Site Interstitial (`src/blocked/blocked.html`)**: Clear threat explanation screen whenever a blacklisted site navigation is intercepted.

---

## Permissions Explained

| Permission | Why Zi Needs It |
|---|---|
| `declarativeNetRequest`, `declarativeNetRequestWithHostAccess` | Register static & dynamic network blocking rules, URL parameter stripping, HTTPS upgrades, and per-site `allowAllRequests` whitelist exemptions. |
| `declarativeNetRequestFeedback` | Inspect per-tab matched rule counts in developer/unpacked builds for the popup counter. |
| `storage`, `unlimitedStorage` | Save settings, per-site overrides, whitelist/custom blocklists, and IndexedDB blocklist snapshots from 7+ repositories without hitting small default quotas. |
| `alarms` | Run scheduled background repository updates (every 6h / 12h / 24h). |
| `tabs`, `webNavigation` | Detect top-level tab navigations to blacklisted websites and redirect to the safety warning page. |
| `scripting` & `<all_urls>` host permissions | Apply Shields across websites, fetch enabled HTTPS blocklist repositories without CORS blocks, and inject cosmetic element-hiding rules. |

---

## Supported Browsers & Installation

### Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi (Chromium MV3)
1. Open your browser's extension management page:
   - Chrome: `chrome://extensions`
   - Edge: `edge://extensions`
   - Brave: `brave://extensions`
   - Opera: `opera://extensions`
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select this project root folder (or `dist/chromium/`).

### Mozilla Firefox (113+ MV3)
1. Build the browser packages:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\build-packages.ps1
   ```
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on...** and select `dist/firefox/manifest.json` (or use the packaged `dist/zi-web-ad-blocker-firefox.zip`).

### Apple Safari
Convert the Chromium build directory using Apple's converter:
```bash
xcrun safari-web-extension-converter dist/chromium
```

---

## Project Structure

```text
├── manifest.json                 # Chromium Manifest V3 configuration
├── manifest.firefox.json         # Firefox MV3 configuration (gecko settings + background scripts)
├── README.md                     # Documentation of extension features & setup
├── assets/icons/                 # Custom Zi Shield PNG icons (16, 32, 48, 128, 512 master)
├── rules/
│   ├── ads_trackers.json         # Bundled static ad & tracker DNR rules
│   ├── privacy_params.json       # URL tracking param stripper & third-party beacon block
│   ├── malware_seed.json         # Initial static malware/popunder/cryptominer seed rules
│   └── https_upgrade.json        # Optional HTTP -> HTTPS upgrade ruleset
├── scripts/
│   └── build-packages.ps1        # Validates manifests/rulesets & builds Chromium/Firefox ZIPs
└── src/
    ├── shared/
    │   ├── constants.js          # Cross-browser API wrapper, defaults, domain & ID helpers
    │   └── repos.js              # Curated catalog of 8 safe blocklist repositories
    ├── background/
    │   ├── service-worker.js     # Lifecycle, alarms, webNavigation threat guard, message API
    │   ├── parser.js             # Hosts / Plain / Wildcard / Adblock domain parser
    │   ├── db.js                 # IndexedDB cache + 1 MB Bloom filter lookup engine
    │   ├── repo-updater.js       # Multi-repo HTTPS fetcher with ETag support
    │   ├── repo-sync-helpers.js  # Storage/cache bridge helpers
    │   └── dnr-sync.js           # Chunked DNR compiler & static ruleset controller
    ├── content/
    │   └── cosmetic.js           # Brave-style cosmetic ad & annoyance element hider
    ├── popup/                    # Toolbar Shields popup UI (HTML/CSS/JS)
    ├── options/                  # Full Dashboard & Repository Manager (HTML/CSS/JS)
    └── blocked/                  # Dangerous Website Blocked interstitial page (HTML/CSS/JS)
```
