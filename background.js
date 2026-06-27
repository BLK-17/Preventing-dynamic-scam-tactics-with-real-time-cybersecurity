// ============================================================
// ScamShield — background.js (Service Worker)
// Handles: tab navigation monitoring, download intercept,
// live API enrichment (WHOIS, threat feeds), score caching,
// mid-session redirect detection, popup data serving
// ============================================================

importScripts('lib/scorer.js');

// ── In-memory cache (persists while service worker is alive) ─
const domainCache = new Map(); // domain → full enriched result
const tabScores   = new Map(); // tabId → latest score result

// ── Cache TTL: 24 hours ──────────────────────────────────────
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;

function isCacheValid(entry) {
  return entry && (Date.now() - entry.timestamp < CACHE_TTL_MS);
}

// ============================================================
// LIVE ENRICHMENT — Layer 2 (domain age + threat feed)
// Free APIs, no key needed for basic usage
// ============================================================

async function fetchDomainAge(domain) {
  try {
    // Using whoisxmlapi free tier — replace with your key
    // Or use: https://www.whoisfreaks.com/ (500 free/month)
    const res = await fetch(
      `https://api.whoisfreaks.com/v1.0/whois?whois=live&domainName=${domain}&apiKey=YOUR_KEY_HERE`
    );
    if (!res.ok) return null;
    const data = await res.json();
    const created = data?.whois_data?.created_date || data?.create_date;
    if (!created) return null;
    const days = Math.floor((Date.now() - new Date(created)) / 86400000);
    return { days, raw: created };
  } catch {
    return null;
  }
}

async function checkThreatFeed(domain, url) {
  try {
    // Google Safe Browsing API v4 — free, 10k req/day
    // Get key: https://developers.google.com/safe-browsing
    const API_KEY = 'YOUR_SAFEBROWSING_KEY_HERE';
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${API_KEY}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'scamshield', clientVersion: '1.0' },
          threatInfo: {
            threatTypes: ['MALWARE','SOCIAL_ENGINEERING','UNWANTED_SOFTWARE','POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }]
          }
        })
      }
    );
    if (!res.ok) return { flagged: false };
    const data = await res.json();
    return { flagged: !!(data.matches && data.matches.length > 0), matches: data.matches };
  } catch {
    return { flagged: false };
  }
}

async function fetchIPReputation(domain) {
  try {
    // ip-api.com — free, 45 req/min, no key needed
    const ipRes = await fetch(`https://dns.google/resolve?name=${domain}&type=A`);
    if (!ipRes.ok) return null;
    const dns = await ipRes.json();
    const ip = dns?.Answer?.[0]?.data;
    if (!ip) return null;

    const repRes = await fetch(`http://ip-api.com/json/${ip}?fields=status,country,isp,org,as,hosting`);
    if (!repRes.ok) return null;
    const rep = await repRes.json();
    return { ip, country: rep.country, isp: rep.isp, org: rep.org, isHosting: rep.hosting };
  } catch {
    return null;
  }
}

// ── Full enrichment pipeline ─────────────────────────────────
async function enrichDomain(url) {
  let domain;
  try { domain = new URL(url).hostname.replace(/^www\./, ''); }
  catch { return null; }

  // Check cache first
  const cached = domainCache.get(domain);
  if (isCacheValid(cached)) return cached;

  // Layer 1: instant score
  const layer1 = ScamShield.score(url);

  // Layer 2: parallel live API calls
  const [ageData, threatData, ipData] = await Promise.allSettled([
    fetchDomainAge(domain),
    checkThreatFeed(domain, url),
    fetchIPReputation(domain)
  ]);

  const age    = ageData.status    === 'fulfilled' ? ageData.value    : null;
  const threat = threatData.status === 'fulfilled' ? threatData.value : null;
  const ip     = ipData.status     === 'fulfilled' ? ipData.value     : null;

  // Build enriched score on top of layer1
  let enrichedScore = layer1.score;
  const enrichedFlags = [...layer1.flags];

  // Domain age scoring
  if (age) {
    if (age.days <= 7) {
      enrichedScore += 35;
      enrichedFlags.push({ name: 'Domain registered 7 days ago', detail: `Created: ${age.raw}`, pts: 35, layer: 'whois' });
    } else if (age.days <= 30) {
      enrichedScore += 20;
      enrichedFlags.push({ name: 'Domain under 30 days old', detail: `Created: ${age.raw}`, pts: 20, layer: 'whois' });
    } else if (age.days <= 180) {
      enrichedScore += 8;
      enrichedFlags.push({ name: 'Domain under 6 months old', detail: `Created: ${age.raw}`, pts: 8, layer: 'whois' });
    } else {
      enrichedFlags.push({ name: `Domain age: ${Math.floor(age.days/365)} year(s)`, detail: 'Established domain', pts: 0, layer: 'whois' });
    }
  }

  // Threat feed scoring
  if (threat?.flagged) {
    enrichedScore += 40;
    enrichedFlags.push({ name: 'Active threat feed match', detail: 'Google Safe Browsing flagged this URL', pts: 40, layer: 'threat' });
  }

  // IP reputation scoring
  if (ip?.isHosting) {
    enrichedScore += 8;
    enrichedFlags.push({ name: 'Hosted on VPS / hosting farm', detail: `${ip.isp} — ${ip.country}`, pts: 8, layer: 'ip' });
  }

  const finalScore = Math.min(enrichedScore, 100);
  const verdict = finalScore <= 30 ? 'safe' : finalScore <= 69 ? 'warn' : 'danger';

  const result = {
    score: finalScore,
    verdict,
    flags: enrichedFlags,
    parsed: layer1.parsed,
    meta: { age, threat, ip },
    timestamp: Date.now()
  };

  domainCache.set(domain, result);
  return result;
}

// ============================================================
// TAB NAVIGATION MONITORING — mid-session redirect detection
// ============================================================

const tabPreviousURL = new Map(); // tabId → last known safe URL

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return; // main frame only
  if (!details.url || details.url.startsWith('chrome://')) return;

  const prevURL = tabPreviousURL.get(details.tabId);
  const isRedirect = details.transitionQualifiers?.includes('server_redirect') ||
                     details.transitionQualifiers?.includes('client_redirect');

  // Score the new URL
  const result = await enrichDomain(details.url);
  if (!result) return;

  tabScores.set(details.tabId, { url: details.url, result });

  // If this was a redirect AND destination is suspicious, alert
  if (isRedirect && prevURL && result.verdict !== 'safe') {
    chrome.tabs.sendMessage(details.tabId, {
      type: 'REDIRECT_WARNING',
      url:  details.url,
      score: result.score,
      fromURL: prevURL
    }).catch(() => {});
  }

  // Update badge on extension icon
  updateBadge(details.tabId, result);
  tabPreviousURL.set(details.tabId, details.url);
});

// ============================================================
// DOWNLOAD INTERCEPT — before file is saved
// ============================================================

const DANGEROUS_EXTENSIONS = new Set([
  '.apk','.exe','.msi','.bat','.cmd','.ps1',
  '.vbs','.js','.jar','.dmg','.pkg','.deb','.rpm','.sh'
]);

const TRUSTED_DOWNLOAD_DOMAINS = new Set([
  'github.com','releases.ubuntu.com','dl.google.com',
  'download.microsoft.com','apps.apple.com','play.google.com'
]);

chrome.downloads.onCreating?.addListener(async (downloadItem) => {
  // Note: onCreating isn't standard — use onChanged + pause approach
});

chrome.downloads.onChanged.addListener(async (delta) => {
  if (!delta.state || delta.state.current !== 'in_progress') return;

  chrome.downloads.search({ id: delta.id }, async ([item]) => {
    if (!item) return;

    const url = item.url || item.finalUrl;
    if (!url) return;

    let domain, ext;
    try {
      domain = new URL(url).hostname.replace(/^www\./, '');
      const filename = item.filename || url.split('/').pop().split('?')[0];
      ext = '.' + filename.split('.').pop().toLowerCase();
    } catch { return; }

    if (TRUSTED_DOWNLOAD_DOMAINS.has(domain)) return;

    const isDangerous = DANGEROUS_EXTENSIONS.has(ext);
    const layer1 = ScamShield.score(url);

    if (isDangerous || layer1.verdict === 'danger') {
      // Pause download immediately
      chrome.downloads.pause(item.id);

      // Alert the active tab
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (!tabs[0]) return;
        chrome.tabs.sendMessage(tabs[0].id, {
          type: 'DOWNLOAD_WARNING',
          url,
          detail: isDangerous
            ? `File type "${ext}" from "${domain}" — potentially malicious`
            : `Download source scored ${layer1.score}/100 — high risk`,
          downloadId: item.id
        }).catch(() => {});
      });
    }
  });
});

// ============================================================
// BADGE — shows score on extension icon
// ============================================================

function updateBadge(tabId, result) {
  const colors = { safe: '#1D9E75', warn: '#BA7517', danger: '#E24B4A' };
  const texts  = { safe: '', warn: '!', danger: '!!' };

  chrome.action.setBadgeBackgroundColor({
    tabId,
    color: colors[result.verdict] || '#666'
  });
  chrome.action.setBadgeText({
    tabId,
    text: result.score >= 70 ? '!!' : result.score >= 31 ? '!' : ''
  });
}

// ============================================================
// MESSAGES from content.js and popup.js
// ============================================================

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {

  // content.js reports page loaded — trigger enrichment
  if (msg.type === 'PAGE_LOADED') {
    enrichDomain(msg.url).then(result => {
      if (result && sender.tab?.id) {
        tabScores.set(sender.tab.id, { url: msg.url, result });
        updateBadge(sender.tab.id, result);
      }
    });
    return false;
  }

  // popup.js requests current tab's score
  if (msg.type === 'GET_SCORE') {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tab = tabs[0];
      if (!tab) { sendResponse(null); return; }

      const cached = tabScores.get(tab.id);
      if (cached) {
        sendResponse({ ...cached.result, url: cached.url, tabTitle: tab.title });
        return;
      }

      // Not cached yet — run enrichment now
      const result = await enrichDomain(tab.url);
      if (result) {
        tabScores.set(tab.id, { url: tab.url, result });
        sendResponse({ ...result, url: tab.url, tabTitle: tab.title });
      } else {
        sendResponse(null);
      }
    });
    return true; // async response
  }

  // popup.js requests resuming a paused download
  if (msg.type === 'RESUME_DOWNLOAD') {
    chrome.downloads.resume(msg.downloadId);
    sendResponse({ ok: true });
    return false;
  }

  // popup.js requests cancelling a download
  if (msg.type === 'CANCEL_DOWNLOAD') {
    chrome.downloads.cancel(msg.downloadId);
    sendResponse({ ok: true });
    return false;
  }
});

// ── Clean up when tab closes ─────────────────────────────────
chrome.tabs.onRemoved.addListener((tabId) => {
  tabScores.delete(tabId);
  tabPreviousURL.delete(tabId);
});