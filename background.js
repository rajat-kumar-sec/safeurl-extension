/* SafeURL - Phishing URL Detector
 * Background service worker (Manifest V3)
 * Combines Google Safe Browsing API lookups with offline heuristic scoring.
 */

const SB_ENDPOINT = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
const SB_CLIENT = { clientId: 'safeurl-extension', clientVersion: '1.0.0' };
const THREAT_TYPES = [
  'MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE',
  'POTENTIALLY_HARMFUL_APPLICATION', 'THREAT_TYPE_UNSPECIFIED'
];
const PLATFORM_TYPES = ['ANY_PLATFORM'];
const THREAT_ENTRY_TYPES = ['URL'];

const SUSPICIOUS_TLDS = [
  'ga', 'tk', 'ml', 'cf', 'gq', 'xyz', 'top', 'club', 'work', 'click',
  'link', 'info', 'site', 'online', 'cam', 'rest', 'lol', 'mom'
];

const SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'tiny.cc', 'is.gd',
  'buff.ly', 'ow.ly', 'rb.gy', 'cutt.ly', 'rebrand.ly', 's.id',
  'shorturl.at', 't.ly', 'bl.ink', 'v.gd'
];

const BRAND_NAMES = [
  'paypal', 'amazon', 'apple', 'icloud', 'google', 'gmail', 'facebook',
  'netflix', 'bank', 'hsbc', 'citibank', 'wellsfargo', 'chase', 'paytm',
  'phonepe', 'gpay', 'whatsapp', 'instagram', 'linkedin', 'microsoft',
  'office365', 'dropbox', 'steam', 'binance', 'coinbase', 'slack', 'adobe'
];

/* ---------- Offline heuristic scoring (works without API key) ---------- */
function heuristicScore(raw) {
  let score = 0;
  const reasons = [];
  let url;
  try { url = new URL(raw); } catch (e) { return { score: 100, reasons: ['malformed-url'], verdict: 'DANGEROUS' }; }

  const host = url.hostname.toLowerCase();
  const path = (url.pathname + url.search).toLowerCase();

  // IP address in host
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 35;
    reasons.push('raw-ip-address');
  }

  // Suspicious TLD
  const tld = host.split('.').pop();
  if (SUSPICIOUS_TLDS.includes(tld)) {
    score += 25;
    reasons.push('suspicious-tld:' + tld);
  }

  // URL shortener
  const reg = host.replace(/^www\./, '');
  const root = reg.split('.').slice(-2).join('.');
  if (SHORTENERS.includes(root)) {
    score += 20;
    reasons.push('url-shortener');
  }

  // Brand name present outside the apex domain (typosquat / brand-bait)
  const apex = reg.split('.').slice(-2).join('.');
  for (const b of BRAND_NAMES) {
    if (host.includes(b) && !apex.includes(b)) {
      score += 30;
      reasons.push('brand-bait:' + b);
    }
  }

  // Levenshtein-based typosquatting detection (paypa1, amaz0n, facebo0k, …)
  function levenshtein(a, b) {
    const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 0; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        dp[i][j] = Math.min(
          dp[i - 1][j] + 1,
          dp[i][j - 1] + 1,
          dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
        );
      }
    }
    return dp[a.length][b.length];
  }

  // Match per host label (split on '.' and '-'), so www/google/example never cross-contaminate.
  for (const label of host.split(/[.\-]+/)) {
    if (!label || label === 'www' || label.length < 5) continue;
    for (const b of BRAND_NAMES) {
      const bj = b.replace(/[^a-z0-9]/g, '');
      if (bj.length < 5) continue;
      if (label === bj) continue;          // exact brand — fine unless it's bait (handled above)
      if (
        Math.abs(label.length - bj.length) <= 2 &&
        levenshtein(label, bj) <= 2 &&
        (label[0] === bj[0] || label.length === bj.length)  // same-ish start or same length
      ) {
        score += 30;
        reasons.push('typosquat:' + b + '~' + label);
        break;
      }
    }
  }

  // Heavily hyphenated host
  if (host.replace(/\./g, '-').split('-').length > 5) {
    score += 15;
    reasons.push('many-hyphens');
  }

  // Excessive subdomains
  if (host.split('.').length > 4 && !/\.(com|net|org|gov|edu|io|co|in)\./.test(host)) {
    score += 10;
    reasons.push('many-subdomains');
  }

  // No dot in host at all (localhost-like / intranet bait)
  if (!host.includes('.')) {
    score += 20;
    reasons.push('no-tld');
  }

  // Path based tricks
  if (/@/.test(path) || /%40/.test(path)) {
    score += 25;
    reasons.push('userinfo-at');
  }
  if (/\.(exe|bat|scr|zip|apk|jar|js|vbs|msi)$/.test(path)) {
    score += 15;
    reasons.push('executable-file');
  }
  if (/\/(login|signin|verify|secure|update|account|password|wallet)([\/?#]|$)/.test(path)) {
    score += 15;
    reasons.push('credential-path');
  }

  // https with lots of digits in host
  const digits = (host.match(/\d/g) || []).length;
  if (digits >= 5 && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 10;
    reasons.push('digit-heavy-host');
  }

  const verdict = score >= 40 ? 'DANGEROUS' : score >= 15 ? 'SUSPICIOUS' : 'SAFE';
  return { score: Math.min(100, score), reasons, verdict };
}

/* ---------- Google Safe Browsing API lookup ---------- */
async function safeBrowsingLookup(url) {
  const key = await chrome.storage.local.get(['apiKey']);
  if (!key.apiKey) return { enabled: false };

  const body = {
    client: SB_CLIENT,
    threatInfo: {
      threatTypes: THREAT_TYPES,
      platformTypes: PLATFORM_TYPES,
      threatEntryTypes: THREAT_ENTRY_TYPES,
      threatEntries: [{ url }]
    }
  };

  try {
    const res = await fetch(`${SB_ENDPOINT}?key=${key.apiKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    if (!res.ok) return { enabled: true, error: 'api:' + res.status };
    const data = await res.json();
    if (data.matches && data.matches.length) {
      return { enabled: true, verdict: 'DANGEROUS', threatTypes: data.matches.map(m => m.threatType) };
    }
    return { enabled: true, verdict: 'SAFE' };
  } catch (e) {
    return { enabled: true, error: 'network' };
  }
}

/* ---------- Combined analysis ---------- */
async function analyze(url) {
  const heur = heuristicScore(url);
  const sb = await safeBrowsingLookup(url);

  let final = heur;
  if (sb.enabled) {
    final = { ...heur, sb: sb.verdict || null, sbThreats: sb.threatTypes || [], sbError: sb.error || null };
    if (sb.verdict === 'DANGEROUS') {
      final.verdict = 'DANGEROUS';
      if (final.score < 40) final.score = 90;
    } else if (sb.verdict === 'SAFE' && final.verdict !== 'DANGEROUS') {
      // API is authoritative for known threats only; down-weight if nothing found
      if (final.score > 0) final.score = Math.max(0, final.score - 10);
    }
  }
  return final;
}

/* ---------- Handle requests from UI ---------- */
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === 'ANALYZE_URL') {
    analyze(msg.url).then(sendResponse);
    return true; // async
  }
  if (msg && msg.type === 'GET_ACTIVE_URL') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const t = tabs[0];
      sendResponse({ url: t && t.url ? t.url : '', title: t && t.title ? t.title : '' });
    });
    return true;
  }
});

/* ---------- Badge on the active tab ---------- */
chrome.tabs.onActivated.addListener((info) => updateBadge(info.tabId));
chrome.tabs.onUpdated.addListener((id, change, tab) => {
  if (change.status === 'complete' && tab.active) updateBadge(id);
});

async function updateBadge(tabId) {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!tab || !tab.url || !/^https?:/.test(tab.url)) return;
    const r = await analyze(tab.url);
    const color = r.verdict === 'DANGEROUS' ? '#ff3355'
      : r.verdict === 'SUSPICIOUS' ? '#f5c518' : '#39ff9e';
    const text = r.verdict === 'SAFE' ? '' : r.verdict === 'DANGEROUS' ? '! DANG' : '?';
    chrome.action.setBadgeBackgroundColor({ color, tabId });
    chrome.action.setBadgeText({ text, tabId });
  } catch (e) { /* ignore */ }
}