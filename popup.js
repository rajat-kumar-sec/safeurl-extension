const btn = document.getElementById('check');
const activeBtn = document.getElementById('active');
const input = document.getElementById('url');
const result = document.getElementById('result');
const loading = document.getElementById('loading');
const verdictText = document.getElementById('verdict-text');
const scoreBar = document.getElementById('score-bar');
const scoreNum = document.getElementById('score-num');
const reasonsEl = document.getElementById('reasons');
const optsLink = document.getElementById('opts');

function showLoading(on) {
  loading.style.display = on ? 'block' : 'none';
  btn.disabled = on;
}

function showResult(r, url) {
  showLoading(false);
  result.classList.add('show');
  result.className = 'result ' + r.verdict.toLowerCase();

  const labels = { SAFE: 'SAFE', SUSPICIOUS: 'SUSPICIOUS', DANGEROUS: 'DANGEROUS' };
  verdictText.textContent = labels[r.verdict] || r.verdict;

  const colors = {
    SAFE: '#39ff9e', SUSPICIOUS: '#f5c518', DANGEROUS: '#ff3355'
  };
  const pct = r.verdict === 'DANGEROUS' ? 100 : r.score;
  scoreBar.style.width = pct + '%';
  scoreBar.style.background = colors[r.verdict] || '#7d9088';
  scoreBar.style.boxShadow = '0 0 12px ' + (colors[r.verdict] || '#7d9088');
  scoreNum.textContent = r.score + '/100';

  const parts = [];
  parts.push('<span class="keys">url</span> ' + escapeHtml(truncate(url, 60)));
  for (const reason of (r.reasons || [])) parts.push('<span class="keys">flag</span> ' + escapeHtml(reason));
  if (r.sb) parts.push('<span class="keys">gsb-api</span> ' + r.sb + (r.sbThreats && r.sbThreats.length ? ' [' + r.sbThreats.join(', ') + ']' : ''));
  if (r.sbError) parts.push('<span class="keys">gsb-api</span> error: ' + r.sbError);
  if (!r.sb && !r.sbError) parts.push('<span class="keys">gsb-api</span> not configured — offline heuristics only');
  reasonsEl.innerHTML = parts.join('<br/>');
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function truncate(s, n) { return s.length > n ? s.slice(0, n) + '…' : s; }

async function analyze(url) {
  if (!/^https?:\/\//i.test(url) && !/^[a-z0-9.-]+\.[a-z]{2,}/i.test(url)) {
    showLoading(false);
    return;
  }
  showLoading(true);
  window._last = url;
  const r = await chrome.runtime.sendMessage({ type: 'ANALYZE_URL', url: url });
  showResult(r, url);
}

btn.addEventListener('click', () => {
  const v = input.value.trim();
  if (v) analyze(/^https?:/i.test(v) ? v : 'https://' + v);
});

input.addEventListener('keydown', e => {
  if (e.key === 'Enter') { const v = input.value.trim(); if (v) analyze(/^https?:/i.test(v) ? v : 'https://' + v); }
});

activeBtn.addEventListener('click', async () => {
  showLoading(true);
  const { url } = await chrome.runtime.sendMessage({ type: 'GET_ACTIVE_URL' });
  if (url && /^https?:/i.test(url)) {
    input.value = url;
    analyze(url);
  } else {
    showLoading(false);
    input.placeholder = 'cannot read this page — paste URL';
  }
});

optsLink.addEventListener('click', e => {
  e.preventDefault();
  chrome.runtime.openOptionsPage();
});

// prefill with active page on open
(async () => {
  try {
    const { url } = await chrome.runtime.sendMessage({ type: 'GET_ACTIVE_URL' });
    if (url && /^https?:/i.test(url)) { input.value = url; analyze(url); }
  } catch (e) {}
})();
void window._last;