// ============================================================
// ScamShield — popup.js
// Requests score from background.js and renders the popup UI
// ============================================================

const COLORS = {
  safe:   { ring: '#1D9E75', label: 'Safe to browse',        sub: 'No significant threats detected.',           icon: '✓', dot: '#34d399' },
  warn:   { ring: '#BA7517', label: 'Suspicious site',       sub: 'Proceed carefully. Do not enter card details.', icon: '?', dot: '#fbbf24' },
  danger: { ring: '#E24B4A', label: 'High risk — scam site', sub: 'We strongly recommend leaving this page.',   icon: '✗', dot: '#f87171' }
};

const CIRCUMFERENCE = 2 * Math.PI * 26; // r=26

function renderScore(data) {
  if (!data) {
    document.getElementById('main-content').innerHTML =
      `<div class="loading-state"><span>Could not analyse this page.</span></div>`;
    return;
  }

  const verdict = data.verdict || 'safe';
  const score   = data.score   || 0;
  const c       = COLORS[verdict] || COLORS.safe;
  const flags   = data.flags   || [];
  const meta    = data.meta    || {};

  // Header
  const logoIcon = document.getElementById('logo-icon');
  logoIcon.textContent = c.icon;
  logoIcon.className = `logo-icon ${verdict}`;

  let host = '';
  try { host = new URL(data.url || '').hostname.replace(/^www\./, ''); } catch {}
  document.getElementById('site-pill').textContent = host || 'unknown';

  // Arc math
  const arc = (score / 100) * CIRCUMFERENCE;
  const gap = CIRCUMFERENCE - arc;

  // Meta values
  const ageFlag  = flags.find(f => f.layer === 'whois');
  const ipFlag   = flags.find(f => f.layer === 'ip');
  const ageText  = ageFlag ? ageFlag.name : (meta.age ? `${meta.age.days}d old` : 'Unknown');
  const ipText   = meta.ip?.isp || (ipFlag ? ipFlag.detail : 'Unknown');

  // Top flags to show (max 4)
  const topFlags = flags.filter(f => f.pts > 0).slice(0, 4);

  document.getElementById('main-content').innerHTML = `
    <div class="score-section">
      <div class="ring-wrap">
        <svg viewBox="0 0 68 68">
          <circle cx="34" cy="34" r="26"
            fill="none" stroke="rgba(255,255,255,0.07)" stroke-width="6"/>
          <circle cx="34" cy="34" r="26"
            fill="none"
            stroke="${c.ring}"
            stroke-width="6"
            stroke-dasharray="${arc} ${gap}"
            stroke-dashoffset="${CIRCUMFERENCE * 0.25}"
            stroke-linecap="round"
            style="transition: stroke-dasharray .4s"/>
        </svg>
        <div class="ring-num" style="color:${c.ring}">${score}</div>
      </div>
      <div class="score-info">
        <div class="score-label" style="color:${c.ring}">${c.label}</div>
        <div class="score-sub">${c.sub}</div>
      </div>
    </div>

    <div class="flags">
      <div class="flags-title">Signal breakdown</div>
      ${topFlags.length === 0
        ? `<div class="no-flags">✓ All signals passed — no red flags</div>`
        : topFlags.map(f => `
          <div class="flag-row">
            <div class="flag-dot" style="background:${f.pts > 0 ? '#f87171' : '#34d399'}"></div>
            <div style="flex:1">
              <div class="flag-name">${f.name}</div>
              <div class="flag-detail">${f.detail}</div>
            </div>
            <div class="flag-pts" style="color:${f.pts > 0 ? '#f87171' : '#34d399'}">
              ${f.pts > 0 ? '+' + f.pts : 'clean'}
            </div>
          </div>`).join('')}
    </div>

    <div class="meta-bar">
      <div class="meta-item">
        <div class="meta-label">Domain age</div>
        <div class="meta-val">${ageText}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Hosting / ISP</div>
        <div class="meta-val" style="font-size:11px">${ipText.slice(0, 28)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Threat feed</div>
        <div class="meta-val" style="color:${flags.find(f=>f.layer==='threat') ? '#f87171':'#34d399'}">
          ${flags.find(f => f.layer === 'threat') ? 'Flagged ⚠' : 'Clean ✓'}
        </div>
      </div>
    </div>

    <div class="action-bar">
      <button class="btn btn-report" id="btn-report">Report site</button>
      ${verdict === 'danger'
        ? `<button class="btn btn-block" id="btn-leave">Leave site</button>`
        : `<button class="btn btn-safe"  id="btn-safe">Mark safe</button>`}
    </div>
  `;

  // Button actions
  document.getElementById('btn-report')?.addEventListener('click', () => {
    chrome.tabs.create({ url: `https://safebrowsing.google.com/safebrowsing/report_phish/?url=${encodeURIComponent(data.url)}` });
  });

  document.getElementById('btn-leave')?.addEventListener('click', () => {
    chrome.tabs.update({ url: 'chrome://newtab' });
    window.close();
  });

  document.getElementById('btn-safe')?.addEventListener('click', () => {
    // User-confirmed safe — store override
    chrome.storage.local.get('userSafe', (res) => {
      const list = res.userSafe || [];
      if (!list.includes(host)) list.push(host);
      chrome.storage.local.set({ userSafe: list });
    });
    window.close();
  });
}

// ── Boot: request score from background.js ────────────────────
chrome.runtime.sendMessage({ type: 'GET_SCORE' }, (response) => {
  renderScore(response);
});