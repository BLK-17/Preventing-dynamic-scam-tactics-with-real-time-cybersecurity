// ============================================================
// ScamShield — content.js
// Runs on every page. Scans all <a> tags, colors links by
// trust score, injects hover tooltips, monitors mid-session
// redirects, payment iframe swaps, and download intercepts.
// ============================================================

(function () {
  'use strict';

  // ── Cache: avoid rescoring same domain twice ─────────────
  const scoreCache = new Map();

  function getCachedScore(url) {
    try {
      const { host } = new URL(url);
      if (scoreCache.has(host)) return scoreCache.get(host);
      const result = ScamShield.score(url);
      scoreCache.set(host, result);
      return result;
    } catch {
      return null;
    }
  }

  // ── Inject global styles (once) ──────────────────────────
  function injectStyles() {
    if (document.getElementById('scamshield-styles')) return;
    const style = document.createElement('style');
    style.id = 'scamshield-styles';
    style.textContent = `
      .ss-safe    { text-decoration-color: #1D9E75 !important; text-decoration: underline; }
      .ss-warn    { text-decoration-color: #BA7517 !important; text-decoration: underline; }
      .ss-danger  { text-decoration-color: #E24B4A !important; text-decoration: underline; color: #E24B4A !important; }

      .ss-badge {
        display: inline-flex;
        align-items: center;
        font-size: 10px;
        font-weight: 500;
        padding: 1px 5px;
        border-radius: 4px;
        margin-left: 4px;
        vertical-align: middle;
        cursor: default;
        font-family: system-ui, sans-serif;
        line-height: 1.6;
      }
      .ss-badge-safe   { background: #064e3b; color: #34d399; }
      .ss-badge-warn   { background: #78350f; color: #fbbf24; }
      .ss-badge-danger { background: #7f1d1d; color: #f87171; }

      .ss-tooltip {
        position: fixed;
        z-index: 2147483647;
        width: 240px;
        background: #111827;
        border: 0.5px solid rgba(255,255,255,0.12);
        border-radius: 10px;
        padding: 11px 13px;
        font-family: system-ui, sans-serif;
        font-size: 12px;
        color: #e5e7eb;
        pointer-events: none;
        opacity: 0;
        transition: opacity 0.15s;
        box-shadow: 0 4px 20px rgba(0,0,0,0.4);
      }
      .ss-tooltip.visible { opacity: 1; }
      .ss-tooltip-title { font-weight: 500; font-size: 13px; margin-bottom: 2px; }
      .ss-tooltip-sub   { color: rgba(255,255,255,0.4); margin-bottom: 8px; font-size: 11px; }
      .ss-tooltip-score { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
      .ss-score-bar     { flex: 1; height: 4px; border-radius: 2px; background: rgba(255,255,255,0.1); overflow: hidden; }
      .ss-score-fill    { height: 100%; border-radius: 2px; }
      .ss-score-num     { font-weight: 500; font-size: 13px; min-width: 24px; text-align: right; }
      .ss-tooltip-flags { display: flex; flex-direction: column; gap: 4px; }
      .ss-flag-row      { display: flex; align-items: center; gap: 6px; font-size: 11px; color: rgba(255,255,255,0.55); }
      .ss-flag-dot      { width: 5px; height: 5px; border-radius: 50%; flex-shrink: 0; }
      .ss-mid-alert {
        position: fixed;
        top: 16px;
        right: 16px;
        z-index: 2147483647;
        background: #7f1d1d;
        border: 1px solid #dc2626;
        border-radius: 10px;
        padding: 12px 16px;
        width: 300px;
        font-family: system-ui, sans-serif;
        color: #fff;
        font-size: 13px;
        box-shadow: 0 4px 20px rgba(0,0,0,0.5);
      }
      .ss-mid-alert-title { font-weight: 500; margin-bottom: 4px; }
      .ss-mid-alert-sub   { font-size: 11px; color: #fca5a5; margin-bottom: 10px; }
      .ss-alert-btns      { display: flex; gap: 8px; }
      .ss-btn-block  { flex: 1; padding: 7px; background: #dc2626; border: none; border-radius: 6px; color: #fff; font-size: 12px; cursor: pointer; }
      .ss-btn-ignore { flex: 1; padding: 7px; background: rgba(255,255,255,0.1); border: none; border-radius: 6px; color: rgba(255,255,255,0.6); font-size: 12px; cursor: pointer; }
    `;
    document.head.appendChild(style);
  }

  // ── Tooltip element (one shared, repositioned) ───────────
  let tooltip = null;

  function getTooltip() {
    if (!tooltip) {
      tooltip = document.createElement('div');
      tooltip.className = 'ss-tooltip';
      document.body.appendChild(tooltip);
    }
    return tooltip;
  }

  function showTooltip(e, result, href) {
    const tt = getTooltip();
    const colors = {
      safe:   { bar: '#1D9E75', text: '#34d399', label: 'Safe' },
      warn:   { bar: '#BA7517', text: '#fbbf24', label: 'Suspicious' },
      danger: { bar: '#E24B4A', text: '#f87171', label: 'High risk' }
    };
    const c = colors[result.verdict] || colors.safe;
    const topFlags = result.flags.slice(0, 3);

    tt.innerHTML = `
      <div class="ss-tooltip-title" style="color:${c.text}">${c.label} — score ${result.score}/100</div>
      <div class="ss-tooltip-sub">${result.parsed?.host || href}</div>
      <div class="ss-tooltip-score">
        <div class="ss-score-bar">
          <div class="ss-score-fill" style="width:${result.score}%;background:${c.bar}"></div>
        </div>
        <span class="ss-score-num" style="color:${c.text}">${result.score}</span>
      </div>
      <div class="ss-tooltip-flags">
        ${topFlags.map(f => `
          <div class="ss-flag-row">
            <div class="ss-flag-dot" style="background:${f.pts > 0 ? '#f87171' : '#34d399'}"></div>
            <span>${f.name}</span>
          </div>`).join('')}
        ${result.flags.length === 0
          ? '<div class="ss-flag-row"><div class="ss-flag-dot" style="background:#34d399"></div><span>No red flags found</span></div>'
          : ''}
      </div>
    `;

    positionTooltip(e);
    tt.classList.add('visible');
  }

  function positionTooltip(e) {
    if (!tooltip) return;
    const x = e.clientX + 14;
    const y = e.clientY + 14;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    tooltip.style.left = (x + 250 > vw ? vw - 260 : x) + 'px';
    tooltip.style.top  = (y + 260 > vh ? y - 270 : y) + 'px';
  }

  function hideTooltip() {
    if (tooltip) tooltip.classList.remove('visible');
  }

  // ── Process a single <a> tag ──────────────────────────────
  function processLink(a) {
    if (a.dataset.ssProcessed) return;
    a.dataset.ssProcessed = '1';

    const href = a.href;
    if (!href || href.startsWith('javascript') || href.startsWith('#')) return;

    const result = getCachedScore(href);
    if (!result) return;

    // Color the link
    a.classList.add(`ss-${result.verdict}`);

    // Inject small badge after the link
    const badge = document.createElement('span');
    badge.className = `ss-badge ss-badge-${result.verdict}`;
    badge.textContent = result.verdict === 'safe' ? '✓'
      : result.verdict === 'warn' ? '?'
      : '✗';
    badge.title = `ScamShield score: ${result.score}/100`;
    a.insertAdjacentElement('afterend', badge);

    // Hover tooltip
    a.addEventListener('mouseenter', e => showTooltip(e, result, href));
    a.addEventListener('mousemove',  e => positionTooltip(e));
    a.addEventListener('mouseleave', hideTooltip);

    // Danger: intercept click
    if (result.verdict === 'danger') {
      a.addEventListener('click', e => {
        e.preventDefault();
        showMidAlert(
          'Scam site detected',
          `Score ${result.score}/100 — ${result.flags[0]?.name || 'Multiple red flags'}`,
          href
        );
      });
    }
  }

  // ── Scan all links on page ────────────────────────────────
  function scanLinks() {
    document.querySelectorAll('a[href]').forEach(processLink);
  }

  // ── Watch for dynamically added links (SPA / infinite scroll)
  function observeDOM() {
    const observer = new MutationObserver(() => scanLinks());
    observer.observe(document.body, { childList: true, subtree: true });
  }

  // ── Mid-session alert (redirect / danger click) ───────────
  function showMidAlert(title, sub, href) {
    const existing = document.getElementById('ss-mid-alert');
    if (existing) existing.remove();

    const alert = document.createElement('div');
    alert.id = 'ss-mid-alert';
    alert.className = 'ss-mid-alert';
    alert.innerHTML = `
      <div class="ss-mid-alert-title">⚠ ${title}</div>
      <div class="ss-mid-alert-sub">${sub}</div>
      <div style="font-family:monospace;font-size:10px;color:rgba(255,255,255,0.3);margin-bottom:10px;word-break:break-all">${href}</div>
      <div class="ss-alert-btns">
        <button class="ss-btn-block" id="ss-block-btn">Leave site</button>
        <button class="ss-btn-ignore" id="ss-ignore-btn">Ignore risk</button>
      </div>
    `;
    document.body.appendChild(alert);

    document.getElementById('ss-block-btn').onclick  = () => { history.back(); alert.remove(); };
    document.getElementById('ss-ignore-btn').onclick = () => alert.remove();

    setTimeout(() => alert?.remove(), 12000);
  }

  // ── iFrame origin monitor (payment gateway swap) ──────────
  function monitorIframes() {
    const pageHost = location.hostname.replace(/^www\./, '');

    function checkFrame(frame) {
      try {
        const src = frame.src || frame.getAttribute('src') || '';
        if (!src || src.startsWith('about:') || src.startsWith('javascript:')) return;
        const frameHost = new URL(src).hostname.replace(/^www\./, '');

        // If iFrame is from a completely different domain AND contains payment-related keywords
        const isSuspicious = frameHost !== pageHost
          && frameHost !== ''
          && /pay|card|checkout|billing|wallet/i.test(src + frame.name + frame.id);

        if (isSuspicious) {
          const result = ScamShield.score(src);
          if (result.verdict !== 'safe') {
            showMidAlert(
              'Suspicious payment frame detected',
              `Payment form loaded from different domain: ${frameHost}`,
              src
            );
          }
        }
      } catch {}
    }

    document.querySelectorAll('iframe').forEach(checkFrame);

    // Watch for dynamically injected iframes
    const obs = new MutationObserver(muts => {
      muts.forEach(m => m.addedNodes.forEach(n => {
        if (n.tagName === 'IFRAME') checkFrame(n);
      }));
    });
    obs.observe(document.body, { childList: true, subtree: true });
  }

  // ── URL change monitor (mid-session redirect) ─────────────
  // Background.js handles this via webNavigation API.
  // content.js notifies background when page loads so background
  // can re-score the current URL.
  chrome.runtime.sendMessage({
    type: 'PAGE_LOADED',
    url:  location.href,
    title: document.title
  });

  // ── Listen for alerts from background.js ──────────────────
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === 'REDIRECT_WARNING') {
      showMidAlert(
        'Redirect to suspicious site',
        `Original link was safe, but page redirected to score ${msg.score}/100`,
        msg.url
      );
    }
    if (msg.type === 'DOWNLOAD_WARNING') {
      showMidAlert(
        'Suspicious file download detected',
        msg.detail,
        msg.url
      );
    }
  });

  // ── Boot ──────────────────────────────────────────────────
  injectStyles();
  scanLinks();
  observeDOM();
  monitorIframes();

})();