// ============================================================
// ScamShield — URL Scorer (Layer 1: instant, no API)
// Runs in under 1ms. Pure string logic, zero network calls.
// Used by both content.js (link highlighting) and background.js
// ============================================================

const ScamShield = (() => {

  // ── Signal data ──────────────────────────────────────────
  const RISKY_TLDS = new Set([
    '.xyz','.tk','.ml','.ga','.cf','.gq','.click','.ru',
    '.cc','.pw','.top','.loan','.work','.win','.racing',
    '.date','.review','.stream','.party','.gdn','.men'
  ]);

  const TRUSTED_DOMAINS = new Set([
    'google.com','youtube.com','reddit.com','github.com',
    'wikipedia.org','microsoft.com','apple.com','amazon.com',
    'twitter.com','instagram.com','facebook.com','linkedin.com',
    'stackoverflow.com','netflix.com','spotify.com','discord.com',
    'twitch.tv','paypal.com','stripe.com','razorpay.com',
    'paytm.com','phonepe.com','npci.org.in','sbi.co.in'
  ]);

  const BRAND_KEYWORDS = [
    'amazon','google','facebook','paypal','apple','netflix',
    'rockstar','gta','youtube','instagram','twitter','microsoft',
    'bank','sbi','hdfc','icici','paytm','phonepe','gpay',
    'steam','epic','playstation','xbox','nintendo','ubisoft',
    'visa','mastercard','rupay'
  ];

  const SCAM_SUBDOMAINS = new Set([
    'secure','login','verify','account','update','confirm',
    'signin','pay','payment','support','billing','alert','urgent'
  ]);

  const SCAM_PATH_WORDS = [
    'free','download','gift','verify','claim','prize',
    'win','offer','signin','secure','pay','urgent',
    'lucky','bonus','reward','apk','exe','setup'
  ];

  const URL_SHORTENERS = new Set([
    'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly',
    'buff.ly','short.io','rb.gy','is.gd','tiny.cc'
  ]);

  // ── URL Parser ───────────────────────────────────────────
  function parseURL(raw) {
    try {
      if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
      const u = new URL(raw);
      const host = u.hostname.toLowerCase().replace(/^www\./, '');
      const parts = host.split('.');
      const tld = '.' + parts[parts.length - 1];
      const sld = parts.length >= 2
        ? parts.slice(-2).join('.')
        : host;
      const subdomains = parts.length > 2
        ? parts.slice(0, -2)
        : [];

      return {
        valid: true,
        raw,
        scheme: u.protocol.replace(':', ''),
        host,
        tld,
        sld,
        subdomains,
        path: u.pathname,
        params: u.search,
        fullLength: raw.length
      };
    } catch {
      return { valid: false };
    }
  }

  // ── Scoring engine ────────────────────────────────────────
  function score(rawURL) {
    const p = parseURL(rawURL);
    if (!p.valid) return { score: 0, verdict: 'unknown', flags: [], parsed: null };

    const flags = [];
    let total = 0;

    const addFlag = (name, detail, pts, layer = 'url') => {
      total += pts;
      flags.push({ name, detail, pts, layer });
    };

    // ── Instant trust: known safe domain ──────────────────
    const isKnownSafe = TRUSTED_DOMAINS.has(p.host) ||
      TRUSTED_DOMAINS.has(p.sld);
    if (isKnownSafe) {
      return {
        score: 2,
        verdict: 'safe',
        flags: [{ name: 'Trusted domain', detail: `${p.host} is a verified platform`, pts: 0, layer: 'trust' }],
        parsed: p
      };
    }

    // ── URL shortener ─────────────────────────────────────
    if (URL_SHORTENERS.has(p.host)) {
      addFlag('URL shortener', `${p.host} hides the real destination`, 35);
    }

    // ── Raw IP address ────────────────────────────────────
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(p.host)) {
      addFlag('Raw IP in URL', `${p.host} — no domain name`, 40);
    }

    // ── Subdomain checks ──────────────────────────────────
    if (p.subdomains.length >= 4) {
      addFlag('Excessive subdomains', `${p.subdomains.length} levels: ${p.subdomains.join('.')}`, 30);
    } else if (p.subdomains.length >= 2) {
      addFlag('Deep subdomain', `${p.subdomains.join('.')} — unusual depth`, 15);
    }

    const fakeSubs = p.subdomains.filter(s => SCAM_SUBDOMAINS.has(s));
    if (fakeSubs.length > 0) {
      addFlag('Trust-faking subdomain', `"${fakeSubs[0]}" pretends to be official`, 20);
    }

    // ── Risky TLD ─────────────────────────────────────────
    if (RISKY_TLDS.has(p.tld)) {
      addFlag('High-risk TLD', `${p.tld} — commonly abused`, 15);
    }

    // ── Brand keyword abuse ───────────────────────────────
    const brandHits = BRAND_KEYWORDS.filter(b =>
      p.sld.includes(b) && !TRUSTED_DOMAINS.has(p.sld)
    );
    if (brandHits.length > 0) {
      addFlag(
        'Brand keyword in domain',
        `"${brandHits[0]}" inside "${p.sld}" — typosquatting`,
        25
      );
    }

    // ── Path scam keywords ────────────────────────────────
    const pathLower = p.path.toLowerCase();
    const pathHits = SCAM_PATH_WORDS.filter(w => pathLower.includes(w));
    if (pathHits.length >= 3) {
      addFlag('Multiple scam path keywords', `"${pathHits.slice(0,3).join('", "')}"`, 25);
    } else if (pathHits.length >= 1) {
      addFlag('Scam path keyword', `"${pathHits[0]}" in URL path`, 10);
    }

    // ── No HTTPS ──────────────────────────────────────────
    if (p.scheme === 'http') {
      addFlag('No HTTPS', 'Unencrypted — data exposed in transit', 10);
    }

    // ── URL length ────────────────────────────────────────
    if (p.fullLength > 120) {
      addFlag('Abnormally long URL', `${p.fullLength} chars — hides the real domain`, 10);
    }

    // ── Encoded characters in host ────────────────────────
    if (/%[0-9a-f]{2}/i.test(p.host)) {
      addFlag('Encoded host chars', 'Obfuscation technique in hostname', 20);
    }

    // ── Unicode lookalike check ───────────────────────────
    if (/[^\x00-\x7F]/.test(p.host)) {
      addFlag('Non-ASCII hostname', 'Possible Unicode lookalike attack', 25);
    }

    // ── Multiple query params (tracking / redirect abuse) ─
    const paramCount = p.params
      ? p.params.split('&').length
      : 0;
    if (paramCount >= 5) {
      addFlag('Excessive query params', `${paramCount} params — possible redirect abuse`, 10);
    }

    // ── Final score ───────────────────────────────────────
    const finalScore = Math.min(total, 100);
    const verdict = finalScore <= 30 ? 'safe'
      : finalScore <= 69 ? 'warn'
      : 'danger';

    return { score: finalScore, verdict, flags, parsed: p };
  }

  // ── Public API ────────────────────────────────────────────
  return { score, parseURL };

})();

// Make available as module or global
if (typeof module !== 'undefined') module.exports = ScamShield;