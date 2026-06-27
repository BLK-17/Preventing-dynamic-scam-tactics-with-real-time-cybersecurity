# ScamShield — Browser Extension

Real-time scam and phishing detector. Scores every website 0–100
before you click. Built as a Chrome Manifest V3 extension.

---

## File structure

```
scamshield/
├── manifest.json       Chrome extension config
├── background.js       Service worker — live APIs, redirect monitor, download intercept
├── content.js          Injected into every page — link highlighting, tooltips, iframe monitor
├── popup.html          Extension popup UI
├── popup.js            Popup logic
├── lib/
│   └── scorer.js       Core URL parser + instant scoring engine (no API, <1ms)
└── icons/
    ├── icon16.png
    ├── icon48.png
    └── icon128.png
```

---

## How to load in Chrome (no store needed)

1. Open Chrome → go to `chrome://extensions`
2. Enable **Developer mode** (top right toggle)
3. Click **Load unpacked**
4. Select the `scamshield/` folder
5. Done — ScamShield icon appears in toolbar

---

## API keys to add (free tiers available)

### 1. Google Safe Browsing (threat feed — 10,000 req/day free)
- Get key: https://developers.google.com/safe-browsing/v4/get-started
- Add to `background.js` → `const API_KEY = 'YOUR_SAFEBROWSING_KEY_HERE'`

### 2. WHOIS domain age (500 req/month free)
- Get key: https://www.whoisfreaks.com/
- Add to `background.js` → `fetchDomainAge()` function

### 3. ip-api.com (IP reputation — 45 req/min, NO key needed)
- Already works out of the box

---

## Score breakdown (0–100)

| Score  | Verdict   | UI            |
|--------|-----------|---------------|
| 0–30   | Safe      | Green + ✓     |
| 31–69  | Warn      | Amber + ?     |
| 70–100 | Danger    | Red + ✗ block |

### Signal weights

| Signal              | Max points | Layer   |
|---------------------|-----------|---------|
| Threat feed match   | +40       | Live    |
| Domain age < 7 days | +35       | Live    |
| URL shortener       | +35       | Instant |
| Raw IP in URL       | +40       | Instant |
| Brand keyword abuse | +25       | Instant |
| Encoded hostname    | +20       | Instant |
| Trust-faking subdomain | +20   | Instant |
| Domain age < 30 days | +20     | Live    |
| Scam path keywords  | +10–25   | Instant |
| High-risk TLD       | +15       | Instant |
| No HTTPS            | +10       | Instant |
| VPS/hosting farm IP | +8        | Live    |

---

## What it detects

- Phishing / clone websites (visual + URL pattern)
- Typosquatting (brand keywords in wrong domain)
- Mid-session redirect hijacking
- Injected payment gateway iframes
- Malicious file downloads (.apk, .exe, .msi etc.)
- Newly registered scam domains
- Known malware URLs (via Google Safe Browsing)

---

## Roadmap

### Week 1–2 (Done — skeleton)
- [x] URL parser + instant scorer
- [x] Link highlighting + hover tooltips
- [x] Popup (safe / warn / danger states)
- [x] Background service worker
- [x] Redirect monitor
- [x] Download intercept
- [x] iFrame origin checker

### Week 3–4 (Next)
- [ ] Add real API keys and test live
- [ ] Page content NLP (urgency language scan)
- [ ] Visual fingerprint (screenshot hash vs brand originals)
- [ ] User report system → community feed

### Week 5–6
- [ ] Event-context priming (GTA 6, IPL, elections etc.)
- [ ] Firefox compatibility (manifest adjustments)
- [ ] Settings page (whitelist, sensitivity slider)

### Week 7+
- [ ] Backend server for shared threat reports
- [ ] Federated community scoring
- [ ] Chrome Web Store submission

---

## Resume description

> **ScamShield** — Chrome browser extension (Manifest V3)
> Real-time phishing and scam detection system using multi-layer
> URL analysis, live threat intelligence (Google Safe Browsing,
> WHOIS, IP reputation), NLP content scanning, and mid-session
> hijack detection. Scores websites 0–100 before user interaction.
> Tech: JavaScript, Chrome Extension APIs (webNavigation, downloads,
> content scripts, service worker), REST APIs.
