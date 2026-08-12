# SafeURL — Phishing URL Detector (Browser Extension)

Real-time phishing & malicious URL detection as a browser extension (Manifest V3).

Built with a **two-layer detection engine**:

1. **Offline heuristic scoring** — works immediately with no API key. Flags raw-IP hosts, suspicious TLDs, URL shorteners, brand-bait/typosquatting, credential paths, executable downloads, and more. Produces a **0–100 risk score** with human-readable reasons.
2. **Google Safe Browsing API** — optional free API key enables realtime lookups against Google's malware & social-engineering database. The API is treated as authoritative for known threats.

## Features

- One-click analyze of the **active tab** or any pasted URL
- Live **toolbar badge**: `! DANG` (red) / `?` (yellow) / green when safe
- Risk score bar + detailed flag reasons in the popup
- Key stored locally in `chrome.storage`, sent only to `safebrowsing.googleapis.com`

## Install (Developer Mode)

1. Download / clone this repo.
2. Open **chrome://extensions/**.
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** → select this folder.
5. Pin the SafeURL icon to the toolbar.

## Setup Google Safe Browsing (optional, recommended)

1. Go to the [Google Cloud console](https://console.cloud.google.com/) and enable the **Safe Browsing API**.
2. Create an API key under *Credentials*.
3. Open SafeURL → **settings** → paste the key → **Save**.

Without a key the extension still works — heuristics mode only.

## Project Structure

```
├── manifest.json     # Manifest V3 definition
├── background.js     # Heuristic engine + Safe Browsing API + badge
├── popup.html/.js    # Analysis UI
├── options.html/.js  # API key settings
└── icons/            # Extension icons (16/48/128)
```

## Example

```
$ https://paypa1.netlify.app/login
SAFE   ───────────────  green, nothing suspicious
SUSPICIOUS ──────────  brand-bait + shortener + credential path
DANGEROUS ────────────  GSB hit: SOCIAL_ENGINEERING
```

## Author

**Rajat Kumar** — [GitHub](https://github.com/rajat-kumar-sec) · [Portfolio](https://rajat-kumar-sec.github.io/Rajat-Kumar-Portfolio/)

> Presented as a case study from Technovate 2026 hackathon — the browser-extension form factor was the judges' recommended next step.