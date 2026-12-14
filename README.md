# Link Guard

Hover over any link and a small card tells you how risky it looks, and why.
Everything runs in your browser. No server, no tracking, nothing leaves your device.

Works in Opera GX, Chrome, Edge, Brave and any other Chromium browser (Manifest V3).

## Install in Opera GX

1. Get the code: download the zip (on GitHub, **Code > Download ZIP**) and unzip it
   somewhere you'll keep it, like Documents. Opera loads the extension from this
   folder, so don't delete it afterwards.
2. Open Opera GX and go to `opera://extensions` (or press Ctrl+Shift+E).
3. Turn on **Developer mode** (top right).
4. Click **Load unpacked** and pick the folder that has `manifest.json` inside.
5. Pin it: click the extensions (cube) icon in the toolbar, then the pin next to Link Guard.
6. Optional: on Link Guard's card in `opera://extensions`, click **Details** and turn on
   **Allow access to search page results**. Opera blocks extensions on search pages by
   default, so without this it won't check links on Google results.
7. Reload any tabs that were already open.

If you change the code, click the reload arrow on Link Guard's card in `opera://extensions`.

## Using it

- **Hover** over a link (or Tab to it) and wait a moment. Press Esc to hide the card.
- **Demo page**: click "Try it on sample links" in the popup to see safe, suspicious and
  risky examples. None of the demo links open.
- **Popup** (click the icon):
  - On/off switch.
  - "Only show the card for suspicious or risky links", so safe links stay quiet.
  - **Check a link**: paste a link from WhatsApp, Discord or an email to score it.
  - **Trusted sites**: links to these sites and their subdomains are always marked
    trusted. Trusting `paypal.com` does not trust `paypal.com.evil.xyz`.

## Levels

| Score | Level |
|---|---|
| 0 to 24 | Looks safe |
| 25 to 54 | Be careful |
| 55 to 100 | Risky link |

## What it checks

| Signal | Points |
|---|---|
| Link text shows one site but goes to another (`www.hdfcbank.com` → `hdfc-netbanking.top`) | 50 |
| Look-alike of a brand: typos, swapped letters, `paypa1`, `dlscord`, `faceb00k`, Cyrillic `аpple` | 55 |
| Fake site before an `@` (`https://www.paypal.com@evil.ru`) | 55 |
| Brand name at the start of someone else's domain (`paypal.com.security-check.xyz`) | 35 |
| Brand name inside another domain (`amazon-security-alert.web.app`) | 25 |
| Brand name plus bait words like login, verify, nitro, gift, kyc | +30 |
| Raw IP address instead of a name | 40 |
| `data:` link (a whole fake page packed into the link) | 70 |
| Punycode name (`xn--...`), shown as the characters it really displays | 25 |
| Letters mixed from different alphabets | 25 |
| URL shortener (bit.ly, tinyurl, t.co...) | 25 |
| Downloads a program (.exe, .apk, .msi, .scr...) | 25 |
| Cheap domain endings often used in scams (.xyz, .top, .tk, .zip...) | 15 |
| 3 or more subdomains | 15 to 25 |
| Unusual port | 15 |
| Not HTTPS | 10 |
| Free page builders (web.app, vercel.app, github.io, weebly...) | 10 |
| Long URL, lots of %-encoding, many hyphens or digits in the name, forwards to another site | 10 each |

It also unwraps redirect links from Google, Facebook, Instagram, YouTube, LinkedIn,
Slack and Outlook Safe Links, and scores where they really go.

## Why HTTPS only counts for 10 points

This builds on my [phishing URL detection project](https://github.com/ollivianguy/phishing-url-detection).
The random forest there leaned hardest on `IsHTTPS`, and when I switched phishing URLs to
HTTPS, the share it caught fell from 99.4% to 67.7%. Attackers get HTTPS for free, so here
it's a small signal. Link Guard uses readable rules instead of that model, so every warning
comes with a reason you can check. It reuses the project's registrable-domain logic
(`bank.co.uk` from `login.secure.bank.co.uk`), the IP-host check and the digit and
hyphen counts.

## Limits

It only looks at the address and the link text. It doesn't visit the page or check
blocklists, so a brand-new scam on a clean-looking domain can still score as safe, and
the occasional real site can look odd (for example a real download link shows as "Be careful").

## Tests

```
node --test tests/scorer.test.js
```

48 checks cover safe sites (Google, GitHub, IRCTC, BBC, Steam, Discord gift links),
suspicious links and risky ones (look-alikes, punycode, `@` tricks, fake HDFC links,
Steam and Discord scams).

## Files

- `manifest.json`: extension setup (permissions: storage, activeTab)
- `scorer.js`: all the scoring rules, also used by the tests
- `content.js`: the hover card (kept in a shadow root so page styles can't break it)
- `popup.html`, `popup.css`, `popup.js`: the toolbar popup
- `demo.html`, `demo.css`, `demo.js`: the sample links page
- `icons/`: toolbar icons
- `tests/`: scoring tests (not used by the browser)

## License

MIT, see `LICENSE`.
