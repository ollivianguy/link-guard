/*
 * Link Guard scorer
 * -----------------
 * Gives a link a risk score from 0 to 100 using rules you can read, all on
 * this device. Nothing is sent anywhere.
 *
 * Some ideas come from my phishing-url-detection project (registrable domain
 * logic, IP hosts, digit and symbol counts, shared hosting platforms). That
 * project also showed that an ML model leaning on "is it HTTPS?" is easy to
 * fool, since attackers get HTTPS for free, so HTTPS only carries a small
 * weight here.
 *
 * Works in the browser (window.LinkGuardScorer) and in Node (require) so the
 * same code is tested in tests/scorer.test.js.
 */
(function (root) {
  "use strict";

  // ---- Levels -----------------------------------------------------------
  const SUSPICIOUS_AT = 25;
  const RISKY_AT = 55;

  // ---- Lists ------------------------------------------------------------
  // Second-level labels used under country domains, e.g. sbi.co.in, bbc.co.uk.
  // Same set as GENERIC_SECOND_LEVEL in the detector project.
  const GENERIC_SECOND_LEVEL = new Set(["co", "com", "net", "org", "gov", "edu", "ac"]);

  // Platforms where anyone can put up a free page. The real owner is the
  // label in front of the platform (foo.github.io belongs to "foo").
  const FREE_HOSTS = [
    "github.io", "vercel.app", "netlify.app", "pages.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "glitch.me", "repl.co", "onrender.com",
    "blogspot.com", "weebly.com", "wixsite.com", "000webhostapp.com",
    "godaddysites.com", "square.site", "webflow.io", "framer.website",
    "carrd.co", "sites.google.com", "ngrok-free.app", "ngrok.io",
    "workers.dev", "surge.sh", "translate.goog"
  ];

  const SHORTENERS = new Set([
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
    "s.id", "t.ly", "v.gd", "shorte.st", "adf.ly", "bl.ink", "lnkd.in",
    "tiny.one", "rotf.lol", "qr.ae", "short.gy", "urlz.fr", "clck.ru"
  ]);

  // Cheap or free domains that show up a lot in phishing reports.
  const RISKY_TLDS = new Set([
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "click",
    "country", "kim", "work", "rest", "fit", "loan", "men", "review", "cam",
    "icu", "sbs", "cfd", "lol", "monster", "quest", "bond", "cyou", "pw", "su"
  ]);

  // TLDs we accept when link text is a bare domain like "paypal.com".
  // (Stops things like "Node.js" or "README.md" counting as domains.)
  const TEXT_TLDS = new Set([
    "com", "net", "org", "in", "io", "co", "gov", "edu", "uk", "us", "info",
    "biz", "me", "app", "dev", "ai", "xyz", "top", "ru", "cn", "de", "fr",
    "jp", "au", "ca", "ly", "gl", "gg", "tv", "ac", "nz", "sg", "ae", "eu",
    "site", "online", "shop", "store", "tech", "gift", "live"
  ]);

  // Brands people get phished with. "common" = also an everyday word, so a
  // plain mention counts for less. "fuzzy:false" = skip typo matching because
  // a real word sits one letter away (zomato/tomato, binance/finance).
  const BRANDS = [
    { n: "google" }, { n: "youtube" }, { n: "gmail" }, { n: "facebook" },
    { n: "instagram" }, { n: "whatsapp" }, { n: "microsoft" },
    { n: "outlook", common: true }, { n: "office", common: true, fuzzy: false },
    { n: "apple", common: true }, { n: "icloud", fuzzy: false },
    { n: "amazon" }, { n: "netflix" }, { n: "paypal" }, { n: "linkedin" },
    { n: "twitter" }, { n: "github" }, { n: "dropbox" }, { n: "adobe" },
    { n: "yahoo" }, { n: "spotify" }, { n: "coinbase" },
    { n: "binance", fuzzy: false }, { n: "metamask" },
    { n: "steamcommunity" }, { n: "steampowered" }, { n: "steam", common: true },
    { n: "discord" }, { n: "epicgames" }, { n: "roblox" }, { n: "riotgames" },
    { n: "twitch", fuzzy: false }, { n: "opera", common: true },
    { n: "flipkart" }, { n: "paytm" }, { n: "phonepe" }, { n: "sbi" },
    { n: "hdfcbank" }, { n: "hdfc" }, { n: "icicibank" }, { n: "icici" },
    { n: "axisbank" }, { n: "kotak" }, { n: "airtel" }, { n: "jio" },
    { n: "irctc" }, { n: "myntra" }, { n: "zomato", fuzzy: false },
    { n: "swiggy" }, { n: "chase", common: true }, { n: "wellsfargo" },
    { n: "bankofamerica" }
  ];
  const BRAND_NAMES = new Set(BRANDS.map(b => b.n));

  // Real company domains whose names don't match the brand word exactly.
  const OFFICIAL = new Set([
    "microsoftonline.com", "live.com", "office.com", "office365.com",
    "sharepoint.com", "windows.net", "azure.com", "msn.com", "bing.com",
    "youtube-nocookie.com", "youtu.be", "googleusercontent.com", "gstatic.com",
    "googleapis.com", "googlevideo.com", "g.co", "withgoogle.com",
    "discordapp.com", "discordapp.net", "discord.gg", "discord.gift",
    "steamstatic.com", "fbcdn.net", "fb.com", "fb.me", "whatsapp.net",
    "cdninstagram.com", "paypalobjects.com", "paypal-community.com",
    "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com", "amzn.to",
    "onlinesbi.sbi", "netflix.net", "nflxext.com", "licdn.com", "x.com",
    "twimg.com", "githubusercontent.com", "unrealengine.com", "rbxcdn.com",
    "flixcart.com", "paytmbank.com", "icloud.com", "apple.news",
    "operacdn.com", "opera.software"
  ]);

  // Words scammers put in addresses. Only counted when something else is
  // already off, so support.mozilla.org stays quiet.
  const BAIT_WORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "secure", "security", "account", "update", "confirm", "banking", "wallet",
    "recover", "unlock", "suspend", "billing", "password", "authenticate",
    "giveaway", "nitro", "gift", "claim", "reward", "bonus", "airdrop", "kyc"
  ];

  // Sites that wrap links so they can log the click. We look at where they
  // really go. [hostname test, path test, query param]
  const WRAPPERS = [
    [h => /(^|\.)google\.[a-z.]+$/.test(h), p => p === "/url", ["q", "url"]],
    [h => h === "l.facebook.com" || h === "lm.facebook.com", p => p === "/l.php", ["u"]],
    [h => h === "l.instagram.com", () => true, ["u"]],
    [h => h.endsWith(".safelinks.protection.outlook.com"), () => true, ["url"]],
    [h => h === "www.youtube.com" || h === "youtube.com", p => p === "/redirect", ["q"]],
    [h => h === "www.linkedin.com", p => p.startsWith("/redir/"), ["url"]],
    [h => h === "slack-redir.net", () => true, ["url"]]
  ];

  const DOWNLOAD_EXT = /\.(exe|scr|msi|bat|cmd|apk|vbs|ps1|jar|dmg|pkg|iso|hta|lnk)$/i;
  const ARCHIVE_EXT = /\.(zip|rar|7z)$/i;

  // ---- Punycode (RFC 3492) so we can show what "xn--" names look like ----
  function punyDecode(input) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    const adapt = (delta, numPoints, first) => {
      delta = first ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      let k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) {
        delta = Math.floor(delta / (base - tMin));
        k += base;
      }
      return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    };
    const out = [];
    let n = 128, i = 0, bias = 72;
    let basic = input.lastIndexOf("-");
    if (basic < 0) basic = 0;
    for (let j = 0; j < basic; j++) out.push(input.charCodeAt(j));
    for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= input.length) throw new Error("bad punycode");
        const cp = input.charCodeAt(idx++);
        const digit = cp - 48 < 10 ? cp - 22 : cp - 65 < 26 ? cp - 65 : cp - 97 < 26 ? cp - 97 : base;
        if (digit >= base) throw new Error("bad punycode");
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const len = out.length + 1;
      bias = adapt(i - oldi, len, oldi === 0);
      n += Math.floor(i / len);
      i %= len;
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }

  function toUnicodeHost(host) {
    return host.split(".").map(label => {
      if (!label.startsWith("xn--")) return label;
      try { return punyDecode(label.slice(4)); } catch (e) { return label; }
    }).join(".");
  }

  // ---- Look-alike helpers ----------------------------------------------
  const CONFUSABLE = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04cf": "l", "\u04bb": "h", "\u051b": "q",
    "\u051d": "w", "\u0261": "g", "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "9": "g", "|": "l", "!": "l"
  };

  // Reduce a name to its "shape" so paypa1, p\u0430ypal (Cyrillic \u0430), pay-pal and
  // paypaI all come out the same as paypal.
  function skeleton(s) {
    let out = "";
    for (const ch of s.toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "")) {
      out += CONFUSABLE[ch] || ch;
    }
    return out.replace(/-/g, "").replace(/i/g, "l").replace(/rn/g, "m").replace(/vv/g, "w");
  }

  // Edit distance where swapping two neighbouring letters counts as one edit.
  function editDistance(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
          d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
        }
      }
    }
    return d[a.length][b.length];
  }

  // Which brand does this name imitate, if any? Returns the brand or null.
  function lookalikeOf(name) {
    const plain = name.replace(/-/g, "");
    const shape = skeleton(name);
    for (const b of BRANDS) {
      if (name === b.n) return null; // it IS the brand name (handled elsewhere)
    }
    for (const b of BRANDS) {
      if (plain === b.n) return b; // pay-pal
    }
    for (const b of BRANDS) {
      if (b.n.length >= 4 && shape === skeleton(b.n)) return b;
    }
    for (const b of BRANDS) {
      if (b.fuzzy === false || b.n.length < 6) continue;
      const limit = b.n.length >= 10 ? 2 : 1;
      if (Math.abs(plain.length - b.n.length) <= limit && editDistance(plain, b.n) <= limit) return b;
    }
    return null;
  }

  const DISPLAY = {
    paypal: "PayPal", youtube: "YouTube", linkedin: "LinkedIn", github: "GitHub",
    whatsapp: "WhatsApp", icloud: "iCloud", metamask: "MetaMask",
    steamcommunity: "Steam", steampowered: "Steam", epicgames: "Epic Games",
    riotgames: "Riot Games", phonepe: "PhonePe", sbi: "SBI", hdfc: "HDFC",
    hdfcbank: "HDFC Bank", icici: "ICICI", icicibank: "ICICI Bank",
    axisbank: "Axis Bank", irctc: "IRCTC", wellsfargo: "Wells Fargo",
    bankofamerica: "Bank of America", coinbase: "Coinbase"
  };
  const brandLabel = n => DISPLAY[n] || n.charAt(0).toUpperCase() + n.slice(1);

  // ---- Domain helpers ----------------------------------------------------
  function isIPv4(host) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(host); }
  function isPrivateIPv4(host) {
    const p = host.split(".").map(Number);
    return p[0] === 10 || p[0] === 127 || (p[0] === 192 && p[1] === 168) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 169 && p[1] === 254);
  }

  // 'login.secure.bank.co.uk' -> { registrable: 'bank.co.uk', name: 'bank', sub: ['login','secure'] }
  function splitHost(host) {
    for (const platform of FREE_HOSTS) {
      if (host === platform) break;
      if (host.endsWith("." + platform)) {
        const before = host.slice(0, -platform.length - 1).split(".");
        const name = before.pop();
        return { registrable: name + "." + platform, name, sub: before, tld: platform.split(".").pop(), platform };
      }
    }
    const labels = host.split(".");
    if (labels.length < 2) return { registrable: host, name: host, sub: [], tld: "" };
    const tld = labels[labels.length - 1];
    const idx = labels.length >= 3 && tld.length === 2 && GENERIC_SECOND_LEVEL.has(labels[labels.length - 2])
      ? labels.length - 3 : labels.length - 2;
    return {
      registrable: labels.slice(idx).join("."),
      name: labels[idx],
      sub: labels.slice(0, idx),
      tld
    };
  }

  function registrableOf(host) {
    return splitHost(host.toLowerCase().replace(/\.$/, "")).registrable;
  }

  function parseHttp(value) {
    try {
      const u = new URL(value);
      return u.protocol === "http:" || u.protocol === "https:" ? u : null;
    } catch (e) { return null; }
  }

  // If the link goes through a click-tracking wrapper, find the real target.
  function unwrap(url) {
    const host = url.hostname.toLowerCase();
    for (const [hostTest, pathTest, params] of WRAPPERS) {
      if (!hostTest(host) || !pathTest(url.pathname)) continue;
      for (const p of params) {
        const inner = parseHttp(url.searchParams.get(p) || "");
        if (inner) return { url: inner, via: registrableOf(host) };
      }
    }
    return { url, via: null };
  }

  // Pull a domain out of link text like "www.paypal.com" or "https://x.com/y".
  function domainInText(text) {
    if (!text) return null;
    const t = text.trim();
    if (t.length > 200) return null;
    const m = t.match(/(?:https?:\/\/)?((?:[a-z0-9\u00a1-\uffff-]+\.)+[a-z\u00a1-\uffff]{2,})(?=[\/:?#\s\u203a]|$)/i);
    if (!m) return null;
    const looksLikeUrl = /https?:\/\/|www\./i.test(t) || !/\s/.test(t);
    if (!looksLikeUrl) return null;
    const tld = m[1].split(".").pop().toLowerCase();
    if (!/https?:\/\/|www\./i.test(t) && !TEXT_TLDS.has(tld)) return null;
    const u = parseHttp("http://" + m[1]);
    return u ? u.hostname : null;
  }

  // ---- The scorer --------------------------------------------------------
  /**
   * @param {string} href     the link's address (absolute)
   * @param {string} [text]   the visible link text, used for mismatch checks
   * @returns {null|{level, score, reasons, host, displayHost, registrable, via, href}}
   *          null for links that don't go anywhere checkable (mailto:, #top...)
   */
  function scoreUrl(href, text) {
    if (!href || typeof href !== "string") return null;
    const raw = href.trim();
    const reasons = [];
    const add = (weight, msg, brand) => reasons.push(brand ? { weight, text: msg, brand: true } : { weight, text: msg });

    if (/^data:/i.test(raw)) {
      add(70, "Opens a page hidden inside the link itself (data: address), a trick used to fake login pages");
      return finish(reasons, { href: raw, host: "data:", displayHost: "data: page", registrable: "", via: null });
    }

    let url = parseHttp(raw);
    if (!url) return null; // mailto:, tel:, javascript:, #anchors, etc.

    const { url: target, via } = unwrap(url);
    url = target;

    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    const displayHost = toUnicodeHost(host);
    const info = { href: url.href, host, displayHost, registrable: host, via };

    // 1. IP address instead of a name
    if (isIPv4(host)) {
      if (isPrivateIPv4(host)) add(10, "Points to a device on a local network (" + host + ")");
      else add(40, "Uses a raw IP address (" + host + ") instead of a website name");
      if (url.protocol === "http:") add(10, "Not encrypted (http, not https)");
      return finish(reasons, info, url, text, false, {});
    }
    if (host.startsWith("[")) {
      add(40, "Uses a raw IP address instead of a website name");
      return finish(reasons, info, url, text, false, {});
    }

    const parts = splitHost(host);
    info.registrable = parts.registrable;
    const isOfficial = OFFICIAL.has(parts.registrable) || BRAND_NAMES.has(parts.name);

    // 2. Everything before an @ is ignored by the browser
    if (url.username || url.password) {
      const fake = decodeURIComponent(url.username);
      if (/[a-z0-9-]+\.[a-z]{2,}/i.test(fake)) {
        add(55, "Pretends to be " + fake + ", but everything before the @ is ignored. It really goes to " + parts.registrable);
      } else {
        add(40, "Has an @ in the address, which can hide the real site (" + parts.registrable + ")");
      }
    }

    // 3. Punycode and mixed alphabets
    if (host.split(".").some(l => l.startsWith("xn--"))) {
      add(25, "Uses special characters that display as \u201c" + displayHost + "\u201d");
      const mixed = displayHost.split(".").some(l =>
        /[a-z]/.test(l) && /[\u0370-\u03ff\u0400-\u04ff\u0500-\u052f]/.test(l));
      if (mixed) add(25, "Mixes letters from different alphabets, a classic look-alike trick");
    }

    // 4. Brand impersonation
    if (!isOfficial) {
      const uniName = toUnicodeHost(parts.name);
      const look = lookalikeOf(uniName);
      if (look) {
        add(55, "Looks like " + brandLabel(look.n) + " but isn't (" + toUnicodeHost(parts.registrable) + ")", true);
      } else {
        const nameTokens = uniName.split("-");
        if (nameTokens.length > 1) {
          for (const tok of nameTokens) {
            const b = BRANDS.find(x => x.n === tok);
            const lk = !b && tok.length >= 4 ? lookalikeOf(tok) : null;
            if (b) {
              add(b.common ? 10 : 25, "Uses the name \u201c" + tok + "\u201d but isn't an official " + brandLabel(tok) + " site", !b.common);
              break;
            }
            if (lk) {
              add(45, "Has a look-alike of " + brandLabel(lk.n) + " in its name (\u201c" + tok + "\u201d)", true);
              break;
            }
          }
        }
      }
      const subLabels = parts.sub.filter(l => l !== "www").map(toUnicodeHost);
      const subTokens = subLabels.join("-").split("-").filter(Boolean);
      const subText = subLabels.join(".");
      // Everyday-word brands only count when they look like a full address,
      // e.g. apple.com.verify-id.xyz, so office.mycompany.com stays quiet.
      const commonHit = BRANDS.find(b => b.common &&
        new RegExp("(^|[.-])" + b.n + "[.-](com|net|org|in|co)([.-]|$)").test(subText));
      if (commonHit) {
        add(35, "Mentions " + brandLabel(commonHit.n) + " at the start, but the real site is " + parts.registrable, true);
      }
      for (const tok of commonHit ? [] : subTokens) {
        const b = BRANDS.find(x => x.n === tok && !x.common);
        const lk = !b && tok.length >= 4 ? lookalikeOf(tok) : null;
        if (b || lk) {
          const brand = (b || lk).n;
          add(b ? 35 : 40, "Mentions " + brandLabel(brand) + " at the start, but the real site is " + parts.registrable, true);
          break;
        }
      }
    }
    if (BRAND_NAMES.has(parts.name) && RISKY_TLDS.has(parts.tld)) {
      add(25, "Uses the " + brandLabel(parts.name) + " name on a ." + parts.tld + " address, which big brands rarely use");
    }

    // 5. Link shorteners hide the destination
    if (SHORTENERS.has(host)) {
      add(25, "Shortened link: the real destination is hidden");
    }

    // 6. Cheap / abused domain endings
    if (RISKY_TLDS.has(parts.tld)) {
      add(15, "Ends in ." + parts.tld + ", a domain ending often used in scams");
    }

    // 7. Free page builders
    if (parts.platform && !isOfficial) {
      add(10, "Hosted on " + parts.platform + ", where anyone can make a free page");
    }

    // 8. Long chains of subdomains
    const extra = parts.sub.filter(l => l !== "www").length;
    if (extra >= 5) add(25, "Has " + extra + " subdomains, which can bury the real name");
    else if (extra >= 3) add(15, "Has " + extra + " subdomains, which can bury the real name");

    // 9. Odd ports
    if (url.port && url.port !== "80" && url.port !== "443") {
      add(15, "Uses an unusual port (:" + url.port + ")");
    }

    // 10. Not encrypted. Small weight on purpose: HTTPS doesn't make a site safe.
    if (url.protocol === "http:") {
      add(10, "Not encrypted (http, not https)");
    }

    // 11. Shape of the name: lots of hyphens or digits (from the detector's features)
    const hyphens = (toUnicodeHost(parts.name).match(/-/g) || []).length;
    if (hyphens >= 3) add(10, "Has " + hyphens + " hyphens in the site name");
    const digits = (parts.name.match(/\d/g) || []).length;
    if (digits >= 4 && !isOfficial && !parts.name.startsWith("xn--")) add(10, "Has " + digits + " digits in the site name");

    // 12. Very long addresses
    if (url.href.length > 200) add(15, "Very long address (" + url.href.length + " characters)");
    else if (url.href.length > 100) add(10, "Long address (" + url.href.length + " characters)");

    // 13. Heavy %-encoding hides what the link says
    const encoded = (url.pathname + url.search).match(/%[0-9a-f]{2}/gi) || [];
    if (encoded.length >= 6 && !via && !isOfficial) add(10, "Lots of encoded characters that hide what the address says");

    // 14. Passes you on to a different site
    for (const value of url.searchParams.values()) {
      const inner = parseHttp(value);
      if (inner && registrableOf(inner.hostname) !== parts.registrable) {
        add(10, "Forwards you on to another site (" + registrableOf(inner.hostname) + ")");
        break;
      }
    }

    // 15. Downloads a program
    const lastPart = url.pathname.split("/").pop();
    if (DOWNLOAD_EXT.test(lastPart)) add(25, "Downloads a program file (" + lastPart.split(".").pop().toLowerCase() + ")");
    else if (ARCHIVE_EXT.test(lastPart)) add(10, "Downloads an archive file (" + lastPart.split(".").pop().toLowerCase() + ")");

    return finish(reasons, info, url, text, isOfficial, parts);
  }

  function finish(reasons, info, url, text, isOfficial, parts) {
    // Link text says one site, link goes to another.
    if (url && text) {
      const shown = domainInText(text);
      if (shown) {
        const shownReg = registrableOf(shown);
        const sameName = splitHost(shownReg).name === splitHost(info.registrable).name;
        if (shownReg !== info.registrable && !sameName && !SHORTENERS.has(info.host)) {
          reasons.push({ weight: 50, text: "Says " + toUnicodeHost(shown) + " but really goes to " + info.registrable });
        }
      }
    }

    // Bait words and brand names in the path only count when something else
    // is already wrong, so ordinary sites don't get flagged for them.
    const base = reasons.reduce((s, r) => s + r.weight, 0);
    if (url && parts && !isOfficial && base >= 15) {
      const hostText = toUnicodeHost(info.host).replace(/\.[^.]+$/, "");
      const words = BAIT_WORDS.filter(w => hostText.includes(w));
      if (words.length) {
        reasons.push({
          // A brand name plus bait words (amazon-security-alert) is the classic pattern.
          weight: reasons.some(r => r.brand) ? 30 : words.length >= 2 ? 25 : 15,
          text: "Has words scammers use in the address (" + words.slice(0, 3).join(", ") + ")"
        });
      }
      const pathTokens = decodeSafe(url.pathname).toLowerCase().split(/[^a-z0-9]+/);
      const inPath = BRANDS.find(b => !b.common && b.n.length >= 4 && pathTokens.includes(b.n));
      if (inPath && !reasons.some(r => r.text.includes(brandLabel(inPath.n)))) {
        reasons.push({ weight: 10, text: "Mentions " + brandLabel(inPath.n) + " in the path, but the site is " + info.registrable });
      }
    }

    const score = Math.min(100, reasons.reduce((s, r) => s + r.weight, 0));
    reasons.sort((a, b) => b.weight - a.weight);
    const level = score >= RISKY_AT ? "risky" : score >= SUSPICIOUS_AT ? "suspicious" : "safe";
    return Object.assign({ level, score, reasons }, info);
  }

  function decodeSafe(s) {
    try { return decodeURIComponent(s); } catch (e) { return s; }
  }

  // Is this host covered by the user's trusted list? Matches the domain and
  // its subdomains, never look-alikes (trusting paypal.com doesn't trust
  // paypal.com.evil.xyz).
  function isTrusted(host, list) {
    if (!host || !Array.isArray(list)) return false;
    host = host.toLowerCase();
    return list.some(d => {
      d = String(d).toLowerCase().trim().replace(/^\*\./, "");
      return d && (host === d || host.endsWith("." + d));
    });
  }

  // Turn whatever the user typed ("https://www.Foo.com/bar") into "foo.com".
  function normaliseDomain(input) {
    const s = String(input || "").trim();
    if (!s) return null;
    const u = parseHttp(/^[a-z]+:\/\//i.test(s) ? s : "http://" + s);
    if (!u || !u.hostname.includes(".")) return null;
    return u.hostname.toLowerCase().replace(/^www\./, "");
  }

  const api = {
    scoreUrl, isTrusted, normaliseDomain, registrableOf, toUnicodeHost,
    skeleton, editDistance, punyDecode, SUSPICIOUS_AT, RISKY_AT
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.LinkGuardScorer = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
