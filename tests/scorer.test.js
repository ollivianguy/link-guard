// Run with:  node --test tests/
// Checks the scorer against real-world shaped links (safe, suspicious, risky).
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const S = require(path.join(__dirname, "..", "scorer.js"));

// [href, link text, expected level]
const CASES = [
  // --- everyday safe links ---
  ["https://www.google.com/search?q=ib+computer+science", "", "safe"],
  ["https://accounts.google.com/ServiceLogin?continue=https://mail.google.com/", "", "safe"],
  ["https://github.com/OllivianGuy", "github.com/OllivianGuy", "safe"],
  ["https://www.amazon.in/dp/B0C1234", "", "safe"],
  ["https://www.bbc.co.uk/news", "", "safe"],
  ["https://www.irctc.co.in/nget/train-search", "", "safe"],
  ["https://login.microsoftonline.com/common/oauth2", "", "safe"],
  ["https://discord.gift/abc123", "", "safe"],
  ["https://steamcommunity.com/tradeoffer/new/", "", "safe"],
  ["https://support.mozilla.org/en-US/", "", "safe"],
  ["https://en.wikipedia.org/wiki/Phishing", "Phishing - Wikipedia", "safe"],
  ["https://www.youtube.com/watch?v=dQw4w9WgXcQ", "", "safe"],
  ["https://ollivianguy.github.io/", "", "safe"],
  ["http://192.168.1.1/", "", "safe"],
  ["https://www.apple-pie-recipes.com/", "", "safe"],
  ["https://office.mycompany.com/", "", "safe"],
  ["https://www.bbc.co.uk/sport", "Read more on www.bbc.com", "safe"],
  ["https://t.co/abc123", "github.com/OllivianGuy/phishing", "suspicious"], // shortener, but no false mismatch

  // --- suspicious ---
  ["https://bit.ly/3xYzAbc", "", "suspicious"],
  ["https://example.com/setup.exe", "", "suspicious"],
  ["https://irctc-booking.in/", "", "suspicious"],
  ["https://paypal.xyz/", "", "suspicious"],
  ["https://user@example.com/", "", "suspicious"],
  ["https://a.b.c.d.e.example.com/", "", "suspicious"],

  // --- risky ---
  ["https://paypa1.com/signin", "", "risky"],
  ["https://pay-pal.com/", "", "risky"],
  ["https://xn--pple-43d.com/", "", "risky"], // аpple.com with a Cyrillic а
  ["https://xn--80ak6aa92e.com/", "", "risky"], // аррӏе.com, all Cyrillic
  ["https://paypal.com.security-check.xyz/login", "", "risky"],
  ["https://apple.com.verify-id.top/", "", "risky"],
  ["http://hdfc-netbanking.top/", "www.hdfcbank.com", "risky"],
  ["https://www.paypal.com@evil.ru/", "", "risky"],
  ["http://45.67.12.9/paypal/verify", "", "risky"],
  ["https://steamcommunlty.com/tradeoffer/new", "", "risky"],
  ["https://dlscord.gift/nitro", "", "risky"],
  ["https://discord-nitro-free.gift/claim", "", "risky"],
  ["https://www.google.com/url?q=http://paypa1-login.tk/", "", "risky"],
  ["https://amazon-security-alert.web.app/verify", "", "risky"],
  ["https://faceb00k.com/login", "", "risky"],
  ["https://instagrarn.com/", "", "risky"],
  ["data:text/html;base64,PGgxPkxvZ2luPC9oMT4=", "", "risky"],
  ["https://example.com/", "https://www.sbi.co.in", "suspicious"]
];

for (const [href, text, expected] of CASES) {
  test(`${expected.padEnd(10)} ${href}${text ? "  [text: " + text + "]" : ""}`, () => {
    const r = S.scoreUrl(href, text);
    assert.ok(r, "should return a result");
    assert.equal(r.level, expected,
      `score ${r.score}: ${r.reasons.map(x => `${x.weight} ${x.text}`).join(" | ") || "no reasons"}`);
  });
}

test("links that go nowhere checkable return null", () => {
  for (const href of ["mailto:a@b.com", "tel:+911234", "javascript:void(0)", "#top", ""]) {
    assert.equal(S.scoreUrl(href, ""), null, href);
  }
});

test("redirect wrappers are unwrapped", () => {
  const r = S.scoreUrl("https://www.google.com/url?q=https://github.com/", "");
  assert.equal(r.registrable, "github.com");
  assert.equal(r.via, "google.com");
});

test("punycode is shown as the characters it displays as", () => {
  assert.equal(S.toUnicodeHost("xn--pple-43d.com"), "аpple.com");
});

test("trusted list matches the site and its subdomains, not look-alikes", () => {
  const list = ["paypal.com"];
  assert.ok(S.isTrusted("paypal.com", list));
  assert.ok(S.isTrusted("www.paypal.com", list));
  assert.ok(!S.isTrusted("paypal.com.evil.xyz", list));
  assert.ok(!S.isTrusted("notpaypal.com", list));
});

test("typed domains are tidied up", () => {
  assert.equal(S.normaliseDomain("https://www.GitHub.com/x"), "github.com");
  assert.equal(S.normaliseDomain("sbi.co.in"), "sbi.co.in");
  assert.equal(S.normaliseDomain("not a domain"), null);
});

test("registrable domain follows the detector project's rules", () => {
  assert.equal(S.registrableOf("login.secure.bank.co.uk"), "bank.co.uk");
  assert.equal(S.registrableOf("paypal.com.security-check.xyz"), "security-check.xyz");
  assert.equal(S.registrableOf("login.paypal.com.xyz"), "com.xyz");
  assert.equal(S.registrableOf("foo.bar.github.io"), "bar.github.io");
});
