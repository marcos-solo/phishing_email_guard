"use strict";

const assert = require("assert");
const {
    analyzeEmail,
    createAnalyzer,
    _internal,
} = require("../detector");

let passed = 0;
function test(name, fn) {
    try { fn(); passed++; console.log(`ok   ${name}`); }
    catch (e) { console.error(`FAIL ${name}\n  ${e.message}`); process.exitCode = 1; }
}

test("rejects non-string input", () => {
    assert.throws(() => analyzeEmail(null), TypeError);
    assert.throws(() => analyzeEmail(42), TypeError);
});

test("rejects oversized input", () => {
    const a = createAnalyzer({ maxInputLength: 10 });
    assert.throws(() => a.analyzeEmail("x".repeat(11)), RangeError);
});

test("benign message scores low", () => {
    const r = analyzeEmail("Hi Alice, lunch tomorrow? Let me know.");
    assert.strictEqual(r.score, 0);
    assert.strictEqual(r.level, "low");
    assert.strictEqual(r.findings.length, 0);
});

test("urgent language detected", () => {
    const r = analyzeEmail("Act now! This expires today.");
    assert.ok(r.findings.some((f) => f.label.includes("Urgent")));
});

test("credential request across newline still detected", () => {
    const r = analyzeEmail("Please verify your\npassword immediately.");
    assert.ok(r.findings.some((f) => f.label.includes("login details")));
});

test("payment request detected", () => {
    const r = analyzeEmail("Send gift cards urgently to the CEO.");
    assert.ok(r.findings.some((f) => f.label.includes("payment")));
});

test("account suspension threat detected", () => {
    const r = analyzeEmail("Your account will be suspended today.");
    assert.ok(r.findings.some((f) => f.label.includes("suspension")));
});

test("generic greeting detected", () => {
    const r = analyzeEmail("Dear customer, please confirm.");
    assert.ok(r.findings.some((f) => f.label.includes("generic")));
});

test("http link flagged", () => {
    const r = analyzeEmail("Click http://example.com/x now");
    assert.ok(r.findings.some((f) => f.label.includes("HTTPS")));
});

test("punycode host flagged", () => {
    const r = analyzeEmail("Visit https://xn--mnchen-3ya.de");
    assert.ok(r.findings.some((f) => f.label.includes("internationalized")));
});

test("IP link flagged", () => {
    const r = analyzeEmail("Go to http://192.168.1.1/login");
    assert.ok(r.findings.some((f) => f.label.includes("IP address")));
});

test("credentials in URL flagged", () => {
    const r = analyzeEmail("See https://user:pass@evil.com");
    assert.ok(r.findings.some((f) => f.label.includes("sign-in information")));
});

test("shortener flagged", () => {
    const r = analyzeEmail("Link: https://bit.ly/abc123");
    assert.ok(r.findings.some((f) => f.label.includes("shortening")));
});

test("shortener subdomain flagged", () => {
    const r = analyzeEmail("Link: https://www.bit.ly/abc123");
    assert.ok(r.findings.some((f) => f.label.includes("shortening")));
});

test("bit.ly.evil.com is NOT a shortener", () => {
    const r = analyzeEmail("Link: https://bit.ly.evil.com/x");
    assert.ok(!r.findings.some((f) => f.label.includes("shortening")));
});

test("brand typosquat flagged", () => {
    const r = analyzeEmail("Pay at https://paypa1.com/login");
    assert.ok(r.findings.some((f) => f.label.includes("lookalike")));
});

test("brand name in wrong domain flagged", () => {
    const r = analyzeEmail("Login at https://paypal-secure.evil.com");
    assert.ok(r.findings.some((f) => f.label.includes("non-official")));
});

test("legitimate brand domain NOT flagged", () => {
    const r = analyzeEmail("Visit https://www.paypal.com/help");
    assert.ok(!r.findings.some((f) => f.label.includes("brand") || f.label.includes("non-official")));
});

test("dangerous extension flagged", () => {
    const r = analyzeEmail("Download https://files.example.com/invoice.pdf.exe");
    assert.ok(r.findings.some((f) => f.label.includes("dangerous file")));
});

test("defanged hxxp URL is extracted", () => {
    const r = analyzeEmail("Link: hxxp://evil.example.com/x");
    assert.ok(r.findings.some((f) => f.label.includes("HTTPS")));
});

test("bracketed-dot URL is extracted", () => {
    const r = analyzeEmail("Link: http://evil[.]example[.]com/x");
    assert.ok(r.findings.some((f) => f.label.includes("HTTPS")));
});

test("zero-width chars stripped", () => {
    const r = analyzeEmail("http://ex\u200Bample.com/x");
    assert.ok(r.findings.some((f) => f.label.includes("HTTPS")));
});

test("duplicate findings are collapsed", () => {
    const r = analyzeEmail(
        "http://a.example.com http://b.example.com http://c.example.com"
    );
    const httpsFindings = r.findings.filter((f) => f.label.includes("HTTPS"));
    assert.strictEqual(httpsFindings.length, 1);
});

test("score is capped at 100", () => {
    const r = analyzeEmail(
        "URGENT verify your password now. Pay via gift card. " +
        "Account suspended. https://paypa1.com http://bit.ly/x " +
        "http://192.168.1.1 https://user:pass@evil.com " +
        "https://files.example.com/a.exe"
    );
    assert.ok(r.score <= 100);
    assert.strictEqual(r.score, 100);
    assert.strictEqual(r.level, "high");
});

test("topReasons sorted by weight", () => {
    const r = analyzeEmail("URGENT: verify your password at https://paypa1.com");
    assert.ok(r.topReasons.length <= 3);
    for (let i = 1; i < r.topReasons.length; i++) {
        assert.ok(r.topReasons[i - 1].weight >= r.topReasons[i].weight);
    }
});

test("levenshtein basic", () => {
    assert.strictEqual(_internal.levenshtein("paypal", "paypa1"), 1);
    assert.strictEqual(_internal.levenshtein("apple", "apple"), 0);
});

test("balanced parens preserved", () => {
    assert.strictEqual(
        _internal.stripBalancedParens("https://example.com/a(b)"),
        "https://example.com/a(b)"
    );
    assert.strictEqual(
        _internal.stripBalancedParens("https://example.com/a)"),
        "https://example.com/a"
    );
});

console.log(`\n${passed} passed`);