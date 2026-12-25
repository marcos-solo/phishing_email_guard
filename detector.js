"use strict";

/**
 * @typedef {Object} Finding
 * @property {string} label
 * @property {string} detail
 * @property {number} weight
 * @property {string} [category]
 */

/**
 * @typedef {Object} AnalysisResult
 * @property {number} score
 * @property {"low"|"medium"|"high"} level
 * @property {Finding[]} findings
 * @property {Finding[]} topReasons
 */

const DEFAULT_CONFIG = {
    maxInputLength: 1_000_000,
    thresholds: { medium: 25, high: 50 },
    useProbabilisticCombination: true,

    shortenerHosts: new Set([
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
        "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at",
        "tiny.cc", "lnkd.in", "db.tt", "qr.ae", "adf.ly",
    ]),

    brands: [
        { name: "paypal", domains: ["paypal.com"] },
        { name: "microsoft", domains: ["microsoft.com", "live.com", "office.com", "outlook.com"] },
        { name: "apple", domains: ["apple.com", "icloud.com"] },
        { name: "google", domains: ["google.com", "gmail.com", "youtube.com"] },
        { name: "amazon", domains: ["amazon.com", "amazon.co.uk", "amazon.de"] },
        { name: "netflix", domains: ["netflix.com"] },
        { name: "dhl", domains: ["dhl.com", "dhl.de"] },
        { name: "fedex", domains: ["fedex.com"] },
        { name: "facebook", domains: ["facebook.com", "fb.com"] },
        { name: "instagram", domains: ["instagram.com"] },
        { name: "linkedin", domains: ["linkedin.com"] },
        { name: "dropbox", domains: ["dropbox.com"] },
        { name: "docusign", domains: ["docusign.com", "docusign.net"] },
    ],

    suspiciousExtensions: new Set([
        "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse",
        "wsf", "wsh", "ps1", "hta", "jar", "msi", "reg", "lnk", "iso", "img",
    ]),

    languageChecks: [
        {
            category: "urgency",
            pattern: /\b(urgent|immediately|act now|right away|within \d+ hours?|expires? today|final notice|last chance)\b/i,
            label: "Urgent or time-pressured language",
            detail: "The message pressures you to act quickly.",
            weight: 15,
        },
        {
            category: "credential",
            pattern: /\b(?:verify|confirm|reset|update|validate)[\s\S]{0,45}\b(?:password|account|login|credentials?)\b|\b(?:password|account|login|credentials?)\b[\s\S]{0,45}\b(?:required|expired|verify|confirm|update|suspend)\b/i,
            label: "Request to verify account or login details",
            detail: "Requests to verify passwords or account access are a common phishing tactic.",
            weight: 22,
        },
        {
            category: "payment",
            pattern: /\b(?:payment|wire transfer|bank details|credit card|gift card|invoice|refund)\b[\s\S]{0,45}\b(?:required|confirm|verify|urgent|today|immediately|click|send|update)\b|\b(?:send|pay|purchase)[\s\S]{0,35}\b(?:gift cards?|payment|money|wire transfer)\b/i,
            label: "Unusual payment or financial request",
            detail: "The message includes language associated with requesting money or financial details.",
            weight: 20,
        },
        {
            category: "threat",
            pattern: /\b(?:account|access|service|mailbox)[\s\S]{0,35}\b(?:suspend|suspended|disable|disabled|terminate|termination|close)\b|\b(?:suspend|suspended|disable|disabled|terminate|termination)[\s\S]{0,35}\b(?:account|access|service|mailbox)\b/i,
            label: "Threat of account suspension or loss of access",
            detail: "Threatening to suspend an account can be used to pressure a recipient.",
            weight: 15,
        },
        {
            category: "generic_salutation",
            pattern: /\b(?:dear (?:customer|user|sir|madam|account holder)|valued customer)\b/i,
            label: "Generic greeting",
            detail: "A generic salutation instead of your name is common in bulk phishing.",
            weight: 8,
        },
    ],
};

const URL_PATTERN = /https?:\/\/[^\s<>"'`]+/gi;
const DEFANGED_URL_PATTERN = /hxxps?:\/\/[^\s<>"'`]+/gi;
const BRACKETED_DOT_PATTERN = /\[\.\]|\(\.\)|\{\.\}/g;
const URL_TRAILING_PUNCTUATION = /[.,!?;:]+$/;
const ZERO_WIDTH_PATTERN = /[\u200B-\u200D\u2060\uFEFF]/g;

/* ---------- helpers ---------- */

function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    const prev = new Array(b.length + 1);
    const curr = new Array(b.length + 1);
    for (let j = 0; j <= b.length; j++) prev[j] = j;
    for (let i = 1; i <= a.length; i++) {
        curr[0] = i;
        for (let j = 1; j <= b.length; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
        }
        for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
    }
    return prev[b.length];
}

function stripBalancedParens(url) {
    while (url.endsWith(")")) {
        const opens = (url.match(/\(/g) || []).length;
        const closes = (url.match(/\)/g) || []).length;
        if (closes > opens) url = url.slice(0, -1);
        else break;
    }
    return url;
}

function normalizeText(text) {
    return text
        .replace(ZERO_WIDTH_PATTERN, "")
        .replace(BRACKETED_DOT_PATTERN, ".")
        .replace(DEFANGED_URL_PATTERN, (m) => m.replace(/^hxxp/i, "http"));
}

function extractUrls(text) {
    const matches = text.match(URL_PATTERN) || [];
    const cleaned = matches
        .map((v) => stripBalancedParens(v.replace(URL_TRAILING_PUNCTUATION, "")))
        .filter((v) => {
            try { new URL(v); return true; } catch { return false; }
        });
    return [...new Set(cleaned)];
}

function isShortener(hostname, hosts) {
    for (const h of hosts) {
        if (hostname === h || hostname.endsWith("." + h)) return true;
    }
    return false;
}

function isIpHost(hostname) {
    return /^\[[\da-f:]+\]$/i.test(hostname) ||
        /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);
}

function registrableDomain(hostname) {
    const parts = hostname.split(".");
    if (parts.length <= 2) return hostname;
    return parts.slice(-2).join(".");
}

function matchBrand(hostname, brands) {
    const label = hostname.split(".")[0] || "";
    for (const brand of brands) {
        const isLegit = brand.domains.some(
            (d) => hostname === d || hostname.endsWith("." + d)
        );
        if (isLegit) continue;
        if (label.includes(brand.name)) return { brand, kind: "contains" };
        const dist = levenshtein(label, brand.name);
        if (dist > 0 && dist <= 2) return { brand, kind: "typosquat", dist };
    }
    return null;
}

function getExtension(rawUrl) {
    try {
        const url = new URL(rawUrl);
        const path = url.pathname.toLowerCase();
        const segments = path.split(".");
        return segments.length > 1 ? segments.pop() : "";
    } catch {
        return "";
    }
}

/* ---------- analyzer factory ---------- */

/**
 * @param {Partial<typeof DEFAULT_CONFIG>} [overrides]
 */
function createAnalyzer(overrides = {}) {
    const config = { ...DEFAULT_CONFIG, ...overrides };

    /**
     * @param {string} input
     * @returns {AnalysisResult}
     */
    function analyzeEmail(input) {
        if (typeof input !== "string") {
            throw new TypeError("analyzeEmail expects a string");
        }
        if (input.length > config.maxInputLength) {
            throw new RangeError(
                `Input exceeds maxInputLength (${config.maxInputLength})`
            );
        }

        const text = normalizeText(input);
        /** @type {Finding[]} */
        const findings = [];
        const seenLabels = new Set();
        /** @type {number[]} */
        const weights = [];

        function addFinding(f) {
            if (seenLabels.has(f.label)) return;
            seenLabels.add(f.label);
            findings.push(f);
            weights.push(f.weight);
        }

        for (const check of config.languageChecks) {
            if (check.pattern.test(text)) {
                addFinding({
                    label: check.label,
                    detail: check.detail,
                    weight: check.weight,
                    category: check.category,
                });
            }
        }

        for (const rawUrl of extractUrls(text)) {
            let url;
            try { url = new URL(rawUrl); } catch { continue; }
            const hostname = url.hostname.toLowerCase();

            if (url.protocol === "http:") {
                addFinding({
                    label: "Link does not use HTTPS",
                    detail: `A link points to ${hostname} using an unencrypted connection.`,
                    weight: 10,
                    category: "url",
                });
            }

            if (hostname.startsWith("xn--") || hostname.includes(".xn--")) {
                addFinding({
                    label: "Link uses an internationalized domain",
                    detail: `The link uses a punycode hostname (${hostname}), which can obscure lookalike characters.`,
                    weight: 20,
                    category: "url",
                });
            }

            if (isIpHost(hostname)) {
                addFinding({
                    label: "Link uses an IP address instead of a domain name",
                    detail: `The link points directly to ${hostname}.`,
                    weight: 18,
                    category: "url",
                });
            }

            if (url.username || url.password) {
                addFinding({
                    label: "Link contains confusing sign-in information",
                    detail: "The link includes text before its hostname that may disguise where it leads.",
                    weight: 20,
                    category: "url",
                });
            }

            if (isShortener(hostname, config.shortenerHosts)) {
                addFinding({
                    label: "Link uses a URL-shortening service",
                    detail: `The destination is hidden behind ${hostname}.`,
                    weight: 15,
                    category: "url",
                });
            }

            const brandHit = matchBrand(hostname, config.brands);
            if (brandHit) {
                if (brandHit.kind === "typosquat") {
                    addFinding({
                        label: "Link uses a lookalike domain",
                        detail: `The hostname ${hostname} resembles ${brandHit.brand.name} (edit distance ${brandHit.dist}).`,
                        weight: 28,
                        category: "brand",
                    });
                } else {
                    addFinding({
                        label: "Link mentions a brand in a non-official domain",
                        detail: `The hostname ${hostname} references ${brandHit.brand.name} but is not on its official domain.`,
                        weight: 22,
                        category: "brand",
                    });
                }
            }

            const ext = getExtension(rawUrl);
            if (ext && config.suspiciousExtensions.has(ext)) {
                addFinding({
                    label: "Link points to a potentially dangerous file type",
                    detail: `The URL ends in .${ext}.`,
                    weight: 22,
                    category: "url",
                });
            }
        }

        let score;
        if (config.useProbabilisticCombination) {
            const remain = weights.reduce((acc, w) => acc * (1 - w / 100), 1);
            score = 100 * (1 - remain);
        } else {
            score = weights.reduce((a, b) => a + b, 0);
        }
        score = Math.round(Math.min(score, 100));

        const level =
            score >= config.thresholds.high ? "high"
                : score >= config.thresholds.medium ? "medium"
                    : "low";

        const topReasons = [...findings]
            .sort((a, b) => b.weight - a.weight)
            .slice(0, 3);

        return { score, level, findings, topReasons };
    }

    return { analyzeEmail };
}

const defaultAnalyzer = createAnalyzer();

/* ---------- dual environment export ---------- */

const api = {
    analyzeEmail: defaultAnalyzer.analyzeEmail,
    createAnalyzer,
    DEFAULT_CONFIG,
    _internal: { levenshtein, stripBalancedParens, normalizeText, extractUrls, isShortener, matchBrand, getExtension },
};

if (typeof module !== "undefined" && module.exports) {
    module.exports = api;          // Node tests
}
if (typeof globalThis !== "undefined") {
    globalThis.PhishingDetector = api; // Chrome extension / browser
}