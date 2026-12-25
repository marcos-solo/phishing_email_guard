"use strict";

const { analyzeEmail } = globalThis.PhishingDetector || {};
if (typeof analyzeEmail !== "function") {
    console.error("[Phishing Email Guard] detector.js did not load before popup.js");
}

const emailText = document.getElementById("emailText");
const scanButton = document.getElementById("scanButton");
const gmailScanButton = document.getElementById("gmailScanButton");
const gmailStatus = document.getElementById("gmailStatus");
const results = document.getElementById("results");
const riskLevel = document.getElementById("riskLevel");
const riskScore = document.getElementById("riskScore");
const summary = document.getElementById("summary");
const findings = document.getElementById("findings");
const topReasons = document.getElementById("topReasons"); // optional

const CATEGORY_LABELS = {
    urgency: "Urgency",
    credential: "Credentials",
    payment: "Payment",
    threat: "Threat",
    generic_salutation: "Greeting",
    brand: "Brand",
    url: "Link",
};

function displayAnalysis(text) {
    if (typeof analyzeEmail !== "function") {
        riskLevel.textContent = "Analyzer unavailable";
        riskScore.textContent = "0";
        results.dataset.risk = "low";
        summary.textContent = "detector.js failed to load. Reload the extension and try again.";
        findings.replaceChildren();
        results.hidden = false;
        return;
    }

    const result = analyzeEmail(text);

    riskLevel.textContent = `${result.level[0].toUpperCase()}${result.level.slice(1)} risk`;
    riskScore.textContent = String(result.score);
    results.dataset.risk = result.level;

    summary.textContent = result.findings.length
        ? `Found ${result.findings.length} common warning sign${result.findings.length === 1 ? "" : "s"}. Review them before taking action.`
        : "No common warning signs were detected in this text. This does not prove the email is safe.";

    // Optional top-3 block
    if (topReasons) {
        topReasons.replaceChildren();
        if (result.topReasons?.length) {
            for (const reason of result.topReasons) {
                const chip = document.createElement("li");
                chip.className = "reason-chip";
                chip.dataset.category = reason.category || "other";
                chip.textContent = reason.label;
                topReasons.append(chip);
            }
            topReasons.hidden = false;
        } else {
            topReasons.hidden = true;
        }
    }

    findings.replaceChildren();
    if (result.findings.length === 0) {
        const item = document.createElement("li");
        item.textContent = "No warning signs matched the checks in this basic scan.";
        findings.append(item);
    } else {
        // findings are already weight-sorted by the detector; iterate as-is
        for (const finding of result.findings) {
            const item = document.createElement("li");
            const title = document.createElement("strong");
            title.textContent = finding.label;
            item.append(title, document.createTextNode(` — ${finding.detail}`));

            if (finding.category && CATEGORY_LABELS[finding.category]) {
                const tag = document.createElement("span");
                tag.className = "category-tag";
                tag.dataset.category = finding.category;
                tag.textContent = CATEGORY_LABELS[finding.category];
                item.append(" ", tag);
            }

            findings.append(item);
        }
    }

    results.hidden = false;
}

scanButton.addEventListener("click", () => {
    const text = emailText.value.trim();
    if (!text) {
        emailText.focus();
        emailText.setCustomValidity("Paste an email message before scanning.");
        emailText.reportValidity();
        return;
    }
    emailText.setCustomValidity("");
    displayAnalysis(text);
});

gmailScanButton.addEventListener("click", async () => {
    gmailScanButton.disabled = true;
    gmailStatus.textContent = "";

    try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id || !tab.url || new URL(tab.url).hostname !== "mail.google.com") {
            gmailStatus.textContent =
                "Open a Gmail message in this tab, then choose Scan open Gmail message.";
            return;
        }

        gmailStatus.textContent = "Reading the visible message in this Gmail conversation…";
        const [injection] = await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: extractOpenGmailMessages,
        });
        const message = injection?.result;
        if (!message) {
            gmailStatus.textContent =
                "No expanded email message was found. Open a message in Gmail and try again.";
            return;
        }

        emailText.value = message;
        displayAnalysis(message);
        gmailStatus.textContent =
            "Scanned the visible expanded message content in this conversation.";
    } catch (error) {
        gmailStatus.textContent = `Could not scan Gmail: ${error.message || "the browser denied access to this tab"
            }`;
    } finally {
        gmailScanButton.disabled = false;
    }
});

function extractOpenGmailMessages() {
    const messageBodies = [...document.querySelectorAll(".a3s")]
        .filter((element) => element.getClientRects().length > 0)
        .map((element) => ({
            text: element.innerText.trim(),
            links: [...element.querySelectorAll("a[href]")]
                .filter((link) => link.getClientRects().length > 0)
                .map((link) => {
                    const destination = link.href;
                    if (!/^https?:\/\//i.test(destination)) return "";
                    const label = link.innerText.trim();
                    return label ? `${label} — ${destination}` : destination;
                })
                .filter(Boolean),
        }))
        .filter((message) => message.text);
         
    if (messageBodies.length === 0) return "";

    return messageBodies
        .map((message, index) => {
            const links = message.links.length
                ? `\n\nLinks:\n${message.links.join("\n")}`
                : "";
            return `Message ${index + 1}:\n${message.text}${links}`;
        })
        .join("\n\n");
}

emailText.addEventListener("input", () => emailText.setCustomValidity(""));