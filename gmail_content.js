"use strict";

(() => {
    const HOST_ID = "phishing-email-guard-host";
    const { analyzeEmail } = globalThis.PhishingDetector || {};
    if (typeof analyzeEmail !== "function") {
        console.error("[Phishing Email Guard] detector.js not loaded before gmail_content.js");
        return;
    }

    let lastFingerprint = "";
    let scanTimer;

    /* ---------- DOM collection ---------- */

    function collectVisibleMessages() {
        return [...document.querySelectorAll(".a3s")]
            .filter((element) => element.getClientRects().length > 0)
            .map((element) => {
                const text = element.innerText.trim();
                const links = [...element.querySelectorAll("a[href]")]
                    .filter((link) => link.getClientRects().length > 0)
                    .map((link) => {
                        const destination = link.href;
                        if (!/^https?:\/\//i.test(destination)) return "";
                        const label = link.innerText.trim();
                        return label ? `${label} — ${destination}` : destination;
                    })
                    .filter(Boolean);
                return { text, links };
            })
            .filter((message) => message.text);
    }

    /* ---------- banner ---------- */

    function getOrCreateBanner() {
        let host = document.getElementById(HOST_ID);
        if (host) return host;

        host = document.createElement("div");
        host.id = HOST_ID;
        const shadow = host.attachShadow({ mode: "open" });
        const style = document.createElement("style");
        style.textContent = `
      :host {
        all: initial;
        color-scheme: light;
        font-family: "Segoe UI", Arial, sans-serif;
      }
      .banner {
        position: fixed;
        z-index: 2147483647;
        top: 12px;
        right: 16px;
        width: min(390px, calc(100vw - 32px));
        padding: 14px 16px;
        border: 1px solid #d5dbea;
        border-left: 5px solid #64748b;
        border-radius: 10px;
        background: #fff;
        box-shadow: 0 6px 24px #17203330;
        color: #172033;
        box-sizing: border-box;
      }
      .banner[data-risk="high"] { border-left-color: #b42318; }
      .banner[data-risk="medium"] { border-left-color: #a45b00; }
      .banner[data-risk="low"] { border-left-color: #16704f; }
      .topline {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 12px;
      }
      .title {
        margin: 0;
        font-size: 15px;
        line-height: 1.35;
        font-weight: 700;
      }
      .meta {
        margin: 4px 0 0;
        color: #526078;
        font-size: 11px;
      }
      .score {
        display: inline-block;
        margin-left: 6px;
        padding: 1px 6px;
        border-radius: 999px;
        background: #eef1f8;
        color: #39445b;
        font-size: 10px;
        font-weight: 600;
        vertical-align: middle;
      }
      .banner[data-risk="high"] .score { background: #fde8e6; color: #b42318; }
      .banner[data-risk="medium"] .score { background: #fff1d6; color: #a45b00; }
      .banner[data-risk="low"] .score { background: #e3f5ec; color: #16704f; }
      .close {
        flex: 0 0 auto;
        border: 0;
        padding: 0 3px;
        background: transparent;
        color: #526078;
        cursor: pointer;
        font: 20px/1 Arial, sans-serif;
      }
      .close:focus-visible { outline: 2px solid #3149a5; }
      .findings {
        margin: 10px 0 0;
        padding-left: 18px;
        color: #39445b;
        font-size: 12px;
        line-height: 1.45;
      }
      .findings:empty { display: none; }
      .note {
        margin: 10px 0 0;
        padding-top: 8px;
        border-top: 1px solid #e8ebf2;
        color: #64708a;
        font-size: 10px;
        line-height: 1.4;
      }
    `;

        const banner = document.createElement("section");
        banner.className = "banner";
        banner.setAttribute("role", "status");
        banner.setAttribute("aria-live", "polite");

        const topline = document.createElement("div");
        topline.className = "topline";

        const message = document.createElement("div");
        const title = document.createElement("p");
        title.className = "title";
        const meta = document.createElement("p");
        meta.className = "meta";
        message.append(title, meta);

        const close = document.createElement("button");
        close.className = "close";
        close.type = "button";
        close.setAttribute("aria-label", "Dismiss scan result");
        close.textContent = "×";
        close.addEventListener("click", () => host.remove());

        topline.append(message, close);

        const list = document.createElement("ul");
        list.className = "findings";

        const note = document.createElement("p");
        note.className = "note";
        note.textContent =
            "Automatic local check only. No warning signs found does not guarantee the message is safe.";

        banner.append(topline, list, note);
        shadow.append(style, banner);
        document.documentElement.append(host);
        return host;
    }

    /* ---------- rendering ---------- */

    function renderResult(messages, fingerprint) {
        const analyses = messages.map((message) => {
            const links = message.links.length
                ? `\n\nLinks:\n${message.links.join("\n")}`
                : "";
            return analyzeEmail(`${message.text}${links}`);
        });

        const highestRisk = analyses.reduce((highest, current) =>
            current.score > highest.score ? current : highest
        );

        const host = getOrCreateBanner();
        const banner = host.shadowRoot?.querySelector(".banner");
        if (!banner) return;

        const title = banner.querySelector(".title");
        const meta = banner.querySelector(".meta");
        const list = banner.querySelector(".findings");

        banner.dataset.risk = highestRisk.level;

        if (highestRisk.level === "high") {
            title.textContent = "Potential phishing — don't click links or attachments";
        } else if (highestRisk.level === "medium") {
            title.textContent = "Suspicious signs found — verify before interacting";
        } else {
            title.textContent = "No common warning signs found — still use caution";
        }

        // score badge
        title.querySelector(".score")?.remove();
        if (highestRisk.score > 0) {
            const badge = document.createElement("span");
            badge.className = "score";
            badge.textContent = `${highestRisk.score}/100`;
            title.append(" ", badge);
        }

        meta.textContent = `Scanned ${messages.length} visible message${messages.length === 1 ? "" : "s"
            } in this Gmail conversation.`;

        list.replaceChildren();
        for (const finding of highestRisk.findings) {
            const item = document.createElement("li");
            item.textContent = `${finding.label}: ${finding.detail}`;
            list.append(item);
        }

        lastFingerprint = fingerprint;
    }

    /* ---------- scan loop ---------- */

    function scanVisibleMessages() {
        const messages = collectVisibleMessages();
        if (messages.length === 0) {
            lastFingerprint = "";
            document.getElementById(HOST_ID)?.remove();
            return;
        }

        const fingerprint = JSON.stringify(messages);
        if (fingerprint !== lastFingerprint) {
            renderResult(messages, fingerprint);
        }
    }

    function scheduleScan() {
        clearTimeout(scanTimer);
        scanTimer = setTimeout(scanVisibleMessages, 500);
    }

    scanVisibleMessages();

    const observer = new MutationObserver((mutations) => {
        if (
            mutations.some(
                (mutation) => !mutation.target.parentElement?.closest(`#${HOST_ID}`)
            )
        ) {
            scheduleScan();
        }
    });
    observer.observe(document.documentElement, {
        childList: true,
        subtree: true,
        characterData: true,
    });
})();