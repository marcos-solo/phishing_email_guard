# Phishing Email Guard

A small Manifest V3 browser extension for checking pasted email text or visible Gmail messages for common phishing warning signs. It works in Chrome and Microsoft Edge and does not send data anywhere. On Gmail, it automatically checks visible, expanded messages as you open them. The extension requests access only to `mail.google.com` for this feature; analysis stays on your device.

## Load the extension

1. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
2. Turn on **Developer mode**.
3. Choose **Load unpacked**.
4. Select this `phishing_email_guard` folder.
5. Reload the extension from the extensions page after installing this update, then reload your Gmail tab so the content script starts.
6. Open a Gmail conversation. A local banner appears with the scan result for visible, expanded messages and their link destinations. Alternatively, use **Scan open Gmail message** in the extension popup or paste email text and select **Scan pasted email**.

## Checks included

- Urgent or time-pressured wording
- Requests to verify account or login details
- Unusual payment or financial requests
- Threats of account suspension
- HTTP links, IP-address links, punycode hostnames, URL credentials, and common URL shorteners

The score is a simple indicator, not a probability. A low score does not establish that an email is safe. The Gmail content script runs only on `mail.google.com` and checks visible, expanded message bodies and their link destinations as the page changes; it does not read attachments or upload email content. A high-risk result advises you not to click links or attachments, but this extension does not block them. Gmail's page structure can change, so message extraction may need updates if Gmail changes its interface.

## Run the tests

Requires Node.js. From this folder, run:

```sh
npm test
```
