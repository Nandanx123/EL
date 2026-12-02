# SentinelX Website Monitor browser extension

This Chrome/Edge extension sends the **domain name only** of a top-level HTTP(S) site visit to the local SentinelX sensor at `127.0.0.1:8765`. The sensor checks the domain using VirusTotal and shows a native browser notification when VirusTotal reports it as malicious or suspicious.

It does **not** send URL paths, query strings, page content, cookies, credentials, or the VirusTotal API key. The key stays in SentinelX's local `.env` file.

## Install (developer mode)

1. In Chrome, open `chrome://extensions`. In Edge, open `edge://extensions`.
2. Enable **Developer mode**.
3. Choose **Load unpacked**.
4. Select this `browser_extension` folder.
5. Keep the Administrator SentinelX sensor service running.
6. Click the SentinelX extension icon and choose **Test notification**.

## Required SentinelX configuration

In the project `.env`:

```env
SENTINELX_THREAT_INTEL_PROVIDER=virustotal
SENTINELX_VIRUSTOTAL_API_KEY=your_real_key_here
```

Restart the Administrator sensor after changing `.env`. The dashboard can display recent website-reputation events when refreshed.

The extension does not block sites. A reputation result is an alert for analyst review; automatic blocking remains a separate, explicitly enabled SentinelX feature.
