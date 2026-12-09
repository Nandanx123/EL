// SentinelX Website Monitor — only the hostname is submitted to the local
// loopback sensor. Full URLs, paths, queries, page contents, cookies, and
// credentials are never sent by this extension.
const SENSOR_URL = "http://127.0.0.1:8765/browser/visit";
const DASHBOARD_URL = "http://127.0.0.1:8501";
const RECENT_MS = 60 * 1000;
const recentDomains = new Map();

function showNotification(title, message, priority = 1) {
  return chrome.notifications.create({
    type: "basic",
    iconUrl: chrome.runtime.getURL("icon.svg"),
    title,
    message,
    priority,
  });
}

async function checkDomain(rawUrl) {
  let domain;
  try {
    domain = new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, "");
  } catch (_) {
    return;
  }
  if (!domain || domain === "localhost") return;
  const previous = recentDomains.get(domain) || 0;
  if (Date.now() - previous < RECENT_MS) return;
  recentDomains.set(domain, Date.now());
  try {
    const response = await fetch(SENSOR_URL, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({domain}),
    });
    if (!response.ok) throw new Error(`Local SentinelX returned ${response.status}`);
    const result = await response.json();
    const verdict = String(result.verdict || "").toLowerCase();
    if (verdict === "malicious") {
      await chrome.action.setBadgeText({text: "!"});
      await chrome.action.setBadgeBackgroundColor({color: "#d9233f"});
      showNotification(
        "SentinelX: malicious website reputation",
        `${domain} is reported malicious by ${Number(result.malicious_engines || 0)} reputation engine(s). Review SentinelX before continuing.`,
        2,
      );
    } else if (verdict === "suspicious") {
      await chrome.action.setBadgeText({text: "?"});
      await chrome.action.setBadgeBackgroundColor({color: "#d58b14"});
      showNotification(
        "SentinelX: suspicious website reputation",
        `${domain} has suspicious reputation signals. Treat it cautiously and review SentinelX.`,
        1,
      );
    } else if (verdict === "no_detection") {
      await chrome.action.setBadgeText({text: ""});
    }
  } catch (_) {
    // Sensor is commonly offline while the dashboard is closed. Do not create
    // noisy browser notifications for that normal condition.
  }
}

chrome.webNavigation.onCommitted.addListener(
  (details) => {
    if (details.frameId === 0) checkDomain(details.url);
  },
  {url: [{schemes: ["http", "https"]}]},
);

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message && message.type === "sentinelx-test-notification") {
    showNotification("SentinelX Website Monitor", "Browser notifications are working. SentinelX will alert if a visited domain has malicious reputation.")
      .then(() => sendResponse({ok: true, message: "Test notification sent. Check the Windows notification area."}))
      .catch((error) => sendResponse({ok: false, message: `Chrome could not show a notification: ${error.message}`}));
    return true;
  }
  if (message && message.type === "sentinelx-open-dashboard") {
    chrome.tabs.create({url: DASHBOARD_URL});
    sendResponse({ok: true});
  }
  return true;
});
