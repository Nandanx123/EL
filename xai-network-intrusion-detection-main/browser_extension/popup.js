const status = document.getElementById("status");

document.getElementById("test").addEventListener("click", () => {
  status.className = "";
  status.textContent = "Sending test notification…";
  chrome.runtime.sendMessage({type: "sentinelx-test-notification"}, (result) => {
    if (chrome.runtime.lastError) {
      status.className = "error";
      status.textContent = `Extension error: ${chrome.runtime.lastError.message}`;
      return;
    }
    if (!result || !result.ok) {
      status.className = "error";
      status.textContent = result?.message || "Chrome did not return a notification result.";
      return;
    }
    status.textContent = result.message;
  });
});
document.getElementById("dashboard").addEventListener("click", () => {
  chrome.runtime.sendMessage({type: "sentinelx-open-dashboard"});
});
