// 1. Intercept dangerous sites during navigation
chrome.webNavigation.onBeforeNavigate.addListener(async(details) => {
    if (details.frameId !== 0) return; // Ignore iframes

    const url = details.url;

    // Skip internal browser pages & local backend
    if (url.startsWith("chrome://") || url.startsWith("about:") || url.includes("127.0.0.1:8000")) {
        return;
    }

    try {
        // Fetch or assign device_id synchronously with await
        const storage = await chrome.storage.local.get(["device_id"]);
        let deviceId = storage.device_id;

        if (!deviceId) {
            deviceId = "dev_" + crypto.randomUUID();
            await chrome.storage.local.set({ device_id: deviceId });
        }

        // Call Django API
        const response = await fetch(
            `http://127.0.0.1:8000/api/check-url/?url=${encodeURIComponent(url)}&device_id=${encodeURIComponent(deviceId)}`
        );
        const data = await response.json();

        // Redirect if server returns BLOCK
        if (data.status === "BLOCK") {
            const blockedPageUrl = `http://127.0.0.1:8000/blocked/?url=${encodeURIComponent(url)}`;
            chrome.tabs.update(details.tabId, { url: blockedPageUrl });
        }
    } catch (err) {
        console.error("WebShield AI Background Error:", err);
    }
});

// 2. Set/Clear badge AFTER the tab finishes loading
chrome.webNavigation.onCompleted.addListener((details) => {
    if (details.frameId !== 0) return;

    if (details.url.includes("127.0.0.1:8000/blocked")) {
        chrome.action.setBadgeText({ tabId: details.tabId, text: "!" });
        chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: "#DC3545" });
    } else {
        chrome.action.setBadgeText({ tabId: details.tabId, text: "" });
    }
});
