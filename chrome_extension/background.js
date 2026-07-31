// 1. Intercept dangerous sites during navigation
chrome.webNavigation.onBeforeNavigate.addListener(async(details) => {
    if (details.frameId !== 0) return; // Ignore iframes

    const url = details.url;

    // Skip internal browser pages & local backend
    if (url.startsWith("chrome://") || url.startsWith("about:") || url.includes("127.0.0.1:8000")) {
        return;
    }

    chrome.storage.local.get(["device_id"], async(result) => {
        let deviceId = result.device_id;
        if (!deviceId) {
            deviceId = "dev_" + crypto.randomUUID();
            chrome.storage.local.set({ device_id: deviceId });
        }

        try {
            const response = await fetch(`http://127.0.0.1:8000/api/check-url/?url=${encodeURIComponent(url)}&device_id=${encodeURIComponent(deviceId)}`);
            const data = await response.json();

            if (data.status === "BLOCK") {
                // Redirect tab to blocked warning page
                const blockedPageUrl = `http://127.0.0.1:8000/blocked/?url=${encodeURIComponent(url)}`;
                chrome.tabs.update(details.tabId, { url: blockedPageUrl });
            }
        } catch (err) {
            console.error("WebShield AI Background Error:", err);
        }
    });
});

// 2. Set/Clear badge AFTER the tab finishes loading
chrome.webNavigation.onCompleted.addListener((details) => {
    if (details.frameId !== 0) return;

    if (details.url.includes("127.0.0.1:8000/blocked")) {
        // Tab finished loading the blocked warning page -> Show '!'
        chrome.action.setBadgeText({ tabId: details.tabId, text: "!" });
        chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: "#DC3545" });
    } else {
        // Tab loaded a safe page -> Clear badge
        chrome.action.setBadgeText({ tabId: details.tabId, text: "" });
    }
});
