chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    // Ensure we are only tracking the main website, not ads or frames inside it
    if (details.frameId === 0) {
        const currentUrl = details.url;

        // Skip internal chrome pages, local servers, or empty tabs
        if (currentUrl.startsWith("chrome://") || currentUrl.startsWith("http://127.0.0.1") || currentUrl.startsWith("http://localhost")) {
            return;
        }

        // Send the URL to your local Django server's API
        const apiUrl = `http://127.0.0.1:8000/api/check-url/?url=${encodeURIComponent(currentUrl)}`;

        fetch(apiUrl)
            .then(response => response.json())
            .then(data => {
                if (data.status === "BLOCK") {
                    // NOTE: Removed the 'alert()' function here because it crashes Chrome service workers!

                    // Instantly redirect the tab to your custom Django warning screen
                    chrome.tabs.update(details.tabId, {
                        url: `http://127.0.0.1:8000/blocked/?url=${encodeURIComponent(currentUrl)}`
                    });
                }
            })
            .catch(err => console.error("WebShield couldn't connect to backend server:", err));
    }
});
