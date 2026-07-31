document.addEventListener("DOMContentLoaded", async() => {
    const statusBox = document.getElementById("statusBox");
    const statusTitle = document.getElementById("statusTitle");
    const statusSubtitle = document.getElementById("statusSubtitle");
    const toggleBtn = document.getElementById("toggleBtn");
    const deviceDisplay = document.getElementById("deviceDisplay");

    // Retrieve or create persistent device_id
    chrome.storage.local.get(["device_id"], async(result) => {
        const deviceId = result.device_id || "global";
        deviceDisplay.innerText = `Device: ${deviceId.substring(0, 15)}...`;

        // Check initial state from Django backend
        fetchStatus(deviceId);

        toggleBtn.addEventListener("click", () => {
            toggleProtection(deviceId);
        });
    });

    async function fetchStatus(deviceId) {
        try {
            const res = await fetch(`http://127.0.0.1:8000/api/check-url/?url=http://ping.test&device_id=${encodeURIComponent(deviceId)}`);
            const data = await res.json();

            if (data.message && data.message.includes("toggled OFF")) {
                renderState(false);
            } else {
                renderState(true);
            }
        } catch (err) {
            console.error("Error fetching status:", err);
        }
    }

    async function toggleProtection(deviceId) {
        try {
            const res = await fetch(`http://127.0.0.1:8000/toggle-protection/?device_id=${encodeURIComponent(deviceId)}`, {
                method: "POST"
            });
            const data = await res.json();

            if (data.status === "SUCCESS") {
                renderState(data.is_active);
            }
        } catch (err) {
            console.error("Error toggling status:", err);
        }
    }

    function renderState(isActive) {
        if (isActive) {
            statusBox.className = "card status-card text-white bg-success mb-3 shadow-sm border-0";
            statusTitle.innerText = "SHIELD ACTIVE";
            statusSubtitle.innerText = "Real-time threat interception is ON";
            toggleBtn.className = "btn btn-outline-danger btn-sm fw-bold";
            toggleBtn.innerText = "Disable Shield";
        } else {
            statusBox.className = "card status-card text-white bg-secondary mb-3 shadow-sm border-0";
            statusTitle.innerText = "SHIELD DISABLED";
            statusSubtitle.innerText = "Protection is currently paused";
            toggleBtn.className = "btn btn-outline-success btn-sm fw-bold";
            toggleBtn.innerText = "Enable Shield";
        }
    }
});
