const API_BASE_URL = "https://phishguardai-acr1.onrender.com";
const approvedNavigations = new Map();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    console.log("PhishGuard received message:", message);
        if (message.type === "ALLOW_ONCE") {
        if (
            typeof message.url === "string" &&
            Number.isInteger(sender.tab?.id)
        ) {
            approvedNavigations.set(
                `${sender.tab.id}:${message.url}`,
                Date.now()
            );

            sendResponse({ success: true });
        } else {
            sendResponse({ success: false });
        }

        return;
    }

    if (message.type === "ANALYZE_URL" || message.type === "LINK_CLICKED") {
        analyzeURL(message.url)
            .then((result) => {
                console.log("PhishGuard API response:", result);

                if (
                    message.type === "LINK_CLICKED" &&
                    result.verdict !== "phishing" &&
                    Number.isInteger(sender.tab?.id)
                ) {
                    approvedNavigations.set(
                        `${sender.tab.id}:${message.url}`,
                        Date.now()
                    );
                }

                sendResponse({ success: true, data: result });
            })
            .catch((error) => {
                console.error("PhishGuard API error:", error);
                sendResponse({ success: false, error: error.message });
            });

        return true;
    }
});

chrome.webNavigation.onCommitted.addListener(async (details) => {
    console.log("PhishGuard navigation event detected:", details.url, details.frameId);
    if (details.frameId !== 0) {
        return;
    }

    const url = details.url;

    if (!url.startsWith("http://") && !url.startsWith("https://")) {
        return;
    }

    const navigationKey = `${details.tabId}:${url}`;
    const approvedAt = approvedNavigations.get(navigationKey);

    if (approvedAt && Date.now() - approvedAt < 10000) {
        approvedNavigations.delete(navigationKey);
        return;
    }

    try {
        console.log("PhishGuard direct navigation scan:", url);

        const result = await analyzeURL(url);

        console.log("PhishGuard navigation result:", result);

        if (result.verdict === "phishing") {
            const params = new URLSearchParams({
                url: url,
                score: String(result.phishing_probability),
                reasons: JSON.stringify(result.explanations || [])
            });

            await chrome.tabs.update(details.tabId, {
                url: chrome.runtime.getURL("pages/warning.html") +
                    "?" + params.toString()
            });
        }
    } catch (error) {
        console.error("PhishGuard navigation scan error:", error);
    }
});
async function analyzeURL(url) {
    const response = await fetch(`${API_BASE_URL}/api/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url })
    });

    const responseText = await response.text();

let result;

try {
    result = JSON.parse(responseText);
} catch {
    throw new Error(
        `API returned HTML or invalid JSON. HTTP status: ${response.status}`
    );
}

if (!response.ok) {
    throw new Error(result.detail || "URL analysis failed.");
}

return result;
}
