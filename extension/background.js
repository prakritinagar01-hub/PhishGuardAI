const API_BASE_URL = "http://127.0.0.1:8000";

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === "ANALYZE_URL" || message.type === "LINK_CLICKED") {
        analyzeURL(message.url)
            .then((result) => {
                sendResponse({
                    success: true,
                    data: result
                });
            })
            .catch((error) => {
                sendResponse({
                    success: false,
                    error: error.message
                });
            });

        return true;
    }
});

async function analyzeURL(url) {
    const response = await fetch(`${API_BASE_URL}/api/analyze`, {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({ url })
    });

    const result = await response.json();

    if (!response.ok) {
        throw new Error(result.detail || "URL analysis failed.");
    }

    return result;
}