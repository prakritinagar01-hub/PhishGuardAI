let scanning = false;
console.log("PhishGuard content script loaded:", window.location.href);

document.addEventListener(
    "click",
    (event) => {
        if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) {
            return;
        }

        const link = event.target.closest("a[href]");

        if (!link || scanning) {
            return;
        }

        const destination = link.href;

        let parsedURL;

        try {
            parsedURL = new URL(destination);
        } catch {
            return;
        }

        if (!["http:", "https:"].includes(parsedURL.protocol)) {
            return;
        }
        // Allow websites to handle their own internal navigation
if (parsedURL.origin === window.location.origin) {
    return;
}

        event.preventDefault();
        event.stopImmediatePropagation();

        scanning = true;

        chrome.runtime.sendMessage(
            {
                type: "LINK_CLICKED",
                url: destination
            },
            (response) => {
                scanning = false;
                console.log("PhishGuard content received response:", response);

                if (chrome.runtime.lastError || !response?.success) {
                    alert("PhishGuard could not verify this link. Navigation was stopped for your safety.");
                    return;
                }

                const result = response.data;

                if (result.verdict === "phishing") {
                    const params = new URLSearchParams({
                        url: destination,
                        score: String(result.phishing_probability),
                        reasons: JSON.stringify(result.explanations || [])
                    });

                    window.location.href =
                        chrome.runtime.getURL("pages/warning.html") +
                        "?" + params.toString();

                    return;
                }

                window.location.href = destination;
            }
        );
    },
    true
);