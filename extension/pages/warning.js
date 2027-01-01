const params = new URLSearchParams(window.location.search);

const flaggedUrl = params.get("url");
const score = params.get("score");
const reasonsParam = params.get("reasons");

const flaggedUrlElement = document.getElementById("flaggedUrl");
const riskScoreElement = document.getElementById("riskScore");
const reasonList = document.getElementById("reasonList");

const backButton = document.getElementById("backButton");
const continueButton = document.getElementById("continueButton");

// Display the flagged URL safely as text.
flaggedUrlElement.textContent = flaggedUrl || "URL unavailable";

// Display phishing probability.
const numericScore = Number(score);

riskScoreElement.textContent =
    Number.isFinite(numericScore) && score !== null
        ? `${numericScore}%`
        : "Unavailable";

// Display detection reasons.
let reasons = [];

try {
    reasons = JSON.parse(reasonsParam || "[]");
} catch {
    reasons = [];
}

if (!Array.isArray(reasons)) {
    reasons = [];
}

if (reasons.length === 0) {
    reasons = ["The URL matched suspicious patterns identified by the phishing detection model."];
}

reasons.forEach((reason) => {
    const item = document.createElement("li");
    item.textContent = String(reason);
    reasonList.appendChild(item);
});

// Return to the previous page.
backButton.addEventListener("click", () => {
    if (window.history.length > 1) {
        window.history.back();
    } else {
        window.close();
    }
});

// Continue only after an explicit confirmation.
continueButton.addEventListener("click", () => {
    const confirmed = window.confirm(
        "This link was flagged as potentially dangerous. Are you sure you want to continue?"
    );

    if (confirmed && flaggedUrl) {
        chrome.runtime.sendMessage(
            {
                type: "ALLOW_ONCE",
                url: flaggedUrl
            },
            (response) => {
                if (chrome.runtime.lastError) {
                    console.error(chrome.runtime.lastError.message);
                    return;
                }

                if (response?.success) {
                    window.location.href = flaggedUrl;
                }
            }
        );
    }
});