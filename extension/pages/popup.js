const scanForm = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const scanButton = document.getElementById("scanButton");

const resultSection = document.getElementById("result");
const verdictElement = document.getElementById("verdict");
const scoreElement = document.getElementById("score");
const explanationsElement = document.getElementById("explanations");

scanForm.addEventListener("submit", (event) => {
    event.preventDefault();

    const url = urlInput.value.trim();

    if (!url) {
        return;
    }

    scanButton.disabled = true;
    scanButton.textContent = "Analysing...";
    resultSection.classList.add("hidden");

    chrome.runtime.sendMessage(
        {
            type: "ANALYZE_URL",
            url: url
        },
        (response) => {
            scanButton.disabled = false;
            scanButton.innerHTML = 'Analyse URL <span>↗</span>';

            if (chrome.runtime.lastError) {
                showError(chrome.runtime.lastError.message);
                return;
            }

            if (!response || !response.success) {
                showError(response?.error || "Unable to analyse this URL.");
                return;
            }

            displayResult(response.data);
        }
    );
});

function displayResult(data) {
    const isPhishing = data.verdict === "phishing";

    resultSection.classList.remove("hidden", "phishing", "legitimate");
    resultSection.classList.add(isPhishing ? "phishing" : "legitimate");

    verdictElement.textContent = isPhishing
        ? "Potential phishing detected"
        : "No phishing detected";

    scoreElement.textContent =
        `Phishing probability: ${data.phishing_probability}%`;

    explanationsElement.replaceChildren();

    const explanations = Array.isArray(data.explanations)
        ? data.explanations
        : [];

    if (explanations.length === 0) {
        const item = document.createElement("li");
        item.textContent = "No additional suspicious indicators were identified.";
        explanationsElement.appendChild(item);
    } else {
        explanations.forEach((explanation) => {
            const item = document.createElement("li");
            item.textContent = explanation;
            explanationsElement.appendChild(item);
        });
    }
}

function showError(message) {
    resultSection.classList.remove("hidden", "phishing", "legitimate");
    verdictElement.textContent = "Analysis unavailable";
    scoreElement.textContent = message;
    explanationsElement.replaceChildren();
}