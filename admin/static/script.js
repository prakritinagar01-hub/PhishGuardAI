
const scanForm = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const scanButton = document.getElementById("scanButton");
const resultSection = document.getElementById("resultSection");
const resultMessage = document.getElementById("resultMessage");
const featureResults = document.getElementById("featureResults");

const featureLabels = {
    url_length: "URL Length",
    url_entropy: "URL Entropy",
    domain_length: "Domain Length",
    subdomain_count: "Subdomain Count",
    path_length: "Path Length",
    dot_count: "Dot Count",
    hyphen_count: "Hyphen Count",
    at_count: "At Symbol Count",
    has_at_symbol: "Has At Symbol",
    encoded_char_count: "Encoded Characters",
    has_punycode: "Punycode Detected",
    suspicious_tld: "Suspicious TLD",
    question_mark_count: "Question Mark Count",
    equal_count: "Equal Symbol Count",
    digit_count: "Digit Count",
    has_ip_address: "IP Address Detected",
    has_https: "HTTPS Enabled",
    has_shortener: "URL Shortener Detected",
    brand_lookalike_count: "Brand Lookalike Signals",
    suspicious_word_count: "Suspicious Words"
};

scanForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const url = urlInput.value.trim();

    if (!url) return;

    scanButton.disabled = true;
    scanButton.textContent = "Analysing...";
    resultSection.hidden = false;
    resultMessage.textContent = "Extracting URL security features...";
    featureResults.innerHTML = "";
    document.querySelector(".explanation-section")?.remove();

    try {
        const response = await fetch("/api/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Analysis failed.");
        }
        if (document.cookie.includes("phishguard_admin_session")) {
    await loadScanHistory();
}

        const verdict = data.verdict.toUpperCase();
const score = data.phishing_probability;

resultMessage.textContent =
    `${verdict} — Phishing score: ${score}%`;
    resultMessage.className =
    data.verdict === "phishing"
        ? "verdict-danger"
        : "verdict-safe";
        const explanationSection = document.createElement("div");
explanationSection.className = "explanation-section";

const explanationTitle = document.createElement("h3");
explanationTitle.textContent = "Why this result?";

const explanationList = document.createElement("ul");

const explanations = data.explanations || [];

if (explanations.length > 0) {
    explanations.forEach((reason) => {
        const item = document.createElement("li");
        item.textContent = reason;
        explanationList.appendChild(item);
    });
} else {
    const item = document.createElement("li");
    item.textContent = "No additional suspicious URL indicators detected.";
    explanationList.appendChild(item);
}

explanationSection.appendChild(explanationTitle);
explanationSection.appendChild(explanationList);

resultSection.insertBefore(explanationSection, featureResults);
        setTimeout(() => {
    resultSection.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}, 150);


        Object.entries(data.features).forEach(([key, value]) => {
            const label = featureLabels[key] || key;

            const item = document.createElement("div");
            item.className = "feature-item";

            const name = document.createElement("span");
            name.textContent = label;

            const result = document.createElement("strong");

            if (value === undefined || value === null) {
                result.textContent = "N/A";
                result.className = "signal-neutral";
            } else if (
                (key === "has_https" && value === 1) ||
                (["has_ip_address", "has_punycode", "suspicious_tld", "has_at_symbol", "has_shortener"].includes(key) && value === 0)
            ) {
                result.textContent = key === "has_https" ? "Enabled" : "Not detected";
                result.className = "signal-positive";
            } else if (
                ["has_ip_address", "has_punycode", "suspicious_tld", "has_at_symbol", "has_shortener"].includes(key) &&
                value === 1
            ) {
                result.textContent = "Detected";
                result.className = "signal-warning";
            } else {
                result.textContent = value;
                result.className = "signal-neutral";
            }

            item.appendChild(name);
            item.appendChild(result);
            featureResults.appendChild(item);
        });

    } catch (error) {
        resultMessage.textContent = error.message;

    } finally {
        scanButton.disabled = false;
        scanButton.innerHTML = 'Analyse URL <span aria-hidden="true">→</span>';
    }
});

// ==========================================
// PHISHGUARD AI — SCAN HISTORY
// ==========================================

const historyContainer = document.getElementById("historyContainer");
const refreshHistoryButton = document.getElementById("refreshHistory");

async function loadScanHistory() {
    if (!historyContainer) return;

    historyContainer.textContent = "Loading scan history...";

    try {
        const response = await fetch("/api/history");

        if (!response.ok) {
            throw new Error("Unable to load scan history.");
        }

        const records = await response.json();
        // Update dashboard statistics
const totalScans = document.getElementById("totalScans");
const phishingScans = document.getElementById("phishingScans");
const legitimateScans = document.getElementById("legitimateScans");

if (totalScans) {
    totalScans.textContent = records.length;
}

if (phishingScans) {
    phishingScans.textContent = records.filter(
        record => record.verdict === "phishing"
    ).length;
}

if (legitimateScans) {
    legitimateScans.textContent = records.filter(
        record => record.verdict === "legitimate"
    ).length;
}

        historyContainer.replaceChildren();

        if (records.length === 0) {
            historyContainer.textContent = "No scans recorded yet.";
            return;
        }

        records.forEach((record) => {
            const item = document.createElement("article");
            item.className = "history-item";

            const details = document.createElement("div");
            details.className = "history-details";

            const url = document.createElement("p");
            url.className = "history-url";
            url.textContent = record.url;

            const metadata = document.createElement("p");
            metadata.className = "history-meta";

            const date = new Date(record.scanned_at);

            metadata.textContent =
                `${date.toLocaleString()} · Model ${record.model_version || "Unknown"}`;

            const verdict = document.createElement("span");
            verdict.className =
                `history-verdict ${record.verdict === "phishing" ? "danger" : "safe"}`;

            verdict.textContent = record.verdict.toUpperCase();

            const score = document.createElement("p");
            score.className = "history-score";
            score.textContent = `Phishing score: ${record.phishing_probability}%`;

            details.append(url, metadata, score);
            item.append(details, verdict);

            historyContainer.appendChild(item);
        });

    } catch (error) {
        historyContainer.textContent = error.message;
    }
}

if (refreshHistoryButton) {
    refreshHistoryButton.addEventListener("click", loadScanHistory);
}


// Domain management
const domainForm = document.getElementById("domainForm");
const domainInput = document.getElementById("domainInput");
const domainListType = document.getElementById("domainListType");
const domainListContainer = document.getElementById("domainListContainer");
const domainMessage = document.getElementById("domainMessage");
const refreshDomainsButton = document.getElementById("refreshDomains");

async function loadDomainLists() {
    if (!domainListContainer) return;

    domainListContainer.textContent = "Loading domains...";

    try {
        const response = await fetch("/api/domain-lists");

        if (!response.ok) {
            throw new Error("Unable to load domain lists.");
        }

        const domains = await response.json();
        domainListContainer.replaceChildren();

        if (domains.length === 0) {
            domainListContainer.textContent = "No domains added yet.";
            return;
        }

        domains.forEach((domain) => {
            const item = document.createElement("article");
            item.className = "domain-item";

            const details = document.createElement("div");
            details.className = "domain-details";

            const name = document.createElement("p");
            name.className = "domain-name";
            name.textContent = domain.domain;

            const type = document.createElement("span");
            type.className = `domain-type ${domain.list_type}`;
            type.textContent = domain.list_type.toUpperCase() + "LIST";

            details.append(name, type);

            const deleteButton = document.createElement("button");
            deleteButton.type = "button";
            deleteButton.className = "domain-delete";
            deleteButton.textContent = "Remove";

            deleteButton.addEventListener("click", async () => {
                if (!confirm(`Remove ${domain.domain} from the list?`)) return;

                try {
                    const deleteResponse = await fetch(
                        `/api/domain-lists/${domain.id}`,
                        { method: "DELETE" }
                    );

                    if (!deleteResponse.ok) {
                        throw new Error("Unable to remove domain.");
                    }

                    await loadDomainLists();
                    domainMessage.textContent = "Domain removed successfully.";
                } catch (error) {
                    domainMessage.textContent = error.message;
                }
            });

            item.append(details, deleteButton);
            domainListContainer.appendChild(item);
        });
    } catch (error) {
        domainListContainer.textContent = error.message;
    }
}

if (domainForm) {
    domainForm.addEventListener("submit", async (event) => {
        event.preventDefault();

        const domain = domainInput.value.trim().toLowerCase();
        const list_type = domainListType.value;

        domainMessage.textContent = "Adding domain...";

        try {
            const response = await fetch("/api/domain-lists", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ domain, list_type })
            });

            const result = await response.json();

            if (!response.ok) {
                throw new Error(result.detail || "Unable to add domain.");
            }

            domainForm.reset();
            domainMessage.textContent = result.message;

            await loadDomainLists();
        } catch (error) {
            domainMessage.textContent = error.message;
        }
    });
}

if (refreshDomainsButton) {
    refreshDomainsButton.addEventListener("click", loadDomainLists);
}




// False-positive reports
const reportsContainer = document.getElementById("reportsContainer");
const refreshReportsButton = document.getElementById("refreshReports");

async function updateReportStatus(reportId, status) {
    try {
        const response = await fetch(
            `/api/false-positive-reports/${reportId}`,
            {
                method: "PATCH",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ status })
            }
        );

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.detail || "Unable to update report.");
        }

        await loadFalsePositiveReports();

    } catch (error) {
        alert(error.message);
    }
}

async function loadFalsePositiveReports() {
    if (!reportsContainer) return;

    reportsContainer.textContent = "Loading reports...";

    try {
        const response = await fetch("/api/false-positive-reports");

        if (!response.ok) {
            throw new Error("Unable to load false-positive reports.");
        }

        const reports = await response.json();
        reportsContainer.replaceChildren();

        if (reports.length === 0) {
            reportsContainer.textContent = "No false-positive reports yet.";
            return;
        }

        reports.forEach((report) => {
            const item = document.createElement("article");
            item.className = "report-item";

            const details = document.createElement("div");
            details.className = "report-details";

            const url = document.createElement("p");
            url.className = "report-url";
            url.textContent = report.url;

            const reason = document.createElement("p");
            reason.className = "report-reason";
            reason.textContent = report.reason;

            const meta = document.createElement("span");
            meta.className = "report-meta";
            meta.textContent =
                `Report #${report.report_id} · Scan #${report.verdict_id}`;

            details.append(url, reason, meta);

            const actions = document.createElement("div");
actions.className = "report-actions";

const status = document.createElement("span");
status.className = `report-status ${report.status}`;
status.textContent = report.status.toUpperCase();

actions.appendChild(status);

// Show action buttons only for pending reports
if (report.status === "pending") {
    const reviewedButton = document.createElement("button");
    reviewedButton.type = "button";
    reviewedButton.className = "report-action reviewed-button";
    reviewedButton.textContent = "Mark reviewed";

    reviewedButton.addEventListener("click", () => {
        updateReportStatus(report.report_id, "reviewed");
    });

    const dismissButton = document.createElement("button");
    dismissButton.type = "button";
    dismissButton.className = "report-action dismiss-button";
    dismissButton.textContent = "Dismiss";

    dismissButton.addEventListener("click", () => {
        updateReportStatus(report.report_id, "dismissed");
    });

    actions.append(reviewedButton, dismissButton);
}

item.append(details, actions);
reportsContainer.appendChild(item);
        });

    } catch (error) {
        reportsContainer.textContent = error.message;
    }
}

if (refreshReportsButton) {
    refreshReportsButton.addEventListener(
        "click",
        loadFalsePositiveReports
    );
}



// ADMIN AUTHENTICATION

const adminLoginButton = document.getElementById("adminLoginButton");
const adminLogoutButton = document.getElementById("adminLogoutButton");
const adminLoginPanel = document.getElementById("adminLoginPanel");
const adminLoginForm = document.getElementById("adminLoginForm");
const adminLoginMessage = document.getElementById("adminLoginMessage");
const adminSubmitButton = document.getElementById("adminSubmitButton");
const adminDashboard = document.getElementById("adminDashboard");

function setAdminState(isLoggedIn) {
    adminDashboard.hidden = !isLoggedIn;
    adminLoginButton.hidden = isLoggedIn;
    adminLogoutButton.hidden = !isLoggedIn;
    adminLoginPanel.hidden = true;

    if (isLoggedIn) {
        loadScanHistory();
        loadDomainLists();
        loadFalsePositiveReports();
    }
}

adminLoginButton.addEventListener("click", () => {
    adminLoginPanel.hidden = !adminLoginPanel.hidden;
});

adminLoginForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    adminSubmitButton.disabled = true;
    adminLoginMessage.textContent = "Signing in...";

    try {
        const response = await fetch("/api/admin/login", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            credentials: "same-origin",
            body: JSON.stringify({
                username: document.getElementById("adminUsername").value.trim(),
                password: document.getElementById("adminPassword").value
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Login failed.");
        }

        adminLoginMessage.textContent = "Login successful.";
        adminLoginForm.reset();
        setAdminState(true);

    } catch (error) {
        adminLoginMessage.textContent = error.message;
    } finally {
        adminSubmitButton.disabled = false;
    }
});

adminLogoutButton.addEventListener("click", async () => {
    try {
        const response = await fetch("/api/admin/logout", {
            method: "POST",
            credentials: "same-origin"
        });

        if (!response.ok) {
            throw new Error("Logout failed.");
        }

        setAdminState(false);
    } catch (error) {
        alert(error.message);
    }
});

// Restore admin session when the page loads
async function checkAdminSession() {
    try {
        const response = await fetch("/api/history", {
            credentials: "same-origin"
        });

        setAdminState(response.ok);
    } catch (error) {
        setAdminState(false);
    }
}

checkAdminSession();