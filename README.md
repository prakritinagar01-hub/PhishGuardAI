
# PhishGuard AI

**Explainable AI-powered phishing URL detection with browser-based protection and an administrative dashboard.**

PhishGuard AI analyses URLs for suspicious patterns without visiting or opening the destination website. It combines machine learning with engineered URL features to identify potentially malicious links and explain its verdict.

## Key Features

- **Hybrid ML Detection:** Character-level TF-IDF and numerical URL features combined with Logistic Regression.
- **Explainable Results:** Phishing probability and human-readable detection reasons.
- **Browser Protection:** Chromium Manifest V3 extension that checks links before navigation and warns about suspicious destinations.
- **Admin Dashboard:** Scan history, domain management, false-positive reports and overview metrics.
- **Domain Overrides:** Administrator-managed allowlist and blocklist, with blocklist priority.
- **REST API:** FastAPI-based URL analysis service.
- **Security Controls:** Admin session authentication and API rate limiting.
- **Database:** PostgreSQL with SQLAlchemy.

## Live Deployment

- **Backend API:** https://phishguardai-acr1.onrender.com
- **API Documentation:** https://phishguardai-acr1.onrender.com/docs
- **Analysis Endpoint:** `POST /api/analyze`
- **GitHub Repository:** https://github.com/prakritinagar01-hub/PhishGuardAI

The browser extension is configured to communicate with the deployed Render backend.

## Architecture

```text
Chromium Browser Extension
          |
          v
     FastAPI Backend
          |
          +------ URL Feature Extraction
          |
          +------ Hybrid ML Prediction
          |
          +------ Allowlist / Blocklist
          |
          v
       PostgreSQL
          |
          v
     Admin Dashboard
```

## Machine Learning Performance

The experimental model was trained using URL and label fields from the PhiUSIIL phishing URL dataset.

| Metric | Result |
|---|---:|
| Accuracy | 99.65% |
| Precision | 99.97% |
| Recall | 99.25% |
| F1-score | 99.61% |

**Evaluation details:**
- 235,362 usable URL records.
- 80/20 grouped train-test split.
- Hostname-based grouping to reduce hostname overlap.
- True Negatives: 26,974
- False Positives: 6
- False Negatives: 163
- True Positives: 21,635

> **Note:** These results represent one grouped holdout evaluation, not independently validated real-world performance. The model is experimental and dataset label quality may affect results.

Detailed reports:
- [Model Evaluation](docs/model-evaluation.md)
- [Model Card](docs/model_card.md)

### Real-world Testing Results

Manual testing of the deployed API on January 1, 2027:

| URL | Observed Verdict | Expected Verdict |
|---|---|---|
| https://www.wikipedia.org/ | Legitimate | Legitimate |
| https://github.com/ | Phishing | Legitimate |
| ChatGPT conversation URL | Phishing | Legitimate |

The results reveal false positives on some legitimate websites. Experimental dataset metrics should not be interpreted as guaranteed real-world performance. Further independent evaluation and model improvements are required.
## Project Structure

```text
PhishGuardAI/
├── admin/          # Admin dashboard and static assets
├── backend/        # FastAPI application, database and services
├── docs/           # Model evaluation and documentation
├── extension/      # Chromium browser extension
├── ml/             # Feature extraction, training and model artifacts
├── scripts/        # Database setup and utility scripts
├── tests/          # Automated tests
├── .env.example    # Environment configuration template
├── requirements.txt
└── README.md
```

## Local Installation

### 1. Clone the repository

```bash
git clone https://github.com/prakritinagar01-hub/PhishGuardAI.git
cd PhishGuardAI
```

### 2. Create a virtual environment

**Windows PowerShell:**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure environment variables

Copy `.env.example` to `.env` and configure:

- `DATABASE_URL` — PostgreSQL connection string.
- `ADMIN_USERNAME` — Administrator username.
- `ADMIN_PASSWORD` — Strong administrator password.
- `SESSION_SECRET` — Secure random session secret.

Never commit `.env` or expose database credentials.

### 5. Create database tables

Ensure PostgreSQL is running and the configured database exists.

```powershell
python -m scripts.create_tables
```

### 6. Start the application

```powershell
python -m uvicorn backend.api.main:app --reload
```

Open these URLs:

- Dashboard: http://127.0.0.1:8000/
- Health check: http://127.0.0.1:8000/health
- API documentation: http://127.0.0.1:8000/docs

## API Usage

**Endpoint:** `POST /api/analyze`

Example request:

```json
{
  "url": "https://example.com/login"
}
```

PowerShell example:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/analyze" -Method POST -ContentType "application/json" -Body '{"url":"https://example.com/login"}'
```

The API returns a verdict, phishing probability, model version and available explanations.

## Browser Extension Setup

1. Open `chrome://extensions/` in Google Chrome.
2. Enable **Developer mode**.
3. Click **Load unpacked**.
4. Select the repository's `extension` folder.
5. Ensure PhishGuard AI is enabled.
6. Visit a website and test a link or use the extension popup to analyse a URL.

The extension is configured to use the deployed Render API.

For local backend testing, update the API endpoint and corresponding host permissions in the extension configuration.

**Note:** Direct navigation scanning may redirect a flagged destination after navigation has started.
## Run Tests

```powershell
python -m pytest -v
```

## Current Limitations

- The classifier can produce false positives on legitimate websites.
- Independent real-world validation with fresh phishing and legitimate URL feeds is required.
- The system analyses URL characteristics; it does not inspect destination webpage content.
- Direct navigation warnings may appear after navigation has started.
- Rate limiting uses in-memory storage.
- Further production security hardening and model monitoring are recommended.

## Future Improvements

- Public HTTPS deployment.
- Shared rate-limit storage for multiple backend instances.
- Independent evaluation with fresh phishing and legitimate URL feeds.
- API key management and production authentication improvements.
- Model retraining workflow with evaluation before activation.

## Technology Stack

Python · FastAPI · scikit-learn · Pandas · NumPy · SQLAlchemy · PostgreSQL · JavaScript · HTML · CSS · Chrome Extension Manifest V3

---

**Repository:** [PhishGuardAI](https://github.com/prakritinagar01-hub/PhishGuardAI)
