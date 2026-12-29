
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

1. Start the FastAPI backend locally.
2. Open `chrome://extensions/` in your browser.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the repository's `extension` folder.
6. Keep the backend available at `http://127.0.0.1:8000`.

The extension currently uses the local development API. Deployment requires updating the API endpoint and extension host permissions.

## Run Tests

```powershell
python -m pytest -v
```

## Current Limitations

- The classifier is experimental and requires independent real-world validation.
- The extension currently targets the local development API.
- Rate limiting uses in-memory storage.
- HTTPS deployment and production security hardening are still required.
- The system analyses URL characteristics; it does not inspect destination webpages.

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
