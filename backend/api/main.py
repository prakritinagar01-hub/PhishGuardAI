from fastapi import FastAPI, HTTPException, Depends, Request, Response
import os
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from dotenv import load_dotenv, main
from datetime import timedelta
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from typing import Literal
import re
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from urllib.parse import urlparse
from sqlalchemy.orm import Session
from backend.database.models import FalsePositiveReport
from ml.features.url_features import extract_url_features
from backend.services.prediction_service import predict_url
from backend.database.database import get_db
from backend.database.models import Verdict, DomainList

class URLRequest(BaseModel):
    url: str
class AdminLoginRequest(BaseModel):
    username: str
    password: str
load_dotenv()

SESSION_SECRET = os.getenv("SESSION_SECRET")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")

if not SESSION_SECRET or not ADMIN_USERNAME or not ADMIN_PASSWORD:
    raise RuntimeError("Admin authentication settings are missing from .env")

session_serializer = URLSafeTimedSerializer(
    SESSION_SECRET,
    salt="phishguard-admin-session"
)

SESSION_MAX_AGE = 60 * 60 * 8  # 8 hours
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(
    title="PhishGuard AI",
    description="AI-powered phishing URL detection service",
    version="1.0.0"
)

app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)

app.mount(
    "/static",
    StaticFiles(directory="admin/static"),
    name="static"
)

def require_admin(request: Request):
    session_token = request.cookies.get("phishguard_admin_session")

    if not session_token:
        raise HTTPException(
            status_code=401,
            detail="Admin login required."
        )

    try:
        session_data = session_serializer.loads(
            session_token,
            max_age=SESSION_MAX_AGE
        )
    except (BadSignature, SignatureExpired):
        raise HTTPException(
            status_code=401,
            detail="Admin session expired or invalid. Please log in again."
        )

    if session_data.get("username") != ADMIN_USERNAME:
        raise HTTPException(
            status_code=401,
            detail="Invalid admin session."
        )

    return session_data["username"]
def get_domain_override(url: str, db: Session):
    hostname = (urlparse(url).hostname or "").lower().rstrip(".")

    if not hostname:
        return None

    # Blocklist takes priority for safety
    blocked_domains = (
        db.query(DomainList)
        .filter(DomainList.list_type == "block")
        .all()
    )

    for record in blocked_domains:
        domain = record.domain.lower().strip().rstrip(".")
        if hostname == domain or hostname.endswith("." + domain):
            return "block"

    allowed_domains = (
        db.query(DomainList)
        .filter(DomainList.list_type == "allow")
        .all()
    )

    for record in allowed_domains:
        domain = record.domain.lower().strip().rstrip(".")
        if hostname == domain or hostname.endswith("." + domain):
            return "allow"

    return None

@app.post("/api/admin/login")
@limiter.limit("5/minute")
def admin_login(
    request: Request,
    login_data: AdminLoginRequest,
    response: Response
):
    if (
        login_data.username != ADMIN_USERNAME
        or login_data.password != ADMIN_PASSWORD
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password."
        )

    session_token = session_serializer.dumps({
        "username": ADMIN_USERNAME
    })

    response.set_cookie(
        key="phishguard_admin_session",
        value=session_token,
        httponly=True,
        secure=False,  # Change to True when deployed over HTTPS
        samesite="strict",
        max_age=SESSION_MAX_AGE,
        path="/"
    )

    return {
        "message": "Admin login successful."
    }
@app.post("/api/admin/logout")
def admin_logout(response: Response):
    response.delete_cookie(
        key="phishguard_admin_session",
        path="/",
        httponly=True,
        samesite="strict"
    )

    return {
        "message": "Admin logout successful."
    }
@app.get("/")
def home():
    return FileResponse("admin/templates/index.html")


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }


@app.post("/api/analyze")
@limiter.limit("30/minute")
def analyze_url(
    request: Request,
    url_request: URLRequest,
    db: Session = Depends(get_db)
):
    try:
        features = extract_url_features(url_request.url)
        prediction = predict_url(url_request.url)

        domain = urlparse(url_request.url).hostname
        override = get_domain_override(url_request.url, db)

        if override == "block":
            prediction["prediction"] = 1
            prediction["verdict"] = "phishing"
            prediction["phishing_probability"] = 100
            prediction["explanations"] = [
                "This domain is on the administrator's blocklist."
            ]

        elif override == "allow":
            prediction["prediction"] = 0
            prediction["verdict"] = "legitimate"
            prediction["phishing_probability"] = 0
            prediction["explanations"] = [
                "This domain is on the administrator's allowlist."
            ]

        scan_record = Verdict(
            url=url_request.url,
            domain=domain,
            verdict=prediction["verdict"],
            phishing_probability=prediction["phishing_probability"],
            explanations=prediction["explanations"],
            model_version="0.2.0"
        )

        db.add(scan_record)
        db.commit()
        db.refresh(scan_record)

        return {
            "scan_id": scan_record.id,
            "url": url_request.url,
            "status": "analysis_completed",
            "verdict": prediction["verdict"],
            "prediction": prediction["prediction"],
            "phishing_probability": prediction["phishing_probability"],
            "explanations": prediction["explanations"],
            "features": features,
            "scanned_at": scan_record.scanned_at.isoformat()
        }

    except ValueError as error:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(error))

@app.get("/api/history")
def get_scan_history(
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin)
):
    records = (
        db.query(Verdict)
        .order_by(Verdict.scanned_at.desc())
        .limit(100)
        .all()
    )

    return [
        {
            "scan_id": record.id,
            "url": record.url,
            "domain": record.domain,
            "verdict": record.verdict,
            "phishing_probability": record.phishing_probability,
            "explanations": record.explanations,
            "scanned_at": record.scanned_at.isoformat(),
            "model_version": record.model_version
        }
        for record in records
    ]

@app.get("/api/domain-lists")
def get_domain_lists(
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin)
):
    records = (
        db.query(DomainList)
        .order_by(DomainList.added_at.desc())
        .all()
    )

    return [
        {
            "id": record.id,
            "domain": record.domain,
            "list_type": record.list_type,
            "added_at": record.added_at.isoformat()
        }
        for record in records
    ]

class DomainListRequest(BaseModel):
    domain: str
    list_type: str

class FalsePositiveRequest(BaseModel):
    verdict_id: int
    reason: str
class FalsePositiveReviewRequest(BaseModel):
    status: Literal["reviewed", "dismissed"]

@app.post("/api/domain-lists")
def add_domain_to_list(
    request: DomainListRequest,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin)
):
    domain = request.domain.strip().lower()
    list_type = request.list_type.strip().lower()

    if list_type not in ["allow", "block"]:
        raise HTTPException(
            status_code=400,
            detail="list_type must be 'allow' or 'block'."
        )

    domain_pattern = re.compile(
        r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$"
    )

    if not domain_pattern.fullmatch(domain):
        raise HTTPException(
            status_code=400,
            detail="Please provide a valid domain name without protocol or path."
        )

    existing = (
        db.query(DomainList)
        .filter(
            DomainList.domain == domain,
            DomainList.list_type == list_type
        )
        .first()
    )

    if existing:
        raise HTTPException(
            status_code=409,
            detail="This domain is already in the selected list."
        )

    record = DomainList(
        domain=domain,
        list_type=list_type
    )

    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "message": f"Domain added to {list_type}list successfully.",
        "id": record.id,
        "domain": record.domain,
        "list_type": record.list_type
    }

@app.delete("/api/domain-lists/{domain_id}")
def delete_domain_from_list(
    domain_id: int,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin)
):
    record = (
        db.query(DomainList)
        .filter(DomainList.id == domain_id)
        .first()
    )

    if not record:
        raise HTTPException(
            status_code=404,
            detail="Domain not found."
        )

    deleted_domain = record.domain

    db.delete(record)
    db.commit()

    return {
        "message": "Domain removed successfully.",
        "domain": deleted_domain
    }

@app.post("/api/false-positive-reports")
def submit_false_positive_report(
    request: FalsePositiveRequest,
    db: Session = Depends(get_db)
):
    if not request.reason.strip():
        raise HTTPException(
            status_code=400,
            detail="Please provide a reason for the report."
        )

    verdict_record = (
        db.query(Verdict)
        .filter(Verdict.id == request.verdict_id)
        .first()
    )

    if not verdict_record:
        raise HTTPException(
            status_code=404,
            detail="Scan record not found."
        )

    if verdict_record.verdict != "phishing":
        raise HTTPException(
            status_code=400,
            detail="Only phishing verdicts can be reported as false positives."
        )

    report = FalsePositiveReport(
        verdict_id=request.verdict_id,
        reason=request.reason.strip()
    )

    db.add(report)
    db.commit()
    db.refresh(report)

    return {
        "message": "False-positive report submitted successfully.",
        "report_id": report.id,
        "verdict_id": report.verdict_id,
        "status": report.status
    }
@app.get("/api/false-positive-reports")
def get_false_positive_reports(
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin)
):
    reports = (
        db.query(FalsePositiveReport)
        .order_by(FalsePositiveReport.reported_at.desc())
        .all()
    )

    return [
        {
            "report_id": report.id,
            "verdict_id": report.verdict_id,
            "url": report.verdict.url,
            "reason": report.reason,
            "status": report.status,
            "reported_at": report.reported_at.isoformat()
        }
        for report in reports
    ]

@app.patch("/api/false-positive-reports/{report_id}")
def review_false_positive_report(
    report_id: int,
    request: FalsePositiveReviewRequest,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin)
):
    report = (
        db.query(FalsePositiveReport)
        .filter(FalsePositiveReport.id == report_id)
        .first()
    )

    if not report:
        raise HTTPException(
            status_code=404,
            detail="Report not found."
        )

    report.status = request.status

    db.commit()
    db.refresh(report)

    return {
        "message": "False-positive report status updated.",
        "report_id": report.id,
        "status": report.status
    }