from fastapi.testclient import TestClient

from backend.api.main import app


import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.database.database import Base, get_db
from backend.database.models import DomainList


TEST_DATABASE_URL = "sqlite://"

test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)

TestingSessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=test_engine,
)


@pytest.fixture()
def client():
    Base.metadata.create_all(bind=test_engine)
    with TestingSessionLocal() as db:
        db.add_all([
            DomainList(
                domain="malicious-test.example",
                list_type="block"
            ),
            DomainList(
                domain="google.com",
                list_type="allow"
            )
        ])
        db.commit()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=test_engine)



def test_health_check(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_admin_history_requires_login(client):
    response = client.get("/api/history")

    assert response.status_code == 401
    assert response.json()["detail"] == "Admin login required."

def test_analyze_legitimate_url(client):
    response = client.post(
        "/api/analyze",
        json={"url": "https://www.google.com"}
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "analysis_completed"
    assert data["verdict"] == "legitimate"
    assert "phishing_probability" in data
    assert "explanations" in data

def test_analyze_blocklisted_url(client):
    response = client.post(
        "/api/analyze",
        json={"url": "https://malicious-test.example/login"}
    )

    assert response.status_code == 200

    data = response.json()

    assert data["verdict"] == "phishing"
    assert data["phishing_probability"] == 100
    assert any(
        "blocklist" in reason.lower()
        for reason in data["explanations"]
    )

def test_analyze_allowlisted_url(client):
    response = client.post(
        "/api/analyze",
        json={"url": "https://google.com/login/verify-account"}
    )

    assert response.status_code == 200

    data = response.json()

    assert data["verdict"] == "legitimate"
    assert data["phishing_probability"] == 0
    assert any(
        "allowlist" in reason.lower()
        for reason in data["explanations"]
    )