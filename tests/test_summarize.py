from types import SimpleNamespace as NS

import pytest
from fastapi.testclient import TestClient
from google.genai import errors

from app import gemini_client
from app.config import Settings, get_settings
from app.main import app
from app.schemas import IncidentBrief

BRIEF = IncidentBrief(
    severity="high", summary="Disk nearly full", evidence=["disk 91%"],
    remediation_checklist=["Check largest directories"],
)
SNAPSHOT = {
    "collected_at": "2026-12-27T12:00:00Z", "platform": "Linux", "cpu_percent": 10,
    "memory": {"total_bytes": 100, "percent": 40},
    "disk": {"total_bytes": 100, "percent": 91},
    "interfaces": [], "listening_ports": [], "probes": [],
}
SETTINGS = Settings(_env_file=None, syspulse_api_key="test-key")


def fake_client(*outcomes):
    queue = list(outcomes)

    def generate_content(**kwargs):
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return NS(text=item)

    return NS(models=NS(generate_content=generate_content))


def rate_limit():
    return errors.APIError(429, {"error": {"message": "slow down"}})


def test_retries_429_then_succeeds():
    client = fake_client(rate_limit(), BRIEF.model_dump_json())
    assert gemini_client.summarize("{}", SETTINGS, client, lambda s: None) == BRIEF


@pytest.mark.parametrize("outcomes", [[rate_limit()] * 3, ['{"severity": "bad"}']])
def test_failures_raise(outcomes):
    with pytest.raises(gemini_client.GeminiError):
        gemini_client.summarize("{}", SETTINGS, fake_client(*outcomes), lambda s: None)


def test_route_auth_and_redaction(monkeypatch):
    sent = []
    monkeypatch.setattr(gemini_client, "summarize", lambda p, s: sent.append(p) or BRIEF)
    app.dependency_overrides[get_settings] = lambda: SETTINGS
    try:
        client = TestClient(
            app, base_url="http://localhost"
        )  # client host is non-local, so a key is required
        body = {"snapshot": SNAPSHOT, "log_excerpt": "token=abc123 from 10.0.0.9"}
        assert client.post("/summarize", json=body).status_code == 401
        ok = client.post("/summarize", json=body, headers={"X-API-Key": "test-key"})
        assert ok.status_code == 200
        assert "abc123" not in sent[0] and "10.0.0.9" not in sent[0]
        assert client.get("/health").status_code == 200
    finally:
        app.dependency_overrides.clear()


def test_dashboard_served_and_docs_hidden_by_default():
    client = TestClient(app, base_url="http://localhost")
    page = client.get("/")
    assert page.status_code == 200
    assert "SysPulse" in page.text
    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404
