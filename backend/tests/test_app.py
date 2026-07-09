"""Tests for the FastAPI app."""

from fastapi.testclient import TestClient

from app import app

client = TestClient(app)


def test_health_returns_ok():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "airlock"}


def test_index_serves_the_viewport_page():
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Airlock" in response.text


def test_investigate_endpoint_returns_a_verdict(monkeypatch):
    # The endpoint just exposes the existing loop over HTTP so a browser can see
    # a real investigation. The loop is stubbed here so the test stays offline.
    async def fake_investigate(ecosystem, package, version, cache=None):
        from verdict import Verdict

        return Verdict(
            package=package,
            version=version,
            ecosystem=ecosystem,
            decision="FLAG",
            confidence="low",
            evidence=[{"signal": "registry_metadata", "severity": "info",
                       "detail": "ok", "source": "npm_registry"}],
            decided_by="stub",
        )

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr("app.investigate", fake_investigate)

    response = client.get("/investigate", params={"package": "left-pad", "version": "1.3.0"})

    assert response.status_code == 200
    body = response.json()
    assert body["package"] == "left-pad"
    assert body["version"] == "1.3.0"
    assert body["ecosystem"] == "npm"
    assert body["decision"] in ("ALLOW", "FLAG", "BLOCK")
    assert isinstance(body["evidence"], list)


def test_investigate_uses_deterministic_path_without_api_key(monkeypatch):
    # With no ANTHROPIC_API_KEY, the endpoint uses the deterministic loop, not
    # the agent -- so it works (and stays offline) without a model.
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    async def fake_investigate(ecosystem, package, version, cache=None):
        from verdict import Verdict

        return Verdict(package=package, version=version, ecosystem=ecosystem,
                       decision="ALLOW", confidence="high", evidence=[], decided_by="rule")

    monkeypatch.setattr("app.investigate", fake_investigate)

    r = client.get("/investigate", params={"package": "left-pad", "version": "1.3.0"})
    assert r.status_code == 200
    assert r.json()["decision"] == "ALLOW"
