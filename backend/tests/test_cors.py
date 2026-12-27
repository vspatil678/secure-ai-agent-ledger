from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)

def preflight(origin: str):
    return client.options(
        "/audit/wf-x/verify-bundle",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )


def test_allowed_origin_gets_cors_headers():
    response = preflight("http://localhost:4200")
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:4200"


def test_other_origin_is_refused():
    response = preflight("https://evil.example")
    assert "access-control-allow-origin" not in response.headers


def test_credentials_are_not_allowed():
    response = preflight("http://localhost:4200")
    assert "access-control-allow-credentials" not in response.headers