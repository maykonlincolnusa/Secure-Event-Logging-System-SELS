from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def build_client(tmp_path, allow_tamper: bool = False) -> TestClient:
    settings = Settings(
        db_path=tmp_path / "sels-test.db",
        hmac_secret="test-secret",
        allow_tamper_endpoint=allow_tamper,
    )
    app = create_app(settings)
    return TestClient(app)


def test_ingest_event_and_verify_integrity(tmp_path):
    with build_client(tmp_path) as client:
        response = client.post(
            "/v1/events",
            json={
                "source": "auth-service",
                "type": "login",
                "severity": "MEDIUM",
                "actor": "user-123",
                "message": "Successful login",
                "payload": {"ip": "127.0.0.1"},
            },
        )
        assert response.status_code == 201
        data = response.json()
        assert data["event_id"]
        assert data["previous_hash"] == "GENESIS"

        verify = client.get("/v1/integrity/verify")
        assert verify.status_code == 200
        report = verify.json()
        assert report["valid"] is True
        assert report["checked_events"] == 1
        assert report["issues"] == []


def test_tamper_detection(tmp_path):
    with build_client(tmp_path, allow_tamper=True) as client:
        response = client.post(
            "/v1/events",
            json={
                "source": "payments-api",
                "type": "transaction",
                "severity": "HIGH",
                "actor": "service-account",
                "message": "Payment approved",
                "payload": {"amount": 200, "currency": "USD"},
            },
        )
        assert response.status_code == 201
        event_id = response.json()["event_id"]

        tamper_response = client.post(
            f"/v1/testing/tamper/{event_id}",
            json={"message": "Payment denied by attacker"},
        )
        assert tamper_response.status_code == 200

        verify = client.get("/v1/integrity/verify")
        assert verify.status_code == 200
        report = verify.json()
        assert report["valid"] is False
        assert report["checked_events"] == 1
        fields = [issue["field"] for issue in report["issues"]]
        assert "payload_hash" in fields

