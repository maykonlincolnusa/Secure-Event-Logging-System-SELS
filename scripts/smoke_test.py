import tempfile
from pathlib import Path
import sys

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402


def check(step: str, ok: bool, detail: str) -> None:
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {step}: {detail}")
    if not ok:
        raise SystemExit(1)


def main() -> None:
    print("SELS smoke test started")
    with tempfile.TemporaryDirectory() as tmpdir:
        settings = Settings(
            db_path=Path(tmpdir) / "smoke.db",
            hmac_secret="smoke-test-secret",
            allow_tamper_endpoint=True,
        )
        app = create_app(settings)

        with TestClient(app) as client:
            health = client.get("/health")
            check("Health endpoint", health.status_code == 200, health.text)

            event_payload = {
                "source": "auth-service",
                "type": "login",
                "severity": "HIGH",
                "actor": "user-42",
                "message": "Multiple failed login attempts",
                "payload": {"ip": "10.0.0.5", "attempts": 7},
            }
            created = client.post("/v1/events", json=event_payload)
            check("Create event", created.status_code == 201, created.text)
            event = created.json()
            event_id = event["event_id"]
            check(
                "Hash-chain genesis",
                event["previous_hash"] == "GENESIS",
                f"previous_hash={event['previous_hash']}",
            )

            get_event = client.get(f"/v1/events/{event_id}")
            check("Get event by id", get_event.status_code == 200, get_event.text)

            integrity_before = client.get("/v1/integrity/verify")
            before_json = integrity_before.json()
            check(
                "Integrity before tamper",
                integrity_before.status_code == 200 and before_json["valid"] is True,
                integrity_before.text,
            )

            compliance = client.get("/v1/reports/compliance")
            compliance_json = compliance.json()
            check(
                "Compliance report",
                compliance.status_code == 200 and compliance_json["total_events"] == 1,
                compliance.text,
            )

            tamper = client.post(
                f"/v1/testing/tamper/{event_id}",
                json={"message": "ALTERED BY ATTACKER"},
            )
            check("Tamper simulation", tamper.status_code == 200, tamper.text)

            integrity_after = client.get("/v1/integrity/verify")
            after_json = integrity_after.json()
            issue_fields = [issue["field"] for issue in after_json.get("issues", [])]
            check(
                "Integrity after tamper",
                integrity_after.status_code == 200 and after_json["valid"] is False,
                integrity_after.text,
            )
            check(
                "Tamper evidence",
                "payload_hash" in issue_fields,
                f"issue_fields={issue_fields}",
            )

    print("SELS smoke test finished successfully")


if __name__ == "__main__":
    main()
