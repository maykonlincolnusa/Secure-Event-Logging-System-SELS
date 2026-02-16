# Secure Event Logging System (SELS)

SELS is a tamper-evident security logging API designed to provide immutable, auditable event records for SOC, incident response, and compliance workflows.

This version is local-first and production-oriented:
- Runs fully on a single machine (no cloud required).
- Uses cryptographic event linking (hash chain + HMAC signatures).
- Includes integrity verification and compliance reporting endpoints.
- Is ready to be migrated to cloud components later.

## Core Security Model

Each event is protected with:
1. Canonical payload hashing (`SHA-256`)
2. Event signature (`HMAC-SHA256`)
3. Hash-chain linking with `previous_hash -> chain_hash`

Any change to message, payload, hash, signature, or chain links is detected by `/v1/integrity/verify`.

## Architecture (Current)

```
Client -> FastAPI API -> Event Service -> SQLite Store
                   \-> Integrity Verification / Compliance Reporting
```

## Project Structure

```text
app/
  config.py        # environment-based settings
  main.py          # FastAPI app and routes
  models.py        # pydantic contracts
  security.py      # hashing/signature/chain logic
  service.py       # domain logic (ingest + verify + report)
  storage.py       # SQLite persistence
tests/
  test_api.py      # integration tests
```

## Run Locally (Python)

1. Install dependencies:
```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

2. Configure environment:
```bash
copy .env.example .env
```

3. Start API:
```bash
uvicorn app.main:app --reload --port 8000
```

4. Health check:
```bash
curl http://localhost:8000/health
```

## Run Streamlit Security Console

With the API running, start the dashboard in a second terminal:

```bash
streamlit run dashboards/streamlit_app.py
```

Open `http://localhost:8501`.

The console includes:
- `Overview`: health, event feed, integrity status, compliance snapshot.
- `Ingest Event`: create security events from UI.
- `Tamper Lab`: simulate tampering and validate detection logic.

Optional environment variable:

```bash
set SELS_API_BASE_URL=http://localhost:8000
```

## Run With Docker

```bash
docker compose up --build
```

API will be available at `http://localhost:8000`.

## API Endpoints

- `GET /health`
- `POST /v1/events`
- `GET /v1/events`
- `GET /v1/events/{event_id}`
- `GET /v1/integrity/verify`
- `GET /v1/reports/compliance`
- `POST /v1/testing/tamper/{event_id}` (disabled by default, enable only for local testing)

## Example Event

```json
{
  "source": "auth-service",
  "type": "login",
  "severity": "MEDIUM",
  "actor": "user-123",
  "message": "Successful login",
  "payload": {
    "ip": "127.0.0.1"
  }
}
```

## Test

```bash
pytest -q
```

## Cloud Migration Path

You can evolve this implementation without changing the security contract:
- Replace SQLite with PostgreSQL, MongoDB, or managed cloud datastore.
- Split service into microservices (gateway, collector, audit engine).
- Add Kafka/Kinesis/PubSub for asynchronous ingestion.
- Move HMAC key material to AWS KMS / GCP KMS / Azure Key Vault.
- Ship verified events to SIEM and long-term immutable storage.
