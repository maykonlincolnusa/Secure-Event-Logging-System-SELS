from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status

from app.config import Settings, get_settings
from app.models import (
    ComplianceReport,
    IntegrityReport,
    SecurityEventIn,
    SecurityEventRecord,
    TamperRequest,
)
from app.service import EventService
from app.storage import SqliteEventStore


def create_app(settings: Settings | None = None) -> FastAPI:
    runtime_settings = settings or get_settings()
    store = SqliteEventStore(db_path=Path(runtime_settings.db_path))
    service = EventService(
        store=store,
        hmac_secret=runtime_settings.hmac_secret,
        key_version=runtime_settings.hmac_key_version,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        store.initialize()
        try:
            yield
        finally:
            store.close()

    app = FastAPI(
        title=runtime_settings.app_name,
        version="2.0.0",
        lifespan=lifespan,
    )
    app.state.settings = runtime_settings
    app.state.service = service

    def get_service(request: Request) -> EventService:
        return request.app.state.service

    @app.get("/health")
    def health(request: Request) -> dict[str, str]:
        app_settings: Settings = request.app.state.settings
        return {
            "status": "ok",
            "environment": app_settings.environment,
            "db_path": str(app_settings.db_path),
            "key_version": app_settings.hmac_key_version,
        }

    @app.post(
        f"{runtime_settings.api_prefix}/events",
        response_model=SecurityEventRecord,
        status_code=status.HTTP_201_CREATED,
    )
    def ingest_event(
        event: SecurityEventIn,
        event_service: EventService = Depends(get_service),
    ) -> SecurityEventRecord:
        return event_service.ingest_event(event)

    @app.get(
        f"{runtime_settings.api_prefix}/events",
        response_model=list[SecurityEventRecord],
    )
    def list_events(
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        event_service: EventService = Depends(get_service),
    ) -> list[SecurityEventRecord]:
        return event_service.list_events(limit=limit, offset=offset)

    @app.get(
        f"{runtime_settings.api_prefix}/events/{{event_id}}",
        response_model=SecurityEventRecord,
    )
    def get_event(
        event_id: str,
        event_service: EventService = Depends(get_service),
    ) -> SecurityEventRecord:
        event = event_service.get_event(event_id=event_id)
        if event is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        return event

    @app.get(
        f"{runtime_settings.api_prefix}/integrity/verify",
        response_model=IntegrityReport,
    )
    def verify_integrity(
        event_service: EventService = Depends(get_service),
    ) -> IntegrityReport:
        return event_service.verify_integrity()

    @app.get(
        f"{runtime_settings.api_prefix}/reports/compliance",
        response_model=ComplianceReport,
    )
    def compliance_report(
        start: datetime | None = Query(default=None),
        end: datetime | None = Query(default=None),
        event_service: EventService = Depends(get_service),
    ) -> ComplianceReport:
        if start is not None and end is not None and start > end:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="`start` must be less than or equal to `end`.",
            )
        return event_service.compliance_report(start=start, end=end)

    @app.post(f"{runtime_settings.api_prefix}/testing/tamper/{{event_id}}")
    def tamper_event(
        event_id: str,
        payload: TamperRequest,
        request: Request,
        event_service: EventService = Depends(get_service),
    ) -> dict[str, str]:
        app_settings: Settings = request.app.state.settings
        if not app_settings.allow_tamper_endpoint:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Tamper endpoint is disabled. Set SELS_ALLOW_TAMPER_ENDPOINT=true for local testing.",
            )

        updated = event_service.tamper_event_message(event_id=event_id, message=payload.message)
        if not updated:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        return {"status": "tampered", "event_id": event_id}

    return app


app = create_app()
