import logging
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from engine.database.config import SessionLocal, create_tables
from engine.auth.service import (
    AccountError,
    AuthenticationError,
    VALID_ROLES,
    authenticate_analyst,
    change_analyst_password,
    create_analyst,
    list_analysts,
    revoke_session,
    update_analyst,
    validate_session,
)
from engine.auth.tokens import hash_session_token
from engine.database.models import (
    AnalystSession,
    AnalystUser,
    DetectionEvent,
    DetectionRecord,
    EventRecord,
    SecurityAuditEvent,
)
from engine.database.repository import (
    get_incident,
    list_detections,
    list_incident_audit_events,
    list_incidents,
)
from engine.detectors.brute_force import detect_brute_force
from engine.detectors.engine import DetectionEngine
from engine.models.collected_event import CollectedEvent
from engine.models.event import EventSeverity
from engine.pipeline.processor import EventProcessor

from api.security.login_rate_limiter import LoginRateLimiter

from api.schemas import (
    AnalystAdminResponse,
    AnalystCreateRequest,
    AnalystLoginRequest,
    AnalystPasswordChangeRequest,
    AnalystPasswordChangeResponse,
    AnalystLogoutResponse,
    AnalystResponse,
    AnalystTokenResponse,
    AnalystUpdateRequest,
    DetectionDetailResponse,
    DetectionResponse,
    EventBatchRequest,
    EventRecordDetailResponse,
    EventRecordResponse,
    HealthResponse,
    IncidentAuditEventResponse,
    IncidentResponse,
    ProcessingResponse,
)


logger = logging.getLogger(__name__)


SECURITY_AUDIT_DETAILS_ALLOWLIST = {
    "login_succeeded": frozenset(),
    "logout_succeeded": frozenset(),
    "password_changed": frozenset({"sessions_revoked"}),
    "analyst_created": frozenset({"role"}),
    "analyst_role_changed": frozenset({"previous_role", "new_role"}),
    "analyst_enabled": frozenset(),
    "analyst_disabled": frozenset(),
}


def _record_security_audit(
    session: Session,
    *,
    actor_user_id: str,
    target_user_id: str,
    action: str,
    details: dict | None = None,
) -> None:
    if action not in SECURITY_AUDIT_DETAILS_ALLOWLIST:
        raise ValueError(f"Unsupported security audit action: {action}")

    if details is None:
        details = {}

    if not isinstance(details, dict):
        raise ValueError("Security audit details must be a dictionary.")

    allowed_details = SECURITY_AUDIT_DETAILS_ALLOWLIST[action]
    actual_details = set(details)

    if actual_details != allowed_details:
        missing_details = allowed_details - actual_details
        unexpected_details = actual_details - allowed_details
        raise ValueError(
            f"Invalid details for security audit action {action}: "
            f"missing={sorted(map(str, missing_details))}, "
            f"unexpected={sorted(map(str, unexpected_details))}"
        )

    if action == "password_changed":
        sessions_revoked = details["sessions_revoked"]
        if type(sessions_revoked) is not int or sessions_revoked < 0:
            raise ValueError(
                "sessions_revoked must be a non-negative integer."
            )

    for role_key in ("role", "previous_role", "new_role"):
        if role_key in details and details[role_key] not in VALID_ROLES:
            raise ValueError(f"{role_key} must be a valid analyst role.")

    session.add(
        SecurityAuditEvent(
            actor_user_id=actor_user_id,
            target_user_id=target_user_id,
            action=action,
            outcome="success",
            details=details,
        )
    )


def create_app(
    processor: EventProcessor | None = None,
    session_factory=SessionLocal,
    initialize_database: Callable[[], None] | None = create_tables,
) -> FastAPI:
    """Create a PHYLON API application with injectable dependencies."""

    if processor is None:
        detection_engine = DetectionEngine(
            rules=[detect_brute_force],
        )
        processor = EventProcessor(
            detection_engine=detection_engine,
            session_factory=session_factory,
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if initialize_database is not None:
            initialize_database()
        yield

    app = FastAPI(
        title="PHYLON SIEM API",
        description="API for processing and retrieving PHYLON security events.",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.state.processor = processor
    app.state.session_factory = session_factory
    app.state.login_rate_limiter = LoginRateLimiter()

    def get_session(request: Request):
        with request.app.state.session_factory() as session:
            yield session


    bearer_scheme = HTTPBearer(auto_error=False)

    def get_current_analyst(
        credentials: HTTPAuthorizationCredentials | None = Depends(
            bearer_scheme
        ),
        session: Session = Depends(get_session),
    ):
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=401,
                detail="Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        try:
            analyst = validate_session(session, credentials.credentials)
            session.commit()
            return analyst
        except AuthenticationError:
            session.rollback()
            raise HTTPException(
                status_code=401,
                detail="Invalid or expired session.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from None

    def require_roles(*allowed_roles: str):
        if not allowed_roles or not set(allowed_roles).issubset(VALID_ROLES):
            raise ValueError("Invalid authorization roles.")

        def role_checker(
            analyst=Depends(get_current_analyst),
        ):
            if analyst.role not in allowed_roles:
                raise HTTPException(
                    status_code=403,
                    detail="Insufficient permissions.",
                )

            return analyst

        return role_checker

    @app.post(
        "/api/v1/auth/login",
        response_model=AnalystTokenResponse,
        tags=["Authentication"],
    )
    def login(
        payload: AnalystLoginRequest,
        request: Request,
        session: Session = Depends(get_session),
    ):
        client_ip = (
            request.client.host if request.client is not None else "unknown"
        )
        limiter = request.app.state.login_rate_limiter

        retry_after = limiter.retry_after(client_ip, payload.username)
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        try:
            analyst, raw_token = authenticate_analyst(
                session,
                payload.username,
                payload.password.get_secret_value(),
            )

            token_hash = hash_session_token(raw_token)
            expires_at = session.scalar(
                select(AnalystSession.expires_at).where(
                    AnalystSession.token_hash == token_hash
                )
            )

            _record_security_audit(
                session,
                actor_user_id=analyst.user_id,
                target_user_id=analyst.user_id,
                action="login_succeeded",
            )
            session.commit()
            limiter.record_success(client_ip, payload.username)

            return AnalystTokenResponse(
                access_token=raw_token,
                expires_at=expires_at,
                analyst=AnalystResponse.model_validate(analyst),
            )

        except AuthenticationError:
            session.rollback()
            limiter.record_failure(client_ip, payload.username)
            raise HTTPException(
                status_code=401,
                detail="Invalid username or password.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from None

    @app.post(
        "/api/v1/auth/logout",
        response_model=AnalystLogoutResponse,
        tags=["Authentication"],
    )
    def logout(
        credentials: HTTPAuthorizationCredentials | None = Depends(
            bearer_scheme
        ),
        session: Session = Depends(get_session),
    ):
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=401,
                detail="Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        try:
            analyst = validate_session(session, credentials.credentials)

            if not revoke_session(session, credentials.credentials):
                session.rollback()
                raise HTTPException(
                    status_code=401,
                    detail="Invalid or expired session.",
                    headers={"WWW-Authenticate": "Bearer"},
                )

            _record_security_audit(
                session,
                actor_user_id=analyst.user_id,
                target_user_id=analyst.user_id,
                action="logout_succeeded",
            )
            session.commit()

            return AnalystLogoutResponse(
                message="Logged out successfully."
            )

        except AuthenticationError:
            session.rollback()
            raise HTTPException(
                status_code=401,
                detail="Invalid or expired session.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from None

    @app.get(
        "/api/v1/auth/me",
        response_model=AnalystResponse,
        tags=["Authentication"],
    )
    def get_current_analyst_profile(
        analyst=Depends(get_current_analyst),
    ):
        return AnalystResponse.model_validate(analyst)

    @app.post(
        "/api/v1/auth/change-password",
        response_model=AnalystPasswordChangeResponse,
        tags=["Authentication"],
    )
    def change_password(
        payload: AnalystPasswordChangeRequest,
        analyst=Depends(get_current_analyst),
        session: Session = Depends(get_session),
    ):
        try:
            revoked_count = change_analyst_password(
                session,
                analyst.user_id,
                payload.current_password.get_secret_value(),
                payload.new_password.get_secret_value(),
            )
            _record_security_audit(
                session,
                actor_user_id=analyst.user_id,
                target_user_id=analyst.user_id,
                action="password_changed",
                details={"sessions_revoked": revoked_count},
            )
            session.commit()

            return AnalystPasswordChangeResponse(
                message=(
                    "Password changed successfully. "
                    f"{revoked_count} active session(s) revoked. "
                    "Please log in again."
                )
            )

        except AuthenticationError:
            session.rollback()
            raise HTTPException(
                status_code=401,
                detail="Current password is incorrect.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from None

        except ValueError as exc:
            session.rollback()
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None

    @app.post(
        "/api/v1/admin/analysts",
        response_model=AnalystAdminResponse,
        status_code=201,
        tags=["Administration"],
    )
    def create_analyst_account(
        payload: AnalystCreateRequest,
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        try:
            analyst = create_analyst(
                session,
                payload.username,
                payload.password.get_secret_value(),
                role=payload.role,
            )
            _record_security_audit(
                session,
                actor_user_id=admin.user_id,
                target_user_id=analyst.user_id,
                action="analyst_created",
                details={"role": analyst.role},
            )
            session.commit()
            return AnalystAdminResponse.model_validate(analyst)
        except AccountError as exc:
            session.rollback()
            raise HTTPException(
                status_code=409,
                detail=str(exc),
            ) from None
        except ValueError as exc:
            session.rollback()
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None

    @app.get(
        "/api/v1/admin/analysts",
        response_model=list[AnalystAdminResponse],
        tags=["Administration"],
    )
    def get_analyst_accounts(
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        return [
            AnalystAdminResponse.model_validate(analyst)
            for analyst in list_analysts(session)
        ]

    @app.patch(
        "/api/v1/admin/analysts/{user_id}",
        response_model=AnalystAdminResponse,
        tags=["Administration"],
    )
    def update_analyst_account(
        user_id: str,
        payload: AnalystUpdateRequest,
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        updates = payload.model_dump(exclude_unset=True)

        if any(value is None for value in updates.values()):
            raise HTTPException(
                status_code=422,
                detail="Update fields cannot be null.",
            )

        try:
            previous_analyst = session.get(AnalystUser, user_id)
            if previous_analyst is None:
                raise AccountError("Analyst account not found.")

            previous_role = previous_analyst.role
            previous_enabled = previous_analyst.enabled

            analyst = update_analyst(
                session,
                user_id,
                actor_user_id=admin.user_id,
                **updates,
            )

            if analyst.role != previous_role:
                _record_security_audit(
                    session,
                    actor_user_id=admin.user_id,
                    target_user_id=analyst.user_id,
                    action="analyst_role_changed",
                    details={
                        "previous_role": previous_role,
                        "new_role": analyst.role,
                    },
                )

            if analyst.enabled != previous_enabled:
                _record_security_audit(
                    session,
                    actor_user_id=admin.user_id,
                    target_user_id=analyst.user_id,
                    action=(
                        "analyst_enabled"
                        if analyst.enabled
                        else "analyst_disabled"
                    ),
                )

            session.commit()
            return AnalystAdminResponse.model_validate(analyst)
        except AccountError as exc:
            session.rollback()
            status_code = 404 if str(exc) == "Analyst account not found." else 409
            raise HTTPException(
                status_code=status_code,
                detail=str(exc),
            ) from None
        except ValueError as exc:
            session.rollback()
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None

    @app.get(
        "/health",
        response_model=HealthResponse,
        tags=["Health"],
    )
    def health_check(
        session: Session = Depends(get_session),
    ):
        try:
            session.execute(select(1))
            return HealthResponse(status="ok")
        except Exception:
            logger.exception("PHYLON health check failed.")
            raise HTTPException(
                status_code=503,
                detail="Service temporarily unavailable.",
            )

    @app.post(
        "/api/v1/events",
        response_model=ProcessingResponse,
        tags=["Events"],
    )
    def ingest_events(
        payload: EventBatchRequest,
        request: Request,
    ):
        try:
            collected_events = [
                CollectedEvent.from_source(
                    security_event=event,
                    raw_payload=event.model_dump_json(),
                    raw_payload_format="json",
                    source_id="phylon-api:v1",
                    source_record_id=event.event_id,
                )
                for event in payload.events
            ]

            result = request.app.state.processor.process_collected(
                collected_events,
            )

            return ProcessingResponse(
                detection_count=len(result.detections),
                incident_count=len(result.incidents),
                detections=result.detections,
                incidents=result.incidents,
            )

        except Exception:
            logger.exception("PHYLON event processing failed.")
            raise HTTPException(
                status_code=500,
                detail="Event processing failed.",
            )

    @app.get(
        "/api/v1/events",
        response_model=list[EventRecordResponse],
        tags=["Events"],
    )
    def get_events(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        search: str | None = Query(default=None, max_length=255),
        source_type: str | None = Query(default=None, max_length=100),
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        statement = select(EventRecord)

        if search and search.strip():
            term = f"%{search.strip()}%"
            statement = statement.where(
                or_(
                    EventRecord.event_id.ilike(term),
                    EventRecord.source_id.ilike(term),
                    EventRecord.source_record_id.ilike(term),
                    EventRecord.source_type.ilike(term),
                    *[
                        EventRecord.normalized_payload[field]
                        .as_string()
                        .ilike(term)
                        for field in (
                            "source_host",
                            "event_category",
                            "event_action",
                            "username",
                            "source_ip",
                        )
                    ],
                )
            )

        if source_type and source_type.strip():
            statement = statement.where(
                EventRecord.source_type == source_type.strip()
            )

        statement = (
            statement
            .order_by(
                EventRecord.event_timestamp.desc(),
                EventRecord.event_id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )

        records = session.scalars(statement).all()

        return [
            EventRecordResponse.model_validate(record)
            for record in records
        ]

    @app.get(
        "/api/v1/events/{event_id}",
        response_model=EventRecordDetailResponse,
        tags=["Events"],
    )
    def get_event_detail(
        event_id: str,
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        record = session.get(EventRecord, event_id)

        if record is None:
            raise HTTPException(
                status_code=404,
                detail="Event not found.",
            )

        return EventRecordDetailResponse.model_validate(record)

    @app.get(
        "/api/v1/detections",
        response_model=list[DetectionResponse],
        tags=["Detections"],
    )
    def get_detections(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        severity: EventSeverity | None = Query(default=None),
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        records = list_detections(
            session=session,
            limit=limit,
            offset=offset,
            severity=severity.value if severity else None,
        )

        return [
            DetectionResponse.model_validate(record)
            for record in records
        ]

    @app.get(
        "/api/v1/detections/{detection_id}",
        response_model=DetectionDetailResponse,
        tags=["Detections"],
    )
    def get_detection_detail(
        detection_id: str,
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        detection = session.get(DetectionRecord, detection_id)

        if detection is None:
            raise HTTPException(
                status_code=404,
                detail="Detection not found.",
            )

        events = session.scalars(
            select(EventRecord)
            .join(
                DetectionEvent,
                DetectionEvent.event_id == EventRecord.event_id,
            )
            .where(DetectionEvent.detection_id == detection_id)
            .order_by(
                EventRecord.event_timestamp.desc(),
                EventRecord.event_id,
            )
        ).all()

        return {
            **DetectionResponse.model_validate(detection).model_dump(),
            "events": [
                EventRecordResponse.model_validate(event)
                for event in events
            ],
        }

    @app.get(
        "/api/v1/incidents",
        response_model=list[IncidentResponse],
        tags=["Incidents"],
    )
    def get_incidents(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        severity: EventSeverity | None = Query(default=None),
        status: Literal["open", "investigating", "resolved"] | None = Query(
            default=None,
        ),
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        records = list_incidents(
            session=session,
            limit=limit,
            offset=offset,
            severity=severity.value if severity else None,
            status=status,
        )

        return [
            IncidentResponse.model_validate(record)
            for record in records
        ]

    @app.get(
        "/api/v1/incidents/{incident_id}/timeline",
        response_model=list[IncidentAuditEventResponse],
        tags=["Incidents"],
    )
    def get_incident_timeline(
        incident_id: str,
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        incident = get_incident(
            session=session,
            incident_id=incident_id,
        )

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found.",
            )

        records = list_incident_audit_events(
            session=session,
            incident_id=incident_id,
        )

        return [
            IncidentAuditEventResponse.model_validate(record)
            for record in records
        ]

    return app


app = create_app()
