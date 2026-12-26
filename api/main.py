import csv
import io
import json
import logging
import os
from datetime import datetime, timezone
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from engine.database.audit_integrity import (
    AUDIT_CHAIN_GENESIS_HASH,
    SecurityAuditIntegrityError,
    calculate_security_audit_integrity_hash,
    verify_security_audit_chain,
)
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
from engine.auth.ingestion_service import (
    IngestionTokenError,
    IngestionTokenManagementError,
    create_ingestion_token,
    list_ingestion_tokens,
    revoke_ingestion_token,
    validate_ingestion_token,
)
from engine.database.models import (
    AnalystSession,
    AIAnalysisRecord,
    AnalystUser,
    DetectionEvent,
    DetectionRecord,
    DetectionRuleSetting,
    EventRecord,
    IngestionToken,
    SecurityAuditEvent,
)
from engine.database.repository import (
    ConnectorNotFoundError,
    EventIntegrityError,
    create_connector,
    get_connector,
    list_connectors,
    update_connector,
    verify_event_record_integrity,
    get_incident,
    get_incident_statistics as calculate_incident_statistics,
    list_detections,
    list_incident_audit_events,
    list_incidents,
)
from engine.detectors.brute_force import detect_brute_force
from engine.detectors.sudo_authentication import (
    detect_sudo_authentication_failures,
)
from engine.detectors.windows_log_clearing import (
    detect_windows_log_clearing,
)
from engine.detectors.engine import DetectionEngine
from engine.detectors.catalogue import DETECTION_RULES
from engine.models.collected_event import CollectedEvent
from engine.models.event import EventSeverity
from engine.pipeline.processor import EventProcessor
from engine.connectors.runtime import ConnectorRuntimeManager
from engine.ai.providers.base import AIProvider
from engine.ai.providers.openai import OpenAIProvider
from engine.ai.providers.anthropic import AnthropicProvider
from engine.ai.providers.ollama import OllamaProvider
from api.services.ai_analysis import (
    execute_ai_analysis,
    persist_ai_analysis,
)
from api.services.ai_evidence import build_incident_evidence_snapshot

from api.security.login_rate_limiter import LoginRateLimiter
from api.security.ingestion_rate_limiter import IngestionRateLimiter
from api.security.request_body_limit import RequestBodyLimitMiddleware

from api.schemas import (
    AnalystAdminResponse,
    AIAnalysisResponse,
    AnalystCreateRequest,
    AnalystLoginRequest,
    AnalystPasswordChangeRequest,
    AnalystPasswordChangeResponse,
    AnalystLogoutResponse,
    AnalystResponse,
    AnalystTokenResponse,
    AnalystUpdateRequest,
    ConnectorCreateRequest,
    ConnectorResponse,
    ConnectorRuntimeResponse,
    ConnectorUpdateRequest,
    DetectionDetailResponse,
    DetectionResponse,
    DetectionRuleResponse,
    DetectionRuleUpdateRequest,
    EventBatchRequest,
    EventRecordDetailResponse,
    EventRecordResponse,
    HealthResponse,
    IncidentAuditEventResponse,
    IncidentDetailResponse,
    IncidentResponse,
    IncidentStatisticsResponse,
    IngestionTokenCreateRequest,
    IngestionTokenCreatedResponse,
    IngestionTokenResponse,
    ProcessingResponse,
)


logger = logging.getLogger(__name__)

MAX_EVENT_EXPORT_RECORDS = 5000


def _configured_ai_provider() -> AIProvider | None:
    """Build the explicitly selected AI provider without making a network request."""
    provider_name = os.environ.get("PHYLON_AI_PROVIDER", "disabled").strip().lower()

    if provider_name == "disabled":
        return None

    if provider_name == "openai":
        return OpenAIProvider(
            api_key=os.environ.get("PHYLON_OPENAI_API_KEY"),
            model_name=os.environ.get("PHYLON_OPENAI_MODEL"),
        )

    if provider_name == "anthropic":
        return AnthropicProvider(
            api_key=os.environ.get("PHYLON_ANTHROPIC_API_KEY"),
            model_name=os.environ.get("PHYLON_ANTHROPIC_MODEL"),
        )

    if provider_name == "ollama":
        return OllamaProvider(
            model_name=os.environ.get("PHYLON_OLLAMA_MODEL"),
        )

    raise ValueError(
        "PHYLON_AI_PROVIDER must be one of: disabled, openai, anthropic, ollama."
    )


def _verify_event_evidence(record: EventRecord) -> None:
    """Reject API responses containing altered persisted raw evidence."""

    try:
        verify_event_record_integrity(record)
    except EventIntegrityError as exc:
        raise HTTPException(
            status_code=500,
            detail="Stored event evidence failed integrity verification.",
        ) from exc


SECURITY_AUDIT_DETAILS_ALLOWLIST = {
    "login_succeeded": frozenset(),
    "logout_succeeded": frozenset(),
    "password_changed": frozenset({"sessions_revoked"}),
    "analyst_created": frozenset({"role"}),
    "analyst_role_changed": frozenset({"previous_role", "new_role"}),
    "analyst_enabled": frozenset(),
    "analyst_disabled": frozenset(),
    "detection_rule_updated": frozenset({
        "rule_id",
        "previous_enabled",
        "new_enabled",
        "previous_threshold",
        "new_threshold",
        "previous_window_seconds",
        "new_window_seconds",
    }),
    "connector_created": frozenset({
        "connector_id", "name", "connector_type"
    }),
    "connector_updated": frozenset({
        "connector_id", "changed_fields",
        "previous_enabled", "new_enabled"
    }),
    "ingestion_token_created": frozenset({
        "token_id", "label", "expires_at"
    }),
    "ingestion_token_revoked": frozenset({
        "token_id", "label"
    }),
}


def _record_security_audit(
    session: Session,
    *,
    actor_user_id: str | None,
    target_user_id: str | None,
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

    if action == "detection_rule_updated":
        if not isinstance(details["rule_id"], str):
            raise ValueError("rule_id must be a string.")
        if type(details["previous_enabled"]) is not bool:
            raise ValueError("previous_enabled must be a boolean.")
        if type(details["new_enabled"]) is not bool:
            raise ValueError("new_enabled must be a boolean.")

        for key in (
            "previous_threshold",
            "new_threshold",
            "previous_window_seconds",
            "new_window_seconds",
        ):
            value = details[key]
            if value is not None and type(value) is not int:
                raise ValueError(f"{key} must be an integer or None.")

    if action == "connector_created":
        for key in ("connector_id", "name", "connector_type"):
            if not isinstance(details[key], str) or not details[key]:
                raise ValueError(f"{key} must be a non-empty string.")

    if action == "ingestion_token_created":
        for key in ("token_id", "label", "expires_at"):
            if not isinstance(details[key], str) or not details[key]:
                raise ValueError(f"{key} must be a non-empty string.")

    if action == "ingestion_token_revoked":
        for key in ("token_id", "label"):
            if not isinstance(details[key], str) or not details[key]:
                raise ValueError(f"{key} must be a non-empty string.")

    if action == "connector_updated":
        if not isinstance(details["connector_id"], str) or not details["connector_id"]:
            raise ValueError("connector_id must be a non-empty string.")
        changed_fields = details["changed_fields"]
        allowed_fields = {"name", "enabled", "configuration"}
        if (
            not isinstance(changed_fields, list)
            or not changed_fields
            or any(field not in allowed_fields for field in changed_fields)
            or len(changed_fields) != len(set(changed_fields))
        ):
            raise ValueError("changed_fields contains invalid values.")
        if type(details["previous_enabled"]) is not bool:
            raise ValueError("previous_enabled must be a boolean.")
        if type(details["new_enabled"]) is not bool:
            raise ValueError("new_enabled must be a boolean.")

    if action == "password_changed":
        sessions_revoked = details["sessions_revoked"]
        if type(sessions_revoked) is not int or sessions_revoked < 0:
            raise ValueError(
                "sessions_revoked must be a non-negative integer."
            )

    for role_key in ("role", "previous_role", "new_role"):
        if role_key in details and details[role_key] not in VALID_ROLES:
            raise ValueError(f"{role_key} must be a valid analyst role.")

    # Include earlier audit entries from this transaction in the chain.
    session.flush()

    previous_record = session.scalar(
        select(SecurityAuditEvent)
        .order_by(SecurityAuditEvent.id.desc())
        .limit(1)
    )

    audit_id = previous_record.id + 1 if previous_record else 1
    previous_integrity_hash = (
        previous_record.integrity_hash
        if previous_record
        else AUDIT_CHAIN_GENESIS_HASH
    )
    occurred_at = datetime.now(timezone.utc)
    outcome = "success"

    integrity_hash = calculate_security_audit_integrity_hash(
        audit_id=audit_id,
        actor_user_id=actor_user_id,
        target_user_id=target_user_id,
        action=action,
        outcome=outcome,
        occurred_at=occurred_at,
        details=details,
        previous_integrity_hash=previous_integrity_hash,
    )

    session.add(
        SecurityAuditEvent(
            id=audit_id,
            actor_user_id=actor_user_id,
            target_user_id=target_user_id,
            action=action,
            outcome=outcome,
            occurred_at=occurred_at,
            details=details,
            previous_integrity_hash=previous_integrity_hash,
            integrity_hash=integrity_hash,
        )
    )


def create_app(
    processor: EventProcessor | None = None,
    session_factory=SessionLocal,
    initialize_database: Callable[[], None] | None = create_tables,
    connector_runtime_manager: ConnectorRuntimeManager | None = None,
    ai_provider: AIProvider | None = None,
) -> FastAPI:
    """Create a PHYLON API application with injectable dependencies."""

    if processor is None:
        detection_engine = DetectionEngine(
            rules=[
                detect_brute_force,
                detect_sudo_authentication_failures,
                detect_windows_log_clearing,
            ],
        )
        processor = EventProcessor(
            detection_engine=detection_engine,
            session_factory=session_factory,
        )

    runtime_manager = connector_runtime_manager
    if runtime_manager is None and initialize_database is not None:
        runtime_manager = ConnectorRuntimeManager(
            session_factory=session_factory,
            processor=processor,
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if initialize_database is not None:
            initialize_database()

        try:
            if runtime_manager is not None:
                runtime_manager.start()
            yield
        finally:
            if runtime_manager is not None:
                runtime_manager.stop()

    app = FastAPI(
        title="PHYLON SIEM API",
        description="API for processing and retrieving PHYLON security events.",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        RequestBodyLimitMiddleware,
        max_bytes=2 * 1024 * 1024,
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )

        if request.url.path.startswith("/api/v1/"):
            response.headers["Cache-Control"] = "no-store"

        return response

    app.state.processor = processor
    app.state.session_factory = session_factory
    app.state.connector_runtime_manager = runtime_manager
    app.state.ai_provider = ai_provider
    app.state.login_rate_limiter = LoginRateLimiter()
    app.state.ingestion_rate_limiter = IngestionRateLimiter()

    def reconcile_connector_runtime():
        if runtime_manager is None:
            return

        try:
            runtime_manager.reconcile()
        except Exception as exc:
            logger.error(
                "Connector runtime reconciliation failed: error_type=%s",
                type(exc).__name__,
            )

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

    def get_current_ingestion_token(
        credentials: HTTPAuthorizationCredentials | None = Depends(
            bearer_scheme
        ),
        session: Session = Depends(get_session),
    ):
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=401,
                detail="Ingestion credential required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        try:
            token = validate_ingestion_token(
                session,
                credentials.credentials,
            )
            session.commit()
            return token
        except IngestionTokenError:
            session.rollback()
            raise HTTPException(
                status_code=401,
                detail="Invalid or expired ingestion credential.",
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

    @app.get(
        "/api/v1/admin/security-audit/integrity",
        tags=["Administration"],
    )
    def verify_security_audit_integrity(
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        records = session.scalars(
            select(SecurityAuditEvent).order_by(SecurityAuditEvent.id)
        ).all()

        try:
            verified_count = verify_security_audit_chain(records)
        except (SecurityAuditIntegrityError, ValueError, TypeError):
            raise HTTPException(
                status_code=500,
                detail="Stored security audit log failed integrity verification.",
            ) from None

        return {
            "valid": True,
            "verified_count": verified_count,
        }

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

    @app.post(
        "/api/v1/admin/ingestion-tokens",
        response_model=IngestionTokenCreatedResponse,
        status_code=201,
        tags=["Administration"],
    )
    def create_ingestion_token_endpoint(
        payload: IngestionTokenCreateRequest,
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        try:
            token_record, raw_token = create_ingestion_token(
                session,
                label=payload.label,
                created_by_user_id=admin.user_id,
                expires_in_days=payload.expires_in_days,
            )

            _record_security_audit(
                session,
                actor_user_id=admin.user_id,
                target_user_id=admin.user_id,
                action="ingestion_token_created",
                details={
                    "token_id": token_record.token_id,
                    "label": token_record.label,
                    "expires_at": token_record.expires_at.isoformat(),
                },
            )
            session.commit()

            return IngestionTokenCreatedResponse(
                token_id=token_record.token_id,
                label=token_record.label,
                token=raw_token,
                created_at=token_record.created_at,
                expires_at=token_record.expires_at,
            )
        except IngestionTokenManagementError:
            session.rollback()
            raise HTTPException(
                status_code=403,
                detail="An enabled administrator is required.",
            ) from None
        except ValueError as exc:
            session.rollback()
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None

    @app.get(
        "/api/v1/admin/ingestion-tokens",
        response_model=list[IngestionTokenResponse],
        tags=["Administration"],
    )
    def get_ingestion_tokens(
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        return [
            IngestionTokenResponse.model_validate(token)
            for token in list_ingestion_tokens(session)
        ]

    @app.delete(
        "/api/v1/admin/ingestion-tokens/{token_id}",
        tags=["Administration"],
    )
    def revoke_ingestion_token_endpoint(
        token_id: str,
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        token_record = session.get(IngestionToken, token_id)

        if token_record is None:
            raise HTTPException(
                status_code=404,
                detail="Ingestion token not found.",
            )

        if not revoke_ingestion_token(session, token_id):
            raise HTTPException(
                status_code=409,
                detail="Ingestion token is already revoked.",
            )

        _record_security_audit(
            session,
            actor_user_id=admin.user_id,
            target_user_id=token_record.created_by_user_id,
            action="ingestion_token_revoked",
            details={
                "token_id": token_record.token_id,
                "label": token_record.label,
            },
        )
        session.commit()

        return {
            "token_id": token_record.token_id,
            "revoked": True,
        }

    @app.post(
        "/api/v1/admin/connectors",
        response_model=ConnectorResponse,
        status_code=201,
        tags=["Administration"],
    )
    def create_connector_endpoint(
        payload: ConnectorCreateRequest,
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        try:
            connector = create_connector(
                session,
                name=payload.name,
                connector_type=payload.connector_type,
                configuration=payload.configuration.model_dump(
                    exclude_none=True
                ),
                created_by_user_id=admin.user_id,
                enabled=payload.enabled,
            )

            response = ConnectorResponse.model_validate(connector)

            _record_security_audit(
                session,
                actor_user_id=admin.user_id,
                target_user_id=None,
                action="connector_created",
                details={
                    "connector_id": connector.connector_id,
                    "name": connector.name,
                    "connector_type": connector.connector_type,
                },
            )
            session.commit()
            reconcile_connector_runtime()
            return response

        except IntegrityError:
            session.rollback()
            raise HTTPException(
                status_code=409,
                detail="A connector with that name already exists.",
            ) from None
        except ValueError as exc:
            session.rollback()
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None

    @app.get(
        "/api/v1/connectors",
        response_model=list[ConnectorResponse],
        tags=["Connectors"],
    )
    def get_connectors(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        analyst=Depends(get_current_analyst),
        session: Session = Depends(get_session),
    ):
        return [
            ConnectorResponse.model_validate(connector)
            for connector in list_connectors(
                session,
                limit=limit,
                offset=offset,
            )
        ]

    @app.get(
        "/api/v1/connectors/{connector_id}",
        response_model=ConnectorResponse,
        tags=["Connectors"],
    )
    def get_connector_detail(
        connector_id: str,
        analyst=Depends(get_current_analyst),
        session: Session = Depends(get_session),
    ):
        connector = get_connector(session, connector_id)

        if connector is None:
            raise HTTPException(
                status_code=404,
                detail="Connector not found.",
            )

        return ConnectorResponse.model_validate(connector)

    @app.get(
        "/api/v1/connectors/{connector_id}/runtime",
        response_model=ConnectorRuntimeResponse,
        tags=["Connectors"],
    )
    def get_connector_runtime(
        connector_id: str,
        analyst=Depends(get_current_analyst),
        session: Session = Depends(get_session),
    ):
        connector = get_connector(session, connector_id)

        if connector is None:
            raise HTTPException(
                status_code=404,
                detail="Connector not found.",
            )

        if runtime_manager is None:
            raise HTTPException(
                status_code=503,
                detail="Connector runtime monitoring is unavailable.",
            )

        try:
            runtime_status = next(
                (
                    item
                    for item in runtime_manager.get_status()
                    if item.connector_id == connector_id
                ),
                None,
            )
        except Exception as exc:
            logger.error(
                "Could not retrieve connector runtime status: "
                "connector_id=%s error_type=%s",
                connector_id,
                type(exc).__name__,
            )
            raise HTTPException(
                status_code=503,
                detail="Connector runtime status is temporarily unavailable.",
            ) from None

        if runtime_status is None:
            return ConnectorRuntimeResponse(
                connector_id=connector.connector_id,
                name=connector.name,
                status="not_running",
                last_run_at=None,
                last_success_at=None,
                consecutive_failures=0,
            )

        return ConnectorRuntimeResponse(
            connector_id=runtime_status.connector_id,
            name=runtime_status.name,
            status=runtime_status.status,
            last_run_at=runtime_status.last_run_at,
            last_success_at=runtime_status.last_success_at,
            consecutive_failures=runtime_status.consecutive_failures,
        )

    @app.patch(
        "/api/v1/admin/connectors/{connector_id}",
        response_model=ConnectorResponse,
        tags=["Administration"],
    )
    def update_connector_endpoint(
        connector_id: str,
        payload: ConnectorUpdateRequest,
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        supplied_fields = payload.model_fields_set

        if not supplied_fields:
            raise HTTPException(
                status_code=422,
                detail="At least one connector field must be provided.",
            )

        if any(
            getattr(payload, field) is None
            for field in supplied_fields
        ):
            raise HTTPException(
                status_code=422,
                detail="Connector update fields cannot be null.",
            )

        connector = get_connector(session, connector_id)

        if connector is None:
            raise HTTPException(
                status_code=404,
                detail="Connector not found.",
            )

        previous_enabled = connector.enabled
        updates = {}

        if "name" in supplied_fields:
            updates["name"] = payload.name

        if "enabled" in supplied_fields:
            updates["enabled"] = payload.enabled

        if "configuration" in supplied_fields:
            updates["configuration"] = (
                payload.configuration.model_dump(exclude_none=True)
            )

        changed_fields = sorted(
            field
            for field, value in updates.items()
            if getattr(connector, field) != value
        )

        if not changed_fields:
            return ConnectorResponse.model_validate(connector)

        try:
            connector = update_connector(
                session,
                connector_id,
                **updates,
            )

            response = ConnectorResponse.model_validate(connector)

            _record_security_audit(
                session,
                actor_user_id=admin.user_id,
                target_user_id=None,
                action="connector_updated",
                details={
                    "connector_id": connector.connector_id,
                    "changed_fields": changed_fields,
                    "previous_enabled": previous_enabled,
                    "new_enabled": connector.enabled,
                },
            )

            session.commit()
            reconcile_connector_runtime()
            return response

        except ConnectorNotFoundError:
            session.rollback()
            raise HTTPException(
                status_code=404,
                detail="Connector not found.",
            ) from None
        except IntegrityError:
            session.rollback()
            raise HTTPException(
                status_code=409,
                detail="A connector with that name already exists.",
            ) from None
        except ValueError as exc:
            session.rollback()
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None

    def _build_detection_rule_response(rule, setting):
        threshold = (
            setting.threshold
            if setting is not None and setting.threshold is not None
            else rule.default_threshold
        )
        window_seconds = (
            setting.window_seconds
            if setting is not None and setting.window_seconds is not None
            else rule.default_window_seconds
        )

        return DetectionRuleResponse(
            rule_id=rule.rule_id,
            name=rule.name,
            description=rule.description,
            data_source=rule.data_source,
            default_enabled=rule.default_enabled,
            enabled=(
                setting.enabled
                if setting is not None
                else rule.default_enabled
            ),
            default_threshold=rule.default_threshold,
            default_window_seconds=rule.default_window_seconds,
            threshold=threshold,
            window_seconds=window_seconds,
        )

    @app.get(
        "/api/v1/detection-rules",
        response_model=list[DetectionRuleResponse],
        tags=["Detection Rules"],
    )
    def get_detection_rules(
        analyst=Depends(get_current_analyst),
        session: Session = Depends(get_session),
    ):
        settings = session.scalars(
            select(DetectionRuleSetting)
        ).all()
        settings_by_id = {
            setting.rule_id: setting
            for setting in settings
        }

        return [
            _build_detection_rule_response(
                rule,
                settings_by_id.get(rule.rule_id),
            )
            for rule in DETECTION_RULES
        ]

    @app.patch(
        "/api/v1/admin/detection-rules/{rule_id}",
        response_model=DetectionRuleResponse,
        tags=["Administration"],
    )
    def update_detection_rule(
        rule_id: str,
        payload: DetectionRuleUpdateRequest,
        admin=Depends(require_roles("admin")),
        session: Session = Depends(get_session),
    ):
        from fastapi import HTTPException

        rule = next(
            (item for item in DETECTION_RULES if item.rule_id == rule_id),
            None,
        )
        if rule is None:
            raise HTTPException(
                status_code=404,
                detail="Detection rule not found.",
            )

        supplied_fields = payload.model_fields_set
        if not supplied_fields:
            raise HTTPException(
                status_code=422,
                detail="At least one detection-rule setting must be provided.",
            )

        if "enabled" in supplied_fields and payload.enabled is None:
            raise HTTPException(
                status_code=422,
                detail="enabled cannot be null.",
            )

        parameter_fields = {"threshold", "window_seconds"}
        if (
            supplied_fields & parameter_fields
            and rule.default_threshold is None
        ):
            raise HTTPException(
                status_code=422,
                detail="This detection rule does not support threshold or window settings.",
            )

        setting = session.get(DetectionRuleSetting, rule_id)

        previous_enabled = (
            setting.enabled if setting is not None else rule.default_enabled
        )
        previous_threshold = (
            setting.threshold
            if setting is not None and setting.threshold is not None
            else rule.default_threshold
        )
        previous_window_seconds = (
            setting.window_seconds
            if setting is not None and setting.window_seconds is not None
            else rule.default_window_seconds
        )

        new_enabled = (
            payload.enabled
            if "enabled" in supplied_fields
            else previous_enabled
        )

        new_threshold_override = (
            payload.threshold
            if "threshold" in supplied_fields
            else (setting.threshold if setting is not None else None)
        )
        new_window_override = (
            payload.window_seconds
            if "window_seconds" in supplied_fields
            else (setting.window_seconds if setting is not None else None)
        )

        new_threshold = (
            new_threshold_override
            if new_threshold_override is not None
            else rule.default_threshold
        )
        new_window_seconds = (
            new_window_override
            if new_window_override is not None
            else rule.default_window_seconds
        )

        changed = (
            new_enabled != previous_enabled
            or new_threshold != previous_threshold
            or new_window_seconds != previous_window_seconds
        )

        if not changed:
            return _build_detection_rule_response(rule, setting)

        if setting is None:
            setting = DetectionRuleSetting(
                rule_id=rule_id,
                enabled=new_enabled,
                threshold=new_threshold_override,
                window_seconds=new_window_override,
                updated_by_user_id=admin.user_id,
            )
            session.add(setting)
        else:
            setting.enabled = new_enabled
            setting.threshold = new_threshold_override
            setting.window_seconds = new_window_override
            setting.updated_by_user_id = admin.user_id

        try:
            _record_security_audit(
                session,
                actor_user_id=admin.user_id,
                target_user_id=None,
                action="detection_rule_updated",
                details={
                    "rule_id": rule_id,
                    "previous_enabled": previous_enabled,
                    "new_enabled": new_enabled,
                    "previous_threshold": previous_threshold,
                    "new_threshold": new_threshold,
                    "previous_window_seconds": previous_window_seconds,
                    "new_window_seconds": new_window_seconds,
                },
            )
            session.commit()
        except Exception:
            session.rollback()
            raise

        return _build_detection_rule_response(rule, setting)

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
        except Exception as exc:
            logger.error(
                "PHYLON health check failed: error_type=%s",
                type(exc).__name__,
            )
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
        ingestion_credential=Depends(get_current_ingestion_token),
    ):
        client_ip = (
            request.client.host if request.client is not None else "unknown"
        )
        retry_after = request.app.state.ingestion_rate_limiter.allow(
            ingestion_credential.token_id,
            client_ip,
            len(payload.events),
        )

        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail="Ingestion rate limit exceeded. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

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

        except Exception as exc:
            logger.error(
                "PHYLON event processing failed: error_type=%s",
                type(exc).__name__,
            )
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
        severity: EventSeverity | None = Query(default=None),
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

        if severity is not None:
            statement = statement.where(
                EventRecord.normalized_payload["severity"].as_string()
                == severity.value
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

        for record in records:
            _verify_event_evidence(record)

        return [
            EventRecordResponse.model_validate(record)
            for record in records
        ]

    @app.get(
        "/api/v1/events/count",
        tags=["Events"],
    )
    def get_event_count(
        search: str | None = Query(default=None, max_length=255),
        source_type: str | None = Query(default=None, max_length=100),
        severity: EventSeverity | None = Query(default=None),
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        statement = select(func.count()).select_from(EventRecord)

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

        if severity is not None:
            statement = statement.where(
                EventRecord.normalized_payload["severity"].as_string()
                == severity.value
            )

        return {"total": session.scalar(statement) or 0}

    @app.get(
        "/api/v1/events/source-types",
        response_model=list[str],
        tags=["Events"],
    )
    def get_event_source_types(
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        statement = (
            select(EventRecord.source_type)
            .where(
                EventRecord.source_type.is_not(None),
                EventRecord.source_type != "",
            )
            .distinct()
            .order_by(EventRecord.source_type)
        )

        return list(session.scalars(statement).all())

    @app.get(
        "/api/v1/events/export",
        tags=["Events"],
    )
    def export_events(
        search: str | None = Query(default=None, max_length=255),
        source_type: str | None = Query(default=None, max_length=100),
        severity: EventSeverity | None = Query(default=None),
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

        if severity is not None:
            statement = statement.where(
                EventRecord.normalized_payload["severity"].as_string()
                == severity.value
            )

        statement = (
            statement
            .order_by(
                EventRecord.event_timestamp.desc(),
                EventRecord.event_id.desc(),
            )
            .limit(MAX_EVENT_EXPORT_RECORDS + 1)
        )

        records = session.scalars(statement).all()

        if len(records) > MAX_EVENT_EXPORT_RECORDS:
            raise HTTPException(
                status_code=413,
                detail=(
                    "Export exceeds the maximum of "
                    f"{MAX_EVENT_EXPORT_RECORDS} events. "
                    "Apply filters to narrow the result."
                ),
            )

        for record in records:
            _verify_event_evidence(record)

        output = io.StringIO()
        fieldnames = [
            "event_id",
            "source_id",
            "source_record_id",
            "source_type",
            "event_timestamp",
            "received_at",
            "raw_payload_format",
            "normalized_payload",
            "content_hash",
            "schema_version",
        ]

        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()

        for record in records:
            writer.writerow({
                "event_id": record.event_id,
                "source_id": record.source_id,
                "source_record_id": record.source_record_id,
                "source_type": record.source_type,
                "event_timestamp": record.event_timestamp.isoformat(),
                "received_at": record.received_at.isoformat(),
                "raw_payload_format": record.raw_payload_format,
                "normalized_payload": json.dumps(
                    record.normalized_payload,
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                "content_hash": record.content_hash,
                "schema_version": record.schema_version,
            })

        return Response(
            content="\ufeff" + output.getvalue(),
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="phylon-events.csv"'
            },
        )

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

        _verify_event_evidence(record)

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

        for event in events:
            _verify_event_evidence(event)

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
        "/api/v1/incidents/statistics",
        response_model=IncidentStatisticsResponse,
        tags=["Incidents"],
    )
    def get_incident_statistics_endpoint(
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        statistics = calculate_incident_statistics(session)
        return IncidentStatisticsResponse.model_validate(statistics)

    def build_incident_detail(
        session: Session,
        incident_id: str,
    ) -> IncidentDetailResponse:
        incident = get_incident(
            session=session,
            incident_id=incident_id,
        )

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found.",
            )

        detections = []
        linked_detections = sorted(
            incident.detection_links,
            key=lambda link: (
                link.detection.first_seen,
                link.detection.detection_id,
            ),
        )

        for link in linked_detections:
            detection = link.detection
            events = sorted(
                (event_link.event for event_link in detection.event_links),
                key=lambda event: (
                    event.event_timestamp,
                    event.event_id,
                ),
            )

            for event in events:
                _verify_event_evidence(event)

            detections.append(
                DetectionDetailResponse(
                    **DetectionResponse.model_validate(
                        detection
                    ).model_dump(),
                    events=[
                        EventRecordResponse.model_validate(event)
                        for event in events
                    ],
                )
            )

        timeline = list_incident_audit_events(
            session=session,
            incident_id=incident_id,
        )

        return IncidentDetailResponse(
            incident=IncidentResponse.model_validate(incident),
            detections=detections,
            timeline=[
                IncidentAuditEventResponse.model_validate(record)
                for record in timeline
            ],
        )

    @app.get(
        "/api/v1/incidents/{incident_id}",
        response_model=IncidentDetailResponse,
        tags=["Incidents"],
    )
    def get_incident_detail(
        incident_id: str,
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        return build_incident_detail(session, incident_id)

    @app.post(
        "/api/v1/incidents/{incident_id}/ai-analysis",
        response_model=AIAnalysisResponse,
        tags=["Incidents"],
    )
    async def request_incident_ai_analysis(
        incident_id: str,
        request: Request,
        analyst=Depends(require_roles("admin", "analyst")),
        session: Session = Depends(get_session),
    ):
        provider = request.app.state.ai_provider
        if provider is None:
            raise HTTPException(
                status_code=503,
                detail="AI analysis provider is not configured.",
            )

        detail = build_incident_detail(session, incident_id)
        try:
            snapshot = build_incident_evidence_snapshot(detail)
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail="Incident evidence cannot be analyzed.",
            ) from None

        requester_id = analyst.user_id
        session.rollback()

        try:
            execution = await execute_ai_analysis(provider, snapshot)
        except ValueError:
            raise HTTPException(
                status_code=503,
                detail="AI analysis provider configuration is invalid.",
            ) from None

        try:
            record = persist_ai_analysis(
                session,
                incident_id=incident_id,
                requested_by_user_id=requester_id,
                snapshot=snapshot,
                execution=execution,
            )
        except Exception as exc:
            session.rollback()
            logger.error(
                "AI analysis persistence failed: %s",
                type(exc).__name__,
            )
            raise HTTPException(
                status_code=500,
                detail="AI analysis could not be persisted.",
            ) from None

        return AIAnalysisResponse.model_validate(record)

    @app.get(
        "/api/v1/incidents/{incident_id}/ai-analysis",
        response_model=list[AIAnalysisResponse],
        tags=["Incidents"],
    )
    def get_incident_ai_analysis(
        incident_id: str,
        analyst=Depends(require_roles("admin", "analyst", "read_only")),
        session: Session = Depends(get_session),
    ):
        if get_incident(session=session, incident_id=incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident not found.")

        records = session.scalars(
            select(AIAnalysisRecord)
            .where(AIAnalysisRecord.incident_id == incident_id)
            .order_by(
                AIAnalysisRecord.created_at.desc(),
                AIAnalysisRecord.analysis_id.desc(),
            )
        ).all()

        return [AIAnalysisResponse.model_validate(record) for record in records]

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


app = create_app(ai_provider=_configured_ai_provider())
