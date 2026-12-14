"""NexSentra API application and lifecycle."""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.database.database import Base, engine
from app.middleware.security import security_middleware
from app.middleware.body_size import BodySizeLimitMiddleware
from app.settings import settings

# Import models before metadata operations so SQLAlchemy registers every table.
from app.models.alert import Alert  # noqa: F401
from app.models.approval_decision import ApprovalDecision  # noqa: F401
from app.models.incident import Incident  # noqa: F401
from app.models.incident_action import IncidentAction  # noqa: F401
from app.models.playbook_action import PlaybookAction  # noqa: F401
from app.models.playbook_execution import PlaybookExecution  # noqa: F401
from app.models.threat_intelligence import ThreatIntelligence  # noqa: F401

from app.operations import router as operations
from app.accounts import router as accounts_router
from app.identity import router as auth_router
from app.channels import router as channel_router
from app.reference import router as reference_router
from app.feedback import router as feedback_router
from app.monitoring import router as monitoring_router
from app.governance import router as rules_router
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from app.api.alerts import router as alerts_router
from app.api.dashboard import router as dashboard_router
from app.api.incidents import router as incidents_router
from app.api.integrations import router as integrations_router
from app.api.playbooks import router as playbooks_router
from app.api.threat_intelligence import router as threat_intelligence_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Developer convenience only. Production schema changes are controlled by Alembic.
    if settings.environment != "production":
        Base.metadata.create_all(bind=engine)
    yield
    engine.dispose()


app = FastAPI(
    title="NexSentra API",
    description="Next-generation security operations and centralized threat response.",
    version="1.0.0",
    docs_url=None if settings.environment == "production" else "/docs",
    redoc_url=None if settings.environment == "production" else "/redoc",
    openapi_url=None if settings.environment == "production" else "/openapi.json",
    debug=False,
    lifespan=lifespan,
)
app.middleware("http")(security_middleware)
app.add_middleware(BodySizeLimitMiddleware, max_bytes=1_048_576)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID", "Idempotency-Key","X-NexSentra"],
)


@app.exception_handler(RequestValidationError)
async def validation_failure(request, exc):
    # Never echo rejected passwords or evidence in validation responses.
    return JSONResponse(status_code=422, content={"detail":"Invalid request data"})


@app.get("/system", tags=["System"])
def root():
    return {"service": "NexSentra", "status": "running", "version": app.version}


@app.get("/health", tags=["System"])
def health_check():
    return {"status": "healthy"}


@app.get("/ready", tags=["System"])
def readiness_check():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT id FROM workflows LIMIT 1"))
    except Exception as error:
        logging.getLogger("nexsentra.system").exception("Database readiness check failed")
        raise HTTPException(status_code=503, detail="Database is unavailable") from error
    return {"status": "ready", "database": "connected"}


from app.behavior import router as behavior_router
from app.events import router as events_router
from app.analytics import router as analytics_router
from app import signins  # register identity intake before mounting the operations router

for router in (accounts_router, behavior_router, events_router, analytics_router, monitoring_router, feedback_router, reference_router, channel_router, auth_router, rules_router, operations, alerts_router, playbooks_router, threat_intelligence_router, incidents_router, dashboard_router, integrations_router):
    app.include_router(router)

    app.include_router(router, prefix="/api", include_in_schema=False)

if Path("public").is_dir():
    app.mount("/", StaticFiles(directory="public", html=True))
