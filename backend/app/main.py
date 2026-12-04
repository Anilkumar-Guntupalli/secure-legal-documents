from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.assets import router as assets_router
from app.api.auth import router as auth_router
from app.api.cases import router as cases_router
from app.api.audit import router as audit_router
from app.api.documents import router as documents_router
from app.api import intelligence
from app.api.users import router as users_router
from app.api.stats import router as stats_router
from app.api.packages import router as packages_router
from app.api.provenance import router as provenance_router
from app.api.case_assistant import router as case_assistant_router
from app.api.timeline import router as timeline_router
from app.api.redaction import router as redaction_router
from app.api.security_monitoring import router as security_monitoring_router
from app.api.ocr import router as ocr_router
from app.api.legal_hold import router as legal_hold_router
from app.api.forensics import router as forensics_router
from app.api.shares import router as shares_router
from app.api.backup import router as backup_router
from app.core.config import settings
from app.core.database import check_database_connection, ensure_schema_extensions


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_schema_extensions()
    yield


app = FastAPI(
    title="Secure Legal Document Management System",
    description=(
        "A prototype for secure legal-document management, "
        "document integrity verification, and chain of custody."
    ),
    version="0.2.0",
    lifespan=lifespan,
)

app.include_router(auth_router)
app.include_router(assets_router)
app.include_router(cases_router)
app.include_router(audit_router)
app.include_router(documents_router)
app.include_router(intelligence.router)
app.include_router(users_router)
app.include_router(stats_router)
app.include_router(packages_router)
app.include_router(provenance_router)
app.include_router(case_assistant_router)
app.include_router(timeline_router)
app.include_router(redaction_router)
app.include_router(security_monitoring_router)
app.include_router(ocr_router)
app.include_router(legal_hold_router)
app.include_router(forensics_router)
app.include_router(shares_router)
app.include_router(backup_router)


@app.get("/", tags=["default"])
def root():
    return {
        "name": settings.app_name,
        "version": "0.2.0",
        "status": "running",
    }


@app.get("/health", tags=["default"])
def health():
    database_connected = check_database_connection()
    if not database_connected:
        return {"status": "unhealthy", "database": "disconnected"}

    return {"status": "healthy", "database": "connected"}


application = CORSMiddleware(
    app=app,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5176",
        "http://127.0.0.1:5176",
        "http://localhost:5177",
        "http://127.0.0.1:5177",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
