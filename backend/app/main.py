from fastapi import FastAPI
from backend.app.core.config import settings, validate_evidence_config

validate_evidence_config(settings)

from backend.app.api.routes.health import router as health_router
from backend.app.api.routes.agents import router as agents_router
from backend.app.api.routes.audit import router as audit_router
from fastapi.middleware.cors import CORSMiddleware
from auth.tokens import validate_config
from backend.app.api.routes.auth import router as auth_router
from backend.app.api.routes.admin import router as admin_router
from backend.app.api.routes.memory import router as memory_router

validate_config()

# Create the FastAPI application
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    docs_url="/docs" if settings.Secure_AI_Agent_Ledger_DEBUG else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.Secure_AI_Agent_Ledger_DEBUG else None,
)

app.include_router(health_router)
app.include_router(agents_router)
app.include_router(audit_router)
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(memory_router)

origins = [o.strip() for o in settings.CORS_ALLOW_ORIGINS.split(",") if o.strip()]
if "*" in origins:
    raise RuntimeError("CORS_ALLOW_ORIGINS must list exact origins, not '*'")
if origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization"],
        allow_credentials=False,
    )