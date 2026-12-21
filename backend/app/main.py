from fastapi import FastAPI

from backend.app.api.routes.health import router as health_router
from backend.app.api.routes.agents import router as agents_router
from backend.app.core.config import settings
from backend.app.api.routes.audit import router as audit_router

# Create the FastAPI application
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION
)

app.include_router(health_router)
app.include_router(agents_router)
app.include_router(audit_router)