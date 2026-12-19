import logging

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from core.config import get_settings
from db.session import engine
from routers.auth import router as auth_router
from routers.otp import router as otp_router
from routers.password import router as password_router

from infrastructure.redis.client import redis_client

settings = get_settings()
logging.basicConfig(level=settings.LOG_LEVEL, format=settings.LOG_FORMAT)

app = FastAPI(title=settings.APP_NAME)

if settings.CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        # AnyHttpUrl adds a trailing slash; browsers send origins without one
        allow_origins=[str(origin).rstrip("/") for origin in settings.CORS_ORIGINS],
        allow_credentials=True,  # required for cookie auth
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

app.include_router(auth_router)
app.include_router(otp_router)
app.include_router(password_router)


@app.get("/health", tags=["ops"])
def health_check() -> dict[str, str]:
    """Liveness: the process is up."""
    return {"status": "ok"}


@app.get("/ready", tags=["ops"])
def readiness_check() -> dict[str, str]:
    """Readiness: dependencies are reachable. Point your k8s readinessProbe here."""
    try:
        redis_client.ping()
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Not ready") from exc
    return {"status": "ready"}