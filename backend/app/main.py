import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import api_router
from app.core.config import get_settings
from app.core.csrf import RequireCustomHeaderMiddleware
from app.core.errors import register_error_handlers
from app.core.headers import SecurityHeadersMiddleware
from app.core.logging import RequestContextMiddleware, configure_logging
from app.core.proxy_auth import RequireProxySecretMiddleware
from app.db.session import SessionLocal
from app.services import jobs, knowledge

logger = logging.getLogger("sentinelai")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    if settings.jobs_worker_enabled:
        # Housekeeping once per start (the free host restarts the API after it sleeps).
        # A database blip at startup must not stop the API from serving: skip it this
        # time; the worker keeps polling and recovers on its own.
        try:
            with SessionLocal() as db:
                jobs.enqueue(db, "maintenance.prune")
                db.commit()
        except Exception:
            logger.warning("couldn't queue startup housekeeping; continuing", exc_info=True)
        # Load or refresh the bundled runbooks and ATT&CK reference, and queue embedding
        # for anything not yet embedded (e.g. after an AI key is added).
        try:
            with SessionLocal() as db:
                result = knowledge.ensure_bundled(db)
                db.commit()
                logger.info("knowledge base ready", extra={"knowledge": result})
        except Exception:
            logger.warning("couldn't load the bundled knowledge base; continuing", exc_info=True)
        jobs.worker.start()
    yield
    if settings.jobs_worker_enabled:
        jobs.worker.stop()


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging()

    app = FastAPI(
        lifespan=lifespan,
        title="SentinelAI API",
        version="0.1.0",
        description="Security log ingestion, threat detection, incident management, AI analysis.",
        docs_url="/api/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.docs_enabled else None,
    )

    # In production the browser reaches the API through the Next.js proxy (same origin),
    # so CORS only matters for local development tools.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-Requested-With"],
    )

    app.add_middleware(RequireCustomHeaderMiddleware)
    app.add_middleware(RequireProxySecretMiddleware)
    # Added last so it wraps everything, including error and CORS responses.
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)  # outermost: every response gets an ID
    register_error_handlers(app)
    app.include_router(api_router)
    return app


app = create_app()
