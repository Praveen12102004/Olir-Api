"""FastAPI application factory (run with: uvicorn app.main:create_app --factory)."""

from fastapi import FastAPI

from app.api.router import root_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.middleware import configure_middleware
from app.lifespan import build_lifespan


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI modular monolith application."""
    resolved_settings = settings or get_settings()

    application = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        docs_url="/docs" if resolved_settings.environment != "production" else None,
        redoc_url="/redoc" if resolved_settings.environment != "production" else None,
        openapi_url="/openapi.json" if resolved_settings.environment != "production" else None,
        lifespan=build_lifespan(resolved_settings),
    )

    application.state.settings = resolved_settings
    configure_middleware(application, resolved_settings)
    register_exception_handlers(application)
    application.include_router(root_router)

    return application
