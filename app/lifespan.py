"""Application lifespan manager for startup initialization and clean shutdown."""

import logging
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager

import httpx
from fastapi import FastAPI

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.core.logging import configure_logging
from app.integrations.google.client import GoogleOIDCClient
from app.integrations.storage import (
    AzureBlobStorageProvider,
    LocalFilesystemStorageProvider,
    StorageProvider,
)
from app.workers import (
    CeleryWorkerDispatcher,
    SubprocessWorkerDispatcher,
    WorkerDispatcher,
)

logger = logging.getLogger(__name__)


def build_lifespan(
    settings: Settings,
) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    """Create FastAPI lifespan context bound to explicit Settings."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging(level=settings.log_level, use_json=settings.log_json)
        db_manager = DatabaseManager.from_settings(settings)
        http_client = httpx.AsyncClient(timeout=10.0)
        google_client = GoogleOIDCClient(
            client_id=settings.google_client_id,
            client_secret=settings.google_client_secret.get_secret_value(),
            redirect_uri=str(settings.google_redirect_uri),
            http_client=http_client,
        )
        storage_provider: StorageProvider = (
            LocalFilesystemStorageProvider(settings.local_storage_root)
            if settings.storage_backend == "local"
            else AzureBlobStorageProvider(
                account_url=settings.azure_storage_account_url,
                container_name=settings.azure_storage_container,
            )
        )
        worker_dispatcher: WorkerDispatcher = (
            SubprocessWorkerDispatcher(
                max_concurrent_workers=settings.max_concurrent_workers,
                queue_timeout_seconds=settings.worker_queue_timeout_seconds,
            )
            if settings.worker_mode == "subprocess"
            else CeleryWorkerDispatcher(broker_url=settings.redis_url)
        )

        app.state.settings = settings
        app.state.db_manager = db_manager
        app.state.google_oidc_client = google_client
        app.state.storage_provider = storage_provider
        app.state.worker_dispatcher = worker_dispatcher

        logger.info(
            "Backend application started",
            extra={"operation": "app_startup", "environment": settings.environment},
        )
        try:
            yield
        finally:
            await http_client.aclose()
            await db_manager.dispose()
            logger.info("Backend application stopped", extra={"operation": "app_shutdown"})

    return lifespan
