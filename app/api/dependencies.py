"""Shared FastAPI dependencies available across API routers."""

from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.database import get_db_session
from app.integrations.storage import StorageProvider
from app.workers import WorkerDispatcher


def get_app_settings(request: Request) -> Settings:
    """Retrieve application Settings bound to app.state."""
    settings: Settings = request.app.state.settings
    return settings


def get_storage_provider(request: Request) -> StorageProvider:
    """Retrieve StorageProvider bound to app.state."""
    provider: StorageProvider = request.app.state.storage_provider
    return provider


def get_worker_dispatcher(request: Request) -> WorkerDispatcher:
    """Retrieve isolated WorkerDispatcher bound to app.state."""
    dispatcher: WorkerDispatcher = request.app.state.worker_dispatcher
    return dispatcher


DbSession = Annotated[AsyncSession, Depends(get_db_session)]
AppSettings = Annotated[Settings, Depends(get_app_settings)]
StorageDep = Annotated[StorageProvider, Depends(get_storage_provider)]
WorkerDispatcherDep = Annotated[WorkerDispatcher, Depends(get_worker_dispatcher)]
