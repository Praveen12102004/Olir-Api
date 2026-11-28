"""Async SQLAlchemy 2.x engine, session lifecycle, and DB readiness check."""

from collections.abc import AsyncGenerator
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import Settings


@dataclass(slots=True)
class DatabaseManager:
    """Holds the application AsyncEngine and async_sessionmaker."""

    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]

    @classmethod
    def from_settings(cls, settings: Settings) -> "DatabaseManager":
        """Build pooled AsyncEngine targeting PostgreSQL via asyncpg."""
        engine = create_async_engine(
            settings.database_url,
            pool_pre_ping=True,
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_timeout=settings.db_pool_timeout,
            echo=False,
        )
        session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
        return cls(engine=engine, session_factory=session_factory)

    async def dispose(self) -> None:
        """Close connection pool gracefully on shutdown."""
        await self.engine.dispose()

    async def check_readiness(self) -> bool:
        """Execute lightweight SELECT 1 against PostgreSQL."""
        try:
            async with self.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return True
        except Exception:
            return False


async def get_db_session(request: Request) -> AsyncGenerator[AsyncSession, None]:
    """Yield a scoped AsyncSession per request with guaranteed cleanup."""
    db_manager: DatabaseManager = request.app.state.db_manager
    async with db_manager.session_factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
