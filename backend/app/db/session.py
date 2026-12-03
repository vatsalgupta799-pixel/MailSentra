"""Database session and async engine configuration for SQLite and PostgreSQL."""

from typing import Any, AsyncGenerator, Dict
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from app.core.config import settings


def build_engine_kwargs(database_url: str) -> Dict[str, Any]:
    """Builds dialect-appropriate SQLAlchemy async engine arguments.

    SQLite receives check_same_thread/timeout without PostgreSQL pool arguments.
    PostgreSQL (asyncpg) receives configurable pool_size, max_overflow, pool_pre_ping,
    pool_timeout, and pool_recycle.
    """
    kwargs: Dict[str, Any] = {
        "echo": bool(settings.DEBUG and False),
        "future": True,
    }
    if "sqlite" in database_url.lower():
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 20}
    else:
        kwargs["pool_pre_ping"] = settings.DB_POOL_PRE_PING
        kwargs["pool_size"] = settings.DB_POOL_SIZE
        kwargs["max_overflow"] = settings.DB_MAX_OVERFLOW
        kwargs["pool_timeout"] = settings.DB_POOL_TIMEOUT
        kwargs["pool_recycle"] = settings.DB_POOL_RECYCLE
    return kwargs


def _register_sqlite_foreign_keys(engine: AsyncEngine) -> None:
    """Enables SQLite foreign-key enforcement on every new connection."""
    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


async_engine: AsyncEngine = create_async_engine(
    settings.DATABASE_URL,
    **build_engine_kwargs(settings.DATABASE_URL),
)

if "sqlite" in settings.DATABASE_URL.lower():
    _register_sqlite_foreign_keys(async_engine)

AsyncSessionLocal = async_sessionmaker(
    bind=async_engine,
    class_=AsyncSession,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency for providing database sessions in API route handlers."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
