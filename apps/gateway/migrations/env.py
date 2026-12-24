import asyncio
import os

from agentguard_gateway.models import Base
from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

url = os.environ.get("AGENTGUARD_MIGRATION_URL") or os.environ["AGENTGUARD_DATABASE_URL"]


def _run(connection) -> None:
    context.configure(connection=connection, target_metadata=Base.metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


async def _main() -> None:
    engine = create_async_engine(url)
    async with engine.connect() as connection:
        await connection.run_sync(_run)
    await engine.dispose()


if context.is_offline_mode():
    context.configure(url=url, target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    asyncio.run(_main())
