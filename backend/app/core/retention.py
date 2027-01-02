"""Best-effort periodic purge; expired data is blocked even if maintenance fails."""
import asyncio
import logging

from app.core.postgres_repository import PostgresRepository

log=logging.getLogger(__name__)
SWEEP_INTERVAL_SECONDS=60


def sweep(app):
    config=app.state.access
    if config.mode=="local":
        repositories=[app.state.demo_repository]
    else:
        repositories=[PostgresRepository(config.dsn,owner,app.state.intelligence_path)
                      for owner in {owner for _,owner in config.credentials}]
    for repo in repositories:
        try:
            repo.purge_expired()
        except Exception:
            # No exception body, identity, source content or credentials in logs.
            log.warning("Connected workspace retention sweep failed; operator review required")


async def retention_loop(app):
    while True:
        await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
        await asyncio.to_thread(sweep,app)
