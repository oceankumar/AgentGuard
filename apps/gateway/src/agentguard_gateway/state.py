"""Process-wide resources, created once at startup and reached through ``request.app.state``."""

from __future__ import annotations

from dataclasses import dataclass

from agentguard_security.classifiers.llm import ChatCompletionsJudge
from agentguard_security.classifiers.semantic import default_classifier
from agentguard_security.detectors.injection import InjectionDetector
from agentguard_security.policies.engine import OpaEngine
from redis.asyncio import Redis

from agentguard_gateway.config import Settings
from agentguard_gateway.db import Database
from agentguard_gateway.services.audit import Sealer


@dataclass(slots=True)
class AppState:
    settings: Settings
    db: Database
    redis: Redis
    opa: OpaEngine
    injection: InjectionDetector
    sealer: Sealer

    @classmethod
    def create(cls, s: Settings) -> AppState:
        judge = None
        if s.llm_base_url and s.llm_model:
            key = s.llm_api_key.get_secret_value() if s.llm_api_key else None
            judge = ChatCompletionsJudge(s.llm_base_url, s.llm_model, key, s.llm_timeout_s)
        database = Database(
            s.database_url.get_secret_value(), pool_size=s.db_pool_size, max_overflow=s.db_max_overflow
        )
        return cls(
            settings=s,
            db=database,
            sealer=Sealer(database),
            redis=Redis.from_url(
                s.redis_url.get_secret_value(), decode_responses=True, socket_timeout=2, socket_connect_timeout=2,
                max_connections=200,
            ),
            opa=OpaEngine(s.opa_url, s.opa_timeout_s),
            injection=InjectionDetector(default_classifier(), judge),
        )  # fmt: skip

    async def close(self) -> None:
        await self.opa.aclose()
        await self.redis.aclose()
        await self.db.dispose()
