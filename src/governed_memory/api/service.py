"""Unified GovernanceService facade shared by REST API, MCP server, and tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from governed_memory.config import Settings, get_settings
from governed_memory.core.exceptions import PolicyExpiredError
from governed_memory.core.identity import VerifiedIdentity
from governed_memory.core.models import (
    ApprovalRequest,
    AuditQueryRequest,
    AuditReceiptRecord,
    CommitRequest,
    CommitResult,
    FactHistoryResult,
    FactRecord,
    QuarantineExecuteRequest,
    QuarantinePreviewRequest,
    QuarantinePreviewResult,
    QueryRequest,
    QueryResult,
    RecoveryReport,
)
from governed_memory.core.policies import LocalPolicyCache, PolicyRecord, sign_policy
from governed_memory.engines.audit_engine import AuditEngine
from governed_memory.engines.conflict_engine import ConflictEngine
from governed_memory.engines.read_engine import ReadEngine
from governed_memory.engines.recovery_engine import RecoveryEngine
from governed_memory.engines.write_engine import WriteEngine
from governed_memory.security.authentication import AuthenticationEngine, hash_api_key
from governed_memory.security.authorization import AuthorizationEngine
from governed_memory.security.trust import TrustEvaluationEngine
from governed_memory.storage.interfaces import EmbeddingProvider, StorageBackend
from governed_memory.storage.memory_store import InMemoryStorageBackend
from governed_memory.storage.postgres import PostgresStorageBackend
from governed_memory.storage.vector import (
    DeterministicHashEmbedder,
    OpenAICompatibleEmbedder,
    SentenceTransformersEmbedder,
)
from governed_memory.worker.outbox_worker import OutboxWorker


class GovernanceService:
    """Single governance boundary converging REST, MCP, and direct callers."""

    def __init__(
        self,
        *,
        storage: StorageBackend,
        embedder: EmbeddingProvider,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.storage = storage
        self.embedder = embedder
        self.authz = AuthorizationEngine()
        self.trust = TrustEvaluationEngine()
        self.conflict = ConflictEngine()
        self.policy_cache = LocalPolicyCache(
            signing_key=self.settings.policy_signing_key,
            fail_closed=self.settings.fail_closed_on_expired_policy,
            ttl_seconds=self.settings.policy_cache_ttl_seconds,
        )

        self.write_engine = WriteEngine(
            storage=storage, authz=self.authz, trust=self.trust, conflict=self.conflict
        )
        self.read_engine = ReadEngine(storage=storage, authz=self.authz, embedder=embedder)
        self.recovery_engine = RecoveryEngine(
            storage=storage,
            authz=self.authz,
            approval_threshold=self.settings.quarantine_approval_threshold,
        )
        self.audit_engine = AuditEngine(storage=storage, authz=self.authz)
        self.outbox_worker = OutboxWorker(
            storage=storage, embedder=embedder, max_attempts=self.settings.outbox_max_attempts
        )

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> GovernanceService:
        cfg = settings or get_settings()
        storage: StorageBackend = (
            PostgresStorageBackend(cfg.database_url)
            if cfg.storage_backend == "postgres"
            else InMemoryStorageBackend()
        )
        embedder: EmbeddingProvider
        if (
            cfg.embedding_provider == "openai_compatible"
            and cfg.embedding_api_url
            and cfg.embedding_api_key
        ):
            embedder = OpenAICompatibleEmbedder(
                api_url=cfg.embedding_api_url,
                api_key=cfg.embedding_api_key,
                model=cfg.embedding_model,
                dim=cfg.embedding_dim,
            )
        elif cfg.embedding_provider == "sentence_transformers":
            embedder = SentenceTransformersEmbedder(
                model_name=cfg.sentence_transformers_model,
                dim=cfg.embedding_dim,
            )
        else:
            embedder = DeterministicHashEmbedder(dim=cfg.embedding_dim)
        return cls(storage=storage, embedder=embedder, settings=cfg)

    async def authenticate(
        self,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        trace_id: str = "",
        request_id: str = "",
    ) -> VerifiedIdentity:
        async with self.storage.readonly() as session:
            auth_engine = AuthenticationEngine(
                agent_repo=session,
                jwt_secret=self.settings.jwt_secret,
                jwt_algorithm=self.settings.jwt_algorithm,
                jwt_issuer=self.settings.jwt_issuer,
                auth_mode=self.settings.auth_mode,
            )
            identity = await auth_engine.authenticate(
                api_key=api_key,
                bearer_token=bearer_token,
                trace_id=trace_id,
                request_id=request_id,
            )
            # Validate cached/active signed policy TTL (fail-closed if expired)
            await self._check_policy_liveness(session, identity.tenant_id)
            return identity

    async def _check_policy_liveness(self, session, tenant_id: UUID) -> None:
        for ptype in ("rbac", "abac", "trust", "conflict", "masking"):
            cached = self.policy_cache.get(tenant_id, ptype)
            if cached is not None:
                continue
            row = await session.get_active_policy(tenant_id, ptype)
            if row is None:
                continue
            rec = PolicyRecord(
                policy_id=row["policy_id"],
                tenant_id=row["tenant_id"],
                version=int(row["version"]),
                policy_type=row["policy_type"],
                rules=row["rules"],
                signature=row.get("signature"),
                issued_at=row["issued_at"],
                expires_at=row.get("expires_at"),
                is_active=bool(row.get("is_active", True)),
            )
            if rec.expires_at is not None:
                exp = (
                    rec.expires_at if rec.expires_at.tzinfo else rec.expires_at.replace(tzinfo=UTC)
                )
                if datetime.now(UTC) >= exp and self.settings.fail_closed_on_expired_policy:
                    raise PolicyExpiredError(
                        f"Policy {rec.policy_id} ({ptype}) expired; failing closed"
                    )
            self.policy_cache.put(rec)

    # --- Core Governed Operations ---
    async def commit(self, request: CommitRequest, identity: VerifiedIdentity) -> CommitResult:
        return await self.write_engine.commit(request, identity)

    async def query(self, request: QueryRequest, identity: VerifiedIdentity) -> QueryResult:
        return await self.read_engine.query(request, identity)

    async def get(self, fact_id: UUID, identity: VerifiedIdentity) -> FactRecord:
        return await self.read_engine.get_fact(fact_id, identity)

    async def history(self, fact_id: UUID, identity: VerifiedIdentity) -> FactHistoryResult:
        return await self.read_engine.get_history(fact_id, identity)

    async def quarantine_preview(
        self, request: QuarantinePreviewRequest, identity: VerifiedIdentity
    ) -> QuarantinePreviewResult:
        return await self.recovery_engine.preview(request, identity)

    async def approve(self, request: ApprovalRequest, identity: VerifiedIdentity) -> dict[str, Any]:
        return await self.recovery_engine.approve(request, identity)

    async def quarantine(
        self, request: QuarantineExecuteRequest, identity: VerifiedIdentity
    ) -> RecoveryReport:
        return await self.recovery_engine.execute(request, identity)

    async def audit(
        self, request: AuditQueryRequest, identity: VerifiedIdentity
    ) -> list[AuditReceiptRecord]:
        return await self.audit_engine.query(request, identity)

    # --- Bootstrap & Administrative Registration ---
    async def bootstrap_tenant(self, name: str, tenant_id: UUID | None = None) -> dict[str, Any]:
        tid = tenant_id or uuid4()
        async with self.storage.transaction() as session:
            return await session.create_tenant(tid, name, status="active")

    async def create_scope(
        self,
        *,
        tenant_id: UUID,
        name: str,
        memory_domain: str = "enterprise",
        classification: str = "internal",
        default_conflict_policy: str = "supersede",
        min_trust_for_active: int = 50,
    ) -> dict[str, Any]:
        async with self.storage.transaction() as session:
            return await session.create_scope(
                {
                    "scope_id": uuid4(),
                    "tenant_id": tenant_id,
                    "name": name,
                    "memory_domain": memory_domain,
                    "classification": classification,
                    "default_conflict_policy": default_conflict_policy,
                    "min_trust_for_active": min_trust_for_active,
                }
            )

    async def register_agent(
        self,
        *,
        tenant_id: UUID,
        agent_id: str,
        name: str,
        api_key: str,
        roles: list[str],
        allowed_scopes: list[str],
        trust_level: int = 50,
        attributes: dict[str, Any] | None = None,
        fleet_id: UUID | None = None,
    ) -> dict[str, Any]:
        async with self.storage.transaction() as session:
            return await session.register_agent(
                {
                    "agent_id": agent_id,
                    "tenant_id": tenant_id,
                    "fleet_id": fleet_id,
                    "name": name,
                    "roles": roles,
                    "attributes": attributes or {},
                    "trust_level": trust_level,
                    "credential_hash": hash_api_key(api_key),
                    "allowed_scopes": allowed_scopes,
                    "status": "active",
                }
            )

    async def set_policy(
        self,
        *,
        tenant_id: UUID,
        policy_type: str,
        rules: dict[str, Any],
        version: int = 1,
        ttl_seconds: int | None = 3600,
    ) -> dict[str, Any]:
        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=ttl_seconds) if ttl_seconds is not None else None
        sig = sign_policy(
            tenant_id=tenant_id,
            version=version,
            policy_type=policy_type,
            rules=rules,
            signing_key=self.settings.policy_signing_key,
        )
        policy = {
            "policy_id": uuid4(),
            "tenant_id": tenant_id,
            "version": version,
            "policy_type": policy_type,
            "rules": rules,
            "signature": sig,
            "issued_at": now,
            "expires_at": expires_at,
        }
        async with self.storage.transaction() as session:
            saved = await session.upsert_policy(policy)
        self.policy_cache.invalidate_tenant(tenant_id)
        return saved
