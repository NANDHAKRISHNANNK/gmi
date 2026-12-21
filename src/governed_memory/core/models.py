"""Pydantic v2 domain and API models for Governed Memory Infrastructure."""

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field


class FactStatus(StrEnum):
    PENDING_REVIEW = "pending_review"
    ACTIVE = "active"
    SUPERSEDED = "superseded"
    QUARANTINED = "quarantined"
    REVOKED = "revoked"
    REJECTED = "rejected"


class MemoryDomain(StrEnum):
    AGENT = "agent"
    ENTERPRISE = "enterprise"


class ConflictStrategy(StrEnum):
    SUPERSEDE = "supersede"
    REJECT = "reject"
    QUARANTINE = "quarantine"
    COEXIST = "coexist"
    AUTHORITY_WINS = "authority_wins"


class LineageRelation(StrEnum):
    DERIVED_FROM = "derived_from"
    SUPERSEDES = "supersedes"
    CORROBORATES = "corroborates"
    COMPENSATES = "compensates"


class QuarantineTargetType(StrEnum):
    AGENT = "agent"
    SOURCE = "source"
    FACT = "fact"


class QuarantineCaseStatus(StrEnum):
    PREVIEWED = "previewed"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    SUPERSEDED_PLAN = "superseded_plan"


class FactInput(BaseModel):
    subject: str = Field(min_length=1, max_length=256)
    predicate: str = Field(min_length=1, max_length=256)
    value: Any
    canonical_text: str | None = None
    valid_from: datetime | None = None
    valid_to: datetime | None = None
    confidence_score: float | None = Field(default=None, ge=0.0, le=1.0)


class ProvenanceInput(BaseModel):
    source: str = Field(min_length=1, max_length=256)
    source_id: str = Field(min_length=1, max_length=256)
    parent_fact_ids: list[UUID] = Field(default_factory=list)
    reviewer_id: str | None = None
    evidence_uri: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class CommitRequest(BaseModel):
    scope: str = Field(min_length=1, max_length=128)
    memory_type: MemoryDomain = MemoryDomain.ENTERPRISE
    fact: FactInput
    provenance: ProvenanceInput
    idempotency_key: str | None = Field(default=None, max_length=256)
    conflict_policy_override: ConflictStrategy | None = None


class CommitResult(BaseModel):
    status: str
    fact_id: UUID
    version: int
    event_id: UUID
    provenance_recorded: bool
    conflict_resolution: str = "no_conflict"
    superseded_fact_ids: list[UUID] = Field(default_factory=list)


class TemporalFilter(BaseModel):
    valid_as_of: datetime | None = None
    recorded_as_of: datetime | None = None


class RetrievalOptions(BaseModel):
    mode: Literal["keyword", "semantic", "hybrid"] = "hybrid"
    top_k: int = Field(default=10, ge=1, le=100)


class QueryRequest(BaseModel):
    scopes: list[str] = Field(min_length=1)
    query: str = ""
    subject: str | None = None
    predicate: str | None = None
    temporal: TemporalFilter = Field(default_factory=TemporalFilter)
    retrieval: RetrievalOptions = Field(default_factory=RetrievalOptions)
    include_provenance: bool = True


class ProvenanceRecord(BaseModel):
    source: str
    source_id: str
    agent_id: str
    reviewer_id: str | None = None
    evidence_uri: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class FactRecord(BaseModel):
    fact_id: UUID
    tenant_id: UUID
    scope_id: UUID
    scope_name: str
    memory_type: MemoryDomain
    subject: str
    predicate: str
    value: Any
    canonical_text: str
    status: FactStatus
    confidence_score: float | None = None
    source_authority: int
    valid_from: datetime
    valid_to: datetime | None = None
    system_from: datetime
    system_to: datetime | None = None
    version: int
    supersedes_id: UUID | None = None
    recovered_from_id: UUID | None = None
    created_by: str
    created_at: datetime
    score: float | None = None
    provenance: ProvenanceRecord | None = None


class QueryResult(BaseModel):
    facts: list[FactRecord]
    total: int
    trace_id: str


class FactHistoryResult(BaseModel):
    logical_key: str
    versions: list[FactRecord]


class QuarantineTarget(BaseModel):
    type: QuarantineTargetType
    id: str = Field(min_length=1)


class QuarantinePreviewRequest(BaseModel):
    target: QuarantineTarget
    reason: str = Field(min_length=1, max_length=1000)


class RecoveryCandidate(BaseModel):
    quarantined_fact_id: UUID
    candidate_fact_id: UUID
    logical_key: str
    candidate_version: int
    candidate_created_by: str
    eligible: bool
    reason: str


class QuarantinePreviewResult(BaseModel):
    case_id: UUID
    affected_fact_ids: list[UUID]
    affected_fact_count: int
    affected_scopes: list[str]
    affected_agents: list[str]
    recovery_candidates: list[RecoveryCandidate]
    requires_approval: bool
    plan_hash: str
    status: QuarantineCaseStatus


class ApprovalRequest(BaseModel):
    case_id: UUID
    plan_hash: str
    approved: bool = True
    comment: str | None = None


class QuarantineExecuteRequest(BaseModel):
    case_id: UUID
    plan_hash: str


class RecoveryReport(BaseModel):
    case_id: UUID
    status: QuarantineCaseStatus
    quarantined_fact_ids: list[UUID]
    recovered_fact_ids: list[UUID]
    skipped_recovery_fact_ids: list[UUID]
    outbox_event_ids: list[UUID]


class AuditQueryRequest(BaseModel):
    actor_agent_id: str | None = None
    operation: str | None = None
    limit: int = Field(default=50, ge=1, le=500)


class AuditReceiptRecord(BaseModel):
    receipt_id: UUID
    seq_no: int
    tenant_id: UUID
    trace_id: str
    actor_agent_id: str
    operation: str
    decision: str
    scope_names: list[str]
    fact_ids: list[str]
    policy_snapshot: dict[str, Any]
    prev_hash: str
    record_hash: str
    created_at: datetime
