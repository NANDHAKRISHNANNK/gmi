"""Initial GMI canonical schema, pgvector extension, and append-only audit triggers.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-12 18:30:00
"""

from typing import Sequence, Union

from alembic import op

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector;")

    op.execute(
        """
        CREATE TABLE tenants (
            tenant_id UUID PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE fleets (
            fleet_id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            name TEXT NOT NULL,
            environment TEXT NOT NULL DEFAULT 'production',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (tenant_id, name)
        );

        CREATE TABLE agents (
            agent_id TEXT PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            fleet_id UUID REFERENCES fleets(fleet_id),
            name TEXT NOT NULL,
            roles JSONB NOT NULL DEFAULT '[]'::jsonb,
            attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
            trust_level INTEGER NOT NULL DEFAULT 10 CHECK (trust_level BETWEEN 0 AND 100),
            credential_hash TEXT NOT NULL,
            allowed_scopes JSONB NOT NULL DEFAULT '[]'::jsonb,
            status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'revoked', 'compromised')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_agents_tenant_cred ON agents (tenant_id, credential_hash);

        CREATE TABLE scopes (
            scope_id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            name TEXT NOT NULL,
            memory_domain TEXT NOT NULL CHECK (memory_domain IN ('agent', 'enterprise')),
            classification TEXT NOT NULL DEFAULT 'internal',
            default_conflict_policy TEXT NOT NULL DEFAULT 'supersede',
            min_trust_for_active INTEGER NOT NULL DEFAULT 50,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (tenant_id, name)
        );

        CREATE TABLE policies (
            policy_id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            version INTEGER NOT NULL CHECK (version >= 1),
            policy_type TEXT NOT NULL CHECK (policy_type IN ('rbac', 'abac', 'trust', 'conflict', 'masking', 'quarantine', 'bundle')),
            rules JSONB NOT NULL,
            signature TEXT,
            issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMPTZ,
            is_active BOOLEAN NOT NULL DEFAULT TRUE
        );
        CREATE INDEX idx_policies_tenant_active ON policies (tenant_id, policy_type, is_active);

        CREATE TABLE memory_facts (
            fact_id UUID PRIMARY KEY,
            logical_key TEXT NOT NULL,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            scope_id UUID NOT NULL REFERENCES scopes(scope_id),
            memory_type TEXT NOT NULL CHECK (memory_type IN ('agent', 'enterprise')),
            subject_key TEXT NOT NULL,
            predicate TEXT NOT NULL,
            object_value JSONB NOT NULL,
            canonical_text TEXT NOT NULL,
            search_tsv TSVECTOR GENERATED ALWAYS AS (
                to_tsvector('english', coalesce(subject_key, '') || ' ' || coalesce(predicate, '') || ' ' || coalesce(canonical_text, ''))
            ) STORED,
            status TEXT NOT NULL CHECK (status IN ('pending_review', 'active', 'superseded', 'quarantined', 'revoked', 'rejected')),
            confidence_score NUMERIC(5,4) CHECK (confidence_score >= 0 AND confidence_score <= 1),
            source_authority INTEGER NOT NULL DEFAULT 0,
            valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            valid_to TIMESTAMPTZ,
            system_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            system_to TIMESTAMPTZ,
            version INTEGER NOT NULL CHECK (version >= 1),
            supersedes_id UUID REFERENCES memory_facts(fact_id),
            recovered_from_id UUID REFERENCES memory_facts(fact_id),
            created_by TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            CHECK (valid_to IS NULL OR valid_to > valid_from),
            CHECK (system_to IS NULL OR system_to >= system_from)
        );
        CREATE INDEX idx_facts_lookup ON memory_facts (tenant_id, scope_id, logical_key, status);
        CREATE INDEX idx_facts_bitemporal ON memory_facts (tenant_id, valid_from, valid_to, system_from, system_to);
        CREATE INDEX idx_facts_tsv ON memory_facts USING GIN (search_tsv);

        CREATE TABLE memory_sources (
            source_id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            fact_id UUID NOT NULL REFERENCES memory_facts(fact_id),
            source_system TEXT NOT NULL,
            external_source_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            reviewer_id TEXT,
            evidence_uri TEXT,
            metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_sources_fact ON memory_sources (tenant_id, fact_id);
        CREATE INDEX idx_sources_origin ON memory_sources (tenant_id, source_system, external_source_id);

        CREATE TABLE memory_lineage (
            edge_id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            parent_fact_id UUID NOT NULL REFERENCES memory_facts(fact_id),
            child_fact_id UUID NOT NULL REFERENCES memory_facts(fact_id),
            relation_type TEXT NOT NULL CHECK (relation_type IN ('derived_from', 'supersedes', 'corroborates', 'compensates')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (parent_fact_id, child_fact_id, relation_type)
        );
        CREATE INDEX idx_lineage_parent ON memory_lineage (tenant_id, parent_fact_id);
        CREATE INDEX idx_lineage_child ON memory_lineage (tenant_id, child_fact_id);

        CREATE TABLE memory_events (
            event_id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            fact_id UUID REFERENCES memory_facts(fact_id),
            event_type TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            payload JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_events_tenant_fact ON memory_events (tenant_id, fact_id, created_at);

        CREATE TABLE audit_receipts (
            receipt_id UUID PRIMARY KEY,
            seq_no BIGSERIAL UNIQUE,
            tenant_id UUID NOT NULL,
            trace_id TEXT NOT NULL,
            actor_agent_id TEXT NOT NULL,
            operation TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'pending_review', 'quarantined', 'recovered', 'error')),
            scope_names JSONB NOT NULL DEFAULT '[]'::jsonb,
            fact_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
            policy_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
            prev_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_audit_tenant_seq ON audit_receipts (tenant_id, seq_no);

        CREATE OR REPLACE FUNCTION prevent_audit_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'audit_receipts is append-only; % is prohibited', TG_OP;
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER trg_audit_receipts_immutable
            BEFORE UPDATE OR DELETE ON audit_receipts
            FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

        CREATE TABLE outbox_events (
            outbox_id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL,
            aggregate_type TEXT NOT NULL,
            aggregate_id UUID NOT NULL,
            event_type TEXT NOT NULL,
            payload JSONB NOT NULL,
            idempotency_key TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'processed', 'failed', 'dead_letter')),
            attempts INTEGER NOT NULL DEFAULT 0,
            next_retry_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_error TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            processed_at TIMESTAMPTZ
        );
        CREATE INDEX idx_outbox_pending ON outbox_events (status, next_retry_at);

        CREATE TABLE quarantine_cases (
            case_id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
            target_type TEXT NOT NULL CHECK (target_type IN ('agent', 'source', 'fact')),
            target_id TEXT NOT NULL,
            reason TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('previewed', 'approved', 'rejected', 'executed', 'superseded_plan')),
            plan_hash TEXT NOT NULL,
            impact_plan JSONB NOT NULL,
            requires_approval BOOLEAN NOT NULL,
            requested_by TEXT NOT NULL,
            approved_by TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            executed_at TIMESTAMPTZ
        );

        CREATE TABLE idempotency_keys (
            tenant_id UUID NOT NULL,
            agent_id TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            request_hash TEXT NOT NULL,
            response_payload JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (tenant_id, agent_id, idempotency_key)
        );

        CREATE TABLE fact_embeddings (
            fact_id UUID PRIMARY KEY REFERENCES memory_facts(fact_id),
            tenant_id UUID NOT NULL,
            scope_id UUID NOT NULL,
            status TEXT NOT NULL,
            embedding vector(384) NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_embeddings_tenant_scope_status ON fact_embeddings (tenant_id, scope_id, status);
        CREATE INDEX idx_embeddings_hnsw ON fact_embeddings USING hnsw (embedding vector_cosine_ops);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS fact_embeddings;
        DROP TABLE IF EXISTS idempotency_keys;
        DROP TABLE IF EXISTS quarantine_cases;
        DROP TABLE IF EXISTS outbox_events;
        DROP TRIGGER IF EXISTS trg_audit_receipts_immutable ON audit_receipts;
        DROP FUNCTION IF EXISTS prevent_audit_mutation();
        DROP TABLE IF EXISTS audit_receipts;
        DROP TABLE IF EXISTS memory_events;
        DROP TABLE IF EXISTS memory_lineage;
        DROP TABLE IF EXISTS memory_sources;
        DROP TABLE IF EXISTS memory_facts;
        DROP TABLE IF EXISTS policies;
        DROP TABLE IF EXISTS scopes;
        DROP TABLE IF EXISTS agents;
        DROP TABLE IF EXISTS fleets;
        DROP TABLE IF EXISTS tenants;
        """
    )
