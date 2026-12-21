"""RBAC/ABAC Authorization Engine and field-level masking."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from governed_memory.core.exceptions import AuthorizationError
from governed_memory.core.identity import VerifiedIdentity
from governed_memory.core.models import FactRecord

DEFAULT_ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "memory:commit",
        "memory:query",
        "memory:get",
        "memory:history",
        "memory:quarantine_preview",
        "memory:quarantine",
        "memory:approve",
        "memory:audit",
        "admin:manage",
    },
    "auditor": {
        "memory:query",
        "memory:get",
        "memory:history",
        "memory:audit",
    },
    "writer": {
        "memory:commit",
        "memory:query",
        "memory:get",
        "memory:history",
    },
    "reader": {
        "memory:query",
        "memory:get",
        "memory:history",
    },
}


class AuthorizationEngine:
    """Evaluates RBAC, ABAC, and scope permissions before memory operations execute."""

    def authorize_action(
        self,
        *,
        identity: VerifiedIdentity,
        action: str,
        scope_name: str | None = None,
        scope_meta: dict[str, Any] | None = None,
        rbac_policy: dict[str, Any] | None = None,
        abac_policy: dict[str, Any] | None = None,
    ) -> None:
        """Raise AuthorizationError if caller lacks RBAC, ABAC, or scope permission."""
        role_map = dict(DEFAULT_ROLE_PERMISSIONS)
        if rbac_policy and "roles" in rbac_policy:
            for role_name, perms in rbac_policy["roles"].items():
                role_map[role_name] = set(perms)

        allowed_actions: set[str] = set()
        for role in identity.roles:
            allowed_actions.update(role_map.get(role, set()))

        if action not in allowed_actions:
            raise AuthorizationError(
                f"Agent {identity.agent_id} lacks permission '{action}'",
                details={"roles": list(identity.roles)},
            )

        if scope_name is not None:
            is_admin = (
                "admin" in identity.roles
                or "auditor" in identity.roles
                and action
                in {
                    "memory:query",
                    "memory:get",
                    "memory:history",
                    "memory:audit",
                }
            )
            if (
                not is_admin
                and "*" not in identity.allowed_scopes
                and scope_name not in identity.allowed_scopes
            ):
                raise AuthorizationError(
                    f"Agent {identity.agent_id} is not permitted for scope '{scope_name}'",
                    details={"scope": scope_name},
                )

        if abac_policy and scope_meta:
            self._evaluate_abac(
                identity=identity, action=action, scope_meta=scope_meta, abac_policy=abac_policy
            )

    def resolve_permitted_scopes(
        self,
        *,
        identity: VerifiedIdentity,
        requested_scopes: list[str],
        available_scopes: dict[str, dict[str, Any]],
        action: str = "memory:query",
        rbac_policy: dict[str, Any] | None = None,
        abac_policy: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Return only the requested scopes the caller is authorized to access."""
        permitted: list[dict[str, Any]] = []
        for scope_name in requested_scopes:
            meta = available_scopes.get(scope_name)
            if not meta:
                continue
            try:
                self.authorize_action(
                    identity=identity,
                    action=action,
                    scope_name=scope_name,
                    scope_meta=meta,
                    rbac_policy=rbac_policy,
                    abac_policy=abac_policy,
                )
                permitted.append(meta)
            except AuthorizationError:
                continue
        return permitted

    def _evaluate_abac(
        self,
        *,
        identity: VerifiedIdentity,
        action: str,
        scope_meta: dict[str, Any],
        abac_policy: dict[str, Any],
    ) -> None:
        min_clearance = abac_policy.get("classification_clearance", {}).get(
            scope_meta.get("classification", "internal")
        )
        if min_clearance is not None:
            agent_clearance = int(identity.attributes.get("clearance", 0))
            if agent_clearance < int(min_clearance):
                raise AuthorizationError(
                    f"ABAC clearance denied for classification '{scope_meta.get('classification')}'"
                )

        denied_envs = abac_policy.get("deny_environments", [])
        if identity.attributes.get("environment") in denied_envs:
            raise AuthorizationError("ABAC environment denied")

        if (
            action == "memory:commit"
            and scope_meta.get("memory_domain") == "enterprise"
            and abac_policy.get("require_verified_enterprise_writer", False)
            and not identity.attributes.get("enterprise_writer", False)
            and "admin" not in identity.roles
        ):
            raise AuthorizationError("ABAC policy requires enterprise_writer attribute")

    def apply_field_masking(
        self,
        fact: FactRecord,
        identity: VerifiedIdentity,
        masking_policy: dict[str, Any] | None = None,
    ) -> FactRecord:
        """Mask sensitive fields in object_value according to role/scope policy."""
        if not masking_policy or "admin" in identity.roles:
            return fact

        rules = masking_policy.get("rules", [])
        masked_fields: set[str] = set()
        for rule in rules:
            target_scope = rule.get("scope")
            if target_scope and target_scope != fact.scope_name:
                continue
            exempt_roles = set(rule.get("exempt_roles", []))
            if exempt_roles.intersection(identity.roles):
                continue
            masked_fields.update(rule.get("mask_fields", []))

        if not masked_fields or not isinstance(fact.value, dict):
            return fact

        cloned = fact.model_copy(deep=True)
        val_copy = deepcopy(cloned.value)
        for field_name in masked_fields:
            if field_name in val_copy:
                val_copy[field_name] = "***REDACTED***"
        cloned.value = val_copy
        return cloned
