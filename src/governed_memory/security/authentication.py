"""Authentication Engine: API key & JWT/OIDC verification producing VerifiedIdentity."""

from __future__ import annotations

import hashlib
from typing import Protocol
from uuid import UUID

import jwt

from governed_memory.core.exceptions import AuthenticationError, AuthorizationError
from governed_memory.core.identity import VerifiedIdentity


def hash_api_key(api_key: str) -> str:
    """Hash API keys with SHA-256 for storage comparison."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


class AgentLookup(Protocol):
    async def get_agent_by_credential_hash(self, credential_hash: str) -> dict | None: ...
    async def get_agent_by_id(self, agent_id: str) -> dict | None: ...
    async def get_tenant(self, tenant_id: UUID) -> dict | None: ...


class AuthenticationEngine:
    """Verifies credentials and constructs VerifiedIdentity; never trusts body identity."""

    def __init__(
        self,
        *,
        agent_repo: AgentLookup,
        jwt_secret: str,
        jwt_algorithm: str = "HS256",
        jwt_issuer: str = "gmi-control-plane",
        auth_mode: str = "hybrid",
    ) -> None:
        self._repo = agent_repo
        self._jwt_secret = jwt_secret
        self._jwt_algorithm = jwt_algorithm
        self._jwt_issuer = jwt_issuer
        self._auth_mode = auth_mode

    async def authenticate(
        self,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        trace_id: str = "",
        request_id: str = "",
    ) -> VerifiedIdentity:
        """Authenticate caller via bearer JWT or API key; fail closed on missing/invalid credentials."""
        agent: dict | None = None
        auth_method = "api_key"

        if bearer_token and self._auth_mode in ("hybrid", "jwt"):
            auth_method = "jwt"
            try:
                claims = jwt.decode(
                    bearer_token,
                    self._jwt_secret,
                    algorithms=[self._jwt_algorithm],
                    issuer=self._jwt_issuer,
                )
            except jwt.PyJWTError as exc:
                raise AuthenticationError(f"Invalid bearer token: {exc}") from exc

            agent_id = claims.get("sub") or claims.get("agent_id")
            if not agent_id:
                raise AuthenticationError("JWT missing subject/agent_id claim")
            agent = await self._repo.get_agent_by_id(str(agent_id))
            if agent and str(agent["tenant_id"]) != str(
                claims.get("tenant_id", agent["tenant_id"])
            ):
                raise AuthenticationError("JWT tenant claim mismatch")
        elif api_key and self._auth_mode in ("hybrid", "api_key"):
            auth_method = "api_key"
            cred_hash = hash_api_key(api_key)
            agent = await self._repo.get_agent_by_credential_hash(cred_hash)
        else:
            raise AuthenticationError("Missing valid authentication credentials")

        if not agent:
            raise AuthenticationError("Invalid agent credentials")

        if agent["status"] != "active":
            raise AuthorizationError(f"Agent {agent['agent_id']} is {agent['status']}")

        tenant = await self._repo.get_tenant(agent["tenant_id"])
        if not tenant or tenant["status"] != "active":
            raise AuthorizationError("Tenant is inactive or suspended")

        return VerifiedIdentity(
            tenant_id=agent["tenant_id"],
            agent_id=agent["agent_id"],
            name=agent["name"],
            fleet_id=agent.get("fleet_id"),
            roles=tuple(agent.get("roles", [])),
            attributes=dict(agent.get("attributes", {})),
            trust_level=int(agent.get("trust_level", 0)),
            allowed_scopes=tuple(agent.get("allowed_scopes", [])),
            auth_method=auth_method,
            trace_id=trace_id,
            request_id=request_id,
        )
