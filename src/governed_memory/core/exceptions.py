"""Typed domain exceptions mapped cleanly across REST, MCP, and SDK boundaries."""


class GMIError(Exception):
    """Base error for Governed Memory Infrastructure."""

    status_code: int = 400
    error_code: str = "gmi_error"

    def __init__(self, message: str, *, details: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class AuthenticationError(GMIError):
    status_code = 401
    error_code = "authentication_failed"


class AuthorizationError(GMIError):
    status_code = 403
    error_code = "authorization_denied"


class TenantIsolationError(GMIError):
    status_code = 403
    error_code = "tenant_isolation_violation"


class PolicyExpiredError(GMIError):
    status_code = 503
    error_code = "policy_expired_fail_closed"


class NotFoundError(GMIError):
    status_code = 404
    error_code = "not_found"


class ConflictRejectedError(GMIError):
    status_code = 409
    error_code = "conflict_rejected"


class IdempotencyMismatchError(GMIError):
    status_code = 409
    error_code = "idempotency_payload_mismatch"


class StalePlanError(GMIError):
    status_code = 409
    error_code = "stale_quarantine_plan"


class RateLimitExceededError(GMIError):
    status_code = 429
    error_code = "rate_limit_exceeded"
