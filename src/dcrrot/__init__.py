"""Public interface for the sec10-oauth-dcr-rotate exercise."""

from .registration import (
    ALLOWED_GRANTS,
    AUTH_STAGES,
    DEFAULT_KIND,
    ERROR,
    METHODS,
    POLICIES,
    PREFIX,
    SECRET_METHODS,
    STAGES,
    authenticate,
    register,
    registration_policy,
    rotate_secret,
    run_auth,
    run_registration,
    validate_metadata,
)

__all__ = [
    "ALLOWED_GRANTS",
    "AUTH_STAGES",
    "DEFAULT_KIND",
    "ERROR",
    "METHODS",
    "POLICIES",
    "PREFIX",
    "SECRET_METHODS",
    "STAGES",
    "authenticate",
    "register",
    "registration_policy",
    "rotate_secret",
    "run_auth",
    "run_registration",
    "validate_metadata",
]