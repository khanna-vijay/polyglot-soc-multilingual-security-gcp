"""Tenant binding from identity (design §8.6, ADR PG-07).

The console verifies the signed ``x-goog-iap-jwt-assertion`` header (ES256 signature,
audience ``/projects/<number>/apps/<project-id>``, issuer, expiry) and never trusts the
unsigned e-mail header. The identity maps to a *set* of allowed tenants (``AnalystPrefs``
rows); the active tenant must be in that set and is bound into every query.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

import jwt

IAP_HEADER = "x-goog-iap-jwt-assertion"
IAP_ISSUER = "https://cloud.google.com/iap"
IAP_ALGORITHMS = ["ES256"]
IAP_JWKS_URL = "https://www.gstatic.com/iap/verify/public_key-jwk"
_AUD_RX = re.compile(r"^/projects/\d+/(?:apps/[a-z][a-z0-9-]{4,28}[a-z0-9]|global/backendServices/\d+)$")
_TENANT_RX = re.compile(r"^t-\d{4}$")


class TenantAccessDenied(PermissionError):
    pass


class InvalidIdentity(PermissionError):
    pass


@dataclass(frozen=True)
class IapIdentity:
    sub: str
    email: str


@dataclass(frozen=True)
class TenantContext:
    analyst_id: str
    tenant_id: str


def app_engine_audience(project_number: str, project_id: str) -> str:
    aud = f"/projects/{project_number}/apps/{project_id}"
    if not _AUD_RX.match(aud):
        raise ValueError(f"malformed IAP audience {aud!r}")
    return aud


def verify_iap_jwt(token: str, audience: str, key_for: Callable[[str], Any], leeway: int = 30) -> IapIdentity:
    """Verify an IAP assertion. ``key_for(kid)`` returns the public key (JWKS in production)."""
    if not token:
        raise InvalidIdentity(f"missing {IAP_HEADER}")
    if not _AUD_RX.match(audience):
        raise InvalidIdentity("configured audience is malformed")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") not in IAP_ALGORITHMS:
            raise InvalidIdentity(f"unexpected alg {header.get('alg')!r}")
        claims = jwt.decode(
            token, key_for(header.get("kid", "")), algorithms=IAP_ALGORITHMS, audience=audience,
            issuer=IAP_ISSUER, leeway=leeway, options={"require": ["exp", "iat", "aud", "iss", "sub", "email"]},
        )
    except jwt.PyJWTError as exc:
        raise InvalidIdentity(str(exc)) from exc
    if not str(claims["sub"]).startswith("accounts.google.com:"):
        raise InvalidIdentity("unexpected sub format")
    return IapIdentity(sub=claims["sub"], email=claims["email"])


def jwks_key_resolver(url: str = IAP_JWKS_URL) -> Callable[[str], Any]:  # pragma: no cover - network
    client = jwt.PyJWKClient(url)
    return lambda kid: client.get_signing_key(kid).key


class TenantBinding:
    """Resolves the allowed tenant set from ``AnalystPrefs`` rows (TenantId, AnalystId)."""

    def __init__(self, analyst_prefs: Iterable[tuple[str, str]]):
        self._allowed: dict[str, set[str]] = {}
        for tenant_id, analyst_id in analyst_prefs:
            self._allowed.setdefault(analyst_id.lower(), set()).add(tenant_id)

    def allowed(self, identity: IapIdentity) -> frozenset[str]:
        return frozenset(self._allowed.get(identity.email.lower(), set()))

    def bind(self, identity: IapIdentity, requested_tenant: str) -> TenantContext:
        if not _TENANT_RX.match(requested_tenant or ""):
            raise TenantAccessDenied("malformed tenant id")
        if requested_tenant not in self.allowed(identity):
            raise TenantAccessDenied(f"{identity.email} may not act for {requested_tenant}")
        return TenantContext(identity.email.lower(), requested_tenant)


def bound_params(ctx: TenantContext, **params: Any) -> dict[str, Any]:
    """Query parameters with ``tenant_id`` taken from the session; callers cannot override it."""
    if "tenant_id" in params and params["tenant_id"] != ctx.tenant_id:
        raise TenantAccessDenied("tenant_id parameter does not match the session tenant")
    return {**params, "tenant_id": ctx.tenant_id}
