from __future__ import annotations

import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from polyglot.tenancy import (
    IAP_ISSUER,
    InvalidIdentity,
    TenantAccessDenied,
    TenantBinding,
    app_engine_audience,
    bound_params,
    verify_iap_jwt,
)

AUD = app_engine_audience("123456789012", "pg-demo-project")


@pytest.fixture(scope="module")
def keys():
    return ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())


def token(key, **over):
    now = int(time.time())
    claims = {"iss": IAP_ISSUER, "aud": AUD, "iat": now, "exp": now + 600,
              "sub": "accounts.google.com:1234567890", "email": "analyst.one@corp.example"}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="ES256", headers={"kid": "k1"})


def resolver(key):
    return lambda kid: key.public_key()


def test_valid_assertion(keys):
    ident = verify_iap_jwt(token(keys[0]), AUD, resolver(keys[0]))
    assert ident.email == "analyst.one@corp.example" and ident.sub.startswith("accounts.google.com:")


@pytest.mark.parametrize("over", [
    {"aud": "/projects/123456789012/apps/other-project"}, {"iss": "https://evil.example"},
    {"exp": int(time.time()) - 3600}, {"email": None}, {"sub": "not-google:1"},
])
def test_rejects_bad_claims(keys, over):
    with pytest.raises(InvalidIdentity):
        verify_iap_jwt(token(keys[0], **over), AUD, resolver(keys[0]))


def test_rejects_wrong_signature_alg_and_missing_header(keys):
    with pytest.raises(InvalidIdentity):
        verify_iap_jwt(token(keys[1]), AUD, resolver(keys[0]))
    hs = jwt.encode({"iss": IAP_ISSUER, "aud": AUD}, "secret-secret-secret-secret-12345", algorithm="HS256")
    with pytest.raises(InvalidIdentity, match="alg"):
        verify_iap_jwt(hs, AUD, resolver(keys[0]))
    with pytest.raises(InvalidIdentity):
        verify_iap_jwt("", AUD, resolver(keys[0]))


def test_audience_format():
    assert AUD == "/projects/123456789012/apps/pg-demo-project"
    with pytest.raises(ValueError):
        app_engine_audience("abc", "pg-demo-project")


def test_tenant_binding_allows_only_membership_rows(keys):
    binding = TenantBinding([("t-0087", "analyst.one@corp.example"), ("t-0091", "analyst.one@corp.example"),
                             ("t-0042", "analyst.two@corp.example")])
    ident = verify_iap_jwt(token(keys[0]), AUD, resolver(keys[0]))
    assert binding.allowed(ident) == {"t-0087", "t-0091"}
    ctx = binding.bind(ident, "t-0087")
    assert bound_params(ctx, case_id="c1") == {"case_id": "c1", "tenant_id": "t-0087"}
    for bad in ("t-0042", "t-0087' OR 1=1", ""):
        with pytest.raises(TenantAccessDenied):
            binding.bind(ident, bad)
    with pytest.raises(TenantAccessDenied):
        bound_params(ctx, tenant_id="t-0042")
