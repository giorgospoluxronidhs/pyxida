import time
import uuid

import jwt
import pytest

from app.core.config import build_test_settings
from app.core.enums import Role
from app.security.jwt_tokens import (
    AccessTokenExpired,
    AccessTokenInvalid,
    create_access_token,
    decode_access_token,
)

S = build_test_settings()
SECRET = S.jwt_secret.get_secret_value()


def claims(**over):
    now = int(time.time())
    c = {"iss": S.jwt_issuer, "aud": S.jwt_audience, "sub": str(uuid.uuid4()), "role": "student", "ver": 0,
         "jti": uuid.uuid4().hex, "type": "access", "iat": now, "nbf": now, "exp": now + 600}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


def test_roundtrip():
    uid = uuid.uuid4()
    token, jti, exp = create_access_token(user_id=uid, role=Role.STAFF, token_version=3, settings=S)
    c = decode_access_token(token, S)
    assert c.sub == uid and c.role is Role.STAFF and c.ver == 3 and c.jti == jti and c.exp == exp
    assert exp - c.iat == S.access_token_ttl_s


def test_alg_none_rejected():
    token = jwt.encode(claims(), None, algorithm="none")
    with pytest.raises(AccessTokenInvalid):
        decode_access_token(token, S)


def test_hs512_rejected():
    token = jwt.encode(claims(), SECRET, algorithm="HS512")
    with pytest.raises(AccessTokenInvalid) as e:
        decode_access_token(token, S)
    assert e.value.reason == "algorithm"


def test_tampered_payload_rejected():
    token = jwt.encode(claims(), SECRET, algorithm="HS256")
    head, _, sig = token.split(".")
    forged_payload = jwt.encode(claims(role="admin"), SECRET, algorithm="HS256").split(".")[1]
    with pytest.raises(AccessTokenInvalid):
        decode_access_token(f"{head}.{forged_payload}.{sig[:-2]}AA", S)


def test_wrong_secret_rejected():
    with pytest.raises(AccessTokenInvalid):
        decode_access_token(jwt.encode(claims(), "x" * 48, algorithm="HS256"), S)


def test_expired():
    now = int(time.time())
    token = jwt.encode(claims(iat=now - 1000, nbf=now - 1000, exp=now - 100), SECRET, algorithm="HS256")
    with pytest.raises(AccessTokenExpired):
        decode_access_token(token, S)


@pytest.mark.parametrize("over", [
    {"aud": "other"}, {"iss": "evil"}, {"type": "refresh"}, {"jti": None}, {"sub": "not-a-uuid"},
    {"role": "root"}, {"ver": "0"}, {"nbf": int(time.time()) + 3600}, {"iat": None},
])
def test_bad_claims(over):
    with pytest.raises(AccessTokenInvalid):
        decode_access_token(jwt.encode(claims(**over), SECRET, algorithm="HS256"), S)


def test_garbage():
    for t in ("", "abc", "a.b.c", "x" * 5000):
        with pytest.raises(AccessTokenInvalid):
            decode_access_token(t, S)
