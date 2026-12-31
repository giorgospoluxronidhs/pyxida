import uuid

import fakeredis
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.errors import UpstreamUnavailableError
from app.security.rate_limit import RateLimiter
from tests.platform.conftest import make_settings


async def test_sliding_window(redis_client):
    rl = RateLimiter(redis_client, make_settings())
    for i in range(3):
        r = await rl.hit("rl:test", limit=3, window_s=60)
        assert r.allowed and r.remaining == 2 - i
    r = await rl.hit("rl:test", limit=3, window_s=60)
    assert not r.allowed and 1 <= r.retry_after_s <= 60
    assert r.headers()["Retry-After"] and r.headers()["X-RateLimit-Remaining"] == "0"
    # rejected attempts are not counted
    assert await redis_client.zcard("rl:test") == 3


async def test_chat_minute_and_day(redis_client):
    s = make_settings(rate_limit_chat_per_minute=5, rate_limit_chat_per_day=2)
    rl = RateLimiter(redis_client, s)
    uid = uuid.uuid4()
    assert (await rl.check_chat(uid))[0].allowed
    assert (await rl.check_chat(uid))[0].allowed
    res, ms = await rl.check_chat(uid)
    assert not res.allowed and res.window_s == 86400 and ms >= 0
    s2 = make_settings(rate_limit_chat_per_minute=1, rate_limit_chat_per_day=100)
    uid2 = uuid.uuid4()
    rl2 = RateLimiter(redis_client, s2)
    assert (await rl2.check_chat(uid2))[0].allowed
    res2, _ = await rl2.check_chat(uid2)
    assert not res2.allowed and res2.window_s == 60


async def test_peek_and_record(redis_client):
    rl = RateLimiter(redis_client, make_settings())
    assert (await rl.peek("rl:login:ip:x", limit=2, window_s=60)).allowed
    await rl.record("rl:login:ip:x", window_s=60)
    await rl.record("rl:login:ip:x", window_s=60)
    assert not (await rl.peek("rl:login:ip:x", limit=2, window_s=60)).allowed


class _Broken(fakeredis.FakeAsyncRedis):
    def pipeline(self, *a, **k):
        raise RedisConnectionError("down")


async def test_fail_closed_and_open():
    broken = _Broken()
    with pytest.raises(UpstreamUnavailableError):
        await RateLimiter(broken, make_settings(redis_fail_open=False)).hit("k", limit=1, window_s=1)
    r = await RateLimiter(broken, make_settings(redis_fail_open=True)).hit("k", limit=1, window_s=1)
    assert r.allowed and r.degraded
