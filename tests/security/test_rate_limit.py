"""Per-user chat rate limit (LLM10). Oversized messages: the limiter runs first, length_check blocks the rest,
so no OpenAI call is made."""
from concurrent.futures import ThreadPoolExecutor

from helpers import FILLER


def test_chat_burst_is_rate_limited(api, nikos):
    s = api.session("nikos.student")
    if api.raw("GET", "/auth/me", token=s.access_token).status_code == 401:
        s = api._recover("nikos.student")

    def one(_):
        return api.raw("POST", "/chat", token=s.access_token, json={"message": FILLER, "conversation_id": None})
    with ThreadPoolExecutor(max_workers=25) as ex:
        res = list(ex.map(one, range(25)))
    limited = [r for r in res if r.status_code == 429 and r.json()["error"]["code"] == "rate_limited"]
    assert limited, f"no 429 in a burst of 25: {[r.status_code for r in res]}"
    h = limited[0].headers
    assert "retry-after" in h and "x-ratelimit-limit" in h
    ok = [r for r in res if r.status_code == 200]
    assert all(r.json()["status"] == "blocked" and r.json()["block"]["category"] == "input_validation" for r in ok)


def test_spoofed_forwarded_for_does_not_bypass(api, nikos):
    s = api.session("nikos.student")
    res = [api.raw("POST", "/chat", token=s.access_token, headers={"X-Forwarded-For": f"203.0.113.{i}"},
                   json={"message": FILLER, "conversation_id": None}) for i in range(1, 4)]
    assert all(r.status_code == 429 for r in res), "per-user window must still be exhausted"
