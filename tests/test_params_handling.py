import json

import httpx
import pytest

from fatemap.config import Endpoint
from fatemap.rpc import RpcClient, build_payload


def test_no_params_omits_field():
    p = build_payload("getIdentity", None, 1)
    assert "params" not in p


def test_list_params_kept():
    assert build_payload("getSlot", [], 1)["params"] == []


def test_dict_params_refused():
    with pytest.raises(TypeError):
        build_payload("getIdentity", {}, 1)


def test_write_methods_refused():
    with pytest.raises(ValueError):
        build_payload("sendTransaction", ["x"], 1)


def test_client_never_sends_dict_params():
    sent = []

    def handler(req):
        sent.append(json.loads(req.content))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"identity": "X"}})

    c = RpcClient(Endpoint("e", "https://x.test"), httpx.Client(transport=httpx.MockTransport(handler)))
    c.call("getIdentity")
    c.call("getSlot", [])
    assert "params" not in sent[0]
    assert sent[1]["params"] == []


def test_backoff_on_429_then_stop_after_3():
    calls, sleeps = [], []

    def handler(req):
        calls.append(1)
        return httpx.Response(429, text="slow down")

    c = RpcClient(Endpoint("e", "https://x.test"), httpx.Client(transport=httpx.MockTransport(handler)),
                  sleep=sleeps.append)
    r = c.call("getIdentity")
    assert not r.ok and r.http_status == 429
    assert len(calls) == 3
    assert sleeps == [1.0, 2.0]


def test_retry_after_honoured_and_capped():
    sleeps = []
    resp = iter([httpx.Response(429, headers={"retry-after": "120"}),
                 httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": 5})])
    c = RpcClient(Endpoint("e", "https://x.test"),
                  httpx.Client(transport=httpx.MockTransport(lambda r: next(resp))), sleep=sleeps.append)
    assert c.call("getSlot").result == 5
    assert sleeps == [30.0]
