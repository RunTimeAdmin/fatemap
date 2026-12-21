import itertools

import httpx

from fatemap.config import Endpoint
from fatemap.identity import sample_identity
from fatemap.rpc import RpcClient


def client(handler):
    return RpcClient(Endpoint("e", "https://x.test"), httpx.Client(transport=httpx.MockTransport(handler)),
                     sleep=lambda s: None)


def ok(identity):
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"identity": identity}})


def test_single_node():
    r = sample_identity(client(lambda req: ok("A")), 12, 0)
    assert r.status == "ok"
    assert r.identities[0]["identity"] == "A" and r.identities[0]["share"] == 1.0
    assert r.samples_ok == 12


def test_pool_shares_sum_to_one():
    seq = itertools.cycle(["A"] * 11 + ["B"] * 5 + ["C"] * 4)
    r = sample_identity(client(lambda req: ok(next(seq))), 20, 0)
    shares = {i["identity"]: i["share"] for i in r.identities}
    assert shares == {"A": 0.55, "B": 0.25, "C": 0.2}
    assert abs(sum(shares.values()) - 1.0) < 1e-9


def test_refusals_mark_unknown_and_stop_early():
    for status, body in [(400, "chain is not available on free plan"), (403, "API key is not allowed"), (429, "rate")]:
        calls = []

        def h(req, status=status, body=body, calls=calls):
            calls.append(1)
            return httpx.Response(status, text=body)

        r = sample_identity(client(h), 20, 0)
        assert r.status == "unknown"
        assert r.errors[0]["http_status"] == status
        assert body in r.errors[0]["message"]
        assert r.samples_attempted == 3  # stop after 3 consecutive failures


def test_jsonrpc_error_unknown():
    r = sample_identity(client(lambda req: httpx.Response(
        200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32005, "message": "node is unhealthy"}})), 5, 0)
    assert r.status == "unknown" and r.errors[0]["code"] == -32005


def test_method_disabled():
    r = sample_identity(client(lambda req: httpx.Response(
        200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "Method not found"}})), 5, 0)
    assert r.status == "no_identity_method"
    assert r.samples_attempted == 1


def test_interval_sleeps_between_samples():
    sleeps = []
    c = client(lambda req: ok("A"))
    sample_identity(c, 4, 600, sleep=sleeps.append)
    assert sleeps == [0.6, 0.6, 0.6]
