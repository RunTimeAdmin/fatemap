import httpx
from fakeworld import CLUSTER, OFFICIAL_ID

from fatemap.cluster import ClusterIndex, fetch_cluster, split_host_port
from fatemap.config import Endpoint
from fatemap.rpc import RpcClient


def test_split_host_port():
    assert split_host_port("1.2.3.4:8001") == ("1.2.3.4", 8001)
    assert split_host_port("[2001:db8::1]:8001") == ("2001:db8::1", 8001)
    assert split_host_port(None) == (None, None)


def test_lookup_found_uses_gossip_when_rpc_null():
    idx = ClusterIndex(source="x", nodes={n["pubkey"]: n for n in CLUSTER})
    n = idx.lookup(OFFICIAL_ID)
    assert n["rpc"] is None
    assert n["gossip_ip"] == "208.91.111.195"
    assert idx.rpc_advertised == 1


def test_lookup_missing_is_none():
    idx = ClusterIndex(source="x", nodes={n["pubkey"]: n for n in CLUSTER})
    assert idx.lookup("hidden") is None


def test_fetch_prefers_source_then_falls_back():
    def bad(req):
        return httpx.Response(403, text="no")

    def good(req):
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": CLUSTER})

    a = RpcClient(Endpoint("a", "https://a.test"), httpx.Client(transport=httpx.MockTransport(bad)), sleep=lambda s: None)
    b = RpcClient(Endpoint("b", "https://b.test"), httpx.Client(transport=httpx.MockTransport(good)), sleep=lambda s: None)
    idx = fetch_cluster([b, a], preferred="a")
    assert idx.source == "b" and idx.node_count == len(CLUSTER)
