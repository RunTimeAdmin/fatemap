"""Live smoke test. Hits real public endpoints. Run with: FATEMAP_LIVE=1 pytest -m live"""

import os

import pytest

from fatemap.config import parse_config
from fatemap.probe import run_probe

pytestmark = [pytest.mark.live, pytest.mark.skipif(os.environ.get("FATEMAP_LIVE") != "1", reason="set FATEMAP_LIVE=1")]


def _labels_ok(snap):
    assert all(f["level"] in ("CONFIRMED", "STRONG", "INFERRED", "INFO", "OPAQUE", "UNKNOWN") for f in snap["findings"])


def test_public_evm_endpoints():
    urls = {"ethereum": ("https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com"),
            "base": ("https://mainnet.base.org", "https://base-rpc.publicnode.com"),
            "arbitrum": ("https://arb1.arbitrum.io/rpc", "https://arbitrum-one-rpc.publicnode.com"),
            "bnb": ("https://bsc-dataseed.bnbchain.org", "https://bsc-rpc.publicnode.com")}
    snap = run_probe(parse_config({
        "defaults": {"samples": 8, "interval_ms": 300, "version_samples": 3},
        "endpoints": [{"name": f"{chain}-{n}", "url": url, "chain": chain,
                       **({"ws_url": url.replace("https", "wss")} if "publicnode" in url else {})}
                      for chain, pair in urls.items() for n, url in enumerate(pair)]}))
    ok = [e for e in snap["endpoints"] if e["status"] == "ok"]
    assert ok and not [e["name"] for e in snap["endpoints"] if e["status"] == "wrong_chain"]
    assert all(e["evm"]["height"] for e in ok)
    _labels_ok(snap)


def test_solana_websocket():
    from fatemap.ws import probe_ws
    r = probe_ws("wss://api.mainnet-beta.solana.com", {}, "solana", 10, "fatemap/test")
    assert r["status"] == "ok" and r["height"] > 487_000_000


def test_public_endpoints():
    cfg = parse_config({
        "version": 1,
        "defaults": {"samples": 12, "interval_ms": 600, "version_samples": 3},
        "endpoints": [
            {"name": "official", "url": "https://api.mainnet-beta.solana.com"},
            {"name": "publicnode", "url": "https://solana-rpc.publicnode.com"},
            {"name": "pocket", "url": "https://solana.api.pocket.network"},
        ],
    })
    snap = run_probe(cfg)
    eps = {e["name"]: e for e in snap["endpoints"]}
    assert snap["cluster"]["node_count"] > 1000
    # Labels, not exact shares: pools change.
    off = eps["official"]
    if off["status"] == "ok":
        assert off["identities"][0]["location_label"] in ("CONFIRMED", "STRONG", "INFERRED", "UNKNOWN")
    pn = eps["publicnode"]
    if pn["status"] == "ok":
        assert pn["front_door"]["cdn_front"] in (True, False)
    for f in snap["findings"]:
        assert f["level"] in ("CONFIRMED", "STRONG", "INFERRED", "INFO", "OPAQUE", "UNKNOWN")
