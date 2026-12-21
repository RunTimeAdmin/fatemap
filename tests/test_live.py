"""Live smoke test. Hits real public endpoints. Run with: FATEMAP_LIVE=1 pytest -m live"""

import os

import pytest

from fatemap.config import parse_config
from fatemap.probe import run_probe

pytestmark = [pytest.mark.live, pytest.mark.skipif(os.environ.get("FATEMAP_LIVE") != "1", reason="set FATEMAP_LIVE=1")]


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
