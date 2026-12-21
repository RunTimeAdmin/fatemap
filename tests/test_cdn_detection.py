from fakeworld import FakeWorld

from fatemap.datafiles import load_cdn_data
from fatemap.dnsinfo import detect_cdn, is_synthetic, resolve_host

CDN = load_cdn_data()


def test_cloudflare_headers_and_asn():
    r = detect_cdn({"server": "cloudflare", "cf-ray": "abc-IAD"}, [], [13335], CDN)
    assert r["cdn_front"] and "Cloudflare" in r["vendors"]
    assert any("AS13335" in s for s in r["signals"])


def test_cdn_asn_alone_is_enough():
    assert detect_cdn({}, [], [54113], CDN)["cdn_front"]


def test_plain_host_not_cdn():
    assert not detect_cdn({"server": "nginx", "x-rpc-node": "pit186"}, [], [20326], CDN)["cdn_front"]


def test_aws_alone_is_not_cdn():
    # EC2-hosted RPC origins live in AS16509 too; don't hide them.
    assert not detect_cdn({"server": "nginx"}, [], [16509], CDN)["cdn_front"]


def test_aws_with_cloudfront_header_is_cdn():
    assert detect_cdn({"x-amz-cf-id": "abc"}, [], [16509], CDN)["cdn_front"]


def test_cname_signal():
    assert detect_cdn({}, ["foo.cdn.cloudflare.net"], [], CDN)["cdn_front"]


def test_fake_system_dns_flagged_and_doh_used():
    w = FakeWorld()
    res = resolve_host("api.mainnet-beta.solana.com", w.client(), mode="both",
                       system_resolver=lambda h: ["198.18.128.7"])
    assert res["addresses"] == ["208.91.111.195"]
    assert any("synthetic" in f for f in res["flags"])


def test_doh_failure_falls_back_to_system():
    import httpx
    dead = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    res = resolve_host("example.test", dead, mode="doh", system_resolver=lambda h: ["8.8.4.4"])
    assert res["addresses"] == ["8.8.4.4"]
    assert any("DoH resolution failed" in f for f in res["flags"])


def test_synthetic_ranges():
    assert is_synthetic("198.18.128.1")
    assert is_synthetic("10.0.0.1")
    assert not is_synthetic("208.91.111.195")
