import httpx
from fakeworld import FakeWorld

from fatemap.asn import AsnResolver, _cymru_origin_name, combine


def test_cymru_names():
    assert _cymru_origin_name("208.91.111.195") == "195.111.91.208.origin.asn.cymru.com"
    assert _cymru_origin_name("2001:db8::1").endswith(".origin6.asn.cymru.com")


def test_lookup_all_sources_agree():
    r = AsnResolver(FakeWorld().client(), ["ripestat", "cymru_doh"], geo="ipapi")
    info = r.lookup("208.91.111.195")
    assert info["asn"] == 20326 and info["label"] == "STRONG"
    assert info["city"] == "Pittsburgh"
    assert "TeraSwitch" in info["org"]


def test_lookup_cached():
    w = FakeWorld()
    r = AsnResolver(w.client(), ["ripestat"])
    r.lookup("208.91.111.195")
    n = len(w.requests)
    r.lookup("208.91.111.195")
    assert len(w.requests) == n


def test_disagreement_is_inferred():
    info = combine("1.1.1.1", {"ripestat": {"asn": 100}, "cymru_doh": {"asn": 200}})
    assert info["label"] == "INFERRED" and info["asn"] == 100 and info["asn_disagreement"]


def test_all_sources_down_is_unknown():
    dead = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    r = AsnResolver(dead, ["ripestat", "cymru_doh"], geo="ipapi")
    info = r.lookup("208.91.111.195")
    assert info["asn"] is None and info["label"] == "UNKNOWN"
    assert r.source_errors


def test_only_ips_leave_the_machine():
    w = FakeWorld()
    AsnResolver(w.client(), ["ripestat", "cymru_doh"], geo="ipapi").lookup("208.91.111.195")
    for req in w.requests:
        assert "solana" not in str(req.url)


def test_geo_off_by_default_never_calls_ipapi():
    w = FakeWorld()
    info = AsnResolver(w.client(), ["ripestat", "cymru_doh"]).lookup("208.91.111.195")
    assert info["asn"] == 20326 and info["city"] is None
    assert not [r for r in w.requests if r.url.host == "ip-api.com"]


def test_local_geo_file(tmp_path):
    f = tmp_path / "geo.csv"
    f.write_text("network,city,country\n# comment\n208.91.0.0/16,Wrong,US\n208.91.111.0/24,Pittsburgh,US\n")
    w = FakeWorld()
    info = AsnResolver(w.client(), ["ripestat"], geo=str(f)).lookup("208.91.111.195")
    assert info["city"] == "Pittsburgh" and info["country"] == "US"  # longest prefix wins
    assert info["label"] == "STRONG"
    assert not [r for r in w.requests if r.url.host == "ip-api.com"]
