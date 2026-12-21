"""An offline stand-in for the internet, modelled on the 2026-12-21 live probe.

These are synthetic fixtures shaped like the real responses seen that day
(identities are padded to full length; addresses and ASNs match the build doc).
They are not byte-for-byte recordings.
"""

from __future__ import annotations

import itertools
import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx

OFFICIAL_ID = "8KsLxSS7CEg6ZXysNEH2VKf3xauZyuV7ZTCPuaAAAAAA"
SHARED_ID = "2r1F4iWqVcb8M1DbAjQuFpebkQHY9hcVU4WuW2DJAAAA"
POCKET_A = "EfsnUwscSxVSMRMqMuNKXTugwdaRQd3PWPMhncAAAAAA"
POCKET_B = "2ZvUvrcPCxpqsn5Xf2y5UhHfhpdmtHnpEazzstAAAAAA"
POCKET_C = "7cGyogWtAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

# PublicNode answers plain getIdentity from SHARED_ID, and everything else from these two.
PN_A = "37D17K5wLJa4pCCoL98VrMxG2BcRJ3RXXqNK9RAAAAAA"
PN_B = "DgRLtnbpq2kLnQneByo5TbKyvNGvxaaEEFt8TfAAAAAA"
SLOTS = {OFFICIAL_ID: 484265829, SHARED_ID: 483000001, PN_A: 483848883, PN_B: 483848970,
         POCKET_A: 479698457, POCKET_B: 484266162, POCKET_C: 483712617}

CLUSTER = [
    {"pubkey": PN_A, "gossip": "169.155.171.83:8001", "rpc": None, "version": "4.5.1"},
    {"pubkey": PN_B, "gossip": "169.155.46.20:8001", "rpc": None, "version": "4.5.1"},
    {"pubkey": OFFICIAL_ID, "gossip": "208.91.111.195:8001", "rpc": None, "tpu": "208.91.111.195:8003",
     "version": "4.5.1", "featureSet": 1114245175, "shredVersion": 50093},
    {"pubkey": POCKET_A, "gossip": "85.195.124.121:8001", "rpc": None, "version": "4.5.0"},
    {"pubkey": POCKET_B, "gossip": "95.230.171.227:8001", "rpc": None, "version": "4.4.1"},
    {"pubkey": POCKET_C, "gossip": "93.160.100.178:8001", "rpc": None, "version": "4.5.1"},
    {"pubkey": "Other111111111111111111111111111111111111111", "gossip": "1.2.3.4:8001", "rpc": "1.2.3.4:8899"},
]

# Pocket run 2 from the build doc: Efsn 11, 2ZvU 5, 2r1F 4 across 20 samples.
POCKET_SEQUENCE = [POCKET_A] * 11 + [POCKET_B] * 5 + [SHARED_ID] * 4

DNS_A = {
    "api.mainnet-beta.solana.com": ["208.91.111.195"],
    "solana-rpc.publicnode.com": ["104.20.24.117", "172.66.150.162"],
    "solana.api.pocket.network": ["5.9.10.11", "5.9.10.12"],
    "solana.drpc.org": ["104.18.1.1"],
    "rpc.ankr.com": [],
    "solana.api.onfinality.io": [],
}

IP_INFO = {
    "169.155.171.83": (395201, "169.155.170.0/23", "ALLNODES - Allnodes Inc", "Ashburn", "US"),
    "169.155.46.20": (395201, "169.155.46.0/23", "ALLNODES - Allnodes Inc", "Ashburn", "US"),
    "208.91.111.195": (20326, "208.91.111.0/24", "TERASWITCH - TeraSwitch Networks Inc.", "Pittsburgh", "US"),
    "104.20.24.117": (13335, "104.20.0.0/16", "CLOUDFLARENET - Cloudflare, Inc.", "Newark", "US"),
    "172.66.150.162": (13335, "172.66.144.0/20", "CLOUDFLARENET - Cloudflare, Inc.", "Newark", "US"),
    "104.18.1.1": (13335, "104.18.0.0/16", "CLOUDFLARENET - Cloudflare, Inc.", "Newark", "US"),
    "5.9.10.11": (24940, "5.9.0.0/16", "HETZNER-AS - Hetzner Online GmbH", "Falkenstein", "DE"),
    "5.9.10.12": (24940, "5.9.0.0/16", "HETZNER-AS - Hetzner Online GmbH", "Falkenstein", "DE"),
    "85.195.124.121": (29066, "85.195.64.0/18", "VELIANET-AS - velia.net Internetdienste GmbH", "Frankfurt am Main", "DE"),
    "95.230.171.227": (3269, "95.224.0.0/11", "ASN-IBSNAZ - Telecom Italia S.p.A.", "Milan", "IT"),
    "93.160.100.178": (3292, "93.160.0.0/16", "TDC - TDC Holding A/S", "Copenhagen", "DK"),
}
ASN_NAMES = {asn: name for (asn, _, name, _, _) in IP_INFO.values()}


def rpc_ok(req_id: Any, result: Any, headers: dict | None = None) -> httpx.Response:
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": req_id, "result": result}, headers=headers or {})


def rpc_err(req_id: Any, code: int, msg: str, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json={"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": msg}})


class FakeWorld:
    def __init__(self) -> None:
        self.pocket_iter = itertools.cycle(POCKET_SEQUENCE)
        self.pocket_reads = itertools.cycle([POCKET_A, POCKET_B, POCKET_C])
        self.pocket_versions = itertools.cycle(["4.5.0", "4.4.1", "4.5.1"])
        self.pn_iter = itertools.cycle([PN_A, PN_B])
        self.pn_reads = itertools.cycle([PN_A, PN_B])
        self.stakes: dict[str, int] = {}  # identity -> lamports
        self.requests: list[httpx.Request] = []
        self.rpc_payloads: list[dict] = []

    # -- RPC ---------------------------------------------------------------
    def _rpc(self, host: str, req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        if isinstance(body, list):
            return self._batch(host, body)
        self.rpc_payloads.append(body)
        rid, method = body.get("id"), body.get("method")
        if body.get("params") == {}:
            if host != "solana-rpc.publicnode.com":
                return rpc_err(rid, -32602, "Invalid parameters: No parameters were expected")
        if host == "api.mainnet-beta.solana.com":
            h = {"x-rpc-node": "pit186", "server": "nginx"}
            return self._answer(rid, method, OFFICIAL_ID, "4.5.1", h)
        if host == "solana-rpc.publicnode.com":
            h = {"server": "cloudflare", "cf-ray": "8f00000000000000-IAD", "x-pn-region": "ash", "x-pn-datacenter": "ash1"}
            return self._answer(rid, method, SHARED_ID, "4.5.1", h)
        if host == "solana.api.pocket.network":
            it = self.pocket_reads if method == "minimumLedgerSlot" else self.pocket_iter
            return self._answer(rid, method, next(it), next(self.pocket_versions), {"server": "nginx"})
        if host == "solana.drpc.org":
            return httpx.Response(400, json={"error": {"message": "chain is not available on free plan, please upgrade to paid plan"}},
                                  headers={"server": "cloudflare", "cf-ray": "x"})
        if host == "rpc.ankr.com":
            return httpx.Response(403, text='{"error":"API key is not allowed to access blockchain"}')
        if host == "solana.api.onfinality.io":
            return httpx.Response(429, text="Too many requests, please use an API key")
        return httpx.Response(404)

    def _batch(self, host: str, body: list[dict]) -> httpx.Response:
        self.rpc_payloads += body
        if host == "solana.api.pocket.network":
            return rpc_err(None, -32600, "invalid request: solana: missing or empty method field", 400)
        node = OFFICIAL_ID if host == "api.mainnet-beta.solana.com" else next(self.pn_iter)
        return httpx.Response(200, json=[self._answer(c["id"], c["method"], node, "4.5.1", {}).json() for c in body])

    def _answer(self, rid, method, identity, version, headers) -> httpx.Response:
        if method == "getIdentity":
            return rpc_ok(rid, {"identity": identity}, headers)
        if method == "getVersion":
            return rpc_ok(rid, {"solana-core": version, "feature-set": 1114245175}, headers)
        if method == "getSlot":
            return rpc_ok(rid, 330_000_000, headers)
        if method == "minimumLedgerSlot":
            return rpc_ok(rid, SLOTS[next(self.pn_reads) if identity == SHARED_ID else identity], headers)
        if method == "getClusterNodes":
            return rpc_ok(rid, CLUSTER, headers)
        if method == "getVoteAccounts":
            votes = [{"nodePubkey": k, "activatedStake": v} for k, v in self.stakes.items()]
            return rpc_ok(rid, {"current": votes, "delinquent": []}, headers)
        return rpc_err(rid, -32601, "Method not found")

    # -- DoH ---------------------------------------------------------------
    def _doh(self, req: httpx.Request) -> httpx.Response:
        q = parse_qs(urlsplit(str(req.url)).query)
        name, rtype = q["name"][0], q["type"][0]
        answers = []
        if rtype == "A" and name in DNS_A:
            answers = [{"name": name, "type": 1, "data": ip} for ip in DNS_A[name]]
        elif rtype == "TXT" and name.endswith(".origin.asn.cymru.com"):
            ip = ".".join(reversed(name.removesuffix(".origin.asn.cymru.com").split(".")))
            if ip in IP_INFO:
                asn, prefix, _, _, cc = IP_INFO[ip]
                answers = [{"type": 16, "data": f'"{asn} | {prefix} | {cc} | ripencc | 2010-01-01"'}]
        elif rtype == "TXT" and name.endswith(".asn.cymru.com"):
            asn = int(name.split(".")[0][2:])
            if asn in ASN_NAMES:
                answers = [{"type": 16, "data": f'"{asn} | US | arin | 2010-01-01 | {ASN_NAMES[asn]}, US"'}]
        return httpx.Response(200, json={"Status": 0, "Answer": answers})

    # -- lookups -------------------------------------------------------------
    def _ripe(self, req: httpx.Request) -> httpx.Response:
        path = urlsplit(str(req.url)).path
        res = parse_qs(urlsplit(str(req.url)).query)["resource"][0]
        if "network-info" in path:
            if res in IP_INFO:
                asn, prefix, *_ = IP_INFO[res]
                return httpx.Response(200, json={"data": {"asns": [str(asn)], "prefix": prefix}})
            return httpx.Response(200, json={"data": {"asns": [], "prefix": None}})
        if "as-overview" in path:
            asn = int(res[2:])
            return httpx.Response(200, json={"data": {"holder": ASN_NAMES.get(asn)}})
        return httpx.Response(404)

    def _ipapi(self, req: httpx.Request) -> httpx.Response:
        ip = urlsplit(str(req.url)).path.rsplit("/", 1)[-1]
        if ip not in IP_INFO:
            return httpx.Response(200, json={"status": "fail", "message": "private range"})
        asn, _, name, city, cc = IP_INFO[ip]
        return httpx.Response(200, json={"status": "success", "countryCode": cc, "city": city,
                                         "as": f"AS{asn} {name}", "org": name, "hosting": True})

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        host = req.url.host
        if host in ("cloudflare-dns.com", "dns.google"):
            return self._doh(req)
        if host == "stat.ripe.net":
            return self._ripe(req)
        if host == "ip-api.com":
            return self._ipapi(req)
        return self._rpc(host, req)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


WORLD_CONFIG = {
    "version": 1,
    "defaults": {"samples": 20, "interval_ms": 0, "version_samples": 6},
    "failover": {"primary": "publicnode", "backups": ["pocket", "official"]},
    "endpoints": [
        {"name": "official", "url": "https://api.mainnet-beta.solana.com"},
        {"name": "publicnode", "url": "https://solana-rpc.publicnode.com"},
        {"name": "pocket", "url": "https://solana.api.pocket.network"},
        {"name": "drpc", "url": "https://solana.drpc.org"},
        {"name": "ankr", "url": "https://rpc.ankr.com/solana"},
        {"name": "onfinality", "url": "https://solana.api.onfinality.io/public"},
    ],
}
