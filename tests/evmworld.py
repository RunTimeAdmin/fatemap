"""Mock EVM providers on top of the offline internet in fakeworld.py."""

from __future__ import annotations

import json

import httpx
from fakeworld import DNS_A, IP_INFO, FakeWorld, rpc_err, rpc_ok

from fatemap.config import parse_config
from fatemap.probe import run_probe

GETH, RETH = "Geth/v1.16.7-stable/linux-amd64/go1.24", "reth/v1.9.3-abc/x86_64-unknown-linux-gnu"


class Provider:
    """One EVM endpoint. Change an attribute to make it misbehave; every attribute may be a function of the call number."""

    def __init__(self, ip: str, **kw):
        self.ip = ip
        self.chain_id = 8453
        self.height = lambda n: 40_000_000 + n
        self.client = GETH
        self.syncing = False
        self.batch: dict | None = {}  # what batches answer differently; None = refuses batches
        self.status = 200
        self.headers: dict[str, str] = {"server": "nginx"}
        self.calls = 0
        self.__dict__.update(kw)

    def value(self, method: str, over: dict):
        key = {"eth_chainId": "chain_id", "eth_blockNumber": "height", "web3_clientVersion": "client", "eth_syncing": "syncing"}[method]
        v = over.get(key, getattr(self, key))
        v = v(self.calls) if callable(v) else v
        return hex(v) if isinstance(v, int) and not isinstance(v, bool) else v

    def reply(self, body) -> httpx.Response:
        self.calls += 1
        if self.status != 200:
            return httpx.Response(self.status, text="no")
        if isinstance(body, list):
            if self.batch is None:
                return rpc_err(None, -32600, "batches are not supported", 400)
            return httpx.Response(200, json=[self._one(c, self.batch) for c in body], headers=self.headers)
        return httpx.Response(200, json=self._one(body, {}), headers=self.headers)

    def _one(self, call: dict, over: dict) -> dict:
        v = self.value(call["method"], over)
        return (rpc_err(call["id"], -32601, "method not available") if v is None else rpc_ok(call["id"], v)).json()


class EvmWorld(FakeWorld):
    def __init__(self, **providers: Provider):
        super().__init__()
        self.providers = {f"{name.replace('_', '-')}.example": p for name, p in providers.items()}

    def _rpc(self, host, req):
        if host not in self.providers:
            return super()._rpc(host, req)
        body = json.loads(req.content)
        self.rpc_payloads += body if isinstance(body, list) else [body]
        return self.providers[host].reply(body)

    def _doh(self, req):
        extra = {h: [p.ip] for h, p in self.providers.items()}
        DNS_A.update(extra)
        try:
            return super()._doh(req)
        finally:
            for h in extra:
                DNS_A.pop(h)


HETZNER, VELIA, TERASWITCH, CLOUDFLARE, CLOUDFLARE2 = "5.9.10.11", "85.195.124.121", "208.91.111.195", "104.20.24.117", "172.66.150.162"
assert {HETZNER, VELIA, TERASWITCH, CLOUDFLARE, CLOUDFLARE2} <= IP_INFO.keys()


def evm_config(world: EvmWorld, chain: str = "base", solana: bool = False, **sections):
    eps = [{"name": h.split(".")[0], "url": f"https://{h}/rpc", "chain": chain} for h in world.providers]
    if solana:
        eps.append({"name": "official", "url": "https://api.mainnet-beta.solana.com"})
    sections["defaults"] = {"samples": 20, "interval_ms": 0, **sections.get("defaults", {})}
    return parse_config({"version": 1, "endpoints": sections.pop("endpoints", eps), **sections})


def evm_probe(world: EvmWorld, cfg=None, **kw):
    return run_probe(cfg or evm_config(world), http=world.client(), sleep=lambda s: None, **kw)


def kinds(snap: dict) -> dict[str, dict]:
    return {f["type"]: f for f in snap["findings"]}
