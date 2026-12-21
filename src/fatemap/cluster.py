"""Layer 2: turn a node identity into an advertised location via getClusterNodes."""

from __future__ import annotations

from dataclasses import dataclass, field

from .rpc import RpcClient


def split_host_port(addr: str | None) -> tuple[str | None, int | None]:
    """'1.2.3.4:8001' -> ('1.2.3.4', 8001); '[2001:db8::1]:8001' -> ('2001:db8::1', 8001)."""
    if not addr:
        return None, None
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port.isdigit() else None
    if addr.count(":") == 1:
        host, port = addr.split(":")
        return host, int(port) if port.isdigit() else None
    return addr, None  # bare IPv6 or bare IPv4


@dataclass
class ClusterIndex:
    source: str | None = None
    nodes: dict[str, dict] = field(default_factory=dict)
    error: str | None = None

    @property
    def node_count(self) -> int:
        return len(self.nodes)

    @property
    def rpc_advertised(self) -> int:
        return sum(1 for n in self.nodes.values() if n.get("rpc"))

    def lookup(self, identity: str) -> dict | None:
        node = self.nodes.get(identity)
        if node is None:
            return None
        gossip_ip, _ = split_host_port(node.get("gossip"))
        rpc_ip, _ = split_host_port(node.get("rpc"))
        return {
            "in_cluster": True,
            "gossip": node.get("gossip"),
            "gossip_ip": gossip_ip,
            "rpc": node.get("rpc"),
            "rpc_ip": rpc_ip,
            "tpu": node.get("tpu"),
            "version": node.get("version"),
            "featureSet": node.get("featureSet"),
            "clientId": node.get("clientId"),
            "shredVersion": node.get("shredVersion"),
        }


def fetch_cluster(clients: list[RpcClient], preferred: str | None = None) -> ClusterIndex:
    """Call getClusterNodes once. Try the preferred endpoint first, then the rest."""
    ordered = sorted(clients, key=lambda c: 0 if c.endpoint.name == preferred else 1)
    errors = []
    for c in ordered:
        r = c.call("getClusterNodes")
        nodes = {n["pubkey"]: n for n in r.result if isinstance(n, dict) and isinstance(n.get("pubkey"), str)} \
            if r.ok and isinstance(r.result, list) else {}
        if nodes:  # an empty list would make every node look hidden
            return ClusterIndex(source=c.endpoint.name, nodes=nodes)
        errors.append(f"{c.endpoint.name}: {r.error_message or ('empty node list' if r.ok else r.http_status)}")
    return ClusterIndex(error="; ".join(errors) or "no endpoints")
