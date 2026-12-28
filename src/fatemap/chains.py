"""Which chains FateMap knows, and what a chain adapter has to do.

Everything that isn't chain-specific (DNS, ASN lookups, CDN detection, the incident list, scoring, redaction)
lives outside the adapters and is the same for every chain.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from .asn import AsnResolver
from .config import Defaults, Endpoint
from .rpc import RpcClient


@dataclass
class Job:
    """One endpoint on its way through a run."""

    endpoint: Endpoint
    client: RpcClient
    record: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.record.get("status") == "ok"


@dataclass
class Tools:
    """What an adapter may use besides its own RPC client."""

    settings: Defaults
    sleep: Callable[[float], None]
    asn: AsnResolver
    clues: Callable[[dict[str, str]], list[dict[str, str]]]
    progress: Callable[[str], None]


class ChainAdapter(Protocol):
    methods: frozenset[str]  # the only RPC methods its clients may send

    def sample(self, job: Job, tools: Tools) -> dict[str, Any]:
        """Question one endpoint. Returns its record; `_headers` holds the reply headers, for CDN detection."""

    def compare(self, jobs: list[Job], tools: Tools) -> None:
        """Runs once, after every endpoint was sampled: anything that needs them side by side."""

    def locate(self, jobs: list[Job], tools: Tools) -> None:
        """Runs once, after front doors are resolved: put the nodes behind each endpoint on a network, if possible."""


def adapter_for(chain: str) -> str:
    """'solana' or 'evm': which adapter handles this chain."""
    return "solana" if chain == "solana" else "evm"


def chain_label(ep: Endpoint | dict) -> str:
    """The chain an endpoint is meant to serve. Endpoints back each other up only when this matches.

    Snapshots saved before EVM support have no chain: they are Solana.
    """
    chain, chain_id = (ep.get("chain") or "solana", ep.get("chain_id")) if isinstance(ep, dict) else (ep.chain, ep.chain_id)
    return f"evm:{chain_id}" if chain == "evm" and chain_id else chain


