"""Signed JSON: the redacted report, its key facts at the top level, and an Ed25519 signature over both.

What the signature proves: whoever holds the key signed exactly this document. It doesn't prove the readings are
true, and it can't tell that a snapshot file was edited before it was signed.

What is signed: the document without its `signature` member, as canonical JSON (RFC 8785, "JCS"). Any language can
rebuild those bytes from the parsed JSON, because numbers are kept to forms every JSON library writes the same way.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from .chains import chain_label
from .config import FAIL_ON_LEVELS
from .graph import asn_deps, exit_code
from .redact import Redactor
from .report import shareable

SCHEMA_VERSION = "fatemap.attestation.v1"
KEY_ENV = "FATEMAP_SIGNING_KEY"
SAFE_INT = 2**53 - 1  # JavaScript rounds anything larger

SHARED_TYPES = ("shared_node", "shared_asn", "shared_ws_asn", "shared_metro", "shared_fingerprint")


class SigningError(ValueError):
    """Can't sign: no usable key, no crypto package, or a snapshot that isn't fit to sign."""


def _ed25519() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError:
        raise SigningError("signing needs one more package. Install it with: pip install 'fatemap[sign]'") from None
    return ed25519


class Signer:
    def __init__(self, seed: bytes):
        self._key = _ed25519().Ed25519PrivateKey.from_private_bytes(seed)
        # Its own key, so the endpoint IDs give nothing away about the signing key.
        self._id_key = hmac.new(seed, b"fatemap endpoint id v1", hashlib.sha256).digest()
        self.public_key = base64.b64encode(self._key.public_key().public_bytes_raw()).decode()

    @classmethod
    def from_text(cls, text: str) -> Signer:
        """A 32-byte seed in base64, or an unencrypted Ed25519 private key in PEM form."""
        ed25519 = _ed25519()
        bad = SigningError(f"{KEY_ENV} must hold an Ed25519 private key: 32 bytes in base64, or a PEM file's text")
        text = text.strip().replace("\\n", "\n")
        if text.startswith("-----BEGIN"):
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            try:
                key = load_pem_private_key(text.encode(), password=None)
            except Exception:  # its message could quote the key
                raise bad from None
            if not isinstance(key, ed25519.Ed25519PrivateKey):
                raise bad
            return cls(key.private_bytes_raw())
        try:
            seed = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            raise bad from None
        if len(seed) != 32:
            raise bad
        return cls(seed)

    def endpoint_id(self, chain: str, host: str) -> str:
        """The same endpoint always gets the same ID from the same key.

        Keyed, because a plain hash of a hostname can be undone by hashing a list of known providers.
        """
        msg = json.dumps([chain, host.lower()]).encode()
        return "hmac-sha256:" + hmac.new(self._id_key, msg, hashlib.sha256).hexdigest()

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self._key.sign(data)).decode()


def key_text() -> str:
    text = os.environ.get(KEY_ENV, "")
    if not text.strip():
        raise SigningError(f"--sign needs a private key in the environment variable {KEY_ENV}")
    return text


def key_secrets(text: str) -> list[str]:
    """The key itself is a secret too: whole, and line by line for PEM."""
    return [text.strip(), *(line for line in text.replace("\\n", "\n").split("\n") if line and not line.startswith("-----"))]


def _portable(obj: Any) -> Any:
    """Numbers that every JSON library writes alike: whole ones up to 2^53, others to four decimals."""
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise SigningError("refusing to sign: the snapshot holds a number that isn't valid JSON")
        obj = round(obj, 4)
        if obj != int(obj):
            return obj
        obj = int(obj)
    if isinstance(obj, int) and not isinstance(obj, bool):
        return obj if abs(obj) <= SAFE_INT else str(obj)
    if isinstance(obj, list):
        return [_portable(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _portable(v) for k, v in obj.items()}
    return obj


def canonical(obj: Any) -> bytes:
    """RFC 8785 for what _portable() lets through: no spaces, keys sorted by UTF-16 code unit, UTF-8."""
    def ordered(x: Any) -> Any:
        if isinstance(x, dict):
            return {k: ordered(x[k]) for k in sorted(x, key=lambda k: k.encode("utf-16-be"))}
        return [ordered(v) for v in x] if isinstance(x, list) else x
    return json.dumps(ordered(obj), ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def _facts(snap: dict, count_front: bool) -> dict[str, Any]:
    eps, findings = snap["endpoints"], snap["findings"]
    chains = list(dict.fromkeys(chain_label(e) for e in eps))
    chain_of = {e["name"]: chain_label(e) for e in eps}
    asns = {a for e in eps for a in asn_deps(e, count_front)}
    asns |= {((e.get("ws") or {}).get("network") or {}).get("asn") for e in eps} - {None}
    cdn: dict[int, list[str]] = {}
    for e in eps:
        fd = e.get("front_door") or {}
        for asn in fd.get("asns", []) if fd.get("cdn_front") else []:
            cdn.setdefault(asn, []).append(e["name"])
    return {
        "chain": chains[0] if len(chains) == 1 else "multiple",
        "chains": chains,
        "shared_fate_findings": [
            {"chain": chain_of.get((f.get("endpoints") or [""])[0]),
             **{k: f[k] for k in ("level", "type", "endpoints", "asn", "org", "identity", "metro", "detail") if k in f}}
            for f in findings if f["type"] in SHARED_TYPES],
        "asn_set": sorted(asns),
        "cdn_overlap": [{"asn": asn, "endpoints": names} for asn, names in sorted(cdn.items()) if len(names) > 1],
        "incident_matches": [
            {"asn": f.get("asn"), "name": (f.get("incident") or {}).get("name"), "date": (f.get("incident") or {}).get("date"),
             "endpoints": f.get("endpoints"), "level": f["level"]}
            for f in findings if f["type"] == "incident_network"],
    }


def attest(snapshot: dict[str, Any], redactor: Redactor, signer: Signer,
           now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> dict[str, Any]:
    """The signed document. Raises, and so signs nothing, if anything in the snapshot looks like an unmasked secret."""
    settings = snapshot["settings"]
    if settings.get("redact") is not True:
        raise SigningError("refusing to sign: this snapshot was made with redact: false, or by an older FateMap that didn't "
                           "record it. Run probe again")
    fail_on = settings.get("fail_on")
    if fail_on not in FAIL_ON_LEVELS:
        raise SigningError("refusing to sign: the snapshot doesn't say what level it was judged at (settings.fail_on)")
    if not redactor.enabled:
        raise SigningError("refusing to sign with redaction off")
    # probe masks before it saves. If masking still finds something, the file isn't what probe wrote.
    if redactor.deep(snapshot) != snapshot:
        raise RuntimeError("refusing to sign: the snapshot holds an unmasked secret")
    hosts = [(ep["name"], chain_label(ep), ep.get("host")) for ep in snapshot["endpoints"]]
    if not all(isinstance(host, str) and host for _, _, host in hosts):
        raise SigningError("refusing to sign: the snapshot has no hostnames to make endpoint IDs from. Sign the original snapshot")

    report = redactor.deep(shareable(snapshot, show_hosts=False))
    body = _portable({
        "schema_version": SCHEMA_VERSION,
        "tool_version": snapshot.get("tool_version"),
        "generated_at": now().astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "probed_at": {"started": snapshot.get("started_at"), "finished": snapshot.get("finished_at")},
        **_facts(report, settings.get("count_front_door", True) is not False),
        "fail_on": fail_on,
        "exit_code": int(exit_code(snapshot["endpoints"], snapshot["findings"], fail_on)),
        "report": report,
    })
    redactor.check(body)
    redactor.assert_clean(json.dumps(body))
    # Added after the check: these are digests, and a short secret could turn up in one by chance.
    body["endpoints_hashed"] = [{"name": n, "chain": c, "id": signer.endpoint_id(c, h)} for n, c, h in hosts]
    body["signature"] = {"algorithm": "Ed25519", "canonicalization": "RFC8785", "public_key": signer.public_key,
                         "value": signer.sign(canonical(body))}
    return body


def verify(document: dict[str, Any], public_key: str) -> bool:
    """True if `public_key` (base64) signed this document.

    Take the public key from someone you trust. The copy inside the document only says who claims to have signed it.
    """
    from cryptography.exceptions import InvalidSignature
    body = {k: v for k, v in document.items() if k != "signature"}
    try:
        sig = document["signature"]
        if sig["algorithm"] != "Ed25519":
            return False
        key = _ed25519().Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key, validate=True))
        key.verify(base64.b64decode(sig["value"], validate=True), canonical(body))
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False
    return True
