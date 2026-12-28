"""report --format json --sign."""

import base64
import copy
import json
import shutil
import subprocess
from datetime import UTC, datetime

import pytest
from evmworld import CLOUDFLARE, CLOUDFLARE2, HETZNER, EvmWorld, Provider, evm_config, evm_probe
from fakeworld import WORLD_CONFIG, FakeWorld

import fatemap.attest as attest_mod
import fatemap.cli as cli
from fatemap.attest import KEY_ENV, Signer, SigningError, attest, canonical, verify
from fatemap.config import parse_config
from fatemap.exitcodes import ExitCode
from fatemap.probe import run_probe
from fatemap.redact import Redactor
from fatemap.snapshot import save

pytest.importorskip("cryptography")
SEED = base64.b64encode(bytes(range(32))).decode()
SECRET = "k3y-9f8e7d6c5b4a"


@pytest.fixture
def solana_snap():
    cfg = parse_config(copy.deepcopy(WORLD_CONFIG))
    return run_probe(cfg, http=FakeWorld().client(), sleep=lambda s: None)


@pytest.fixture
def signer():
    return Signer.from_text(SEED)


def cli_sign(tmp_path, monkeypatch, snap, *extra, key=SEED):
    path, out = tmp_path / "s.json", tmp_path / "signed.json"
    path.write_text(json.dumps(snap), encoding="utf-8")
    if key is None:
        monkeypatch.delenv(KEY_ENV, raising=False)
    else:
        monkeypatch.setenv(KEY_ENV, key)
    rc = cli.main(["report", "--snapshot", str(path), "--format", "json", "--sign", "--out", str(out), *extra])
    return rc, out


def test_document(solana_snap, signer):
    doc = attest(solana_snap, Redactor([]), signer, now=lambda: datetime(2026, 12, 28, 12, tzinfo=UTC))
    assert doc["schema_version"] == "fatemap.attestation.v1"
    assert doc["generated_at"] == "2026-12-28T12:00:00Z" and doc["probed_at"]["started"]
    assert (doc["chain"], doc["chains"]) == ("solana", ["solana"])
    assert (doc["exit_code"], doc["fail_on"]) == (1, "confirmed_shared_node")
    assert {"shared_node", "shared_asn"} >= {f["type"] for f in doc["shared_fate_findings"]} != set()
    assert {20326, 13335, 24940} <= set(doc["asn_set"]) and doc["asn_set"] == sorted(doc["asn_set"])
    assert doc["incident_matches"][0]["asn"] == 20326
    assert doc["report"]["score"]["heuristic"] == "fatemap v0.1"  # the label travels with the number
    assert "score" not in doc
    assert verify(json.loads(json.dumps(doc)), signer.public_key)


def test_no_hosts_and_no_guessable_ids(solana_snap, signer):
    doc = attest(solana_snap, Redactor([]), signer)
    raw = json.dumps(doc)
    for ep in solana_snap["endpoints"]:
        assert ep["host"] not in raw
        import hashlib
        assert hashlib.sha256(ep["host"].encode()).hexdigest() not in raw
    ids = [e["id"] for e in doc["endpoints_hashed"]]
    assert len(set(ids)) == len(solana_snap["endpoints"])
    assert ids == [e["id"] for e in attest(solana_snap, Redactor([]), signer)["endpoints_hashed"]]
    other = Signer(bytes(32))
    assert not set(ids) & {e["id"] for e in attest(solana_snap, Redactor([]), other)["endpoints_hashed"]}


def test_cdn_overlap_and_several_chains(signer):
    w = EvmWorld(a=Provider(CLOUDFLARE), b=Provider(CLOUDFLARE2), c=Provider(HETZNER))
    doc = attest(evm_probe(w, evm_config(w, solana=True)), Redactor([]), signer)
    assert doc["cdn_overlap"] == [{"asn": 13335, "endpoints": ["a", "b"]}]
    assert doc["chain"] == "multiple" and doc["chains"] == ["base", "solana"]
    assert doc["shared_fate_findings"][0]["chain"] == "base"
    assert doc["exit_code"] == ExitCode.PARTIAL


@pytest.mark.parametrize("change", [
    lambda d: d.update(exit_code=0), lambda d: d["report"]["score"].update(value=100), lambda d: d.update(extra=1),
    lambda d: d.pop("fail_on"), lambda d: d["signature"].update(value="AAAA"), lambda d: d["signature"].update(algorithm="none"),
    lambda d: d.pop("signature"),
])
def test_any_change_breaks_the_signature(solana_snap, signer, change):
    doc = attest(solana_snap, Redactor([]), signer)
    change(doc)
    assert not verify(doc, signer.public_key)


def test_another_key_doesnt_verify(solana_snap, signer):
    doc = attest(solana_snap, Redactor([]), signer)
    assert not verify(doc, Signer(bytes(32)).public_key)
    assert not verify(doc, "junk")


# ------------------------------------------------------------ nothing is signed over a leak


def test_masking_runs_before_signing(solana_snap, signer, monkeypatch):
    order = []
    red = Redactor([SECRET])
    for name in ("deep", "check", "assert_clean"):
        real = getattr(Redactor, name)
        monkeypatch.setattr(Redactor, name, lambda self, x, _r=real, _n=name: order.append(_n) or _r(self, x))
    real_sign = Signer.sign
    monkeypatch.setattr(Signer, "sign", lambda self, data: order.append("sign") or real_sign(self, data))
    attest(solana_snap, red, signer)
    assert order.count("sign") == 1 and order[-1] == "sign"
    assert {"deep", "check", "assert_clean"} <= set(order[:-1])


@pytest.mark.parametrize("leak", [f"refused key {SECRET}", "see https://x.example/?api-key=abcdef123456", "Bearer abcdefgh12345678"])
def test_leak_refuses_with_exit_2_and_writes_nothing(tmp_path, monkeypatch, capsys, solana_snap, leak):
    solana_snap["endpoints"][3]["errors"][0]["message"] = leak
    monkeypatch.setenv("MY_URL", f"https://x.example/{SECRET}")
    cfg = tmp_path / "e.yaml"
    cfg.write_text("endpoints: [{name: x, url: '${MY_URL}'}]", encoding="utf-8")
    monkeypatch.setattr(Signer, "sign", lambda *a: pytest.fail("signed a leak"))
    rc, out = cli_sign(tmp_path, monkeypatch, solana_snap, "--config", str(cfg))
    said = capsys.readouterr()
    assert rc == ExitCode.FAILED and not out.exists()
    assert "refusing to sign" in said.out and leak not in said.out + said.err and SECRET not in said.out + said.err


def test_leak_that_masking_misses_is_still_caught(solana_snap, signer, monkeypatch):
    """The last check stands on its own, should deep() ever let something through."""
    solana_snap["endpoints"][0]["name"] = f"node-{SECRET}"
    red = Redactor([SECRET])
    monkeypatch.setattr(red, "deep", lambda obj: obj)
    monkeypatch.setattr(Signer, "sign", lambda *a: pytest.fail("signed a leak"))
    with pytest.raises(RuntimeError, match="redaction failure"):
        attest(solana_snap, red, signer)


@pytest.mark.parametrize("redact", [False, None])
def test_unmasked_or_old_snapshot_is_refused(tmp_path, monkeypatch, solana_snap, redact):
    if redact is None:
        del solana_snap["settings"]["redact"]
    else:
        solana_snap["settings"]["redact"] = redact
    rc, out = cli_sign(tmp_path, monkeypatch, solana_snap)
    assert rc == ExitCode.FAILED and not out.exists()


def test_the_signing_key_is_a_secret_too(tmp_path, monkeypatch, capsys, solana_snap):
    solana_snap["probe_location"] = SEED
    rc, out = cli_sign(tmp_path, monkeypatch, solana_snap)
    assert rc == ExitCode.FAILED and not out.exists() and SEED not in "".join(capsys.readouterr())


# ------------------------------------------------------------ command line and keys


def test_cli_happy_path(tmp_path, monkeypatch, capsys, solana_snap, signer):
    rc, out = cli_sign(tmp_path, monkeypatch, solana_snap)
    assert rc == ExitCode.CLEAN
    text = out.read_text(encoding="utf-8")
    assert verify(json.loads(text), signer.public_key) and SEED not in text
    assert signer.public_key in capsys.readouterr().err.replace("\n", "")
    assert cli.main(["report", "--snapshot", str(tmp_path / "s.json"), "--format", "json", "--sign"]) == 0
    assert verify(json.loads(capsys.readouterr().out), signer.public_key)  # stdout is nothing but JSON


def test_a_probe_with_a_key_can_be_signed(tmp_path, monkeypatch, signer):
    """End to end: the provider echoes the key, probe masks it, and the masked snapshot signs."""
    monkeypatch.setenv("KEY_URL", f"https://a.example/{SECRET}")
    w = EvmWorld(a=Provider(HETZNER, client=f"gw/{SECRET}"))
    cfg = evm_config(w, endpoints=[{"name": "a", "url": "${KEY_URL}", "chain": "base"}])
    red = Redactor(cfg.secrets)
    save(evm_probe(w, cfg), tmp_path / "p.json", red)
    doc = attest(json.loads((tmp_path / "p.json").read_text(encoding="utf-8")), red, signer)
    assert SECRET not in json.dumps(doc) and verify(doc, signer.public_key)


@pytest.mark.parametrize("key", [None, "", "short", "AAAA", SECRET, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"])
def test_bad_key(tmp_path, monkeypatch, capsys, solana_snap, key):
    rc, out = cli_sign(tmp_path, monkeypatch, solana_snap, key=key)
    said = capsys.readouterr().out
    assert rc == ExitCode.FAILED and not out.exists() and KEY_ENV in said.replace("\n", "")
    assert not key or key not in said


def test_pem_key_is_the_same_key(signer):
    from cryptography.hazmat.primitives import serialization as s
    pem = signer._key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode()
    assert Signer.from_text(pem).public_key == Signer.from_text(pem.replace("\n", "\\n")).public_key == signer.public_key
    assert pem.split("\n")[1] in attest_mod.key_secrets(pem)


@pytest.mark.parametrize("args", [["--format", "md"], ["--format", "json", "--show-hosts"]])
def test_flags_that_dont_go_with_sign(tmp_path, monkeypatch, solana_snap, args):
    monkeypatch.setenv(KEY_ENV, SEED)
    (tmp_path / "s.json").write_text(json.dumps(solana_snap), encoding="utf-8")
    assert cli.main(["report", "--snapshot", str(tmp_path / "s.json"), "--sign", *args]) == ExitCode.FAILED


def test_missing_package(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "cryptography.hazmat.primitives.asymmetric", None)
    with pytest.raises(SigningError, match=r"fatemap\[sign\]"):
        Signer.from_text(SEED)


# ------------------------------------------------------------ canonical form


def test_numbers_are_portable():
    p = attest_mod._portable({"a": 1.0, "b": 1 / 3, "c": 1e-7, "d": 2**64 - 1, "e": True, "f": -0.0, "g": 1e300})
    assert canonical(p)[:47] == b'{"a":1,"b":0.3333,"c":0,"d":"18446744073709551615"'[:47]
    assert p["e"] is True and p["f"] == 0 and isinstance(p["g"], str)
    with pytest.raises(SigningError):
        attest_mod._portable([float("nan")])


JS = """
const c = require('crypto'), d = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const sig = d.signature; delete d.signature;
const canon = v => Array.isArray(v) ? '[' + v.map(canon).join(',') + ']' : v && typeof v === 'object'
  ? '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}' : JSON.stringify(v);
const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(sig.public_key, 'base64')]);
const key = c.createPublicKey({ key: spki, format: 'der', type: 'spki' });
console.log(c.verify(null, Buffer.from(canon(d)), key, Buffer.from(sig.value, 'base64')));
"""


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_javascript_reads_the_same_bytes(solana_snap, signer):
    solana_snap["endpoints"][0]["name"] = 'zürich "é" \\ 😀 \u007f\ufb33'
    solana_snap["request_budget"]["by_endpoint"] = {"😀": 1.5, "\ufb33": 0.0001, "é": 2**60, "a": 1e21, "1": 12345.6789}
    doc = attest(solana_snap, Redactor([]), signer)
    r = subprocess.run(["node", "-e", JS], input=json.dumps(doc), capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert r.stdout.strip() == "true", r.stderr
