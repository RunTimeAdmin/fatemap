"""The Dec 27 review: gzip replies in parts or cut short, and private files that replace a readable one."""

from __future__ import annotations

import gzip
import os
import stat

import httpx
import pytest

from fatemap.fetch import SMALL, BadReply, fetch
from fatemap.snapshot import write_private

TEXT = b'{"jsonrpc":"2.0","id":1,"result":"' + os.urandom(3000).hex().encode() + b'"}'
WHOLE = gzip.compress(TEXT)
PARTS = gzip.compress(TEXT[:900]) + gzip.compress(TEXT[900:])


class Pieces(httpx.SyncByteStream):
    def __init__(self, body, size):
        self.body, self.size = body, size

    def __iter__(self):
        for i in range(0, len(self.body), self.size):
            yield self.body[i:i + self.size]


def get(body, size=1 << 16):
    transport = httpx.MockTransport(
        lambda r: httpx.Response(200, headers={"content-encoding": "gzip"}, stream=Pieces(body, size)))
    with httpx.Client(transport=transport) as http:
        return fetch(http, "GET", "https://a.test", timeout=5).content


@pytest.mark.parametrize("size", [1, 7, 1 << 16])
@pytest.mark.parametrize("body", [WHOLE, PARTS, WHOLE + b"\0" * 16, PARTS + b"\0" * 16], ids=["one", "two", "one-padded", "two-padded"])
def test_every_gzip_part_is_read(body, size):
    assert get(body, size) == TEXT


@pytest.mark.parametrize("size", [1, 1 << 16])
@pytest.mark.parametrize("body", [WHOLE[:len(WHOLE) // 2], WHOLE[:-8], PARTS[:-1]], ids=["half", "no-checksum", "second-part"])
def test_gzip_cut_short_is_refused(body, size):
    with pytest.raises(BadReply, match="cut short"):
        get(body, size)


def test_later_parts_count_toward_the_limit():
    with pytest.raises(BadReply, match="larger than 1 MB"):
        get(gzip.compress(b"") + gzip.compress(b"a" * (SMALL + 1)))
    assert len(get(gzip.compress(b"a" * 10) + gzip.compress(b"a" * (SMALL - 10)))) == SMALL


def test_empty_body_marked_gzip_is_still_an_empty_reply():
    assert get(b"") == b""


@pytest.mark.skipif(os.name != "posix", reason="Windows ignores the mode")
def test_replacing_a_readable_file_makes_it_private(tmp_path):
    path = tmp_path / "s.json"
    path.write_text("a much longer old text")
    path.chmod(0o644)
    write_private(path, "new")
    assert path.read_text() == "new" and stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="Windows ignores the mode")
def test_devices_keep_their_mode(monkeypatch):
    changed = []
    monkeypatch.setattr(os, "fchmod", lambda fd, mode: changed.append(mode))  # as root the real one would do damage
    write_private(os.devnull, "x")
    assert changed == []
