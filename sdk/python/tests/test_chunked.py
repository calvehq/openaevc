"""Chunked upload/download helpers: cross-SDK golden manifest and a streamed round trip."""
import io
import json
import pathlib
import unittest

from openaevc import chunked
from openaevc.canonical import decode, encode
from openaevc.crypto import b64url, from_b64url, sha256

FIX = pathlib.Path(__file__).resolve().parents[3] / "fixtures" / "canonical" / "chunked.json"


def golden_content(n: int) -> bytes:
    return bytes((i * 7 + 3) % 256 for i in range(n))


class Golden(unittest.TestCase):
    def test_manifest_matches_the_rust_builder(self):
        g = json.loads(FIX.read_text())
        data = golden_content(g["total_length"])
        digest, _, chunks = chunked.plan(g["namespace"], g["creator"], lambda o, n: data[o:o + n],
                                         g["total_length"], g["chunk_size"], g["media_type"])
        self.assertEqual(chunks, g["chunks"])
        self.assertEqual(digest, g["manifest"])


class FakeRuntime:
    """Just enough of the runtime's staging and paging contract, in memory."""

    def __init__(self, page=2):
        self.objects, self.page, self.session = {}, page, None

    def command(self, body):
        t = body["type"]
        if t == "BeginUpload":
            m = body["manifest"]
            self.objects[m["digest"]] = from_b64url(m["bytes"])
            self.session = m["digest"]
            return {"result": {"state": "STAGING"}}
        if t == "PutStagedChunk":
            data = from_b64url(body["bytes"])
            self.objects[sha256(data)] = data
            return {"result": {}}
        if t == "FinalizeUpload":
            return {"result": {"state": "FINALIZED"}}
        raise AssertionError(t)

    def manifest(self, d):
        return decode(self.objects[d])["body"]

    def query(self, body):
        m = self.manifest(body["manifest"])
        start = body.get("after", -1) + 1
        if body["type"] == "GetUpload":
            missing = [i for i, c in enumerate(m["chunks"]) if c not in self.objects]
            return {"missing": missing, "next": None}
        idx = list(range(start, min(start + self.page, len(m["chunks"]))))
        chunks = [{"index": i, "digest": m["chunks"][i],
                   "length": min(m["chunk_size"], m["total_length"] - i * m["chunk_size"])} for i in idx]
        nxt = idx[-1] if idx and idx[-1] + 1 < len(m["chunks"]) else None
        return {"chunks": chunks, "content_digest": m["content_digest"], "next": nxt}

    def get_object(self, d):
        return self.objects[d]


class Client:
    def __init__(self, rt):
        self.rt = rt
        self.session = type("S", (), {"namespace": "ns_agaqaaaaaaaaaaaaaaaaaaaaaa", "principal": "pri_agaqaaaaaaaaaaaaaaaaaaaaaa"})()

    def command(self, b):
        return self.rt.command(b)

    def query(self, b):
        return self.rt.query(b)

    def get_object(self, d):
        return self.rt.get_object(d)


def _written(d, data):
    """A closed file in `d` holding `data` (Windows cannot reopen an open NamedTemporaryFile)."""
    import os
    path = os.path.join(d, "blob")
    with open(path, "wb") as f:
        f.write(data)
    return path


class RoundTrip(unittest.TestCase):
    def test_upload_then_download_streams_and_verifies(self):
        import tempfile
        data = golden_content(3 * 65536 + 11)
        with tempfile.TemporaryDirectory() as d:
            path = _written(d, data)
            c = Client(FakeRuntime())
            m = chunked.upload_file(c, path, chunk_size=65536)
        out = io.BytesIO()
        self.assertEqual(chunked.download(c, m, out), sha256(data))
        self.assertEqual(out.getvalue(), data)

    def test_a_corrupted_chunk_is_refused(self):
        import tempfile
        data = golden_content(2 * 65536)
        with tempfile.TemporaryDirectory() as d:
            path = _written(d, data)
            rt = FakeRuntime()
            c = Client(rt)
            m = chunked.upload_file(c, path, chunk_size=65536)
        first = rt.manifest(m)["chunks"][0]
        env = decode(rt.objects[first])
        env["body"]["data"] = b64url(b"x" * 65536)
        rt.objects[first] = encode(env)  # same key, wrong bytes: content digest no longer matches
        with self.assertRaises(ValueError):
            chunked.download(c, m, io.BytesIO())


class BadIndex(unittest.TestCase):
    def test_an_out_of_range_missing_index_is_refused(self):
        import tempfile
        rt = FakeRuntime()
        rt.query = lambda body: {"missing": [99], "next": None}
        with tempfile.TemporaryDirectory() as d:
            path = _written(d, golden_content(65536))
            with self.assertRaises(ValueError):
                chunked.upload_file(Client(rt), path, chunk_size=65536)


if __name__ == "__main__":
    unittest.main()
