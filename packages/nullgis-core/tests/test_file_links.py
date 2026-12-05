"""File descriptor v2 and file links (docs/relay-auth.md section 11), against
the scripted fake relay of test_relay_auth and a fake storage."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from nacl.public import PrivateKey

from nullgis_core import (
    FileLink,
    FileRef,
    InvalidFileRef,
    RelayInsecureTransportError,
    RelayPermissionError,
    RelayRateLimited,
    RelayRejected,
    RelayUnavailable,
    UnsupportedFileRef,
    download_package,
    file_ref,
    request_download,
    request_upload,
    upload_package,
)

from .test_relay_auth import FakeRelay, _pk, _session

VECTORS = json.loads((Path(__file__).parent / "vectors" / "file-ref-v2.json").read_text("utf-8"))
ORG_ID = "o" * 43
OBJECT = "Zm9vYmFyYmF6cXV4cXV1eA"
STORAGE = "https://s3.test/bucket"
EXPIRES = (datetime.now(UTC) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ── descriptor ──────────────────────────────────────────────────────
@pytest.mark.parametrize("case", VECTORS["valid"])
def test_vectors_valid(case):
    ref = file_ref.parse(case["json"])
    assert (ref.object, ref.size) == (case["object"], case["size"])
    assert ref.to_json() == case["json"]
    assert file_ref.parse(case["json"].encode()) == ref


@pytest.mark.parametrize("text", VECTORS["invalid"])
def test_vectors_invalid(text):
    with pytest.raises(InvalidFileRef) as info:
        file_ref.parse(text)
    assert not isinstance(info.value, UnsupportedFileRef)


@pytest.mark.parametrize("text", VECTORS["unsupported"])
def test_vectors_unsupported(text):
    with pytest.raises(UnsupportedFileRef):
        file_ref.parse(text)


def test_descriptor_limits():
    with pytest.raises(InvalidFileRef):
        file_ref.parse("{" + " " * 2000 + "}")
    with pytest.raises(InvalidFileRef):
        file_ref.parse(b"\xff")
    with pytest.raises(InvalidFileRef):
        FileRef(OBJECT, -1)
    with pytest.raises(UnsupportedFileRef):
        FileRef(OBJECT, 1, store="s3")


# ── fake relay and storage ──────────────────────────────────────────
class FileRelay(FakeRelay):
    def __init__(self, pk):
        super().__init__(pk)
        self.file_status = 200
        self.file_answer: dict | None = None
        self.file_bodies: list[dict] = []

    def handle(self, request):
        if "/files/" not in request.url.path:
            return super().handle(request)
        with self.lock:
            self.requests.append(request)
        if not self._authorized(request):
            return httpx.Response(401, json={})
        body = json.loads(request.content)
        self.file_bodies.append(body)
        if self.file_status != 200:
            headers = {"Retry-After": self.retry_after} if self.retry_after else {}
            return httpx.Response(self.file_status, headers=headers,
                                  json={"ok": False, "reason": self.file_answer or ""})
        if self.file_answer is not None:
            return httpx.Response(200, json=self.file_answer)
        upload = request.url.path.endswith("/upload")
        return httpx.Response(200, json={
            "ok": True, "object": OBJECT, "url": f"{STORAGE}/{OBJECT}?X-Amz-Signature=s",
            "size": body["size"] if upload else 5, "expires_at": EXPIRES})


class FakeStorage:
    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.requests: list[httpx.Request] = []
        self.status = 200
        self.body_override: bytes | None = None

    def factory(self, **kw):
        assert kw.get("follow_redirects") is False
        return httpx.Client(transport=httpx.MockTransport(self.handle), **kw)

    def handle(self, request):
        self.requests.append(request)
        if self.status != 200:
            return httpx.Response(self.status)
        key = request.url.path
        if request.method == "PUT":
            if int(request.headers["Content-Length"]) != len(request.content):
                return httpx.Response(400)
            self.objects[key] = request.content
            return httpx.Response(200)
        if key not in self.objects:
            return httpx.Response(404)
        return httpx.Response(200, content=self.body_override or self.objects[key])


@pytest.fixture
def key():
    return PrivateKey.generate()


@pytest.fixture
def relay(key):
    return FileRelay(_pk(key))


def _link(size=5, url=f"{STORAGE}/{OBJECT}?sig=1"):
    return FileLink(OBJECT, url, size, datetime.now(UTC))


# ── link requests ───────────────────────────────────────────────────
def test_request_upload(key, relay):
    link = request_upload(_session(key, relay), ORG_ID, 1234)
    assert (link.object, link.size) == (OBJECT, 1234)
    assert link.url.startswith(STORAGE)
    assert link.expires_at.tzinfo is not None
    (req,) = relay.paths("/org/", "POST")
    assert req.url.path == f"/org/{ORG_ID}/files/upload"
    assert relay.file_bodies == [{"size": 1234}]
    assert req.headers["Authorization"].startswith("Bearer ")
    assert "Signature" not in repr(link)


def test_request_download(key, relay):
    link = request_download(_session(key, relay), ORG_ID, FileRef(OBJECT, 5))
    assert (link.object, link.size) == (OBJECT, 5)
    assert relay.file_bodies == [{"object": OBJECT}]
    assert relay.paths("/org/")[0].url.path == f"/org/{ORG_ID}/files/download"


@pytest.mark.parametrize("status,reason", [(404, "files_disabled"), (404, "not_found"),
                                           (404, "unknown_org"), (413, "too_large"),
                                           (400, "invalid_request")])
def test_rejected(key, relay, status, reason):
    relay.file_status, relay.file_answer = status, reason
    with pytest.raises(RelayRejected) as info:
        request_upload(_session(key, relay), ORG_ID, 10)
    assert (info.value.status, info.value.reason) == (status, reason)


def test_not_a_member_and_quota(key, relay):
    relay.file_status = 403
    with pytest.raises(RelayPermissionError):
        request_upload(_session(key, relay), ORG_ID, 10)
    relay.file_status, relay.retry_after = 429, "3600"
    with pytest.raises(RelayRateLimited) as info:
        request_upload(_session(key, relay), ORG_ID, 10)
    assert info.value.retry_after == 3600


@pytest.mark.parametrize("answer", [
    {"ok": False},
    {"ok": True, "object": "bad/id", "url": f"{STORAGE}/x", "size": 10, "expires_at": EXPIRES},
    {"ok": True, "object": OBJECT, "url": f"{STORAGE}/x", "size": 11, "expires_at": EXPIRES},
    {"ok": True, "object": OBJECT, "url": f"{STORAGE}/x", "size": 10, "expires_at": "soon"},
    {"ok": True, "object": OBJECT, "url": "ftp://s3.test/x", "size": 10, "expires_at": EXPIRES},
    {"ok": True, "object": OBJECT, "url": "https://u:p@s3.test/x", "size": 10,
     "expires_at": EXPIRES},
    {"ok": True, "object": OBJECT, "size": 10, "expires_at": EXPIRES},
])
def test_malformed_answers(key, relay, answer):
    relay.file_answer = answer
    with pytest.raises(RelayUnavailable):
        request_upload(_session(key, relay), ORG_ID, 10)


def test_download_for_another_object(key, relay):
    relay.file_answer = {"ok": True, "object": "B" * 22, "url": f"{STORAGE}/x", "size": 5,
                         "expires_at": EXPIRES}
    with pytest.raises(RelayUnavailable, match="another object"):
        request_download(_session(key, relay), ORG_ID, FileRef(OBJECT, 5))


def test_plain_http_link_refused(key, relay):
    relay.file_answer = {"ok": True, "object": OBJECT, "url": "http://s3.example/x", "size": 10,
                         "expires_at": EXPIRES}
    with pytest.raises(RelayInsecureTransportError):
        request_upload(_session(key, relay), ORG_ID, 10)
    link = request_upload(_session(key, relay, allow_insecure_http=True), ORG_ID, 10)
    assert link.url == "http://s3.example/x"


@pytest.mark.parametrize("bad", ["", "../x", "a" * 42])
def test_bad_org_id(key, relay, bad):
    with pytest.raises(ValueError):
        request_upload(_session(key, relay), bad, 10)


def test_bad_size(key, relay):
    with pytest.raises(InvalidFileRef):
        request_upload(_session(key, relay), ORG_ID, 0)


# ── transfer ────────────────────────────────────────────────────────
def test_upload_and_download_round_trip():
    storage = FakeStorage()
    data = bytes(range(256)) * 600              # several chunks
    link = _link(size=len(data))
    seen = []
    upload_package(link, data, client_factory=storage.factory, progress=seen.append)
    put = storage.requests[0]
    assert put.method == "PUT" and "Authorization" not in put.headers
    assert "Content-Type" not in put.headers
    assert seen[-1] == 100 and seen == sorted(seen)
    got = []
    assert download_package(link, client_factory=storage.factory, progress=got.append) == data
    assert got[-1] == 100


def test_upload_size_must_match():
    with pytest.raises(ValueError):
        upload_package(_link(size=5), b"1234", client_factory=FakeStorage().factory)


@pytest.mark.parametrize("status,exc,reason", [(403, RelayRejected, "storage_rejected"),
                                               (400, RelayRejected, "storage_rejected"),
                                               (503, RelayUnavailable, None)])
def test_storage_errors(status, exc, reason):
    storage = FakeStorage()
    storage.status = status
    with pytest.raises(exc) as info:
        upload_package(_link(), b"12345", client_factory=storage.factory)
    if reason:
        assert info.value.reason == reason


def test_download_missing_and_wrong_length():
    storage = FakeStorage()
    with pytest.raises(RelayRejected) as info:
        download_package(_link(), client_factory=storage.factory)
    assert info.value.reason == "not_found"
    upload_package(_link(), b"12345", client_factory=storage.factory)
    storage.body_override = b"123456"
    with pytest.raises(RelayUnavailable, match="larger"):
        download_package(_link(), client_factory=storage.factory)
    storage.body_override = b"1234"
    with pytest.raises(RelayUnavailable, match="shorter"):
        download_package(_link(), client_factory=storage.factory)


def test_storage_redirect_is_not_followed():
    def handler(request):
        return httpx.Response(302, headers={"Location": "https://evil.test/"})

    def factory(**kw):
        return httpx.Client(transport=httpx.MockTransport(handler), **kw)
    with pytest.raises(RelayUnavailable):
        download_package(_link(), client_factory=factory)
