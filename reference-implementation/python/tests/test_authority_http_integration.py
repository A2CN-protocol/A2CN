"""Exercise the HTTP responder with real status fetching and DID-key resolution."""

import json

import httpx
import pytest

from a2cn.crypto import generate_keypair, public_key_to_jwk
from a2cn.server import _fetch_authority_status as real_fetch_authority_status
from tests.conformance.test_authority_fixtures import _mandate, _read_fixture, _status, _time
from tests.conformance.test_fixture_http import _acceptance, _signed_offer
from tests.conftest import INITIATOR_DID, make_did_document, make_session_init
from tests.test_authority_unit import _Stream
from tests.test_server import init_headers
from tests.test_session import INITIATOR_PUBLIC_KEY, RESPONDER_PUBLIC_KEY


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scenario", "expected_status", "expected_error"),
    [
        ("valid", 200, None),
        ("revoked", 403, "MANDATE_REVOKED"),
        ("narrowed", 403, "MANDATE_INSUFFICIENT"),
        ("unavailable", 503, "AUTHORITY_STATUS_UNAVAILABLE"),
        ("bad_signature", 403, "AUTHORITY_STATUS_INVALID"),
        ("rotated_key", 403, "AUTHORITY_STATUS_INVALID"),
    ],
)
async def test_acceptance_fetches_principal_status_and_did_over_http(
    test_client, responder_test_client, initiator_keypair, responder_keypair,
    monkeypatch, scenario, expected_status, expected_error,
):
    import a2cn.authority as authority
    import a2cn.did as did
    import a2cn.server as server

    fixture = _read_fixture("commit_with_valid_authority")
    grants = {role: _mandate(fixture, role) for role in ("offerer", "acceptor")}
    clock = _time("2026-03-24T10:00:00Z")
    server.manager._clock = lambda: clock
    monkeypatch.setattr(server, "_fetch_authority_status", real_fetch_authority_status)
    documents = {
        "principal-offerer.example": make_did_document(grants["offerer"]["principal_did"], "status-1", public_key_to_jwk(INITIATOR_PUBLIC_KEY)),
        "principal-acceptor.example": make_did_document(grants["acceptor"]["principal_did"], "status-1", public_key_to_jwk(RESPONDER_PUBLIC_KEY)),
    }
    _, rotated_public = generate_keypair()
    requests = []

    def respond(request):
        requests.append(str(request.url))
        host = request.url.host
        if host in documents:
            document = documents[host]
            if scenario == "rotated_key" and host == "principal-offerer.example" and len([url for url in requests if host in url]) > 1:
                document = make_did_document(grants["offerer"]["principal_did"], "status-1", public_key_to_jwk(rotated_public))
            return httpx.Response(200, stream=_Stream(json.dumps(document).encode()))

        role = request.url.path.rsplit("/", 1)[-1]
        commitment = None
        if "session_id" in request.url.params:
            commitment = {"session_id": request.url.params["session_id"], "offer_hash": request.url.params["offer_hash"]}
        if scenario == "unavailable" and role == "offerer" and commitment:
            return httpx.Response(503, stream=_Stream(b"offline"))
        status = "revoked" if scenario == "revoked" and role == "offerer" and commitment else "active"
        cap = 1 if scenario == "narrowed" and role == "offerer" and commitment else None
        receipt, _ = _status(
            grants[role], role, clock.isoformat(), status=status, cap=cap,
            revision=2 if status == "revoked" or cap is not None else 1,
            challenge=request.url.params["challenge"], commitment=commitment,
        )
        if scenario == "bad_signature" and role == "offerer" and commitment:
            receipt["signature"] = "not-a-jws"
        return httpx.Response(200, stream=_Stream(json.dumps(receipt).encode()))

    transport = httpx.MockTransport(respond)
    def factory(**kwargs):
        return httpx.AsyncClient(transport=transport, **kwargs)
    monkeypatch.setattr(authority, "public_address_client", factory)
    monkeypatch.setattr(did, "public_address_client", factory)

    body = make_session_init()
    body["initiator_mandate"] = grants["offerer"]
    server._responder_config["mandate"] = grants["acceptor"]
    created = await test_client.post("/sessions", json=body, headers=init_headers(body["message_id"]))
    assert created.status_code == 201, created.text
    session_id = created.json()["session_id"]
    offer = _signed_offer(session_id, 1, 1, INITIATOR_DID, initiator_keypair[0], {"total_value": 9_500_000, "currency": "USD"})
    result = await test_client.post(f"/sessions/{session_id}/messages", json=offer, headers=init_headers(offer["message_id"]))
    assert result.status_code == 200, result.text

    acceptance = _acceptance(session_id, offer, responder_keypair[0])
    result = await responder_test_client.post(
        f"/sessions/{session_id}/messages", json=acceptance, headers=init_headers(acceptance["message_id"]),
    )
    assert result.status_code == expected_status, result.text
    if expected_error:
        assert result.json()["error"]["code"] == expected_error
        assert server.manager.get_session(session_id).state == "NEGOTIATING"
    else:
        assert result.json()["state"] == "COMPLETED"
        assert any("session_id=" in url and "offer_hash=" in url for url in requests)
        assert any("principal-acceptor.example/.well-known/did.json" in url for url in requests)
