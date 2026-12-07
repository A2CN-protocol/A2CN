"""HTTP-level validation for malformed authentication and invitation identities."""

from unittest.mock import AsyncMock

import httpx
import pytest

from a2cn.crypto import create_jwt, generate_keypair, public_key_to_jwk
from tests.conftest import INITIATOR_DID, SERVER_DID, make_did_document, make_session_init
from tests.test_server import init_headers


@pytest.mark.asyncio
@pytest.mark.parametrize("token", ["not-a-jwt", "a.b.c", "e30.e30.bad"])
async def test_invalid_bearer_tokens_fail_before_session_creation(raw_test_client, token):
    body = make_session_init()
    response = await raw_test_client.post(
        "/sessions", json=body, headers={**init_headers(body["message_id"]), "Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_JWT"


@pytest.mark.asyncio
async def test_jwt_with_unknown_key_cannot_create_a_session(raw_test_client):
    import a2cn.server as server

    private_key, public_key = generate_keypair()
    server.register_did_document(INITIATOR_DID, make_did_document(INITIATOR_DID, "key-1", public_key_to_jwk(public_key)))
    token = create_jwt(INITIATOR_DID, SERVER_DID, private_key, kid=f"{INITIATOR_DID}#missing-key", exp_seconds=60)
    body = make_session_init()
    response = await raw_test_client.post(
        "/sessions", json=body, headers={**init_headers(body["message_id"]), "Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_JWT"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("missing", "expected"),
    [("inviter_did", "MISSING_INVITER_DID"), ("inviter_verification_method", "MISSING_VERIFICATION_METHOD"), ("invitation_signature", "MISSING_INVITATION_SIGNATURE")],
)
async def test_invitation_requires_signed_inviter_identity(raw_test_client, missing, expected):
    invitation = {
        "a2cn_version": "0.3", "invitation_id": "invite-1", "inviter_did": "did:web:inviter.example",
        "inviter_verification_method": "did:web:inviter.example#key-1", "invitation_signature": "signed",
    }
    invitation.pop(missing)
    response = await raw_test_client.post("/invitations", json=invitation)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(("http_status", "expected"), [(404, "INVITATION_SIGNATURE_INVALID"), (503, "DID_RESOLUTION_FAILED")])
async def test_invitation_did_resolution_failure_is_not_treated_as_verified(raw_test_client, monkeypatch, http_status, expected):
    import a2cn.server as server

    request = httpx.Request("GET", "https://inviter.example/.well-known/did.json")
    failure = httpx.HTTPStatusError("unavailable", request=request, response=httpx.Response(http_status, request=request))
    monkeypatch.setattr(server, "resolve_did_web", AsyncMock(side_effect=failure))
    invitation = {
        "a2cn_version": "0.3", "invitation_id": "invite-1", "inviter_did": "did:web:inviter.example",
        "inviter_verification_method": "did:web:inviter.example#key-1", "invitation_signature": "signed",
    }
    response = await raw_test_client.post("/invitations", json=invitation)
    assert response.json()["error"]["code"] == expected
    assert response.status_code == (403 if http_status == 404 else 503)
