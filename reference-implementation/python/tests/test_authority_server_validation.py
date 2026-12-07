"""Server boundary tests for mandate admission and authority-source failures."""

from unittest.mock import AsyncMock

import pytest

from a2cn.authority import AuthorityStatusError
from a2cn.server import _fetch_authority_status as real_fetch_authority_status
from a2cn.session import A2CNError
from tests.conftest import make_session_init
from tests.test_authority_security import _strict_session
from tests.test_server import init_headers


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("type", "Unknown mandate_type"),
        ("empty_id", "Invalid mandate_id"),
        ("missing_id", "authority_status_endpoint requires mandate_id"),
        ("empty_endpoint", "Invalid authority_status_endpoint"),
        ("http_endpoint", "must be an HTTPS URL"),
        ("ip_endpoint", "Invalid authority_status_endpoint"),
        ("naive_expiry", "Invalid valid_until format"),
        ("bad_expiry", "Invalid valid_until format"),
        ("expired", "Mandate expired"),
        ("deal_type", "not in authorized_deal_types"),
    ],
)
async def test_session_init_rejects_invalid_declared_authority(test_client, change, message):
    body = make_session_init()
    mandate = body["initiator_mandate"]
    mandate["valid_until"] = "2100-01-01T00:00:00Z"
    if change == "type":
        mandate["mandate_type"] = "unknown"
    elif change == "empty_id":
        mandate["mandate_id"] = ""
    elif change == "missing_id":
        mandate.pop("mandate_id")
    elif change == "empty_endpoint":
        mandate["authority_status_endpoint"] = ""
    elif change == "http_endpoint":
        mandate["authority_status_endpoint"] = "http://authority.example/status"
    elif change == "ip_endpoint":
        mandate["authority_status_endpoint"] = "https://127.0.0.1/status"
    elif change == "naive_expiry":
        mandate["valid_until"] = "2100-01-01T00:00:00"
    elif change == "bad_expiry":
        mandate["valid_until"] = "not-a-date"
    elif change == "expired":
        mandate["valid_until"] = "2000-01-01T00:00:00Z"
    else:
        mandate["authorized_deal_types"] = []
    response = await test_client.post("/sessions", json=body, headers=init_headers(body["message_id"]))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "MANDATE_INVALID"
    assert message in response.json()["error"]["message"]


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["no_endpoint", "no_principal", "status_error", "protocol_error", "network"])
async def test_server_status_fetch_fails_closed_for_invalid_sources(monkeypatch, failure):
    import a2cn.server as server

    _, session, _ = _strict_session()
    grant = session.initiator_mandate
    if failure == "no_endpoint":
        grant.pop("authority_status_endpoint")
        assert await server._fetch_authority_status(session, "initiator") is None
        return
    if failure == "no_principal":
        grant.pop("principal_did")
    errors = {
        "status_error": AuthorityStatusError("AUTHORITY_STATUS_STALE", "stale", 503),
        "protocol_error": A2CNError("MANDATE_INVALID", "invalid", 403),
        "network": ConnectionError("offline"),
    }
    monkeypatch.setattr(server, "fetch_mandate_status_receipt", AsyncMock(side_effect=errors.get(failure)))
    with pytest.raises(A2CNError) as error:
        await server._fetch_authority_status(session, "initiator")
    assert error.value.code == {
        "no_principal": "AUTHORITY_STATUS_UNAVAILABLE",
        "status_error": "AUTHORITY_STATUS_STALE",
        "protocol_error": "MANDATE_INVALID",
        "network": "AUTHORITY_STATUS_UNAVAILABLE",
    }[failure]


@pytest.mark.asyncio
async def test_missing_status_endpoint_does_not_create_an_authorized_act(test_client, initiator_keypair):
    import a2cn.server as server
    from tests.conftest import INITIATOR_DID
    from tests.test_server import _make_offer_msg

    body = make_session_init()
    body["initiator_mandate"].pop("authority_status_endpoint")
    response = await test_client.post("/sessions", json=body, headers=init_headers(body["message_id"]))
    assert response.status_code == 201
    session_id = response.json()["session_id"]
    offer = _make_offer_msg(session_id, 1, 1, INITIATOR_DID, initiator_keypair[0])
    # This fixture normally installs a synthetic provider; remove it to check the
    # reference endpoint's fail-closed behavior using the actual fetch helper.
    original = server._fetch_authority_status
    server._fetch_authority_status = real_fetch_authority_status
    try:
        result = await test_client.post(f"/sessions/{session_id}/messages", json=offer, headers=init_headers(offer["message_id"]))
    finally:
        server._fetch_authority_status = original
    assert result.status_code == 503
    assert result.json()["error"]["code"] == "AUTHORITY_STATUS_UNAVAILABLE"
    assert server.manager.get_session(session_id).state == "ACTIVE"
