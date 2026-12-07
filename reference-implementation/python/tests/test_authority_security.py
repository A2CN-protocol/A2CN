"""Regression tests for live authority, subject binding and commitment leases."""

from copy import deepcopy
from datetime import timedelta
import json

import pytest
import httpx

from a2cn.authority import fetch_mandate_status_receipt, verify_mandate_status_receipt
from a2cn.client import A2CNClient
from a2cn.crypto import hash_object, public_key_to_jwk, sign_jws
from a2cn.messages import PROTOCOL_ACT_VERSION, signed_act_hash
from a2cn.session import A2CNError, SessionManager, SessionState
from tests.conftest import make_did_document, make_session_init
from tests.conformance.test_authority_fixtures import _mandate, _read_fixture, _run_authority_fixture, _status, _time
from tests.test_server import _make_offer_msg, init_headers
from tests.test_session import (
    INITIATOR_DID, INITIATOR_PRIVATE_KEY, INITIATOR_PUBLIC_KEY,
    RESPONDER_DID, RESPONDER_PRIVATE_KEY, RESPONDER_PUBLIC_KEY,
    SESSION_ACK, SESSION_INIT, _make_acceptance, _make_offer,
)


def _strict_session():
    fixture = _read_fixture("commit_with_valid_authority")
    clock = [_time("2026-03-24T10:00:00Z")]
    manager = SessionManager(clock=lambda: clock[0])
    manager.register_did_document(INITIATOR_DID, make_did_document(INITIATOR_DID, "key-1", public_key_to_jwk(INITIATOR_PUBLIC_KEY)))
    manager.register_did_document(RESPONDER_DID, make_did_document(RESPONDER_DID, "key-2026-01", public_key_to_jwk(RESPONDER_PUBLIC_KEY)))
    session = manager.create_session("security-session", SESSION_INIT, SESSION_ACK, "2026-03-24T10:00:00Z")
    session.initiator_mandate = _mandate(fixture, "offerer")
    session.responder_mandate = _mandate(fixture, "acceptor")
    return manager, session, clock


def _offer(manager, session, issued="2026-03-24T10:00:00Z"):
    offer = _make_offer(session.session_id, 1, 1, INITIATOR_DID)
    manager.process_message(session, offer, authority_statuses={
        "initiator": _status(session.initiator_mandate, "offerer", issued),
    })
    return offer


def _statuses(session, offer, issued="2026-03-24T10:00:00Z"):
    commitment = {"session_id": session.session_id, "offer_hash": offer["protocol_act_hash"]}
    return {
        "initiator": _status(session.initiator_mandate, "offerer", issued, commitment=commitment),
        "responder": _status(session.responder_mandate, "acceptor", issued, commitment=commitment),
    }


def _resign(receipt, key=INITIATOR_PRIVATE_KEY):
    receipt["signature"] = sign_jws(hash_object({k: v for k, v in receipt.items() if k != "signature"}), key, kid=receipt["verification_method"])


def test_missing_live_status_fails_closed():
    manager, session, _ = _strict_session()
    session.initiator_mandate.pop("authority_status_endpoint")
    with pytest.raises(A2CNError, match="authority_status_endpoint") as error:
        manager.process_message(session, _make_offer(session.session_id, 1, 1, INITIATOR_DID))
    assert error.value.code == "AUTHORITY_STATUS_UNAVAILABLE"
    assert session.state == SessionState.ACTIVE


def test_grant_for_another_signer_is_refused():
    manager, session, _ = _strict_session()
    session.initiator_mandate["agent_did"] = RESPONDER_DID
    with pytest.raises(A2CNError) as error:
        _offer(manager, session)
    assert error.value.code == "MANDATE_INVALID"
    assert session.state == SessionState.ACTIVE


def test_receipt_cannot_change_the_bound_agent_did():
    manager, session, clock = _strict_session()
    receipt, public = _status(session.initiator_mandate, "offerer", clock[0].isoformat())
    receipt["agent_did"] = RESPONDER_DID
    _resign(receipt)
    with pytest.raises(ValueError, match="identify this mandate"):
        verify_mandate_status_receipt(session.initiator_mandate, receipt, public, clock[0])


def test_mandate_ids_are_scoped_to_their_principals():
    manager, session, _ = _strict_session()
    session.initiator_mandate["mandate_id"] = "grant-1"
    session.responder_mandate["mandate_id"] = "grant-1"
    offer = _offer(manager, session)
    result = manager.process_message(session, _make_acceptance(session, offer), authority_statuses=_statuses(session, offer))
    assert result["state"] == SessionState.COMPLETED


@pytest.mark.parametrize("change,expected", [
    ("missing", "AUTHORITY_STATUS_INVALID"),
    ("wrong_offer", "AUTHORITY_STATUS_INVALID"),
    ("expired", "AUTHORITY_STATUS_STALE"),
])
def test_acceptance_requires_a_matching_live_lease(change, expected):
    manager, session, clock = _strict_session()
    offer = _offer(manager, session)
    statuses = _statuses(session, offer)
    receipt, _ = statuses["initiator"]
    if change == "missing":
        del receipt["commitment_lease"]
    elif change == "wrong_offer":
        receipt["commitment_lease"]["offer_hash"] = "another-offer"
    else:
        receipt["commitment_lease"]["expires_at"] = clock[0].isoformat()
    _resign(receipt)
    with pytest.raises(A2CNError) as error:
        manager.process_message(session, _make_acceptance(session, offer), authority_statuses=statuses)
    assert error.value.code == expected
    assert session.state == SessionState.NEGOTIATING


def test_commitment_fence_rechecks_time_after_verifying_both_signatures():
    manager, session, clock = _strict_session()
    offer = _offer(manager, session)
    statuses = _statuses(session, offer)
    times = iter([clock[0], clock[0] + timedelta(seconds=30)])
    manager._clock = lambda: next(times)
    with pytest.raises(A2CNError) as error:
        manager._check_commitment_fence(session, _make_acceptance(session, offer), statuses)
    assert error.value.code == "AUTHORITY_STATUS_STALE"
    assert session.state == SessionState.NEGOTIATING


@pytest.mark.parametrize("change", ["rollback", "same_revision_changed"])
def test_receiver_rejects_a_regressed_or_changed_authority_revision(change):
    manager, session, clock = _strict_session()
    grant = session.initiator_mandate
    message = {"message_id": "m-1", "message_type": "offer"}
    first = _status(grant, "offerer", clock[0].isoformat(), revision=2)
    manager._current_mandate_for_role(session, "initiator", message, {"initiator": first})
    if change == "rollback":
        second = _status(grant, "offerer", clock[0].isoformat(), revision=1)
    else:
        second = _status(grant, "offerer", clock[0].isoformat(), revision=2, cap=1)
    with pytest.raises(A2CNError) as error:
        manager._current_mandate_for_role(session, "initiator", message, {"initiator": second})
    assert error.value.code == "AUTHORITY_STATUS_STALE"
    assert session.state == SessionState.ACTIVE


def test_receiver_refuses_a_grant_that_no_longer_covers_the_deal_type():
    manager, session, clock = _strict_session()
    receipt, key = _status(session.initiator_mandate, "offerer", clock[0].isoformat())
    receipt["current_mandate"]["authorized_deal_types"] = []
    _resign(receipt)
    with pytest.raises(A2CNError) as error:
        manager._current_mandate_for_role(session, "initiator", {"message_type": "offer"}, {"initiator": (receipt, key)})
    assert error.value.code == "MANDATE_INSUFFICIENT"


def test_receiver_rechecks_current_scope_expiry_after_signature_validation():
    manager, session, clock = _strict_session()
    receipt, key = _status(session.initiator_mandate, "offerer", clock[0].isoformat(), valid_until=(clock[0] + timedelta(seconds=1)).isoformat())
    times = iter([clock[0], clock[0] + timedelta(seconds=2)])
    manager._clock = lambda: next(times)
    with pytest.raises(A2CNError) as error:
        manager._current_mandate_for_role(session, "initiator", {"message_type": "offer"}, {"initiator": (receipt, key)})
    assert error.value.code == "MANDATE_INVALID"


@pytest.mark.parametrize("failure", ["missing", "revoked", "expiry_during_check"])
def test_final_commit_fence_fails_closed(failure):
    manager, session, clock = _strict_session()
    offer = _offer(manager, session)
    statuses = _statuses(session, offer)
    acceptance = _make_acceptance(session, offer)
    if failure == "missing":
        statuses.pop("initiator")
    elif failure == "revoked":
        statuses["initiator"] = _status(session.initiator_mandate, "offerer", clock[0].isoformat(), status="revoked", revision=2)
    else:
        session.initiator_mandate["valid_until"] = (clock[0] + timedelta(seconds=1)).isoformat()
        statuses = _statuses(session, offer)
        times = iter([clock[0], clock[0] + timedelta(seconds=2)])
        manager._clock = lambda: next(times)
    with pytest.raises(A2CNError) as error:
        manager._check_commitment_fence(session, acceptance, statuses)
    assert error.value.code == {
        "missing": "AUTHORITY_STATUS_UNAVAILABLE", "revoked": "MANDATE_REVOKED", "expiry_during_check": "MANDATE_INVALID",
    }[failure]
    assert session.state == SessionState.NEGOTIATING


@pytest.mark.parametrize("value", [None, "invalid", "2027-01-01T00:00:00"])
def test_receiver_refuses_invalid_session_mandate_expiry(value):
    manager, session, _ = _strict_session()
    session.initiator_mandate["valid_until"] = value
    with pytest.raises(A2CNError) as error:
        manager._enforce_mandate_current(session, "initiator", {"message_id": "m-1"})
    assert error.value.code == "MANDATE_INVALID"


@pytest.mark.parametrize("field", ["accepted_offer_id", "accepted_protocol_act_hash"])
def test_acceptance_cannot_change_the_recorded_offer_even_with_valid_leases(field):
    manager, session, clock = _strict_session()
    offer = _offer(manager, session)
    acceptance = _make_acceptance(session, offer)
    acceptance[field] = "different"
    acceptance["acceptance_signature"] = sign_jws(
        signed_act_hash(acceptance, version_when_absent=PROTOCOL_ACT_VERSION), RESPONDER_PRIVATE_KEY,
        kid=acceptance["sender_verification_method"],
    )
    binding = {"session_id": session.session_id, "offer_hash": acceptance["accepted_protocol_act_hash"]}
    statuses = {
        "initiator": _status(session.initiator_mandate, "offerer", clock[0].isoformat(), commitment=binding),
        "responder": _status(session.responder_mandate, "acceptor", clock[0].isoformat(), commitment=binding),
    }
    with pytest.raises(A2CNError) as error:
        manager.process_message(session, acceptance, authority_statuses=statuses)
    assert error.value.code == "OFFER_HASH_MISMATCH"
    assert session.state == SessionState.NEGOTIATING


def test_fixture_uses_its_current_cap():
    fixture = _read_fixture("commit_after_counterparty_authority_narrowed")
    fixture["given"]["offerer_authority"]["max_commitment_value_at_commit"] = 9_700_000
    with pytest.raises(pytest.fail.Exception):
        _run_authority_fixture(fixture)


@pytest.mark.asyncio
@pytest.mark.parametrize("expires_during_fetch", [False, True])
async def test_client_checks_time_after_the_status_response(expires_during_fetch):
    _, session, clock = _strict_session()
    mandate = deepcopy(session.responder_mandate)
    if expires_during_fetch:
        mandate["valid_until"] = (clock[0] + timedelta(seconds=1)).isoformat()

    async def provider(grant, challenge):
        if expires_during_fetch:
            result = _status(grant, "acceptor", clock[0].isoformat(), challenge=challenge)
            clock[0] += timedelta(seconds=2)
            return result
        clock[0] += timedelta(seconds=1)
        return _status(grant, "acceptor", clock[0].isoformat(), challenge=challenge)

    client = A2CNClient({"did": RESPONDER_DID}, RESPONDER_PRIVATE_KEY, mandate,
                        http_client=object(), authority_status_provider=provider, clock=lambda: clock[0])
    client._sessions[session.session_id] = {"session_ack": {"session_params_accepted": session.session_params}}
    if expires_during_fetch:
        with pytest.raises(A2CNError) as error:
            await client._preflight_authority(session.session_id, {"total_value": 1, "currency": "USD"})
        assert error.value.code == "MANDATE_INVALID"
    else:
        await client._preflight_authority(session.session_id, {"total_value": 1, "currency": "USD"})


@pytest.mark.asyncio
async def test_client_rejects_rollback_after_observing_revocation():
    _, session, clock = _strict_session()
    responses = iter([("revoked", 2), ("active", 1)])

    async def provider(grant, challenge):
        status, revision = next(responses)
        return _status(grant, "acceptor", clock[0].isoformat(), status=status, revision=revision, challenge=challenge)

    client = A2CNClient({"did": RESPONDER_DID}, RESPONDER_PRIVATE_KEY, session.responder_mandate,
                        http_client=object(), authority_status_provider=provider, clock=lambda: clock[0])
    client._sessions[session.session_id] = {"session_ack": {"session_params_accepted": session.session_params}}
    for expected in ("MANDATE_REVOKED", "AUTHORITY_STATUS_STALE"):
        with pytest.raises(A2CNError) as error:
            await client._preflight_authority(session.session_id, {"total_value": 1, "currency": "USD"})
        assert error.value.code == expected


@pytest.mark.asyncio
async def test_retry_does_not_refetch_authority(test_client, initiator_keypair, monkeypatch):
    import a2cn.server as server
    body = make_session_init()
    created = await test_client.post("/sessions", json=body, headers=init_headers(body["message_id"]))
    session_id = created.json()["session_id"]
    offer = _make_offer_msg(session_id, 1, 1, INITIATOR_DID, initiator_keypair[0])
    first = await test_client.post(f"/sessions/{session_id}/messages", json=offer, headers=init_headers(offer["message_id"]))
    assert first.status_code == 200

    async def unavailable(*args, **kwargs):
        raise AssertionError("an idempotent retry must not fetch authority")

    monkeypatch.setattr(server, "_fetch_authority_status", unavailable)
    retry = await test_client.post(f"/sessions/{session_id}/messages", json=offer, headers=init_headers(offer["message_id"]))
    assert retry.status_code == 200
    assert retry.json() == first.json()


@pytest.mark.asyncio
async def test_expired_mandate_is_reported_before_an_unavailable_source(test_client, initiator_keypair, monkeypatch):
    import a2cn.server as server
    body = make_session_init()
    created = await test_client.post("/sessions", json=body, headers=init_headers(body["message_id"]))
    session_id = created.json()["session_id"]
    server.manager.get_session(session_id).initiator_mandate["valid_until"] = "2020-01-01T00:00:00Z"

    async def unavailable(*args, **kwargs):
        raise AssertionError("expired mandate must be rejected before fetching status")

    monkeypatch.setattr(server, "_fetch_authority_status", unavailable)
    offer = _make_offer_msg(session_id, 1, 1, INITIATOR_DID, initiator_keypair[0])
    result = await test_client.post(f"/sessions/{session_id}/messages", json=offer, headers=init_headers(offer["message_id"]))
    assert result.status_code == 403
    assert result.json()["error"]["code"] == "MANDATE_INVALID"


@pytest.mark.asyncio
async def test_status_fetch_binds_challenge_and_refreshes_the_principal_key(monkeypatch):
    import a2cn.authority as authority
    from a2cn.crypto import generate_keypair

    _, session, clock = _strict_session()
    mandate = session.initiator_mandate
    principal = mandate["principal_did"]
    _replacement_private, replacement_public = generate_keypair()
    documents = [
        make_did_document(principal, "status-1", public_key_to_jwk(INITIATOR_PUBLIC_KEY)),
        make_did_document(principal, "status-1", public_key_to_jwk(replacement_public)),
    ]
    seen = []

    async def resolve(did, **_kwargs):
        assert did == principal
        return documents.pop(0)

    class ResponseStream(httpx.AsyncByteStream):
        def __init__(self, data):
            self.data = data

        async def __aiter__(self):
            yield self.data

    def handler(request):
        challenge = request.url.params["challenge"]
        commitment = {"session_id": request.url.params["session_id"], "offer_hash": request.url.params["offer_hash"]}
        seen.append((challenge, commitment))
        receipt, _ = _status(mandate, "offerer", clock[0].isoformat(), challenge=challenge, commitment=commitment)
        return httpx.Response(200, stream=ResponseStream(json.dumps(receipt).encode("utf-8")))

    monkeypatch.setattr(authority, "resolve_did_web", resolve)
    monkeypatch.setattr(authority, "public_address_client", lambda **options: httpx.AsyncClient(transport=httpx.MockTransport(handler), **options))
    binding = {"session_id": session.session_id, "offer_hash": "offer-hash"}
    receipt, public = await fetch_mandate_status_receipt(mandate, commitment=binding)
    verify_mandate_status_receipt(mandate, receipt, public, clock[0], commitment=binding)
    stale_key_receipt, new_public = await fetch_mandate_status_receipt(mandate, commitment=binding)
    with pytest.raises(ValueError, match="signature"):
        verify_mandate_status_receipt(mandate, stale_key_receipt, new_public, clock[0], commitment=binding)
    assert seen[0][0] != seen[1][0]
    assert all(item[1] == binding for item in seen)
