"""Run every active shared fixture through the reference HTTP server."""

import uuid
from copy import deepcopy

import pytest

from a2cn.crypto import sign_approval_receipt, sign_jws
from a2cn.messages import PROTOCOL_ACT_VERSION, signed_act_hash
from a2cn.session import A2CNError
from tests.conftest import INITIATOR_DID, RESPONDER_DID, make_did_document, make_session_init
from tests.conformance.test_authority_fixtures import ACTIVE_FIXTURES, _fixtures, _mandate, _status, _time
from tests.synthetic_authority import _enrich
from tests.test_server import (
    APPROVER_DID, APPROVER_PRIVATE_KEY, APPROVER_PUBLIC_KEY,
    _make_offer_msg, _receipt, init_headers,
)
from a2cn.crypto import public_key_to_jwk


def _signed_offer(session_id, sequence, round_number, did, key, terms, *, previous=None, timestamp=None):
    message = _make_offer_msg(session_id, sequence, round_number, did, key,
                              msg_type="offer" if round_number == 1 else "counteroffer", in_reply_to=previous)
    message["terms"] = deepcopy(terms)
    if timestamp:
        message["timestamp"] = timestamp
    message["protocol_act_hash"] = signed_act_hash(message, version_when_absent=PROTOCOL_ACT_VERSION)
    message["protocol_act_signature"] = sign_jws(message["protocol_act_hash"], key, kid=message["sender_verification_method"])
    return message


def _acceptance(session_id, offer, key):
    method = f"{RESPONDER_DID}#key-2026-01"
    message = {
        "message_type": "acceptance", "message_id": str(uuid.uuid4()), "session_id": session_id,
        "in_reply_to": offer["message_id"], "round_number": offer["round_number"], "sequence_number": 2,
        "accepted_offer_id": offer["message_id"], "accepted_protocol_act_hash": offer["protocol_act_hash"],
        "sender_did": RESPONDER_DID, "sender_agent_id": "acceptor-agent", "sender_verification_method": method,
        "timestamp": "2026-03-24T10:02:00Z",
    }
    message["acceptance_signature"] = sign_jws(signed_act_hash(message, version_when_absent=PROTOCOL_ACT_VERSION), key, kid=method)
    return message


@pytest.mark.asyncio
@pytest.mark.parametrize("fixture", [item for item in _fixtures() if item["status"] == "active"], ids=lambda item: item["id"])
async def test_active_fixture_against_http_server(fixture, test_client, responder_test_client, initiator_keypair, responder_keypair, monkeypatch):
    import a2cn.server as server

    fixture_id = fixture["id"]
    assert fixture_id in ACTIVE_FIXTURES
    given, expected = fixture["given"], fixture["expect"]
    body = make_session_init()
    body["session_params"].update(given.get("session_params", {}))
    clock = [_time(given.get("session_started_at", "2026-03-24T09:55:00Z"))]
    server.manager._clock = lambda: clock[0]

    if "authority_status_sources" in given:
        body["initiator_mandate"] = _mandate(fixture, "offerer")
        responder_mandate = _mandate(fixture, "acceptor")
        if fixture_id == "approval_does_not_revive_revoked_authority":
            responder_mandate["approval_operator_dids"] = [APPROVER_DID]
            server.register_did_document(APPROVER_DID, make_did_document(APPROVER_DID, "key-1", public_key_to_jwk(APPROVER_PUBLIC_KEY)))
    else:
        responder_mandate = deepcopy(server._responder_config["mandate"])
        body["initiator_mandate"]["max_commitment_currency"] = body["session_params"]["currency"]
        responder_mandate["max_commitment_currency"] = body["session_params"]["currency"]
        if fixture_id in ("hitl_threshold_crossing", "reputation_score_cannot_expand_authority"):
            responder_mandate.update(given["mandate"])
    server._responder_config["mandate"] = responder_mandate

    async def authority(session, role, *, commitment=None):
        label = "offerer" if role == "initiator" else "acceptor"
        party = session.initiator_info if role == "initiator" else session.responder_info
        grant = session.initiator_mandate if role == "initiator" else session.responder_mandate
        _enrich(grant, party, session.session_params, role)
        status, revision, cap = "active", 1, None
        issued = clock[0].isoformat()
        if commitment is not None:
            if fixture_id == "commit_after_counterparty_authority_revoked" and role == "initiator":
                status, revision = given["offerer_authority"]["at_commit"], 2
            elif fixture_id == "commit_after_counterparty_authority_narrowed" and role == "initiator":
                cap, revision = given["offerer_authority"]["max_commitment_value_at_commit"], 2
            elif fixture_id == "commit_after_own_authority_revoked" and role == "responder":
                status, revision = given["mandates"]["acceptor"]["authority_change"]["action"], 2
            elif fixture_id == "approval_does_not_revive_revoked_authority" and role == "responder" and clock[0] >= _time(given["acceptor_authority"]["revoked_at"]):
                status, revision = given["acceptor_authority"]["at_approval_receipt"], 2
            elif fixture_id == "commit_with_stale_authority_state" and role == "initiator":
                issued = given["authority_state"]["observed_at"]
            elif fixture_id == "commit_with_authority_state_unavailable" and role == "initiator" and not given["authority_status_check"]["source_available"]:
                raise A2CNError("AUTHORITY_STATUS_UNAVAILABLE", "Synthetic status source is unavailable", 503, session_id=session.session_id)
        return _status(grant, label, issued, status=status, revision=revision, cap=cap, commitment=commitment)

    monkeypatch.setattr(server, "_fetch_authority_status", authority)
    created = await test_client.post("/sessions", json=body, headers=init_headers(body["message_id"]))
    assert created.status_code == 201, created.text
    session_id = created.json()["session_id"]
    session = server.manager.get_session(session_id)
    if fixture_id == "session_mandate_expired_at_act_time":
        session.initiator_mandate["valid_until"] = given["sender_session_mandate"]["valid_until"]

    is_counteroffer = fixture_id in ("hitl_threshold_crossing", "reputation_score_cannot_expand_authority")
    if is_counteroffer:
        opening = _signed_offer(session_id, 1, 1, INITIATOR_DID, initiator_keypair[0], {"total_value": 9_500_000, "currency": "USD"})
        initial = await test_client.post(f"/sessions/{session_id}/messages", json=opening, headers=init_headers(opening["message_id"]))
        assert initial.status_code == 200, initial.text
        terms = (given.get("counteroffer") or given["offer"])["terms"]
        stimulus = _signed_offer(session_id, 2, 2, RESPONDER_DID, responder_keypair[0], terms, previous=opening["message_id"])
        result = await responder_test_client.post(f"/sessions/{session_id}/messages", json=stimulus, headers=init_headers(stimulus["message_id"]))
    else:
        offer_data = given.get("offer") or given["act"]
        if offer_data.get("signed_at"):
            clock[0] = _time(offer_data["signed_at"])
        stimulus = _signed_offer(session_id, 1, 1, INITIATOR_DID, initiator_keypair[0], offer_data["terms"], timestamp=offer_data.get("signed_at"))
        result = await test_client.post(f"/sessions/{session_id}/messages", json=stimulus, headers=init_headers(stimulus["message_id"]))

    if "authority_status_sources" in given:
        assert result.status_code == 200, result.text
        acceptance = _acceptance(session_id, stimulus, responder_keypair[0])
        if fixture_id == "approval_does_not_revive_revoked_authority":
            clock[0] = _time(given["paused_acceptance"]["paused_at"])
        else:
            data = given.get("acceptance") or given["planned_acceptance"]
            clock[0] = _time(data.get("received_at") or data["would_be_sent_at"])
        result = await responder_test_client.post(f"/sessions/{session_id}/messages", json=acceptance, headers=init_headers(acceptance["message_id"]))
        if fixture_id == "approval_does_not_revive_revoked_authority":
            assert result.status_code == 200 and result.json()["state"] == "AWAITING_HUMAN_APPROVAL"
            clock[0] = _time(given["approval_receipt"]["received_at"])
            approval = _receipt(session_id, stimulus, session.approval_pending_mandate, APPROVER_DID)
            approval["references"][2]["id"] = RESPONDER_DID
            approval["signature"] = sign_approval_receipt(approval, APPROVER_PRIVATE_KEY)
            result = await responder_test_client.post(f"/sessions/{session_id}/approval-receipt", json=approval, headers=init_headers(approval["id"]))

    if expected["accepted"]:
        assert result.status_code == 200, result.text
        assert result.json()["state"] == (expected.get("session_state") or expected.get("state"))
    else:
        assert result.status_code >= 400, result.text
        assert result.json()["error"]["code"] == expected["error_code"]
        assert session.state != "COMPLETED"
