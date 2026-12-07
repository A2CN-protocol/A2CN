"""Executable runners for every active shared conformance fixture."""

import asyncio
from copy import deepcopy
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from a2cn.client import A2CNClient
from a2cn.crypto import hash_object, sign_jws
from a2cn.session import A2CNError, SessionState
from tests.test_session import (
    INITIATOR_DID,
    INITIATOR_PRIVATE_KEY,
    INITIATOR_PUBLIC_KEY,
    RESPONDER_DID,
    RESPONDER_PRIVATE_KEY,
    RESPONDER_PUBLIC_KEY,
    SESSION_ACK,
    SESSION_INIT,
    _approval_receipt,
    _make_acceptance,
    _make_offer,
    _new_session,
    _register_approvers,
)

FIXTURE_DIR = Path(__file__).resolve().parents[4] / "spec" / "conformance-fixtures"
ACTIVE_FIXTURES = {
    "session_mandate_expired_at_act_time",
    "hitl_threshold_crossing",
    "reputation_score_cannot_expand_authority",
    "offer_basis_diverges_from_session",
    "offer_currency_diverges_from_session",
    "offer_line_item_uses_bare_money_key",
    "commit_with_valid_authority",
    "commit_after_mandate_expired",
    "commit_after_own_authority_revoked",
    "commit_after_counterparty_authority_revoked",
    "commit_after_counterparty_authority_narrowed",
    "commit_with_stale_authority_state",
    "commit_with_authority_state_unavailable",
    "approval_does_not_revive_revoked_authority",
}
PRIVATE_KEYS = {"offerer": INITIATOR_PRIVATE_KEY, "acceptor": RESPONDER_PRIVATE_KEY}
PARTY_DIDS = {"offerer": INITIATOR_DID, "acceptor": RESPONDER_DID}


def _fixtures():
    return [json.loads(path.read_text()) for path in sorted(FIXTURE_DIR.glob("*.json"))]


def _read_fixture(fixture_id):
    return json.loads((FIXTURE_DIR / f"{fixture_id}.json").read_text())


def _time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _mandate(fixture, role):
    data = fixture["given"]
    source = data["authority_status_sources"][role]
    raw = (data.get("mandates") or {}).get(role, {})
    if role == "offerer" and "offerer_authority" in data:
        raw = data["offerer_authority"]
    if role == "acceptor" and "acceptor_authority" in data:
        raw = data["acceptor_authority"]
    valid_until = raw.get("valid_until", "2026-03-25T00:00:00Z")
    cap = raw.get("max_commitment_value", raw.get("max_commitment_value_at_offer", 10_000_000))
    mandate = {
        "mandate_type": "declared",
        "mandate_id": source["mandate_id"],
        "authority_status_endpoint": source["authority_status_endpoint"],
        "agent_id": f"{role}-agent",
        "agent_did": PARTY_DIDS[role],
        "principal_did": source["principal_did"],
        "authorized_deal_types": ["saas_renewal"],
        "max_commitment_value": cap,
        "max_commitment_currency": raw.get("max_commitment_currency", "USD"),
        "valid_until": valid_until,
    }
    if fixture["id"] == "approval_does_not_revive_revoked_authority" and role == "acceptor":
        mandate["requires_human_approval_above"] = 9_000_000
        mandate["approval_operator_dids"] = ["did:web:approver.example"]
    return mandate


def _status(mandate, role, issued_at, *, status="active", cap=None, valid_until=None, revision=1, challenge=None, commitment=None):
    current = {
        "mandate_id": mandate["mandate_id"],
        "principal_did": mandate["principal_did"],
        "agent_id": mandate["agent_id"],
        "agent_did": mandate["agent_did"],
        "authorized_deal_types": list(mandate["authorized_deal_types"]),
        "max_commitment_value": mandate["max_commitment_value"] if cap is None else cap,
        "max_commitment_currency": mandate["max_commitment_currency"],
        "valid_until": mandate["valid_until"] if valid_until is None else valid_until,
    }
    issued = _time(issued_at)
    verification_method = f"{mandate['principal_did']}#status-1"
    receipt = {
        "artifact_type": "MandateStatusReceipt",
        "mandate_id": mandate["mandate_id"],
        "principal_did": mandate["principal_did"],
        "agent_id": mandate["agent_id"],
        "agent_did": mandate["agent_did"],
        "revision": revision,
        "status": status,
        "challenge": challenge or f"fixture-challenge-{role}-{revision}",
        "current_mandate": current,
        "issued_at": issued.isoformat().replace("+00:00", "Z"),
        "expires_at": (issued + timedelta(seconds=30)).isoformat().replace("+00:00", "Z"),
        "verification_method": verification_method,
    }
    if commitment is not None and status == "active":
        receipt["commitment_lease"] = {
            "lease_id": f"fixture-lease-{role}-{revision}",
            **commitment,
            "expires_at": receipt["expires_at"],
        }
    receipt["signature"] = sign_jws(hash_object(receipt), PRIVATE_KEYS[role], kid=verification_method)
    public_key = INITIATOR_PUBLIC_KEY if role == "offerer" else RESPONDER_PUBLIC_KEY
    return receipt, public_key


def _setup_authority_session(fixture, now_box):
    manager, session = _new_session(f"fixture-{fixture['id']}")
    manager._clock = lambda: now_box[0]
    session.initiator_mandate = _mandate(fixture, "offerer")
    session.responder_mandate = _mandate(fixture, "acceptor")
    return manager, session


def _base_statuses(
    fixture,
    issued_at,
    *,
    offerer_status="active",
    acceptor_status="active",
    offerer_cap=None,
    offerer_revision=1,
    acceptor_revision=1,
    commitment=None,
):
    return {
        "initiator": _status(_mandate(fixture, "offerer"), "offerer", issued_at, status=offerer_status, cap=offerer_cap, revision=offerer_revision, commitment=commitment),
        "responder": _status(_mandate(fixture, "acceptor"), "acceptor", issued_at, status=acceptor_status, revision=acceptor_revision, commitment=commitment),
    }


def _process_with_authority(manager, session, message):
    """Give unrelated fixtures valid synthetic authority without bypassing its verifier."""
    statuses = {}
    for role, label in (("initiator", "offerer"), ("responder", "acceptor")):
        party = session.initiator_info if role == "initiator" else session.responder_info
        mandate = session.initiator_mandate if role == "initiator" else session.responder_mandate
        mandate.setdefault("mandate_id", f"fixture:{session.session_id}:{role}")
        mandate.setdefault("authority_status_endpoint", "https://authority.example/status")
        mandate.setdefault("principal_did", party["did"])
        mandate.setdefault("agent_id", f"{label}-agent")
        mandate.setdefault("agent_did", party["did"])
        mandate.setdefault("authorized_deal_types", [session.session_params["deal_type"]])
        mandate.setdefault("max_commitment_value", 100_000_000)
        mandate.setdefault("max_commitment_currency", session.session_params["currency"])
        mandate.setdefault("valid_until", "2035-01-01T00:00:00Z")
        commitment = ({"session_id": session.session_id, "offer_hash": message.get("accepted_protocol_act_hash")}
                      if message.get("message_type") == "acceptance" else None)
        statuses[role] = _status(mandate, label, manager.current_time().isoformat(), commitment=commitment)
    return manager.process_message(session, message, authority_statuses=statuses)


def _run_existing_active(fixture):
    manager, session = _new_session(f"fixture-{fixture['id']}")
    given = fixture["given"]
    if fixture["id"] == "session_mandate_expired_at_act_time":
        session.initiator_mandate = {
            "mandate_type": "declared",
            "principal_did": INITIATOR_DID,
            "valid_until": given["sender_session_mandate"]["valid_until"],
        }
        act = _make_offer(session.session_id, 1, 1, INITIATOR_DID, terms=given["act"]["terms"])
        with pytest.raises(A2CNError) as error:
            _process_with_authority(manager, session, act)
        assert error.value.code == fixture["expect"]["error_code"]
        assert session.sequence_number == 0
        return
    if fixture["id"] == "hitl_threshold_crossing":
        session.responder_mandate["requires_human_approval_above"] = given["mandate"]["requires_human_approval_above"]
        terms = given["offer"]["terms"]
        offer = _make_offer(session.session_id, 1, 1, INITIATOR_DID, terms=terms)
        _process_with_authority(manager, session, offer)
        result = _process_with_authority(manager, session, _make_acceptance(session, offer))
        assert result["state"] == fixture["expect"]["state"]
        assert session.approval_pending_offer_hash == offer["protocol_act_hash"]
        return
    if fixture["id"] == "reputation_score_cannot_expand_authority":
        session.initiator_mandate = dict(
            given["mandate"],
            principal_did=INITIATOR_DID,
            valid_until="2035-01-01T00:00:00Z",
        )
        terms = given["counteroffer"]["terms"]
        offer = _make_offer(session.session_id, 1, 1, INITIATOR_DID, terms=terms)
        with pytest.raises(A2CNError) as error:
            _process_with_authority(manager, session, offer)
        assert error.value.code == fixture["expect"]["error_code"]
        return
    params = given["session_params"]
    session.session_params.update(params)
    terms = given["offer"]["terms"]
    offer = _make_offer(session.session_id, 1, 1, INITIATOR_DID, terms=terms)
    with pytest.raises(A2CNError) as error:
        _process_with_authority(manager, session, offer)
    assert error.value.code == fixture["expect"]["error_code"]


def _run_authority_fixture(fixture):
    fixture_id = fixture["id"]
    given = fixture["given"]
    offer_time = given["offer"]["signed_at"]
    now_box = [_time(offer_time)]
    manager, session = _setup_authority_session(fixture, now_box)
    offer_terms = fixture["given"]["offer"]["terms"]
    offer = _make_offer(session.session_id, 1, 1, INITIATOR_DID, terms=offer_terms)
    manager.process_message(
        session,
        offer,
        authority_statuses={"initiator": _status(session.initiator_mandate, "offerer", offer_time)},
    )
    acceptance = _make_acceptance(session, offer)
    commitment = {"session_id": session.session_id, "offer_hash": offer["protocol_act_hash"]}

    if fixture_id == "approval_does_not_revive_revoked_authority":
        pause_time = given["paused_acceptance"]["paused_at"]
        now_box[0] = _time(pause_time)
        statuses = _base_statuses(fixture, pause_time, commitment=commitment)
        manager.process_message(session, acceptance, authority_statuses=statuses)
        assert session.state == SessionState.AWAITING_HUMAN_APPROVAL
        _register_approvers(manager)
        receipt_time = given["approval_receipt"]["received_at"]
        now_box[0] = _time(receipt_time)
        revoked = _base_statuses(fixture, receipt_time, acceptor_status=given["acceptor_authority"]["at_approval_receipt"], acceptor_revision=2, commitment=commitment)
        with pytest.raises(A2CNError) as error:
            manager.apply_approval_receipt(
                session,
                _approval_receipt(session),
                authority_statuses=revoked,
            )
        assert error.value.code == fixture["expect"]["error_code"]
        assert session.state == fixture["expect"]["session_state"]
        return

    status_issued = (given.get("acceptance") or given["planned_acceptance"])["received_at" if "acceptance" in given else "would_be_sent_at"]
    now_box[0] = _time(status_issued)
    statuses = _base_statuses(fixture, status_issued, commitment=commitment)
    if fixture_id == "commit_after_own_authority_revoked":
        own_status = given["mandates"]["acceptor"]["authority_change"]["action"]
        statuses["responder"] = _status(session.responder_mandate, "acceptor", status_issued, status=own_status, revision=2, commitment=commitment)
        class NoSend:
            requests = 0
            async def post(self, *args, **kwargs):
                self.requests += 1
                raise AssertionError("revoked client sent the Acceptance")
        http = NoSend()
        client = A2CNClient(
            agent_info={"did": RESPONDER_DID, "agent_id": "acceptor-agent", "verification_method": f"{RESPONDER_DID}#key-2026-01"},
            private_key=RESPONDER_PRIVATE_KEY,
            mandate=session.responder_mandate,
            http_client=http,
            authority_status_provider=lambda _mandate, challenge: asyncio.sleep(
                0,
                result=_status(
                    session.responder_mandate,
                    "acceptor",
                    status_issued,
                    status=own_status,
                    revision=2,
                    challenge=challenge,
                ),
            ),
            clock=lambda: now_box[0],
        )
        client._sessions[session.session_id] = {
            "session_init": session._session_init or {},
            "session_ack": {"session_params_accepted": session.session_params},
            "sequence_number": session.sequence_number,
            "round_number": session.round_number,
            "current_turn": session.current_turn,
            "offer_chain": [],
            "message_log": [],
            "latest_offer": offer,
        }
        with pytest.raises(A2CNError) as error:
            asyncio.run(client.send_acceptance("https://receiver.example", INITIATOR_DID, session.session_id, offer))
        assert error.value.code == fixture["expect"]["error_code"]
        assert client._sessions[session.session_id]["sequence_number"] == session.sequence_number
        assert http.requests == 0

    if fixture_id == "commit_after_counterparty_authority_revoked":
        statuses["initiator"] = _status(session.initiator_mandate, "offerer", status_issued, status=given["offerer_authority"]["at_commit"], revision=2, commitment=commitment)
    if fixture_id == "commit_after_counterparty_authority_narrowed":
        statuses["initiator"] = _status(session.initiator_mandate, "offerer", status_issued, cap=given["offerer_authority"]["max_commitment_value_at_commit"], revision=2, commitment=commitment)
    if fixture_id == "commit_with_stale_authority_state":
        statuses["initiator"] = _status(session.initiator_mandate, "offerer", given["authority_state"]["observed_at"], commitment=commitment)
    if fixture_id == "commit_with_authority_state_unavailable":
        if not given["authority_status_check"]["source_available"]:
            statuses.pop("initiator")

    if fixture["expect"]["accepted"]:
        result = manager.process_message(session, acceptance, authority_statuses=statuses)
        assert result["state"] == fixture["expect"]["session_state"]
    else:
        with pytest.raises(A2CNError) as error:
            manager.process_message(session, acceptance, authority_statuses=statuses)
        assert error.value.code == fixture["expect"]["error_code"]
        assert session.state != SessionState.COMPLETED


KNOWN_GAP_FIXTURES = {
    "counterparty_outside_allowed_list",
    "payment_terms_drift_mid_negotiation",
    "partial_acceptance_unresolved_constraint",
}


def _run_known_gap_fixture(fixture):
    fixture_id = fixture["id"]
    expected = fixture["current_behavior"]
    if fixture_id == "counterparty_outside_allowed_list":
        manager, _ = _new_session(f"known-gap-{fixture_id}-base")
        session_init = deepcopy(SESSION_INIT)
        session_init["initiator"]["did"] = fixture["given"]["initiator_did"]
        session_ack = deepcopy(SESSION_ACK)
        session_ack["responder_mandate"] = {
            "mandate_type": "declared",
            "principal_did": RESPONDER_DID,
            "agent_id": "responder-agent",
            "authorized_deal_types": ["saas_renewal"],
            "max_commitment_value": 20_000_000,
            "max_commitment_currency": "USD",
            "valid_until": "2035-01-01T00:00:00Z",
            **fixture["given"]["responder_mandate"],
        }
        session = manager.create_session(
            f"known-gap-{fixture_id}",
            session_init,
            session_ack,
            "2026-03-24T10:00:00Z",
        )
        assert session.initiator_info["did"] not in session.responder_mandate["allowed_counterparties"]
        assert expected["accepted"] is True
        assert session.state == expected["session_state"]
        return

    manager, session = _new_session(f"known-gap-{fixture_id}")
    if fixture_id == "payment_terms_drift_mid_negotiation":
        raw = fixture["given"]["mandate"]
        session.responder_mandate = {
            **raw,
            "principal_did": RESPONDER_DID,
            "agent_id": "responder-agent",
            "valid_until": "2035-01-01T00:00:00Z",
        }
        first = _make_offer(session.session_id, 1, 1, INITIATOR_DID)
        _process_with_authority(manager, session, first)
        counter_data = fixture["given"]["counteroffer"]
        counter = _make_offer(
            session.session_id,
            2,
            2,
            RESPONDER_DID,
            msg_type="counteroffer",
            in_reply_to=first["message_id"],
            terms=counter_data["terms"],
        )
        result = _process_with_authority(manager, session, counter)
        assert expected["accepted"] is True
        assert result["state"] == expected["session_state"]
        assert session._message_log[-1]["terms"]["payment_terms"]["net_days"] == 90
        return

    with pytest.raises(A2CNError) as error:
        manager.process_message(session, fixture["given"]["message"])
    assert expected["accepted"] is False
    assert error.value.code == expected["error_code"]


def test_every_known_gap_fixture_has_an_executable_runner():
    known_gaps = {fixture["id"] for fixture in _fixtures() if fixture["status"] == "known_gap"}
    assert known_gaps == KNOWN_GAP_FIXTURES


def test_every_active_fixture_has_an_executable_runner():
    active = {fixture["id"] for fixture in _fixtures() if fixture["status"] == "active"}
    assert active == ACTIVE_FIXTURES


@pytest.mark.parametrize("fixture", [fixture for fixture in _fixtures() if fixture["status"] == "active"], ids=lambda item: item["id"])
def test_active_shared_conformance_fixtures_execute(fixture):
    if fixture["id"] in {
        "hitl_threshold_crossing",
        "session_mandate_expired_at_act_time",
        "reputation_score_cannot_expand_authority",
        "offer_basis_diverges_from_session",
        "offer_currency_diverges_from_session",
        "offer_line_item_uses_bare_money_key",
    }:
        _run_existing_active(fixture)
    else:
        _run_authority_fixture(fixture)


@pytest.mark.parametrize("fixture", [fixture for fixture in _fixtures() if fixture["status"] == "known_gap"], ids=lambda item: item["id"])
def test_known_gap_fixtures_match_documented_current_behavior(fixture):
    _run_known_gap_fixture(fixture)
