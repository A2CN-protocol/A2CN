"""Tests for producer-sealed Session Evidence Records."""

import copy
import json
import socket
import uuid
from pathlib import Path

import pytest

from a2cn.crypto import (
    canonicalize,
    generate_keypair,
    hash_bytes,
    hash_object,
    private_key_from_jwk,
    public_key_to_jwk,
    sign_jws,
)
from a2cn.evidence import (
    assess_session_evidence_record,
    generate_session_evidence_record,
    verify_session_evidence_record,
)
from a2cn.messages import PROTOCOL_ACT_VERSION, signed_act_hash
from a2cn.record import A2CN_NAMESPACE, generate_transaction_record, verify_transaction_record
from a2cn.session import Session, SessionState
from tests.conftest import INITIATOR_DID, RESPONDER_DID, make_did_document
from tests.synthetic_authority import SyntheticAuthoritySessionManager as SessionManager


INITIATOR_PRIVATE_KEY, INITIATOR_PUBLIC_KEY = generate_keypair()
RESPONDER_PRIVATE_KEY, RESPONDER_PUBLIC_KEY = generate_keypair()
THIRD_PARTY_PRIVATE_KEY, THIRD_PARTY_PUBLIC_KEY = generate_keypair()

INITIATOR_VM = f"{INITIATOR_DID}#key-1"
RESPONDER_VM = f"{RESPONDER_DID}#key-2026-01"
THIRD_PARTY_DID = "did:example:payment-processor"
THIRD_PARTY_VM = f"{THIRD_PARTY_DID}#key-1"


def _make_session():
    session_id = str(uuid.uuid4())
    session_init = {
        "message_type": "session_init",
        "message_id": "init-1",
        "protocol_version": "0.3",
        "session_params": {
            "deal_type": "saas_renewal",
            "currency": "USD",
            "subject": "Session evidence test",
            "max_rounds": 4,
            "session_timeout_seconds": 3600,
            "round_timeout_seconds": 900,
        },
        "initiator": {
            "organization_name": "TechCorp",
            "did": INITIATOR_DID,
            "verification_method": INITIATOR_VM,
            "agent_id": "buyer-agent",
            "endpoint": "https://techcorp.example/api/a2cn",
        },
        "initiator_mandate": {"mandate_type": "declared"},
    }
    session_ack = {
        "message_type": "session_ack",
        "message_id": "ack-1",
        "session_id": session_id,
        "in_reply_to": "init-1",
        "protocol_version": "0.3",
        "session_params_accepted": {
            "deal_type": "saas_renewal",
            "currency": "USD",
            "max_rounds": 4,
            "session_timeout_seconds": 3600,
            "round_timeout_seconds": 900,
        },
        "responder": {
            "organization_name": "Acme",
            "did": RESPONDER_DID,
            "verification_method": RESPONDER_VM,
            "agent_id": "seller-agent",
            "endpoint": "https://acme.example/api/a2cn",
        },
        "responder_mandate": {"mandate_type": "declared"},
        "session_created_at": "2026-03-24T10:00:00Z",
        "current_turn": "initiator",
    }

    manager = SessionManager()
    did_documents = {
        INITIATOR_DID: make_did_document(
            INITIATOR_DID,
            "key-1",
            public_key_to_jwk(INITIATOR_PUBLIC_KEY),
        ),
        RESPONDER_DID: make_did_document(
            RESPONDER_DID,
            "key-2026-01",
            public_key_to_jwk(RESPONDER_PUBLIC_KEY),
        ),
    }
    for did, did_document in did_documents.items():
        manager.register_did_document(did, did_document)

    session = manager.create_session(
        session_id,
        session_init,
        session_ack,
        "2026-03-24T10:00:00Z",
    )
    session.session_timeout_seconds = 86400 * 365 * 100
    return manager, session, did_documents


def _offer(
    session_id: str,
    *,
    sender_did: str = INITIATOR_DID,
    sequence_number: int = 1,
    round_number: int = 1,
    message_type: str = "offer",
    message_id: str = "offer-1",
    timestamp: str = "2026-03-24T10:01:00Z",
    in_reply_to: str | None = None,
    terms: dict | None = None,
) -> dict:
    if terms is None:
        terms = {"total_value": 9_500_000, "currency": "USD"}
    verification_method = INITIATOR_VM if sender_did == INITIATOR_DID else RESPONDER_VM
    private_key = (
        INITIATOR_PRIVATE_KEY if sender_did == INITIATOR_DID else RESPONDER_PRIVATE_KEY
    )
    protocol_act = {
        "protocol_version": "0.3",
        "session_id": session_id,
        "round_number": round_number,
        "sequence_number": sequence_number,
        "message_type": message_type,
        "sender_did": sender_did,
        "timestamp": timestamp,
        "expires_at": "2030-01-01T00:00:00Z",
        "terms": terms,
    }
    protocol_act_hash = hash_object(protocol_act)
    message = {
        "message_type": message_type,
        "message_id": message_id,
        "session_id": session_id,
        "round_number": round_number,
        "sequence_number": sequence_number,
        "sender_did": sender_did,
        "sender_agent_id": "buyer-agent" if sender_did == INITIATOR_DID else "seller-agent",
        "sender_verification_method": verification_method,
        "timestamp": timestamp,
        "expires_at": "2030-01-01T00:00:00Z",
        "terms": terms,
        "protocol_act_hash": protocol_act_hash,
        "protocol_act_signature": sign_jws(
            protocol_act_hash,
            private_key,
            kid=verification_method,
        ),
    }
    if in_reply_to:
        message["in_reply_to"] = in_reply_to
    return message


def _acceptance(session_id: str, offer: dict) -> dict:
    acceptance = {
        "message_type": "acceptance",
        "message_id": "acceptance-1",
        "session_id": session_id,
        "in_reply_to": offer["message_id"],
        "round_number": offer["round_number"],
        "sequence_number": 2,
        "accepted_offer_id": offer["message_id"],
        "accepted_protocol_act_hash": offer["protocol_act_hash"],
        "sender_did": RESPONDER_DID,
        "sender_agent_id": "seller-agent",
        "sender_verification_method": RESPONDER_VM,
        "timestamp": "2026-03-24T10:03:00Z",
    }
    # Signed over the act's own envelope (Section 7.3.1): the common header plus
    # an acceptance's payload, accepted_offer_id and accepted_protocol_act_hash.
    acceptance["acceptance_signature"] = sign_jws(
        signed_act_hash(acceptance, version_when_absent=PROTOCOL_ACT_VERSION),
        RESPONDER_PRIVATE_KEY,
        kid=RESPONDER_VM,
    )
    return acceptance


def _mark_timed_out(session) -> None:
    session.state = SessionState.TIMED_OUT
    session.current_turn = "none"
    session.terminal_reason = "session_timeout"
    session.terminal_message_id = None
    session.state_updated_at = "2026-03-24T10:10:00Z"


def _generate(session, observed_acts=None, **kwargs):
    return generate_session_evidence_record(
        session,
        producer_private_key=INITIATOR_PRIVATE_KEY,
        producer_did=INITIATOR_DID,
        producer_agent_id="buyer-agent",
        producer_verification_method=INITIATOR_VM,
        observed_acts=observed_acts,
        **kwargs,
    )


def _external_counteroffer() -> dict:
    return {
        "sequence_number": 2,
        "round_number": 2,
        "message_type": "counteroffer",
        "message_id": "external-counteroffer-1",
        "sender_did": RESPONDER_DID,
        "timestamp": "2026-03-24T10:02:00Z",
        "source_protocol": "commerce_api",
        "act": {
            "message_type": "counteroffer",
            "message_id": "external-counteroffer-1",
            "session_id": "external-commerce-session-7",
            "sender_did": RESPONDER_DID,
            "timestamp": "2026-03-24T10:02:00Z",
            "terms": {"total_value": 90_300, "currency": "USD"},
        },
    }


def _third_party_offer(session_id: str) -> dict:
    protocol_act = {
        "protocol_version": "0.3",
        "session_id": session_id,
        "round_number": 1,
        "sequence_number": 3,
        "message_type": "offer",
        "sender_did": THIRD_PARTY_DID,
        "timestamp": "2026-03-24T10:03:00Z",
        "expires_at": "2030-01-01T00:00:00Z",
        "terms": {"total_value": 1, "currency": "USD"},
    }
    protocol_act_hash = hash_object(protocol_act)
    return {
        **protocol_act,
        "message_id": "third-party-offer-1",
        "sender_verification_method": THIRD_PARTY_VM,
        "source_protocol": "commerce_api",
        "protocol_act_hash": protocol_act_hash,
        "protocol_act_signature": sign_jws(
            protocol_act_hash,
            THIRD_PARTY_PRIVATE_KEY,
            kid=THIRD_PARTY_VM,
        ),
    }


def _malformed_signed_observation(
    session_id: str,
    *,
    omit_round_fields: bool = False,
    null_field: str | None = None,
) -> dict:
    act = _offer(
        session_id,
        sender_did=RESPONDER_DID,
        sequence_number=2,
        round_number=2,
        message_type="counteroffer",
        message_id="malformed-counteroffer",
        timestamp="2026-03-24T10:02:00Z",
        in_reply_to="offer-1",
    )
    if omit_round_fields:
        del act["round_number"]
        del act["sequence_number"]
    if null_field is not None:
        act[null_field] = None

    protocol_act = {
        "protocol_version": "0.3",
        "session_id": act.get("session_id", ""),
        "round_number": act.get("round_number"),
        "sequence_number": act.get("sequence_number"),
        "message_type": act.get("message_type", ""),
        "sender_did": act.get("sender_did", ""),
        "timestamp": act.get("timestamp", ""),
        "expires_at": act.get("expires_at", ""),
        "terms": act.get("terms", {}),
    }
    protocol_act_hash = hash_object(protocol_act)
    act["protocol_act_hash"] = protocol_act_hash
    act["protocol_act_signature"] = sign_jws(
        protocol_act_hash,
        RESPONDER_PRIVATE_KEY,
        kid=RESPONDER_VM,
    )
    return {
        "sequence_number": 2,
        "round_number": 2,
        "message_type": "counteroffer",
        "message_id": "malformed-counteroffer",
        "sender_did": RESPONDER_DID,
        "timestamp": "2026-03-24T10:02:00Z",
        "source_protocol": "commerce_api",
        "act": act,
    }


def _mixed_record():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    return _generate(session, [_external_counteroffer()]), did_documents


def test_fully_signed_completed_session_is_bilateral_and_cross_links_transaction_record():
    manager, session, did_documents = _make_session()
    offer = _offer(session.session_id)
    manager.process_message(session, offer)
    manager.process_message(session, _acceptance(session.session_id, offer))

    transaction_record = generate_transaction_record(session)
    evidence = _generate(session)

    assert evidence["evidence_level"] == "bilateral"
    assert evidence["transaction_record_hash"] == transaction_record["record_hash"]
    assert verify_session_evidence_record(evidence, did_documents)
    assert verify_transaction_record(transaction_record, did_documents, session._offer_chain)


def test_external_unsigned_counteroffer_produces_valid_mixed_evidence():
    evidence, did_documents = _mixed_record()

    assessment = assess_session_evidence_record(evidence, did_documents)

    assert assessment == {
        "valid": True,
        "reason": None,
        "unresolved_keys": [],
        "evidence_level": "mixed",
        "verified_acts": 1,
        "unsigned_acts": 1,
        "invalid_acts": 0,
    }
    assert evidence["acts"][1]["attribution"] == "unsigned_observation"
    assert evidence["acts"][1]["signature"] is None
    assert evidence["acts"][1]["act"]["terms"]["total_value"] == 90_300


def test_verified_nonparty_act_does_not_make_unsigned_party_acts_mixed():
    _, session, did_documents = _make_session()
    session._message_log = [
        {
            "message_type": "rejection",
            "message_id": "unsigned-initiator-rejection",
            "session_id": session.session_id,
            "round_number": 1,
            "sequence_number": 1,
            "sender_did": INITIATOR_DID,
            "timestamp": "2026-03-24T10:01:00Z",
        },
        {
            "message_type": "withdrawal",
            "message_id": "unsigned-responder-withdrawal",
            "session_id": session.session_id,
            "sequence_number": 2,
            "sender_did": RESPONDER_DID,
            "timestamp": "2026-03-24T10:02:00Z",
        },
    ]
    _mark_timed_out(session)
    did_documents[THIRD_PARTY_DID] = make_did_document(
        THIRD_PARTY_DID,
        "key-1",
        public_key_to_jwk(THIRD_PARTY_PUBLIC_KEY),
    )

    evidence = _generate(session, [_third_party_offer(session.session_id)])

    assert evidence["evidence_level"] == "unilateral"
    assert verify_session_evidence_record(evidence, did_documents)


def test_tampering_with_unsigned_counterparty_act_invalidates_record():
    evidence, did_documents = _mixed_record()
    evidence["acts"][1]["act"]["terms"]["total_value"] = 70_300

    assert not verify_session_evidence_record(evidence, did_documents)


def test_signed_local_offer_and_timeout_are_unilateral():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    evidence = _generate(session)

    assert evidence["evidence_level"] == "unilateral"
    assert evidence["transaction_record_hash"] is None
    assert evidence["terminal"] == {
        "outcome": "TIMED_OUT",
        "reason": "session_timeout",
        "message_id": None,
        "timestamp": "2026-03-24T10:10:00Z",
    }
    assert verify_session_evidence_record(evidence, did_documents)


def test_timestamp_and_message_id_are_nullable_for_incomplete_unsigned_terminal_act():
    # A live withdrawal must now be signed, so an incomplete unsigned one reaches a
    # record only as a stored act, not through the state machine (Section 7.6).
    manager, session, did_documents = _make_session()
    session._message_log.append(
        {
            "message_type": "withdrawal",
            "round_number": 1,
            "sender_did": INITIATOR_DID,
        }
    )
    session.state = SessionState.WITHDRAWN
    session.current_turn = "none"
    session.terminal_reason = "withdrawal"
    session.terminal_message_id = None

    evidence = _generate(session)

    assert evidence["terminal"]["outcome"] == SessionState.WITHDRAWN
    assert evidence["terminal"]["message_id"] is None
    assert evidence["acts"][0]["message_id"] is None
    assert evidence["acts"][0]["timestamp"] is None
    assert "message_id" not in evidence["acts"][0]["act"]
    assert "timestamp" not in evidence["acts"][0]["act"]
    assert verify_session_evidence_record(evidence, did_documents)


def test_tampered_producer_seal_or_record_hash_fails_verification():
    evidence, did_documents = _mixed_record()
    tampered_signature = copy.deepcopy(evidence)
    tampered_signature["producer_signature"] = "not-a-jws"
    tampered_hash = copy.deepcopy(evidence)
    tampered_hash["record_hash"] = "tampered"

    assert not verify_session_evidence_record(tampered_signature, did_documents)
    assert not verify_session_evidence_record(tampered_hash, did_documents)


def test_present_but_invalid_counterparty_signature_fails_instead_of_downgrading():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    invalid_counteroffer = _offer(
        session.session_id,
        sender_did=RESPONDER_DID,
        sequence_number=2,
        round_number=2,
        message_type="counteroffer",
        message_id="invalid-counteroffer",
        timestamp="2026-03-24T10:02:00Z",
        in_reply_to="offer-1",
    )
    invalid_counteroffer["protocol_act_signature"] = sign_jws(
        invalid_counteroffer["protocol_act_hash"],
        INITIATOR_PRIVATE_KEY,
        kid=RESPONDER_VM,
    )

    evidence = _generate(session, [invalid_counteroffer])
    assessment = assess_session_evidence_record(evidence, did_documents)

    assert evidence["acts"][1]["attribution"] == "verified_signature"
    assert not assessment["valid"]
    assert assessment["invalid_acts"] == 1


def test_signed_observed_act_requires_round_and_sequence_in_complete_act():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    observed = _malformed_signed_observation(
        session.session_id,
        omit_round_fields=True,
    )

    evidence = _generate(session, [observed])

    assert not verify_session_evidence_record(evidence, did_documents)


@pytest.mark.parametrize("null_field", ["session_id", "expires_at", "terms"])
def test_signed_observed_act_rejects_null_protocol_fields(null_field):
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    observed = _malformed_signed_observation(
        session.session_id,
        null_field=null_field,
    )

    evidence = _generate(session, [observed])

    assert not verify_session_evidence_record(evidence, did_documents)


def test_signed_observed_act_from_another_session_fails_even_if_relabelled():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    foreign_act = _offer(
        str(uuid.uuid4()),
        sender_did=RESPONDER_DID,
        sequence_number=2,
        round_number=2,
        message_type="counteroffer",
        message_id="foreign-counteroffer",
        timestamp="2026-03-24T10:02:00Z",
        in_reply_to="offer-1",
    )
    foreign_act["source_protocol"] = "commerce_api"

    evidence = _generate(session, [foreign_act])

    assert evidence["evidence_level"] == "mixed"
    assert not verify_session_evidence_record(evidence, did_documents)


def test_generator_rejects_a_present_signature_without_a_supported_type():
    manager, session, _ = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    observed = _external_counteroffer()
    observed["signature"] = "present-but-untyped"

    with pytest.raises(ValueError, match="signature_type"):
        _generate(session, [observed])


def test_removing_or_reordering_an_act_invalidates_chain_and_record():
    evidence, did_documents = _mixed_record()
    removed = copy.deepcopy(evidence)
    removed["acts"].pop()
    reordered = copy.deepcopy(evidence)
    reordered["acts"].reverse()

    assert not verify_session_evidence_record(removed, did_documents)
    assert not verify_session_evidence_record(reordered, did_documents)


def test_unsequenced_acts_are_ordered_by_rfc3339_instant():
    _, session, did_documents = _make_session()
    _mark_timed_out(session)
    observed = [
        {
            "message_type": "counteroffer",
            "message_id": "middle",
            "sender_did": RESPONDER_DID,
            "timestamp": "2026-03-24T09:30:00Z",
            "source_protocol": "commerce_api",
            "act": {
                "message_type": "counteroffer",
                "message_id": "middle",
                "sender_did": RESPONDER_DID,
                "timestamp": "2026-03-24T09:30:00Z",
            },
        },
        {
            "message_type": "offer",
            "message_id": "earliest",
            "sender_did": INITIATOR_DID,
            "timestamp": "2026-03-24T10:00:00+01:00",
            "source_protocol": "commerce_api",
            "act": {
                "message_type": "offer",
                "message_id": "earliest",
                "sender_did": INITIATOR_DID,
                "timestamp": "2026-03-24T10:00:00+01:00",
            },
        },
        {
            "message_type": "counteroffer",
            "message_id": "latest",
            "sender_did": RESPONDER_DID,
            "timestamp": "2026-03-24T10:00:00-01:00",
            "source_protocol": "commerce_api",
            "act": {
                "message_type": "counteroffer",
                "message_id": "latest",
                "sender_did": RESPONDER_DID,
                "timestamp": "2026-03-24T10:00:00-01:00",
            },
        },
    ]

    evidence = _generate(session, observed)

    assert [entry["message_id"] for entry in evidence["acts"]] == [
        "earliest",
        "middle",
        "latest",
    ]
    assert verify_session_evidence_record(evidence, did_documents)


def test_generator_rejects_null_party_metadata():
    _, session, _ = _make_session()
    _mark_timed_out(session)
    session._session_init["initiator"]["organization_name"] = None

    with pytest.raises(ValueError, match="organization_name"):
        _generate(session)


def test_evidence_level_must_match_verified_content_even_with_a_fresh_seal():
    evidence, did_documents = _mixed_record()
    evidence["evidence_level"] = "bilateral"
    evidence["record_hash"] = ""
    evidence["producer_signature"] = ""
    evidence["record_hash"] = hash_object(evidence)
    evidence["producer_signature"] = sign_jws(
        evidence["record_hash"],
        INITIATOR_PRIVATE_KEY,
        kid=INITIATOR_VM,
    )

    assert not verify_session_evidence_record(evidence, did_documents)


def test_unknown_record_version_is_rejected_even_with_a_fresh_seal():
    evidence, did_documents = _mixed_record()
    evidence["record_version"] = "999"
    evidence["record_hash"] = ""
    evidence["producer_signature"] = ""
    evidence["record_hash"] = hash_object(evidence)
    evidence["producer_signature"] = sign_jws(
        evidence["record_hash"],
        INITIATOR_PRIVATE_KEY,
        kid=INITIATOR_VM,
    )

    assert not verify_session_evidence_record(evidence, did_documents)


def test_generator_rejects_nonterminal_sessions():
    _, session, _ = _make_session()

    try:
        _generate(session)
    except ValueError as exc:
        assert "terminal" in str(exc)
    else:
        raise AssertionError("nonterminal session evidence generation should fail")


@pytest.mark.parametrize(
    "terminal_state",
    [
        SessionState.REJECTED_FINAL,
        SessionState.WITHDRAWN,
        SessionState.TIMED_OUT,
        SessionState.IMPASSE,
        SessionState.ERROR,
    ],
)
def test_all_noncompleted_terminal_states_produce_unilateral_evidence(terminal_state):
    _, session, did_documents = _make_session()
    session.state = terminal_state
    session.current_turn = "none"
    session.terminal_reason = f"test_{terminal_state.lower()}"
    session.state_updated_at = "2026-03-24T10:10:00Z"

    evidence = _generate(session)

    assert evidence["terminal"]["outcome"] == terminal_state
    assert evidence["transaction_record_hash"] is None
    assert evidence["evidence_level"] == "unilateral"
    assert verify_session_evidence_record(evidence, did_documents)


DECLINE_PARITY_PATH = (
    Path(__file__).parents[3]
    / "spec"
    / "test-vectors"
    / "session-evidence-record-decline.json"
)


def _decline_parity_record(fixture: dict) -> dict:
    """The record the decline vector's session produces -- generated, not loaded."""
    source = fixture["session"]
    producer = fixture["producer"]
    session = Session(
        session_id=source["session_id"],
        state=source["state"],
        current_turn="none",
        terminal_reason=source["terminal_reason"],
        terminal_message_id=source["terminal_message_id"],
        session_created_at=source["session_created_at"],
        state_updated_at=source["state_updated_at"],
        session_params=source["session_params"],
        initiator_mandate=source["initiator_mandate"],
        responder_mandate=source["responder_mandate"],
    )
    session._session_init = source["session_init"]
    session._session_ack = source["session_ack"]
    session._message_log = source["message_log"]
    return generate_session_evidence_record(
        session,
        producer_private_key=private_key_from_jwk(fixture["producer_private_jwk"]),
        producer_did=producer["did"],
        producer_agent_id=producer["agent_id"],
        producer_verification_method=producer["verification_method"],
        observed_acts=fixture["observed_acts"],
    )


def test_decline_bearing_record_has_python_typescript_hash_parity():
    """Both implementations EMIT identical bytes for a record carrying a signed decline.

    Generate-and-compare, never load-and-verify: this family exists to prove that
    today's two generators agree, and a loaded record would pass while proving
    neither implementation generated anything.

    Signed declines are this change's headline feature and nothing crossed them
    with the repository's cross-language byte-parity property: decline ACTS had a
    shared vector (signed-decline-acts.json), decline-bearing RECORDS had none.
    A battery that feeds identical constructed bytes to both implementations
    measures the two verifiers; this measures the two generators.
    """
    fixture = json.loads(DECLINE_PARITY_PATH.read_text())
    record = _decline_parity_record(fixture)
    expected = fixture["expected"]

    assert record["record_version"] == expected["record_version"]
    assert record["evidence_id"] == expected["evidence_id"]
    assert record["generated_at"] == expected["generated_at"]
    assert record["evidence_level"] == expected["evidence_level"]
    assert [entry["act_hash"] for entry in record["acts"]] == expected["act_hashes"]
    assert record["act_chain_hash"] == expected["act_chain_hash"]
    assert record["record_hash"] == expected["record_hash"]
    assert verify_session_evidence_record(record, fixture["did_documents"])


def test_the_decline_parity_vector_actually_carries_decline_vocabulary():
    """A guard on the fixture, so the parity test above cannot come to prove nothing.

    Without it, an edit that dropped the signature from the stored rejection
    would leave the hash comparison passing on an ordinary record, silently
    retiring the only cross-language coverage a signed decline has.
    """
    fixture = json.loads(DECLINE_PARITY_PATH.read_text())
    record = _decline_parity_record(fixture)

    signature_types = [entry["signature_type"] for entry in record["acts"]]
    assert "rejection_signature" in signature_types, signature_types
    assert record["record_version"] == "0.5"
    assert all(entry["attribution"] == "verified_signature" for entry in record["acts"])


def test_shared_session_evidence_vector_has_python_typescript_hash_parity():
    fixture_path = (
        Path(__file__).parents[3]
        / "spec"
        / "test-vectors"
        / "session-evidence-record-parity.json"
    )
    fixture = json.loads(fixture_path.read_text())
    source = fixture["session"]
    producer = fixture["producer"]
    session = Session(
        session_id=source["session_id"],
        state=source["state"],
        current_turn="none",
        terminal_reason=source["terminal_reason"],
        terminal_message_id=source["terminal_message_id"],
        session_created_at=source["session_created_at"],
        state_updated_at=source["state_updated_at"],
        session_params=source["session_params"],
        initiator_mandate=source["initiator_mandate"],
        responder_mandate=source["responder_mandate"],
    )
    session._session_init = source["session_init"]
    session._session_ack = source["session_ack"]
    session._message_log = source["message_log"]
    private_key = private_key_from_jwk(fixture["producer_private_jwk"])

    record = generate_session_evidence_record(
        session,
        producer_private_key=private_key,
        producer_did=producer["did"],
        producer_agent_id=producer["agent_id"],
        producer_verification_method=producer["verification_method"],
        observed_acts=fixture["observed_acts"],
    )
    expected = fixture["expected"]

    assert record["evidence_id"] == expected["evidence_id"]
    assert record["generated_at"] == expected["generated_at"]
    assert record["evidence_level"] == expected["evidence_level"]
    assert [entry["act_hash"] for entry in record["acts"]] == expected["act_hashes"]
    assert record["act_chain_hash"] == expected["act_chain_hash"]
    assert record["record_hash"] == expected["record_hash"]
    assert verify_session_evidence_record(record, fixture["did_documents"])

    invalid_record = copy.deepcopy(record)
    invalid_timestamp = fixture["invalid_cases"]["non_rfc3339_timestamp"]
    invalid_record["acts"][1]["timestamp"] = invalid_timestamp
    invalid_record["acts"][1]["act"]["timestamp"] = invalid_timestamp
    invalid_record["acts"][1]["act_hash"] = hash_object(
        invalid_record["acts"][1]["act"]
    )
    invalid_record["act_chain_hash"] = hash_bytes(
        canonicalize([entry["act_hash"] for entry in invalid_record["acts"]])
    )
    invalid_record["record_hash"] = ""
    invalid_record["producer_signature"] = ""
    invalid_record["record_hash"] = hash_object(invalid_record)
    invalid_record["producer_signature"] = sign_jws(
        invalid_record["record_hash"],
        private_key,
        kid=producer["verification_method"],
    )

    assert (
        invalid_record["record_hash"]
        == expected["invalid_non_rfc3339_record_hash"]
    )
    assert not verify_session_evidence_record(
        invalid_record,
        fixture["did_documents"],
    )


# ---------------------------------------------------------------------------
# Conformance fixtures for the three additive Section 9A extensions:
# identity-light responder, recomputable money basis, controls-halt outcome.
# ---------------------------------------------------------------------------

OBSERVED_RESPONDER = {
    "identity_source": "supplier_ordering_portal",
    "organization_name": "Northwind Supply",
    "observed_credential": {
        "type": "vat_number",
        "digest": hash_bytes(b"GB123456789"),
    },
}

MONEY_BASIS = {
    "raw_amounts": ["70000.00", "25000.00"],
    "currency": "USD",
    "minor_unit_exponent": 2,
    "basis": "net",
    "normalized_total_minor": 9_500_000,
}


def _make_identity_light_session():
    """The same session, except the responder holds no A2CN identity at all."""
    manager, session, did_documents = _make_session()
    session._session_ack["responder"] = {"organization_name": "Northwind Supply"}
    session._session_ack["responder_mandate"] = {}
    session.responder_mandate = {}
    del did_documents[RESPONDER_DID]
    return manager, session, did_documents


def _observed_quote(
    *,
    sender_did: str | None = RESPONDER_DID,
    total_value: int = 9_500_000,
    money_basis: dict | None = None,
    message_id: str = "portal-quote-1",
) -> dict:
    entry = {
        "sequence_number": 2,
        "round_number": 2,
        "message_type": "counteroffer",
        "message_id": message_id,
        "sender_did": sender_did,
        "timestamp": "2026-03-24T10:02:00Z",
        "source_protocol": "supplier_portal",
        "act": {
            "message_type": "counteroffer",
            "message_id": message_id,
            "timestamp": "2026-03-24T10:02:00Z",
            "terms": {"total_value": total_value, "currency": "USD"},
        },
    }
    if money_basis is not None:
        entry["money_basis"] = copy.deepcopy(money_basis)
    return entry


def _reseal(evidence: dict) -> dict:
    """Re-derive the chain hash and producer seal after editing a record."""
    evidence["act_chain_hash"] = hash_bytes(
        canonicalize([entry["act_hash"] for entry in evidence["acts"]])
    )
    evidence["record_hash"] = ""
    evidence["producer_signature"] = ""
    evidence["record_hash"] = hash_object(evidence)
    evidence["producer_signature"] = sign_jws(
        evidence["record_hash"],
        INITIATOR_PRIVATE_KEY,
        kid=INITIATOR_VM,
    )
    return evidence


def _priced_record():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    evidence = _generate(session, [_observed_quote(money_basis=MONEY_BASIS)])
    return evidence, did_documents


def _halted_record():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    session.state = SessionState.WITHDRAWN
    session.current_turn = "none"
    session.terminal_message_id = None
    session.state_updated_at = "2026-03-24T10:10:00Z"
    evidence = _generate(
        session,
        terminal_outcome="HALTED_BY_CONTROLS",
        terminal_reason="buyer_spend_control:max_session_commitment",
    )
    return evidence, did_documents


# --- Fixture (i) -----------------------------------------------------------


def test_observed_party_responder_with_unsigned_acts_is_valid_unilateral():
    manager, session, did_documents = _make_identity_light_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    evidence = _generate(
        session,
        [_observed_quote(sender_did=None)],
        observed_responder=OBSERVED_RESPONDER,
    )

    assert evidence["parties"]["responder"] == {
        "identity_source": "supplier_ordering_portal",
        "organization_name": "Northwind Supply",
        "observed_credential": {
            "type": "vat_number",
            "digest": hash_bytes(b"GB123456789"),
        },
        "did_declared": False,
        "a2cn_endpoint_declared": False,
        "mandate_declared": False,
    }
    assert "did" not in evidence["parties"]["responder"]
    assert evidence["acts"][1]["sender_did"] is None
    assert evidence["acts"][1]["attribution"] == "unsigned_observation"
    assert assess_session_evidence_record(evidence, did_documents) == {
        "valid": True,
        "reason": None,
        "unresolved_keys": [],
        "evidence_level": "unilateral",
        "verified_acts": 1,
        "unsigned_acts": 1,
        "invalid_acts": 0,
    }


def test_verifier_never_resolves_the_observed_identity():
    manager, session, did_documents = _make_identity_light_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    evidence = _generate(
        session,
        [_observed_quote(sender_did=None)],
        observed_responder=OBSERVED_RESPONDER,
    )
    requested: list[str] = []

    def recording_resolver(did: str) -> dict:
        requested.append(did)
        return did_documents[did]

    assert verify_session_evidence_record(evidence, recording_resolver)
    assert set(requested) == {INITIATOR_DID}


# --- Fixture (ii) ----------------------------------------------------------


def test_observed_responder_claiming_a_verified_signature_is_rejected():
    manager, session, did_documents = _make_identity_light_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    # The counterparty's key IS resolvable here, so the refusal below cannot be
    # blamed on a signature that failed to check out.
    did_documents[RESPONDER_DID] = make_did_document(
        RESPONDER_DID,
        "key-2026-01",
        public_key_to_jwk(RESPONDER_PUBLIC_KEY),
    )

    healthy = _generate(
        session,
        [_observed_quote(sender_did=None)],
        observed_responder=OBSERVED_RESPONDER,
    )
    assert verify_session_evidence_record(healthy, did_documents)

    signed_act = _offer(
        session.session_id,
        sender_did=RESPONDER_DID,
        sequence_number=2,
        round_number=2,
        message_type="counteroffer",
        message_id="portal-quote-1",
        timestamp="2026-03-24T10:02:00Z",
    )
    # Recorded as a record states an act: with the wire version it was signed under.
    signed_act["protocol_version"] = PROTOCOL_ACT_VERSION
    attack = copy.deepcopy(healthy)
    attack["acts"][1] = {
        "sequence_number": 2,
        "round_number": 2,
        "message_type": "counteroffer",
        "message_id": "portal-quote-1",
        "sender_did": RESPONDER_DID,
        "timestamp": "2026-03-24T10:02:00Z",
        "source_protocol": "supplier_portal",
        "act": signed_act,
        "act_hash": hash_object(signed_act),
        "sender_verification_method": RESPONDER_VM,
        "signature_type": "protocol_act_signature",
        "signature": signed_act["protocol_act_signature"],
        "attribution": "verified_signature",
    }
    _reseal(attack)

    assessment = assess_session_evidence_record(attack, did_documents)

    # Assert the reason before the verdict: the signature really does verify, so
    # the rejection is the identity-light coupling and not a broken act.
    assert assessment["invalid_acts"] == 0
    assert assessment["verified_acts"] == 2
    assert assessment["evidence_level"] == "unilateral"
    assert not assessment["valid"]


def test_generator_refuses_an_observed_party_for_a_responder_that_declared_identity():
    manager, session, _ = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    with pytest.raises(ValueError, match="declared a DID"):
        _generate(session, observed_responder=OBSERVED_RESPONDER)


def test_generator_never_fabricates_a_did_for_a_signed_identity_light_act():
    manager, session, _ = _make_identity_light_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    unattributable = _observed_quote(sender_did=None)
    unattributable["act"]["protocol_act_signature"] = "present-but-unattributable"

    with pytest.raises(ValueError, match="sender_did"):
        _generate(session, [unattributable], observed_responder=OBSERVED_RESPONDER)


# --- Fixture (iii) ---------------------------------------------------------


def test_money_basis_recomputing_to_the_signed_total_is_valid():
    evidence, did_documents = _priced_record()

    assert evidence["acts"][1]["money_basis"] == MONEY_BASIS
    # The basis is a producer annotation about the act, never inside the act the
    # act_hash protects.
    assert "money_basis" not in evidence["acts"][1]["act"]
    assert evidence["acts"][1]["act"]["terms"]["total_value"] == 9_500_000
    assert verify_session_evidence_record(evidence, did_documents)


def test_money_basis_on_the_terminal_quote_binds_to_the_named_act():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    session.state = SessionState.IMPASSE
    session.current_turn = "none"
    session.terminal_reason = "no_movement"
    session.terminal_message_id = "portal-quote-1"
    session.state_updated_at = "2026-03-24T10:10:00Z"

    evidence = _generate(
        session,
        [_observed_quote()],
        terminal_money_basis=MONEY_BASIS,
    )
    assert verify_session_evidence_record(evidence, did_documents)

    # A terminal basis that names no act is refused, not ignored.
    unresolvable = copy.deepcopy(evidence)
    unresolvable["terminal"]["message_id"] = "no-such-act"
    _reseal(unresolvable)
    assert not verify_session_evidence_record(unresolvable, did_documents)

    # And it must bind to the total actually inside the act it names.
    with pytest.raises(ValueError, match="money_basis"):
        _generate(
            session,
            [_observed_quote(total_value=9_400_000)],
            terminal_money_basis=MONEY_BASIS,
        )


# --- Fixture (iv) ----------------------------------------------------------


def test_money_basis_that_does_not_recompute_is_rejected():
    healthy, did_documents = _priced_record()
    assert verify_session_evidence_record(healthy, did_documents)
    # Re-sealing must itself produce verifiable records, or every red below would
    # prove only that the reseal helper is broken.
    assert verify_session_evidence_record(_reseal(copy.deepcopy(healthy)), did_documents)

    tampered_raw = copy.deepcopy(healthy)
    tampered_raw["acts"][1]["money_basis"]["raw_amounts"] = ["70000.00", "25000.01"]
    _reseal(tampered_raw)

    tampered_total = copy.deepcopy(healthy)
    tampered_total["acts"][1]["money_basis"]["normalized_total_minor"] = 9_500_001
    _reseal(tampered_total)

    assert not verify_session_evidence_record(tampered_raw, did_documents)
    assert not verify_session_evidence_record(tampered_total, did_documents)


def test_money_basis_is_never_converted_between_net_and_gross():
    healthy, did_documents = _priced_record()
    assert verify_session_evidence_record(healthy, did_documents)

    # Relabelling net as gross must not make the arithmetic move: the label is
    # checked, never applied. Same raw amounts, same total, still valid.
    relabelled = copy.deepcopy(healthy)
    relabelled["acts"][1]["money_basis"]["basis"] = "gross"
    _reseal(relabelled)
    assert verify_session_evidence_record(relabelled, did_documents)

    # A gross total that only balances if a tax rate were applied stays rejected.
    grossed_up = copy.deepcopy(healthy)
    grossed_up["acts"][1]["money_basis"]["basis"] = "gross"
    grossed_up["acts"][1]["money_basis"]["normalized_total_minor"] = 11_400_000
    _reseal(grossed_up)
    assert not verify_session_evidence_record(grossed_up, did_documents)

    unknown_label = copy.deepcopy(healthy)
    unknown_label["acts"][1]["money_basis"]["basis"] = "vat_exclusive_maybe"
    _reseal(unknown_label)
    assert not verify_session_evidence_record(unknown_label, did_documents)


def test_money_basis_refuses_amounts_finer_than_the_stated_minor_unit():
    healthy, did_documents = _priced_record()
    assert verify_session_evidence_record(healthy, did_documents)

    sub_minor = copy.deepcopy(healthy)
    sub_minor["acts"][1]["money_basis"]["raw_amounts"] = ["70000.001", "25000.00"]
    _reseal(sub_minor)

    # These are chosen so that DISCARDING the sub-minor digit lands exactly on the
    # signed total: rounding to fit is the failure mode, and it would read as a
    # clean recompute. The tenth of a cent must make the record fail instead.
    assert not verify_session_evidence_record(sub_minor, did_documents)


def test_money_basis_currency_must_match_the_act_it_describes():
    healthy, did_documents = _priced_record()
    assert verify_session_evidence_record(healthy, did_documents)

    wrong_currency = copy.deepcopy(healthy)
    wrong_currency["acts"][1]["money_basis"]["currency"] = "EUR"
    _reseal(wrong_currency)

    assert not verify_session_evidence_record(wrong_currency, did_documents)


# A net or gross money_basis must agree with the basis the act itself states
# (Section 9A.9). The other labels, and an act that states none, are not compared.


def _quote_stating_basis(act_basis, label: str) -> dict:
    """An observed quote whose terms state act_basis, with a money_basis labelled label."""
    entry = _observed_quote(money_basis={**MONEY_BASIS, "basis": label})
    entry["act"]["terms"]["basis"] = act_basis
    return entry


def test_money_basis_contradicting_the_acts_basis_is_refused_and_rejected():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    # The quote says gross, so a net money_basis contradicts it. The generator
    # refuses it exactly as it refuses a currency mismatch.
    with pytest.raises(ValueError, match="money_basis"):
        _generate(session, [_quote_stating_basis("gross", "net")])

    healthy = _generate(session, [_quote_stating_basis("gross", "gross")])
    assert verify_session_evidence_record(healthy, did_documents)

    relabelled = copy.deepcopy(healthy)
    relabelled["acts"][1]["money_basis"]["basis"] = "net"
    _reseal(relabelled)
    assert not verify_session_evidence_record(relabelled, did_documents)


def test_terminal_money_basis_contradicting_the_acts_basis_is_refused_and_rejected():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    session.state = SessionState.IMPASSE
    session.current_turn = "none"
    session.terminal_reason = "no_movement"
    session.terminal_message_id = "portal-quote-1"
    session.state_updated_at = "2026-03-24T10:10:00Z"
    quote = _observed_quote()
    quote["act"]["terms"]["basis"] = "gross"

    with pytest.raises(ValueError, match="money_basis"):
        _generate(session, [quote], terminal_money_basis={**MONEY_BASIS, "basis": "net"})

    healthy = _generate(
        session, [quote], terminal_money_basis={**MONEY_BASIS, "basis": "gross"}
    )
    assert verify_session_evidence_record(healthy, did_documents)

    relabelled = copy.deepcopy(healthy)
    relabelled["terminal"]["money_basis"]["basis"] = "net"
    _reseal(relabelled)
    assert not verify_session_evidence_record(relabelled, did_documents)


@pytest.mark.parametrize("label", ["per_unit", "line_total", "unspecified"])
def test_labels_other_than_net_and_gross_are_not_compared_with_the_acts_basis(label):
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    evidence = _generate(session, [_quote_stating_basis("gross", label)])

    assert verify_session_evidence_record(evidence, did_documents)


@pytest.mark.parametrize("label", ["net", "gross"])
def test_an_act_that_states_no_basis_gets_no_basis_comparison(label):
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    evidence = _generate(
        session, [_observed_quote(money_basis={**MONEY_BASIS, "basis": label})]
    )

    assert "basis" not in evidence["acts"][1]["act"]["terms"]
    assert verify_session_evidence_record(evidence, did_documents)


# --- Fixture (v) -----------------------------------------------------------


def test_money_basis_claiming_a_total_with_no_raw_amounts_fails_closed():
    healthy, did_documents = _priced_record()
    assert verify_session_evidence_record(healthy, did_documents)

    absent = copy.deepcopy(healthy)
    del absent["acts"][1]["money_basis"]["raw_amounts"]
    _reseal(absent)

    empty = copy.deepcopy(healthy)
    empty["acts"][1]["money_basis"]["raw_amounts"] = []
    _reseal(empty)

    assert not verify_session_evidence_record(absent, did_documents)
    assert not verify_session_evidence_record(empty, did_documents)


# --- Fixture (vi) ----------------------------------------------------------


def test_controls_halt_outcome_is_accepted():
    evidence, did_documents = _halted_record()

    assert evidence["terminal"]["outcome"] == "HALTED_BY_CONTROLS"
    assert evidence["terminal"]["reason"] == (
        "buyer_spend_control:max_session_commitment"
    )
    assert evidence["transaction_record_hash"] is None
    assert evidence["evidence_level"] == "unilateral"
    assert verify_session_evidence_record(evidence, did_documents)


def test_a_completed_session_cannot_be_relabelled_as_halted():
    manager, session, _ = _make_session()
    offer = _offer(session.session_id)
    manager.process_message(session, offer)
    manager.process_message(session, _acceptance(session.session_id, offer))

    with pytest.raises(ValueError, match="COMPLETED"):
        _generate(session, terminal_outcome="HALTED_BY_CONTROLS")


# --- Fixture (vii) ---------------------------------------------------------


def test_an_unrecognized_terminal_outcome_is_still_rejected():
    healthy, did_documents = _halted_record()
    # The control proves the outcome gate is not simply refusing everything: the
    # newly recognized member passes through it.
    assert verify_session_evidence_record(healthy, did_documents)

    unknown = copy.deepcopy(healthy)
    unknown["terminal"]["outcome"] = "HALTED_BY_VIBES"
    _reseal(unknown)

    assert not verify_session_evidence_record(unknown, did_documents)


def test_awaiting_counterparty_signature_is_not_a_terminal_outcome():
    healthy, did_documents = _halted_record()
    assert verify_session_evidence_record(healthy, did_documents)

    paused = copy.deepcopy(healthy)
    paused["terminal"]["outcome"] = "AWAITING_COUNTERPARTY_SIGNATURE"
    _reseal(paused)

    assert not verify_session_evidence_record(paused, did_documents)


# --- extensions ------------------------------------------------------------


def test_namespaced_extensions_are_sealed_and_never_interpreted():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    evidence = _generate(
        session,
        extensions={"acme.procurement": {"requisition_id": "REQ-42", "arbitrary": [1, 2]}},
    )

    assert evidence["extensions"] == {
        "acme.procurement": {"requisition_id": "REQ-42", "arbitrary": [1, 2]}
    }
    assert verify_session_evidence_record(evidence, did_documents)

    # The seal covers them: editing an extension without re-sealing invalidates.
    edited = copy.deepcopy(evidence)
    edited["extensions"]["acme.procurement"]["requisition_id"] = "REQ-43"
    assert not verify_session_evidence_record(edited, did_documents)


def test_unnamespaced_extension_keys_are_refused_by_generator_and_verifier():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    with pytest.raises(ValueError, match="namespaced"):
        _generate(session, extensions={"requisition_id": "REQ-42"})

    healthy = _generate(session, extensions={"acme.procurement": {"ok": True}})
    assert verify_session_evidence_record(healthy, did_documents)

    bare = copy.deepcopy(healthy)
    bare["extensions"] = {"requisition_id": "REQ-42"}
    _reseal(bare)
    assert not verify_session_evidence_record(bare, did_documents)


def test_unnamespaced_top_level_fields_remain_closed():
    healthy, did_documents = _priced_record()
    assert verify_session_evidence_record(healthy, did_documents)

    widened = copy.deepcopy(healthy)
    widened["acme_procurement"] = {"requisition_id": "REQ-42"}
    _reseal(widened)

    assert not verify_session_evidence_record(widened, did_documents)


# --- inputs that would silently pass if a guard were absent -----------------


def test_an_observed_responder_cannot_ride_a_completed_record_to_bilateral():
    manager, session, did_documents = _make_session()
    offer = _offer(session.session_id)
    manager.process_message(session, offer)
    manager.process_message(session, _acceptance(session.session_id, offer))

    bilateral = _generate(session)
    assert bilateral["evidence_level"] == "bilateral"
    assert verify_session_evidence_record(bilateral, did_documents)

    # Strip the counterparty's identity and its signed acceptance. What remains
    # is one party whose every act is signed. Two rules refuse it: the level of
    # a record whose responder is an observed_party is asserted unilateral
    # (Section 9A.5), so the recomputed level contradicts this claim, and the
    # explicit unilateral coupling refuses it as well.
    forged = copy.deepcopy(bilateral)
    forged["parties"]["responder"] = {
        "identity_source": "supplier_ordering_portal",
        "did_declared": False,
        "a2cn_endpoint_declared": False,
        "mandate_declared": False,
    }
    forged["acts"] = [forged["acts"][0]]
    _reseal(forged)

    assessment = assess_session_evidence_record(forged, did_documents)

    assert assessment["invalid_acts"] == 0
    assert assessment["evidence_level"] == "bilateral"
    assert not assessment["valid"]


def test_a_zero_total_money_basis_still_requires_its_raw_amounts():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    zero_basis = {
        "raw_amounts": ["0.00"],
        "currency": "USD",
        "minor_unit_exponent": 2,
        "basis": "line_total",
        "normalized_total_minor": 0,
    }

    healthy = _generate(
        session,
        [_observed_quote(total_value=0, money_basis=zero_basis)],
    )
    assert verify_session_evidence_record(healthy, did_documents)

    # Zero is the one total that absent raw amounts would sum to by themselves,
    # so it separates a fail-closed rule from an arithmetic accident.
    absent = copy.deepcopy(healthy)
    del absent["acts"][1]["money_basis"]["raw_amounts"]
    _reseal(absent)

    assert not verify_session_evidence_record(absent, did_documents)


def test_a_verified_act_can_never_carry_a_null_sender_did():
    """Nullable sender_did must not open a hole in signed attribution.

    Measured, not assumed: both constructions below are already rejected at the
    act level by guards that predate this change -- the entry/act field
    comparison when the act keeps its own sender_did, and the signed-payload
    requirement when it does not. The shape check added alongside observed_party
    makes the invariant local; it is defence in depth, not the sole defence.
    """
    healthy, did_documents = _priced_record()
    assert verify_session_evidence_record(healthy, did_documents)
    assert healthy["acts"][0]["attribution"] == "verified_signature"

    entry_only = copy.deepcopy(healthy)
    entry_only["acts"][0]["sender_did"] = None
    _reseal(entry_only)

    entry_and_act = copy.deepcopy(healthy)
    entry_and_act["acts"][0]["sender_did"] = None
    del entry_and_act["acts"][0]["act"]["sender_did"]
    entry_and_act["acts"][0]["act_hash"] = hash_object(entry_and_act["acts"][0]["act"])
    _reseal(entry_and_act)

    for record in (entry_only, entry_and_act):
        assessment = assess_session_evidence_record(record, did_documents)
        assert assessment["invalid_acts"] == 1
        assert not assessment["valid"]


def test_extension_vectors_have_python_typescript_hash_parity():
    fixture_path = (
        Path(__file__).parents[3]
        / "spec"
        / "test-vectors"
        / "session-evidence-record-extensions.json"
    )
    fixture = json.loads(fixture_path.read_text())
    producer = fixture["producer"]
    private_key = private_key_from_jwk(fixture["producer_private_jwk"])

    assert set(fixture["vectors"]) == {
        "observed_party_responder",
        "money_basis",
        "halted_by_controls",
    }

    for name, vector in fixture["vectors"].items():
        session_ack = fixture["session_acks"][vector["session_ack"]]
        session = Session(
            session_id=fixture["session_id"],
            state=vector["state"],
            current_turn="none",
            terminal_reason=vector["terminal_reason"],
            terminal_message_id=vector["terminal_message_id"],
            session_created_at=fixture["session_created_at"],
            state_updated_at=vector["state_updated_at"],
            session_params=fixture["session_params"],
            initiator_mandate=fixture["session_init"]["initiator_mandate"],
            responder_mandate=session_ack["responder_mandate"],
        )
        session._session_init = fixture["session_init"]
        session._session_ack = session_ack
        session._message_log = vector["message_log"]

        record = generate_session_evidence_record(
            session,
            producer_private_key=private_key,
            producer_did=producer["did"],
            producer_agent_id=producer["agent_id"],
            producer_verification_method=producer["verification_method"],
            observed_acts=vector["observed_acts"],
            **vector["options"],
        )
        expected = vector["expected"]

        assert record["evidence_id"] == expected["evidence_id"], name
        assert record["generated_at"] == expected["generated_at"], name
        assert record["evidence_level"] == expected["evidence_level"], name
        assert record["terminal"]["outcome"] == expected["terminal_outcome"], name
        assert [
            entry["act_hash"] for entry in record["acts"]
        ] == expected["act_hashes"], name
        assert record["act_chain_hash"] == expected["act_chain_hash"], name
        assert record["record_hash"] == expected["record_hash"], name
        assert verify_session_evidence_record(record, fixture["did_documents"]), name


def test_every_extension_vector_validates_against_the_published_schema():
    jsonschema = pytest.importorskip("jsonschema")
    root = Path(__file__).parents[3]
    schema = json.loads(
        (root / "spec" / "schemas" / "session-evidence-record-0.5.schema.json").read_text()
    )
    fixture = json.loads(
        (
            root / "spec" / "test-vectors" / "session-evidence-record-extensions.json"
        ).read_text()
    )
    validator = jsonschema.Draft202012Validator(schema)
    private_key = private_key_from_jwk(fixture["producer_private_jwk"])
    producer = fixture["producer"]

    for name, vector in fixture["vectors"].items():
        session_ack = fixture["session_acks"][vector["session_ack"]]
        session = Session(
            session_id=fixture["session_id"],
            state=vector["state"],
            current_turn="none",
            terminal_reason=vector["terminal_reason"],
            terminal_message_id=vector["terminal_message_id"],
            session_created_at=fixture["session_created_at"],
            state_updated_at=vector["state_updated_at"],
            session_params=fixture["session_params"],
            initiator_mandate=fixture["session_init"]["initiator_mandate"],
            responder_mandate=session_ack["responder_mandate"],
        )
        session._session_init = fixture["session_init"]
        session._session_ack = session_ack
        session._message_log = vector["message_log"]
        record = generate_session_evidence_record(
            session,
            producer_private_key=private_key,
            producer_did=producer["did"],
            producer_agent_id=producer["agent_id"],
            producer_verification_method=producer["verification_method"],
            observed_acts=vector["observed_acts"],
            **vector["options"],
        )

        assert list(validator.iter_errors(record)) == [], name


def test_the_schema_rejects_what_the_verifier_rejects():
    """The schema is not merely permissive: it refuses the same shapes.

    The healthy record goes first. A schema that rejected everything would make
    every refusal below look like a passing guard.
    """
    jsonschema = pytest.importorskip("jsonschema")
    root = Path(__file__).parents[3]
    schema = json.loads(
        (root / "spec" / "schemas" / "session-evidence-record-0.5.schema.json").read_text()
    )
    validator = jsonschema.Draft202012Validator(schema)
    healthy, _ = _priced_record()
    assert list(validator.iter_errors(healthy)) == []

    hybrid_party = copy.deepcopy(healthy)
    hybrid_party["parties"]["responder"] = {
        "organization_name": "Northwind Supply",
        "did": RESPONDER_DID,
        "agent_id": "seller-agent",
        "verification_method": RESPONDER_VM,
        "mandate_type": "declared",
        "identity_source": "supplier_ordering_portal",
    }

    positive_marker = copy.deepcopy(healthy)
    positive_marker["parties"]["responder"] = {
        "identity_source": "supplier_ordering_portal",
        "did_declared": True,
        "a2cn_endpoint_declared": False,
        "mandate_declared": False,
    }

    float_amount = copy.deepcopy(healthy)
    float_amount["acts"][1]["money_basis"]["raw_amounts"] = [70000.00, 25000.00]

    bare_extension = copy.deepcopy(healthy)
    bare_extension["extensions"] = {"requisition_id": "REQ-42"}

    for name, record in (
        ("a party may not be both DID-bearing and identity-light", hybrid_party),
        ("did_declared: true contradicts the descriptor", positive_marker),
        ("raw amounts may not be JSON floats", float_amount),
        ("extensions keys must be namespaced", bare_extension),
    ):
        assert list(validator.iter_errors(record)) != [], name


def test_the_pre_extension_parity_record_still_validates_against_the_schema():
    """The additive claim, checked against a record built before these changes."""
    jsonschema = pytest.importorskip("jsonschema")
    root = Path(__file__).parents[3]
    schema = json.loads(
        (root / "spec" / "schemas" / "session-evidence-record-0.5.schema.json").read_text()
    )
    fixture = json.loads(
        (
            root / "spec" / "test-vectors" / "session-evidence-record-parity.json"
        ).read_text()
    )
    source = fixture["session"]
    session = Session(
        session_id=source["session_id"],
        state=source["state"],
        current_turn="none",
        terminal_reason=source["terminal_reason"],
        terminal_message_id=source["terminal_message_id"],
        session_created_at=source["session_created_at"],
        state_updated_at=source["state_updated_at"],
        session_params=source["session_params"],
        initiator_mandate=source["initiator_mandate"],
        responder_mandate=source["responder_mandate"],
    )
    session._session_init = source["session_init"]
    session._session_ack = source["session_ack"]
    session._message_log = source["message_log"]
    record = generate_session_evidence_record(
        session,
        producer_private_key=private_key_from_jwk(fixture["producer_private_jwk"]),
        producer_did=fixture["producer"]["did"],
        producer_agent_id=fixture["producer"]["agent_id"],
        producer_verification_method=fixture["producer"]["verification_method"],
        observed_acts=fixture["observed_acts"],
    )

    assert record["record_hash"] == fixture["expected"]["record_hash"]
    assert list(jsonschema.Draft202012Validator(schema).iter_errors(record)) == []


EXTENSION_VECTORS = json.loads(
    (
        Path(__file__).parents[3]
        / "spec"
        / "test-vectors"
        / "session-evidence-record-extensions.json"
    ).read_text()
)
MONEY_BASIS_ACT_BASIS_CASES = EXTENSION_VECTORS["money_basis_act_basis_cases"]


def _money_basis_case_record(case: dict, label: str) -> dict:
    """The base vector's record, with the case's act basis and label on its money_basis."""
    fixture = EXTENSION_VECTORS
    vector = copy.deepcopy(fixture["vectors"][MONEY_BASIS_ACT_BASIS_CASES["base_vector"]])
    quote = vector["observed_acts"][0]
    if "act_terms_basis" in case:
        quote["act"]["terms"]["basis"] = case["act_terms_basis"]
    options = vector["options"]
    if case["placement"] == "act":
        del options["terminal_money_basis"]
        quote["money_basis"]["basis"] = label
    else:
        del quote["money_basis"]
        options["terminal_money_basis"]["basis"] = label

    session_ack = fixture["session_acks"][vector["session_ack"]]
    session = Session(
        session_id=fixture["session_id"],
        state=vector["state"],
        current_turn="none",
        terminal_reason=vector["terminal_reason"],
        terminal_message_id=vector["terminal_message_id"],
        session_created_at=fixture["session_created_at"],
        state_updated_at=vector["state_updated_at"],
        session_params=fixture["session_params"],
        initiator_mandate=fixture["session_init"]["initiator_mandate"],
        responder_mandate=session_ack["responder_mandate"],
    )
    session._session_init = fixture["session_init"]
    session._session_ack = session_ack
    session._message_log = vector["message_log"]
    producer = fixture["producer"]
    return generate_session_evidence_record(
        session,
        producer_private_key=private_key_from_jwk(fixture["producer_private_jwk"]),
        producer_did=producer["did"],
        producer_agent_id=producer["agent_id"],
        producer_verification_method=producer["verification_method"],
        observed_acts=vector["observed_acts"],
        **options,
    )


@pytest.mark.parametrize(
    "case", MONEY_BASIS_ACT_BASIS_CASES["cases"], ids=lambda case: case["name"]
)
def test_money_basis_act_basis_vectors_have_python_typescript_parity(case):
    fixture = EXTENSION_VECTORS
    label = case["money_basis_basis"]
    if case["valid"]:
        record = _money_basis_case_record(case, label)
        assert record["record_hash"] == case["record_hash"]
        assert verify_session_evidence_record(record, fixture["did_documents"])
        return

    with pytest.raises(ValueError, match="money_basis"):
        _money_basis_case_record(case, label)

    # The same record with the label the generator refused, resealed by hand.
    record = _money_basis_case_record(case, "unspecified")
    holder = record["acts"][1] if case["placement"] == "act" else record["terminal"]
    holder["money_basis"]["basis"] = label
    record["record_hash"] = ""
    record["producer_signature"] = ""
    record["record_hash"] = hash_object(record)
    record["producer_signature"] = sign_jws(
        record["record_hash"],
        private_key_from_jwk(fixture["producer_private_jwk"]),
        kid=fixture["producer"]["verification_method"],
    )

    assert record["record_hash"] == case["resealed_record_hash"]
    assert not verify_session_evidence_record(record, fixture["did_documents"])


# ---------------------------------------------------------------------------
# External-channel completion (Section 9A.12): a COMPLETED record whose
# completion witness is an external_commitment_reference, at record_version
# "0.3". The counterparty holds no A2CN identity, so there is no bilateral
# TransactionRecord to cross-link.
# ---------------------------------------------------------------------------

EXTERNAL_COMMITMENT_REFERENCE = {
    "external_commitment_id": "ORD-2026-000123",
    "locator": "https://shop.example/.well-known/ucp",
}


def _order_confirmation() -> dict:
    """The seller's order confirmation, observed through its commerce API, unsigned."""
    return {
        "sequence_number": None,
        "round_number": None,
        "message_type": "order_confirmation",
        "message_id": "order-confirmation-1",
        "sender_did": None,
        "timestamp": "2026-03-24T10:05:00Z",
        "source_protocol": "ucp",
        "act": {
            "message_type": "order_confirmation",
            "message_id": "order-confirmation-1",
            "timestamp": "2026-03-24T10:05:00Z",
            "order": {"id": "ORD-2026-000123", "status": "confirmed"},
        },
    }


def _mark_completed_externally(session) -> None:
    session.state = SessionState.COMPLETED
    session.current_turn = "none"
    session.terminal_reason = "external_order_confirmed"
    session.terminal_message_id = "order-confirmation-1"
    session.state_updated_at = "2026-03-24T10:05:00Z"


def _external_channel_session():
    """An identity-light session whose seller confirmed an order outside A2CN."""
    manager, session, did_documents = _make_identity_light_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_completed_externally(session)
    return session, did_documents


def _external_channel_record(**kwargs):
    session, did_documents = _external_channel_session()
    kwargs.setdefault("observed_responder", OBSERVED_RESPONDER)
    kwargs.setdefault("external_commitment_reference", EXTERNAL_COMMITMENT_REFERENCE)
    return _generate(session, [_order_confirmation()], **kwargs), did_documents


def _bilateral_record():
    manager, session, did_documents = _make_session()
    offer = _offer(session.session_id)
    manager.process_message(session, offer)
    manager.process_message(session, _acceptance(session.session_id, offer))
    return _generate(session), did_documents, session


# --- (i) and (ii): each completion witness on its own ------------------------


def test_a_bilateral_completed_record_keeps_its_transaction_record_hash():
    evidence, did_documents, session = _bilateral_record()

    assert evidence["record_version"] == "0.5"
    assert evidence["transaction_record_hash"] == generate_transaction_record(session)["record_hash"]
    assert "external_commitment_reference" not in evidence
    assert verify_session_evidence_record(evidence, did_documents)


def test_an_external_channel_completed_record_is_valid():
    session, did_documents = _external_channel_session()
    # No TransactionRecord exists for this session: the counterparty never signed
    # an A2CN act. So the record below is produced without generating one.
    with pytest.raises(ValueError):
        generate_transaction_record(session)

    evidence = _generate(
        session,
        [_order_confirmation()],
        observed_responder=OBSERVED_RESPONDER,
        external_commitment_reference=EXTERNAL_COMMITMENT_REFERENCE,
    )

    assert evidence["record_version"] == "0.5"
    assert evidence["terminal"]["outcome"] == SessionState.COMPLETED
    assert evidence["transaction_record_hash"] is None
    assert evidence["external_commitment_reference"] == EXTERNAL_COMMITMENT_REFERENCE
    assert "did" not in evidence["parties"]["responder"]
    assert assess_session_evidence_record(evidence, did_documents) == {
        "valid": True,
        "reason": None,
        "unresolved_keys": [],
        "evidence_level": "unilateral",
        "verified_acts": 1,
        "unsigned_acts": 1,
        "invalid_acts": 0,
    }


# --- (iii) to (vi): the completion-witness rule and its coupling -------------


def test_a_completed_record_with_both_witnesses_is_rejected():
    healthy, did_documents = _external_channel_record()
    assert verify_session_evidence_record(healthy, did_documents)
    # Re-sealing must itself produce a verifiable record, or the red below would
    # prove only that the reseal helper is broken.
    assert verify_session_evidence_record(_reseal(copy.deepcopy(healthy)), did_documents)

    both = copy.deepcopy(healthy)
    both["transaction_record_hash"] = hash_bytes(b"a transaction record")
    _reseal(both)

    assert not verify_session_evidence_record(both, did_documents)


def test_a_completed_record_with_neither_witness_is_rejected():
    healthy, did_documents = _external_channel_record()

    neither = copy.deepcopy(healthy)
    del neither["external_commitment_reference"]
    neither["record_version"] = "0.2"
    _reseal(neither)

    assert not verify_session_evidence_record(neither, did_documents)

    # A bilateral record that loses its TransactionRecord hash is refused too.
    bilateral, bilateral_documents, _ = _bilateral_record()
    assert verify_session_evidence_record(bilateral, bilateral_documents)
    bilateral["transaction_record_hash"] = None
    _reseal(bilateral)

    assert not verify_session_evidence_record(bilateral, bilateral_documents)


def test_a_0_5_completed_record_with_neither_witness_is_rejected():
    """The shape the generator now emits, refused by the witness rule alone.

    The case above relabels to "0.2" precisely so the version rule passes and
    only the witness rule can fire. From "0.4" on that isolation is free: the
    reference is OPTIONAL there, so removing it leaves the version rule silent
    and nothing but Section 9A.6 step 9 to refuse the record. Nothing else
    covered the version the generator actually produces.

    Named for the emitted version deliberately. A test whose name outlives its
    referent reads as coverage of a version nobody emits any more.
    """
    healthy, did_documents = _external_channel_record()
    assert healthy["record_version"] == "0.5"
    assert verify_session_evidence_record(healthy, did_documents)

    neither = copy.deepcopy(healthy)
    del neither["external_commitment_reference"]
    _reseal(neither)

    # No relabel: the record is refused while still carrying the version it was
    # generated with.
    assert neither["record_version"] == "0.5"
    assert not verify_session_evidence_record(neither, did_documents)


@pytest.mark.parametrize(
    "outcome",
    [
        SessionState.REJECTED_FINAL,
        SessionState.WITHDRAWN,
        SessionState.TIMED_OUT,
        SessionState.IMPASSE,
        SessionState.ERROR,
        "HALTED_BY_CONTROLS",
    ],
)
def test_a_reference_on_any_other_outcome_is_rejected(outcome):
    healthy, did_documents = _external_channel_record()

    relabelled = copy.deepcopy(healthy)
    relabelled["terminal"]["outcome"] = outcome
    _reseal(relabelled)

    assert not verify_session_evidence_record(relabelled, did_documents)


def test_a_transaction_record_hash_on_any_other_outcome_is_still_rejected():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    healthy = _generate(session)
    assert verify_session_evidence_record(healthy, did_documents)

    cross_linked = copy.deepcopy(healthy)
    cross_linked["transaction_record_hash"] = hash_bytes(b"a transaction record")
    _reseal(cross_linked)

    assert not verify_session_evidence_record(cross_linked, did_documents)


def test_a_reference_with_a_did_bearing_responder_is_admitted_unless_bilateral():
    """The relationship survives; what changed is what it permits.

    Before "0.5" a DID-bearing responder refused the reference outright. That
    gate was an IDENTITY PROXY for the property that no counterparty signature
    witnesses the completion, and a counterparty whose identity verifies but
    whose acts are unsigned satisfies the property exactly as fully as one with
    no identity at all.

    ``bilateral`` still refuses the record, since that level asserts both
    parties' material acts are attributable -- precisely the claim an external
    witness cannot make. It is NOT what keeps a counterparty SIGNATURE out,
    though, and reading it that way is what left a gap here: ``bilateral``
    requires nothing to be unsigned, so one unsigned observed act leaves a fully
    signed session at ``mixed``, which is admitted. The counterparty-signature
    exclusion is a check of its own, covered in
    tests/test_mandate_only_completion.py. Every arm below carries an unsigned
    observed act whose sender is null or the responder and no signature of the
    responder's, so none of them exercises that check.
    """
    healthy, did_documents = _external_channel_record()

    identified = copy.deepcopy(healthy)
    identified["parties"]["responder"] = {
        "organization_name": "Acme",
        "did": RESPONDER_DID,
        "agent_id": "seller-agent",
        "verification_method": RESPONDER_VM,
        "mandate_type": "declared",
    }
    _reseal(identified)

    # Arm one: the counterparty's observed act carries no DID of its own, so the
    # classifier counts one represented party and the level stays unilateral.
    assessment = assess_session_evidence_record(identified, did_documents)
    assert assessment["invalid_acts"] == 0
    assert assessment["verified_acts"] == 1
    assert assessment["unsigned_acts"] == 1
    assert assessment["evidence_level"] == "unilateral"
    assert assessment["valid"]

    # Arm two: attribute the observed act to the responder's DID and both
    # parties are represented, so the level is mixed -- admitted as well. Both
    # conditions widened at "0.5", and both were identity proxies on the same
    # property; a producer must not have to discard a verified DID to reach an
    # admitted classification.
    mixed = copy.deepcopy(identified)
    observed = next(
        entry for entry in mixed["acts"] if entry["attribution"] == "unsigned_observation"
    )
    observed["sender_did"] = RESPONDER_DID
    mixed["evidence_level"] = "mixed"
    _reseal(mixed)

    assert verify_session_evidence_record(mixed, did_documents)

    # Arm three: bilateral, and nothing else, still refuses. It differs from arm
    # two in EXACTLY ONE FIELD, so the refusal is attributable to the label
    # rather than to anything else about the record -- and the external-commitment
    # rule runs before the recomputed-level comparison, so it is that rule which
    # fires, not a classification mismatch.
    bilateral = copy.deepcopy(mixed)
    bilateral["evidence_level"] = "bilateral"
    _reseal(bilateral)

    assert not verify_session_evidence_record(bilateral, did_documents)


@pytest.mark.parametrize("evidence_level", ["mixed", "bilateral"])
def test_a_reference_with_an_observed_responder_requires_unilateral_evidence(evidence_level):
    """Unchanged by the "0.5" relaxation, and refused by a different rule.

    An OBSERVED responder is still coupled to unilateral evidence by Section
    9A.8, which this change does not touch, so both levels below are refused
    before the external-commitment rule is consulted. The relaxation widened
    which responders may carry the reference, not what an observed one may
    claim. Named for the observed responder now: as "a reference with evidence
    other than unilateral is rejected" it overclaimed a rule that no longer
    holds in general.
    """
    healthy, did_documents = _external_channel_record()

    promoted = copy.deepcopy(healthy)
    promoted["evidence_level"] = evidence_level
    _reseal(promoted)

    assert not verify_session_evidence_record(promoted, did_documents)


def test_a_reference_cannot_ride_a_fully_signed_record_to_bilateral():
    """The producer's own signed acts never make an observed-responder record bilateral.

    The level of such a record is asserted unilateral (Section 9A.5), so the
    recomputed level contradicts a bilateral claim. Section 9A.8 and the
    reference's own coupling (Section 9A.12) refuse it as well.
    """
    healthy, did_documents = _external_channel_record()

    forged = copy.deepcopy(healthy)
    forged["acts"] = [forged["acts"][0]]
    forged["evidence_level"] = "bilateral"
    _reseal(forged)

    assessment = assess_session_evidence_record(forged, did_documents)

    assert assessment["invalid_acts"] == 0
    assert assessment["verified_acts"] == 1
    assert not assessment["valid"]


# --- record_version follows the reference, in both directions ----------------


@pytest.mark.parametrize("version", ["0.2", "0.1"])
def test_a_reference_on_a_record_that_is_not_0_3_is_rejected(version):
    healthy, did_documents = _external_channel_record()

    relabelled = copy.deepcopy(healthy)
    relabelled["record_version"] = version
    _reseal(relabelled)

    assert not verify_session_evidence_record(relabelled, did_documents)


def test_a_0_3_record_without_a_reference_is_rejected():
    bilateral, bilateral_documents, _ = _bilateral_record()
    timed_out, timed_out_documents = _mixed_record()

    for record, did_documents in (
        (bilateral, bilateral_documents),
        (timed_out, timed_out_documents),
    ):
        assert verify_session_evidence_record(record, did_documents)
        relabelled = copy.deepcopy(record)
        relabelled["record_version"] = "0.3"
        _reseal(relabelled)
        assert not verify_session_evidence_record(relabelled, did_documents)


# --- the seal, and what the verifier must not do ----------------------------


def test_editing_the_reference_after_sealing_invalidates_the_record():
    healthy, did_documents = _external_channel_record(
        external_commitment_reference={
            **EXTERNAL_COMMITMENT_REFERENCE,
            "reference_note": "confirmed",
        }
    )
    assert verify_session_evidence_record(healthy, did_documents)

    for field, value in (
        ("external_commitment_id", "ORD-2026-000124"),
        ("locator", "https://other.example/.well-known/ucp"),
        ("reference_note", "cancelled"),
    ):
        edited = copy.deepcopy(healthy)
        edited["external_commitment_reference"][field] = value
        assert not verify_session_evidence_record(edited, did_documents), field

    dropped = copy.deepcopy(healthy)
    del dropped["external_commitment_reference"]["reference_note"]
    assert not verify_session_evidence_record(dropped, did_documents)


def test_the_verifier_never_dereferences_the_locator(monkeypatch):
    evidence, did_documents = _external_channel_record()
    requested: list[str] = []
    connections: list[tuple] = []

    def recording_resolver(did: str) -> dict:
        requested.append(did)
        return did_documents[did]

    def refuse_network(*args, **kwargs):
        connections.append(args)
        raise AssertionError("the verifier reached for the network")

    monkeypatch.setattr(socket, "getaddrinfo", refuse_network)
    monkeypatch.setattr(socket, "create_connection", refuse_network)
    monkeypatch.setattr(socket.socket, "connect", refuse_network)

    assert verify_session_evidence_record(evidence, recording_resolver)
    assert set(requested) == {INITIATOR_DID}
    assert connections == []


# --- what the generator refuses to seal -------------------------------------


def test_the_generator_refuses_a_reference_for_a_bilateral_session():
    """A genuinely bilateral session cannot claim an external witness.

    Both parties signed, and the responder signed the ACCEPTANCE -- the
    completion. A completion both parties signed is a TransactionRecord, so the
    reference is refused: in an external-channel record the responder may sign
    only an offer or a counteroffer.

    This once exercised the ``bilateral`` level exclusion instead, because the
    session has nothing unsigned. It cannot any more: the classifier never
    returns ``bilateral`` for a record carrying the reference, so this session
    classifies ``mixed`` and the level check never objects. The rules that keep
    a counterparty-signed completion out are tested in
    tests/test_mandate_only_completion.py.
    """
    manager, session, _ = _make_session()
    offer = _offer(session.session_id)
    manager.process_message(session, offer)
    manager.process_message(session, _acceptance(session.session_id, offer))

    with pytest.raises(ValueError, match="responder signature only on an offer or counteroffer"):
        _generate(session, external_commitment_reference=EXTERNAL_COMMITMENT_REFERENCE)


@pytest.mark.parametrize("pass_none", [False, True], ids=["omitted", "none"])
def test_the_generator_refuses_an_observed_completion_without_a_reference(pass_none):
    session, _ = _external_channel_session()
    kwargs = {"external_commitment_reference": None} if pass_none else {}

    with pytest.raises(ValueError, match="requires external_commitment_reference"):
        _generate(
            session,
            [_order_confirmation()],
            observed_responder=OBSERVED_RESPONDER,
            **kwargs,
        )


def test_the_generator_refuses_a_reference_on_any_other_outcome():
    # An observed responder, so only the outcome is wrong.
    manager, session, _ = _make_identity_light_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    with pytest.raises(ValueError, match="only for a COMPLETED session"):
        _generate(
            session,
            [_order_confirmation()],
            observed_responder=OBSERVED_RESPONDER,
            external_commitment_reference=EXTERNAL_COMMITMENT_REFERENCE,
        )

    # A run the producer's controls halted did not complete either.
    session.state = SessionState.WITHDRAWN
    with pytest.raises(ValueError, match="only for a COMPLETED session"):
        _generate(
            session,
            observed_responder=OBSERVED_RESPONDER,
            terminal_outcome="HALTED_BY_CONTROLS",
            terminal_reason="buyer_spend_control:max_session_commitment",
            external_commitment_reference=EXTERNAL_COMMITMENT_REFERENCE,
        )

    # A DID-bearing responder on another outcome is refused for the outcome.
    manager, session, _ = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)
    with pytest.raises(ValueError, match="only for a COMPLETED session"):
        _generate(session, external_commitment_reference=EXTERNAL_COMMITMENT_REFERENCE)


def test_the_generator_refuses_a_reference_that_is_not_an_object():
    session, _ = _external_channel_session()

    # Anchored, so the refusal is the object check and not the shape check behind it.
    with pytest.raises(ValueError, match="must be an object$"):
        _generate(
            session,
            [_order_confirmation()],
            observed_responder=OBSERVED_RESPONDER,
            external_commitment_reference="ORD-2026-000123",
        )


def test_the_generator_seals_a_copy_of_the_reference():
    reference = copy.deepcopy(EXTERNAL_COMMITMENT_REFERENCE)
    evidence, did_documents = _external_channel_record(external_commitment_reference=reference)

    reference["external_commitment_id"] = "ORD-2026-999999"

    assert evidence["external_commitment_reference"] == EXTERNAL_COMMITMENT_REFERENCE
    assert verify_session_evidence_record(evidence, did_documents)


def test_a_reference_of_none_is_not_supplied():
    manager, session, did_documents = _make_session()
    manager.process_message(session, _offer(session.session_id))
    _mark_timed_out(session)

    evidence = _generate(session, external_commitment_reference=None)

    assert evidence["record_version"] == "0.5"
    assert "external_commitment_reference" not in evidence
    assert verify_session_evidence_record(evidence, did_documents)


@pytest.mark.parametrize("version", ["0.4", "0.2", "0.1"])
def test_an_observed_completion_with_a_transaction_record_hash_is_rejected(version):
    """The completion witness matches the responder in both directions (Section 9A.2).

    A TransactionRecord is bilateral (Section 9.3), so a session whose responder
    is an observed_party has none, and a record that claims one for such a
    session is refused at every version. The generators that predate the
    external commitment reference sealed exactly this record, over a
    TransactionRecord whose responder was empty.

    "0.3" is deliberately absent: there, deleting the reference makes the
    version rule fire, so the case would be refused for a reason other than the
    witness rule under test. At every other version the witness rule decides
    alone.
    """
    healthy, did_documents = _external_channel_record()

    earlier_shape = copy.deepcopy(healthy)
    del earlier_shape["external_commitment_reference"]
    earlier_shape["record_version"] = version
    earlier_shape["transaction_record_hash"] = hash_bytes(b"a transaction record")
    _reseal(earlier_shape)

    assert not verify_session_evidence_record(earlier_shape, did_documents)
    # A DID-bearing responder carrying the same witness still verifies.
    bilateral, bilateral_documents, _ = _bilateral_record()
    assert verify_session_evidence_record(bilateral, bilateral_documents)


def test_the_generator_refuses_a_completed_record_whose_responder_has_no_did():
    """A responder with no DID signs no TransactionRecord, so none can be cross-linked.

    The generators that predate the external commitment reference sealed this
    record anyway, hashing a TransactionRecord whose responder was empty.
    """
    manager, session, _ = _make_identity_light_session()
    offer = _offer(session.session_id)
    manager.process_message(session, offer)
    manager.process_message(session, _acceptance(session.session_id, offer))
    assert session.state == SessionState.COMPLETED

    with pytest.raises(ValueError, match="DID-bearing responder"):
        _generate(session)


# --- the evidence level is asserted, and one producer act is required --------


def test_an_external_channel_record_of_producer_acts_only_is_unilateral():
    """The producer's signed offer plus the order reference, with nothing observed.

    A record whose responder is an observed_party is unilateral by assertion
    (Section 9A.5) rather than by counting acts, so this record has a level it
    can carry. Before, the classifier called it bilateral and no level verified.
    """
    session, did_documents = _external_channel_session()

    evidence = _generate(
        session,
        observed_responder=OBSERVED_RESPONDER,
        external_commitment_reference=EXTERNAL_COMMITMENT_REFERENCE,
    )

    assert [entry["attribution"] for entry in evidence["acts"]] == ["verified_signature"]
    assert evidence["evidence_level"] == "unilateral"
    assert verify_session_evidence_record(evidence, did_documents)


def test_an_external_channel_record_without_a_producer_signed_act_is_rejected():
    """Section 9A.12: at least one act is signed by the initiator that sealed it."""
    healthy, did_documents = _external_channel_record()

    act_less = copy.deepcopy(healthy)
    act_less["acts"] = []
    _reseal(act_less)

    unsigned_only = copy.deepcopy(healthy)
    unsigned_only["acts"] = [copy.deepcopy(healthy["acts"][1])]
    _reseal(unsigned_only)

    assert not verify_session_evidence_record(act_less, did_documents)
    assert not verify_session_evidence_record(unsigned_only, did_documents)


def test_the_generator_refuses_an_external_channel_record_with_no_producer_act():
    session, _ = _external_channel_session()
    session._message_log = []

    with pytest.raises(ValueError, match="at least one act signed by"):
        _generate(
            session,
            [_order_confirmation()],
            observed_responder=OBSERVED_RESPONDER,
            external_commitment_reference=EXTERNAL_COMMITMENT_REFERENCE,
        )


# --- the producer of an external-channel record is its initiator -------------


def _sealed_by_third_party(record: dict) -> dict:
    """The record resealed by a DID that is not a session party."""
    record["producer"] = {
        "did": THIRD_PARTY_DID,
        "agent_id": "recorder-agent",
        "verification_method": THIRD_PARTY_VM,
    }
    record["evidence_id"] = str(
        uuid.uuid5(
            A2CN_NAMESPACE,
            f"session-evidence:{record['session_id']}:{THIRD_PARTY_DID}",
        )
    )
    record["act_chain_hash"] = hash_bytes(
        canonicalize([entry["act_hash"] for entry in record["acts"]])
    )
    record["record_hash"] = ""
    record["producer_signature"] = ""
    record["record_hash"] = hash_object(record)
    record["producer_signature"] = sign_jws(
        record["record_hash"], THIRD_PARTY_PRIVATE_KEY, kid=THIRD_PARTY_VM
    )
    return record


def test_an_external_channel_record_sealed_by_a_third_party_is_rejected():
    """Section 9A.12: the seal is the only cryptographic evidence, so it is the initiator's."""
    healthy, did_documents = _external_channel_record()
    did_documents[THIRD_PARTY_DID] = make_did_document(
        THIRD_PARTY_DID,
        "key-1",
        public_key_to_jwk(THIRD_PARTY_PUBLIC_KEY),
    )

    reseated = _sealed_by_third_party(copy.deepcopy(healthy))

    assessment = assess_session_evidence_record(reseated, did_documents)

    # The acts verify and the seal itself is sound, so the producer binding is
    # what refuses the record.
    assert assessment["invalid_acts"] == 0
    assert assessment["verified_acts"] == 1
    assert not assessment["valid"]


def test_the_generator_refuses_to_seal_an_external_channel_record_for_another_party():
    session, _ = _external_channel_session()

    with pytest.raises(ValueError, match="sealed by"):
        generate_session_evidence_record(
            session,
            producer_private_key=THIRD_PARTY_PRIVATE_KEY,
            producer_did=THIRD_PARTY_DID,
            producer_agent_id="recorder-agent",
            producer_verification_method=THIRD_PARTY_VM,
            observed_acts=[_order_confirmation()],
            observed_responder=OBSERVED_RESPONDER,
            external_commitment_reference=EXTERNAL_COMMITMENT_REFERENCE,
        )


# --- the shared external-channel vector --------------------------------------

EXTERNAL_CHANNEL_VECTOR = json.loads(
    (
        Path(__file__).parents[3]
        / "spec"
        / "test-vectors"
        / "session-evidence-record-external-channel.json"
    ).read_text()
)
EXTERNAL_CHANNEL_KEY = private_key_from_jwk(EXTERNAL_CHANNEL_VECTOR["producer_private_jwk"])
_VECTOR_REFERENCE = object()


def _external_channel_vector_record(reference=_VECTOR_REFERENCE, observed_acts=None) -> dict:
    """The record the vector's session generates, optionally with other inputs."""
    fixture = EXTERNAL_CHANNEL_VECTOR
    source = fixture["session"]
    session = Session(
        session_id=source["session_id"],
        state=source["state"],
        current_turn="none",
        terminal_reason=source["terminal_reason"],
        terminal_message_id=source["terminal_message_id"],
        session_created_at=source["session_created_at"],
        state_updated_at=source["state_updated_at"],
        session_params=source["session_params"],
        initiator_mandate=source["initiator_mandate"],
        responder_mandate=source["responder_mandate"],
    )
    session._session_init = source["session_init"]
    session._session_ack = source["session_ack"]
    session._message_log = source["message_log"]
    options = copy.deepcopy(fixture["options"])
    if reference is not _VECTOR_REFERENCE:
        options["external_commitment_reference"] = copy.deepcopy(reference)
    producer = fixture["producer"]
    return generate_session_evidence_record(
        session,
        producer_private_key=EXTERNAL_CHANNEL_KEY,
        producer_did=producer["did"],
        producer_agent_id=producer["agent_id"],
        producer_verification_method=producer["verification_method"],
        observed_acts=fixture["observed_acts"] if observed_acts is None else observed_acts,
        **options,
    )


def _reseal_external_channel(record: dict, case: dict | None = None) -> dict:
    """Reseal, with the producer the case names or the vector's own."""
    sealed_by = (case or {}).get("sealed_by")
    if sealed_by:
        producer = EXTERNAL_CHANNEL_VECTOR[sealed_by]
        key = private_key_from_jwk(producer["private_jwk"])
        verification_method = producer["verification_method"]
    else:
        key = EXTERNAL_CHANNEL_KEY
        verification_method = EXTERNAL_CHANNEL_VECTOR["producer"]["verification_method"]
    record["act_chain_hash"] = hash_bytes(
        canonicalize([entry["act_hash"] for entry in record["acts"]])
    )
    record["record_hash"] = ""
    record["producer_signature"] = ""
    record["record_hash"] = hash_object(record)
    record["producer_signature"] = sign_jws(record["record_hash"], key, kid=verification_method)
    return record


def _apply_changes(record: dict, case: dict) -> dict:
    """Set each path in case["set"] to its value and delete each path in case["remove"].

    A path element may be a STRING (dict key) or an INTEGER (list index): the
    ``mixed`` external-channel case targets ``["acts", 1, "sender_did"]``, and
    ``holder[key]`` indexes lists and dicts alike. THREE harnesses walk these
    paths -- this one, ``applyChanges`` in ``reference-implementation/typescript/tests/test_evidence.test.ts``
    and ``_with_changes`` in ``tests/test_record_schemas.py`` -- and the vectors
    are the CROSS-LANGUAGE contract, so all three must accept the same paths.
    Replace any of them with a dict-only walk and that case breaks in one
    language only, which is the divergence the shared vectors exist to close.
    """
    for change in case.get("set", []):
        value = change["value"]
        if value == "OBSERVED_ACTS_ONLY":
            # The record's observed act alone, so no act is the producer's.
            value = [record["acts"][1]]
        holder = record
        for key in change["path"][:-1]:
            holder = holder[key]
        holder[change["path"][-1]] = copy.deepcopy(value)
    for path in case.get("remove", []):
        holder = record
        for key in path[:-1]:
            holder = holder[key]
        del holder[path[-1]]
    return record


def test_external_channel_vector_has_python_typescript_parity():
    fixture = EXTERNAL_CHANNEL_VECTOR
    expected = fixture["expected"]

    record = _external_channel_vector_record()

    assert record["record_version"] == expected["record_version"]
    assert record["evidence_id"] == expected["evidence_id"]
    assert record["generated_at"] == expected["generated_at"]
    assert record["evidence_level"] == expected["evidence_level"]
    assert [entry["act_hash"] for entry in record["acts"]] == expected["act_hashes"]
    assert record["act_chain_hash"] == expected["act_chain_hash"]
    assert record["record_hash"] == expected["record_hash"]
    # Ed25519 signatures are deterministic, so the whole sealed record matches,
    # the producer seal included.
    assert record == expected["record"]
    assert verify_session_evidence_record(record, fixture["did_documents"])
    # Resealing the same bytes reproduces the same record.
    assert _reseal_external_channel(copy.deepcopy(record)) == record


@pytest.mark.parametrize(
    "case", EXTERNAL_CHANNEL_VECTOR["valid_references"], ids=lambda case: case["name"]
)
def test_external_channel_valid_references_have_python_typescript_parity(case):
    record = _external_channel_vector_record(case["external_commitment_reference"])

    assert record["external_commitment_reference"] == case["external_commitment_reference"]
    assert record["record_hash"] == case["record_hash"]
    assert verify_session_evidence_record(record, EXTERNAL_CHANNEL_VECTOR["did_documents"])


@pytest.mark.parametrize(
    "case", EXTERNAL_CHANNEL_VECTOR["invalid_references"], ids=lambda case: case["name"]
)
def test_external_channel_malformed_references_are_refused_and_rejected(case):
    reference = case["external_commitment_reference"]
    # None is not supplied, so the generator refuses the session for lacking one.
    message = "requires external_commitment_reference" if reference is None else "must be an object"
    with pytest.raises(ValueError, match=message):
        _external_channel_vector_record(reference)

    record = copy.deepcopy(EXTERNAL_CHANNEL_VECTOR["expected"]["record"])
    record["external_commitment_reference"] = copy.deepcopy(reference)
    _reseal_external_channel(record)

    assert record["record_hash"] == case["resealed_record_hash"]
    assert not verify_session_evidence_record(record, EXTERNAL_CHANNEL_VECTOR["did_documents"])


@pytest.mark.parametrize(
    "case", EXTERNAL_CHANNEL_VECTOR["invalid_records"], ids=lambda case: case["name"]
)
def test_external_channel_invalid_records_have_python_typescript_parity(case):
    record = _apply_changes(copy.deepcopy(EXTERNAL_CHANNEL_VECTOR["expected"]["record"]), case)
    _reseal_external_channel(record, case)

    assert record["record_hash"] == case["resealed_record_hash"]
    assert not verify_session_evidence_record(record, EXTERNAL_CHANNEL_VECTOR["did_documents"])


@pytest.mark.parametrize(
    "case", EXTERNAL_CHANNEL_VECTOR["valid_variants"], ids=lambda case: case["name"]
)
def test_external_channel_valid_variants_have_python_typescript_parity(case):
    record = _external_channel_vector_record(observed_acts=case["observed_acts"])

    assert record["evidence_level"] == case["evidence_level"]
    assert record["record_hash"] == case["record_hash"]
    assert verify_session_evidence_record(record, EXTERNAL_CHANNEL_VECTOR["did_documents"])


@pytest.mark.parametrize(
    "case", EXTERNAL_CHANNEL_VECTOR["valid_records"], ids=lambda case: case["name"]
)
def test_external_channel_valid_records_have_python_typescript_parity(case):
    """The bucket that mirrors invalid_records and MUST verify.

    Same shape, same derivation, opposite verdict: each case applies its changes
    to expected.record and reseals, exactly as invalid_records does, so a case
    migrating between the two buckets is a move rather than a rewrite. It exists
    because valid_variants varies only observed_acts, and a structure carrying
    two contracts cannot tell a reader which dimension an entry varies.
    """
    record = _apply_changes(copy.deepcopy(EXTERNAL_CHANNEL_VECTOR["expected"]["record"]), case)
    _reseal_external_channel(record, case)

    assert record["record_hash"] == case["record_hash"]
    assert verify_session_evidence_record(record, EXTERNAL_CHANNEL_VECTOR["did_documents"])
