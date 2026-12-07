"""Tests for mcp_server — six A2CN MCP tools.

Uses respx to mock all outgoing HTTP calls so no real server is needed.
The mcp_server module is imported once per session; _sessions is cleared
between each test via the autouse clear_sessions fixture.
"""

from __future__ import annotations

import copy
import json
import sys
import uuid
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

# Skip only when mcp is not installed; an installed mcp that fails to import is
# an error, not a skip.
pytest.importorskip("mcp", exc_type=ModuleNotFoundError)

# mcp_server lives at reference-implementation/python/mcp_server.py (one level up)
_REPO_PY = Path(__file__).parent.parent
if str(_REPO_PY) not in sys.path:
    sys.path.insert(0, str(_REPO_PY))

import mcp_server
from a2cn.crypto import verify_jws
from a2cn.messages import signed_act_hash
from a2cn.session import A2CNError
from tests.synthetic_authority import SyntheticAuthorityClient as A2CNClient

# ---------------------------------------------------------------------------
# Constants shared across tests
# ---------------------------------------------------------------------------

COUNTERPARTY_DID = "did:web:acme-corp.com"
BASE_URL = "https://acme-corp.com"
SESSION_ID = "test-session-00000000-0000-0000-0000"

DISCOVERY_DOC = {
    "a2cn_version": "0.3",
    "agent_did": COUNTERPARTY_DID,
    "conformance_level": 2,
    "deal_types": ["saas_renewal"],
    "mandate_methods": ["declared"],
    "endpoint": BASE_URL,
    "agent_id": "sales-agent-acme-007",
    "verification_method": f"{COUNTERPARTY_DID}#key-1",
}

SESSION_ACK = {
    "message_type": "session_ack",
    "message_id": str(uuid.uuid4()),
    "session_id": SESSION_ID,
    "in_reply_to": "init-001",
    "protocol_version": "0.3",
    "session_params_accepted": {
        "deal_type": "saas_renewal",
        "currency": "USD",
        "max_rounds": 6,
        "session_timeout_seconds": 3600,
        "round_timeout_seconds": 900,
    },
    "responder": {
        "organization_name": "Acme Corp",
        "did": COUNTERPARTY_DID,
        "verification_method": f"{COUNTERPARTY_DID}#key-1",
        "agent_id": "sales-agent-acme-007",
        "endpoint": BASE_URL,
    },
    "responder_mandate": {"mandate_type": "declared"},
    "session_created_at": "2026-04-01T10:00:00Z",
    "current_turn": "initiator",
}

SAMPLE_CP_OFFER = {
    "message_id": "seller-offer-001",
    "message_type": "counteroffer",
    "session_id": SESSION_ID,
    "sequence_number": 2,
    "round_number": 2,
    "sender_did": COUNTERPARTY_DID,
    "terms": {
        "total_value": 11_500_000,
        "currency": "USD",
        "payment_terms": {"net_days": 30},
    },
    "protocol_act_hash": "def456abc",
    "protocol_act_signature": "eyJ...",
    "timestamp": "2026-04-01T10:01:00Z",
    "expires_at": "2030-01-01T00:00:00Z",
}

TRANSACTION_RECORD = {
    "record_id": "rec-" + SESSION_ID,
    "session_id": SESSION_ID,
    "record_hash": "sha256-" + "a" * 40,
    "generated_at": "2026-04-01T10:03:00Z",
    "outcome": "COMPLETED",
}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def clear_sessions(monkeypatch):
    """Reset MCP in-memory session store before and after each test."""
    mcp_server._sessions.clear()
    monkeypatch.setenv("A2CN_PRINCIPAL_DID", "did:web:principal.example")
    monkeypatch.setenv("A2CN_MANDATE_ID", "test-grant")
    monkeypatch.setenv("A2CN_AUTHORITY_STATUS_ENDPOINT", "https://authority.example/status")
    monkeypatch.setattr(mcp_server, "A2CNClient", A2CNClient)
    yield
    mcp_server._sessions.clear()


def _seed_session(
    session_id: str = SESSION_ID,
    status: str = "NEGOTIATING",
    cp_offer: dict | None = None,
) -> dict:
    """
    Inject a fake session into mcp_server._sessions.

    Used by tests that need an active session without going through
    a2cn_initiate_session (which requires a real server or full HTTP mocking).
    """
    http_client = httpx.AsyncClient()

    client = A2CNClient(
        agent_info={
            "organization_name": "Test Buyer",
            "did": mcp_server._agent_did,
            "verification_method": f"{mcp_server._agent_did}#key-1",
            "agent_id": "test-buyer",
            "endpoint": "https://test-buyer.example",
        },
        private_key=mcp_server._private_key,
        mandate={"mandate_type": "declared"},
        http_client=http_client,
    )
    # Bootstrap the client's internal session state
    client._sessions[session_id] = {
        "session_init": {"protocol_version": SESSION_ACK["protocol_version"]},
        "session_ack": SESSION_ACK,
        "sequence_number": 1,
        "round_number": 1,
        "latest_offer": {
            "message_id": "offer-001",
            "message_type": "offer",
            "terms": {
                "total_value": 9_500_000,
                "currency": "USD",
                "payment_terms": {"net_days": 30},
            },
            "protocol_act_hash": "abc123",
        },
        "offer_chain": ["abc123"],
        "message_log": [],
        "current_turn": "responder",
    }

    entry = {
        "client": client,
        "http_client": http_client,
        "endpoint": BASE_URL,
        "counterparty_did": COUNTERPARTY_DID,
        "deal_type": "saas_renewal",
        "session_ack": SESSION_ACK,
        "my_did": mcp_server._agent_did,
        "my_last_offer_cents": 9_500_000,
        "my_last_offer_net_days": 30,
        "counterparty_last_offer_cents": (
            cp_offer["terms"]["total_value"] if cp_offer else None
        ),
        "counterparty_last_offer_net_days": (
            cp_offer["terms"].get("payment_terms", {}).get("net_days")
            if cp_offer
            else None
        ),
        "counterparty_last_offer_message": cp_offer,
        "round_number": 1,
        "status": status,
        "transaction_record": None,
    }
    mcp_server._sessions[session_id] = entry
    return entry


# ---------------------------------------------------------------------------
# Tool 1: a2cn_discover
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_discover_a2cn_capable():
    """Valid A2CN endpoint returns capability document."""
    with respx.mock:
        respx.get(f"{BASE_URL}/.well-known/a2cn-agent").mock(
            return_value=httpx.Response(200, json=DISCOVERY_DOC)
        )
        result = await mcp_server.a2cn_discover(COUNTERPARTY_DID)

    assert result["a2cn_capable"] is True
    assert result["a2cn_version"] == "0.3"
    assert result["conformance_level"] == 2
    assert "saas_renewal" in result["deal_types"]
    assert result["agent_did"] == COUNTERPARTY_DID


@pytest.mark.asyncio
async def test_discover_not_a2cn_capable_404():
    """404 on discovery endpoint → not_a2cn_capable error."""
    with respx.mock:
        respx.get(f"{BASE_URL}/.well-known/a2cn-agent").mock(
            return_value=httpx.Response(404)
        )
        result = await mcp_server.a2cn_discover(COUNTERPARTY_DID)

    assert result.get("error") == "not_a2cn_capable"


@pytest.mark.asyncio
async def test_discover_unreachable_endpoint():
    """Network error → discovery_failed error."""
    with respx.mock:
        respx.get(f"{BASE_URL}/.well-known/a2cn-agent").mock(
            side_effect=httpx.ConnectError("Connection refused")
        )
        result = await mcp_server.a2cn_discover(COUNTERPARTY_DID)

    assert "error" in result
    assert result["error"] in ("discovery_failed", "not_a2cn_capable")


@pytest.mark.asyncio
async def test_discover_invalid_did():
    """Non-DID-web identifier → invalid_did error, no HTTP call."""
    result = await mcp_server.a2cn_discover("mailto:agent@example.com")
    assert result["error"] == "invalid_did"


# ---------------------------------------------------------------------------
# Tool 2: a2cn_initiate_session
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["A2CN_PRINCIPAL_DID", "A2CN_MANDATE_ID", "A2CN_AUTHORITY_STATUS_ENDPOINT"])
async def test_initiate_session_requires_authority_before_network(monkeypatch, missing):
    monkeypatch.delenv(missing, raising=False)
    with respx.mock(assert_all_called=False) as mock:
        result = await mcp_server.a2cn_initiate_session(
            counterparty_did=COUNTERPARTY_DID, deal_type="saas_renewal",
            my_did=mcp_server._agent_did, initial_offer_total_value_cents=9_500_000,
            currency="USD", max_rounds=6, payment_terms_net_days=30, subject="test",
        )
        assert not mock.calls
    assert result["error"] == "authority_not_configured"
    assert not mcp_server._sessions


@pytest.mark.asyncio
async def test_initiate_session_rejects_other_agent_did_before_network():
    with respx.mock(assert_all_called=False) as mock:
        result = await mcp_server.a2cn_initiate_session(
            counterparty_did=COUNTERPARTY_DID, deal_type="saas_renewal",
            my_did="did:web:someone-else.example", initial_offer_total_value_cents=9_500_000,
            currency="USD", max_rounds=6, payment_terms_net_days=30, subject="test",
        )
        assert not mock.calls
    assert result["error"] == "agent_did_mismatch"
    assert not mcp_server._sessions


@pytest.mark.asyncio
async def test_initiate_session_rejects_invalid_counterparty_did():
    result = await mcp_server.a2cn_initiate_session(
        counterparty_did="mailto:agent@example.com", deal_type="saas_renewal",
        my_did=mcp_server._agent_did, initial_offer_total_value_cents=1,
        currency="USD", max_rounds=2, payment_terms_net_days=30, subject="test",
    )
    assert result["error"] == "invalid_did"
    assert not mcp_server._sessions


@pytest.mark.asyncio
@pytest.mark.parametrize("stage", ["session", "opening_offer"])
async def test_initiation_reports_network_failure_and_preserves_created_session(stage):
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"{BASE_URL}/.well-known/a2cn-agent").mock(side_effect=httpx.ConnectError("discovery offline"))
        if stage == "session":
            mock.post(f"{BASE_URL}/sessions").mock(side_effect=httpx.ConnectError("session offline"))
        else:
            mock.post(f"{BASE_URL}/sessions").mock(return_value=httpx.Response(201, json=SESSION_ACK))
            mock.post(url__regex=rf"{BASE_URL}/sessions/.+/messages").mock(return_value=httpx.Response(403, text="refused"))
        result = await mcp_server.a2cn_initiate_session(
            counterparty_did=COUNTERPARTY_DID, deal_type="saas_renewal", my_did=mcp_server._agent_did,
            initial_offer_total_value_cents=9_500_000, currency="USD", max_rounds=6,
            payment_terms_net_days=30, subject="test", custom_terms={"seat_count": 10}, impasse_threshold=2,
        )
    if stage == "session":
        assert result["error"] == "session_init_error"
        assert not mcp_server._sessions
    else:
        assert result["error"] == "opening_offer_failed"
        assert result["session_id"] in mcp_server._sessions
        await mcp_server._sessions[result["session_id"]]["http_client"].aclose()


@pytest.mark.asyncio
async def test_initiate_session_success():
    """
    Full happy path: discovery → POST /sessions → POST /sessions/{id}/messages.
    Session is stored in mcp_server._sessions on success.
    """
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"{BASE_URL}/.well-known/a2cn-agent").mock(
            return_value=httpx.Response(200, json=DISCOVERY_DOC)
        )
        mock.post(f"{BASE_URL}/sessions").mock(
            return_value=httpx.Response(201, json=SESSION_ACK,
                                        headers={"Content-Type": "application/a2cn+json"})
        )
        # Opening offer POST
        mock.post(url__regex=rf"{BASE_URL}/sessions/.+/messages").mock(
            return_value=httpx.Response(200, json={"status": "received"},
                                        headers={"Content-Type": "application/a2cn+json"})
        )

        result = await mcp_server.a2cn_initiate_session(
            counterparty_did=COUNTERPARTY_DID,
            deal_type="saas_renewal",
            my_did=mcp_server._agent_did,
            initial_offer_total_value_cents=9_500_000,
            currency="USD",
            max_rounds=6,
            payment_terms_net_days=30,
            subject="Test negotiation",
        )

    assert "error" not in result
    assert result["status"] == "ACTIVE"
    sid = result["session_id"]
    assert sid in mcp_server._sessions
    entry = mcp_server._sessions[sid]
    assert entry["status"] == "NEGOTIATING"
    assert entry["my_last_offer_cents"] == 9_500_000
    assert entry["deal_type"] == "saas_renewal"


@pytest.mark.asyncio
async def test_initiate_session_invalid_deal_type():
    """Unsupported deal_type → error without any HTTP call."""
    result = await mcp_server.a2cn_initiate_session(
        counterparty_did=COUNTERPARTY_DID,
        deal_type="freight_rate",
        my_did=mcp_server._agent_did,
        initial_offer_total_value_cents=9_500_000,
        currency="USD",
        max_rounds=6,
        payment_terms_net_days=30,
        subject="Invalid deal type test",
    )
    assert result["error"] == "invalid_deal_type"
    assert len(mcp_server._sessions) == 0


@pytest.mark.asyncio
async def test_initiate_session_invalid_max_rounds():
    """max_rounds outside 1-20 → error."""
    result = await mcp_server.a2cn_initiate_session(
        counterparty_did=COUNTERPARTY_DID,
        deal_type="saas_renewal",
        my_did=mcp_server._agent_did,
        initial_offer_total_value_cents=9_500_000,
        currency="USD",
        max_rounds=25,
        payment_terms_net_days=30,
        subject="Max rounds test",
    )
    assert result["error"] == "invalid_max_rounds"


@pytest.mark.asyncio
async def test_initiate_session_server_error():
    """Server returns 403 → session_init_failed, no session stored."""
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"{BASE_URL}/.well-known/a2cn-agent").mock(
            return_value=httpx.Response(200, json=DISCOVERY_DOC)
        )
        mock.post(f"{BASE_URL}/sessions").mock(
            return_value=httpx.Response(
                403,
                json={"error": {"code": "DEAL_TYPE_NOT_SUPPORTED"}},
                headers={"Content-Type": "application/a2cn+json"},
            )
        )

        result = await mcp_server.a2cn_initiate_session(
            counterparty_did=COUNTERPARTY_DID,
            deal_type="saas_renewal",
            my_did=mcp_server._agent_did,
            initial_offer_total_value_cents=9_500_000,
            currency="USD",
            max_rounds=6,
            payment_terms_net_days=30,
            subject="Server error test",
        )

    assert result["error"] == "session_init_failed"
    assert len(mcp_server._sessions) == 0


# ---------------------------------------------------------------------------
# Tool 3: a2cn_send_offer
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_send_offer_success():
    """Active session + mocked server → offer sent, round_number incremented."""
    _seed_session()

    with respx.mock:
        respx.post(url__regex=rf"{BASE_URL}/sessions/.+/messages").mock(
            return_value=httpx.Response(200, json={"status": "received"},
                                        headers={"Content-Type": "application/a2cn+json"})
        )
        result = await mcp_server.a2cn_send_offer(
            session_id=SESSION_ID,
            total_value_cents=9_800_000,
            payment_terms_net_days=30,
        )

    assert "error" not in result
    assert result["status"] == "offer_sent"
    assert result["your_offer_cents"] == 9_800_000
    entry = mcp_server._sessions[SESSION_ID]
    assert entry["my_last_offer_cents"] == 9_800_000


@pytest.mark.asyncio
async def test_send_offer_session_not_found():
    """Unknown session_id → session_not_found error."""
    result = await mcp_server.a2cn_send_offer(
        session_id="nonexistent-id",
        total_value_cents=9_800_000,
        payment_terms_net_days=30,
    )
    assert result["error"] == "session_not_found"


@pytest.mark.asyncio
async def test_send_offer_terminal_session():
    """Terminal session → session_already_terminal error."""
    _seed_session(status="COMPLETED")

    result = await mcp_server.a2cn_send_offer(
        session_id=SESSION_ID,
        total_value_cents=9_800_000,
        payment_terms_net_days=30,
    )
    assert result["error"] == "session_already_terminal"
    assert result["status"] == "COMPLETED"


# ---------------------------------------------------------------------------
# Tool 4: a2cn_accept
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_accept_success():
    """Session with counterparty offer → acceptance sent, status COMPLETED."""
    _seed_session(cp_offer=SAMPLE_CP_OFFER)

    with respx.mock(assert_all_called=False) as mock:
        mock.post(url__regex=rf"{BASE_URL}/sessions/.+/messages").mock(
            return_value=httpx.Response(200, json={"status": "accepted"},
                                        headers={"Content-Type": "application/a2cn+json"})
        )
        mock.get(url__regex=rf"{BASE_URL}/sessions/.+/record").mock(
            return_value=httpx.Response(200, json=TRANSACTION_RECORD,
                                        headers={"Content-Type": "application/a2cn+json"})
        )
        result = await mcp_server.a2cn_accept(SESSION_ID)

    assert "error" not in result
    assert result["status"] == "COMPLETED"
    assert result["record_hash"] == TRANSACTION_RECORD["record_hash"]
    assert result["agreed_total_cents"] == SAMPLE_CP_OFFER["terms"]["total_value"]
    assert mcp_server._sessions[SESSION_ID]["status"] == "COMPLETED"


@pytest.mark.asyncio
async def test_accept_no_counterparty_offer():
    """No counterparty offer yet → no_counterparty_offer error."""
    _seed_session(cp_offer=None)

    result = await mcp_server.a2cn_accept(SESSION_ID)
    assert result["error"] == "no_counterparty_offer"


@pytest.mark.asyncio
async def test_accept_terminal_session():
    """Already completed session → session_already_terminal."""
    _seed_session(status="WITHDRAWN", cp_offer=SAMPLE_CP_OFFER)

    result = await mcp_server.a2cn_accept(SESSION_ID)
    assert result["error"] == "session_already_terminal"


@pytest.mark.asyncio
async def test_accept_session_not_found():
    result = await mcp_server.a2cn_accept("no-such-session")
    assert result["error"] == "session_not_found"


# ---------------------------------------------------------------------------
# Tool 5: a2cn_reject
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_reject_success():
    """Active session → rejection sent, status REJECTED_FINAL."""
    _seed_session(cp_offer=SAMPLE_CP_OFFER)

    with respx.mock:
        route = respx.post(url__regex=rf"{BASE_URL}/sessions/.+/messages").mock(
            return_value=httpx.Response(200, json={"status": "received"},
                                        headers={"Content-Type": "application/a2cn+json"})
        )
        result = await mcp_server.a2cn_reject(SESSION_ID, reason_description="Price too high")
        sent = json.loads(route.calls.last.request.content)

    assert "error" not in result
    assert result["status"] == "REJECTED_FINAL"
    assert mcp_server._sessions[SESSION_ID]["status"] == "REJECTED_FINAL"
    # A party's rejection is signed (Section 7.5), under the negotiated version.
    client = mcp_server._sessions[SESSION_ID]["client"]
    assert sent["sender_verification_method"] == client.agent_info["verification_method"]
    assert client.private_key is mcp_server._private_key
    expected = signed_act_hash(sent, version_when_absent=SESSION_ACK["protocol_version"])
    assert verify_jws(sent["rejection_signature"], mcp_server._public_key) == expected


@pytest.mark.asyncio
async def test_reject_terminal_guard():
    """Rejecting an already-terminal session → error."""
    _seed_session(status="REJECTED_FINAL")

    result = await mcp_server.a2cn_reject(SESSION_ID)
    assert result["error"] == "session_already_terminal"


# ---------------------------------------------------------------------------
# Tool 6: a2cn_get_session_status
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_status_no_counterparty_offer():
    """Active session without any counterparty offer."""
    _seed_session(cp_offer=None)

    result = await mcp_server.a2cn_get_session_status(SESSION_ID)

    assert result["status"] == "NEGOTIATING"
    assert result["session_id"] == SESSION_ID
    assert result["has_counterparty_offer"] is False
    assert result["counterparty_last_offer"] is None
    assert result["my_last_offer"]["total_cents"] == 9_500_000


@pytest.mark.asyncio
async def test_get_status_with_counterparty_offer():
    """Session with a counterparty offer shows the offer details."""
    _seed_session(cp_offer=SAMPLE_CP_OFFER)

    result = await mcp_server.a2cn_get_session_status(SESSION_ID)

    assert result["has_counterparty_offer"] is True
    cp = result["counterparty_last_offer"]
    assert cp is not None
    assert cp["total_cents"] == SAMPLE_CP_OFFER["terms"]["total_value"]
    assert cp["net_days"] == SAMPLE_CP_OFFER["terms"]["payment_terms"]["net_days"]


@pytest.mark.asyncio
async def test_get_status_completed():
    """Completed session includes transaction_record."""
    _seed_session(status="COMPLETED")
    mcp_server._sessions[SESSION_ID]["transaction_record"] = TRANSACTION_RECORD

    result = await mcp_server.a2cn_get_session_status(SESSION_ID)

    assert result["status"] == "COMPLETED"
    assert result["transaction_record"] == TRANSACTION_RECORD


@pytest.mark.asyncio
async def test_get_status_not_found():
    result = await mcp_server.a2cn_get_session_status("ghost-session")
    assert result["error"] == "session_not_found"


# ---------------------------------------------------------------------------
# inject_counterparty_offer helper
# ---------------------------------------------------------------------------


def test_inject_counterparty_offer_updates_store():
    """inject_counterparty_offer updates session store and client state."""
    _seed_session()

    mcp_server.inject_counterparty_offer(SESSION_ID, SAMPLE_CP_OFFER)

    entry = mcp_server._sessions[SESSION_ID]
    assert entry["counterparty_last_offer_message"] == SAMPLE_CP_OFFER
    assert entry["counterparty_last_offer_cents"] == SAMPLE_CP_OFFER["terms"]["total_value"]

    # client internal state also updated
    client_state = entry["client"]._sessions[SESSION_ID]
    assert client_state["latest_offer"] == SAMPLE_CP_OFFER


def test_inject_counterparty_offer_unknown_session():
    with pytest.raises(KeyError):
        mcp_server.inject_counterparty_offer("no-such-session", SAMPLE_CP_OFFER)


# A counteroffer the client refuses must leave no trace in the MCP entry: not in
# the status report, and not as an offer a2cn_accept could sign. MCP sessions fix
# no basis, so an off-currency counteroffer is one any session can meet.
REFUSED_CP_OFFERS = {
    "eur-in-a-usd-session": {
        **SAMPLE_CP_OFFER,
        "terms": {**SAMPLE_CP_OFFER["terms"], "currency": "EUR"},
    },
    "basis-added-to-a-basis-less-session": {
        **SAMPLE_CP_OFFER,
        "terms": {**SAMPLE_CP_OFFER["terms"], "basis": "gross"},
    },
    "non-object-terms": {**SAMPLE_CP_OFFER, "terms": "11500000 USD"},
}


def _entry_fields(entry: dict) -> dict:
    """The entry without its client objects, which are compared through their state."""
    return copy.deepcopy(
        {key: value for key, value in entry.items() if key not in ("client", "http_client")}
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("name", list(REFUSED_CP_OFFERS))
async def test_a_refused_counteroffer_leaves_the_session_entry_unchanged(name):
    entry = _seed_session()
    fields_before = _entry_fields(entry)
    client_state_before = copy.deepcopy(entry["client"]._sessions[SESSION_ID])

    with pytest.raises(A2CNError) as exc_info:
        mcp_server.inject_counterparty_offer(SESSION_ID, REFUSED_CP_OFFERS[name])
    assert exc_info.value.code == "SESSION_PARAM_CHANGED"

    assert _entry_fields(entry) == fields_before
    assert entry["client"]._sessions[SESSION_ID] == client_state_before

    status = await mcp_server.a2cn_get_session_status(SESSION_ID)
    assert status["has_counterparty_offer"] is False
    assert status["counterparty_last_offer"] is None

    with respx.mock(assert_all_called=False) as mock:
        messages = mock.post(url__regex=rf"{BASE_URL}/sessions/.+/messages").mock(
            return_value=httpx.Response(200, json={"status": "accepted"},
                                        headers={"Content-Type": "application/a2cn+json"})
        )
        result = await mcp_server.a2cn_accept(SESSION_ID)

    assert result["error"] == "no_counterparty_offer"
    assert not messages.called
    assert entry["status"] == "NEGOTIATING"


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["offer", "accept"])
@pytest.mark.parametrize("failure", ["http_json", "http_text", "network"])
async def test_mcp_reports_counterparty_and_network_errors_without_completing(action, failure, monkeypatch):
    entry = _seed_session(cp_offer=SAMPLE_CP_OFFER)
    request = httpx.Request("POST", f"{BASE_URL}/messages")
    response = httpx.Response(403, request=request, json={"error": "refused"}) if failure == "http_json" else httpx.Response(403, request=request, text="refused")
    error = httpx.ConnectError("offline", request=request) if failure == "network" else httpx.HTTPStatusError("refused", request=request, response=response)
    method = "send_offer" if action == "offer" else "send_acceptance"
    monkeypatch.setattr(entry["client"], method, AsyncMock(side_effect=error))
    if action == "offer":
        result = await mcp_server.a2cn_send_offer(SESSION_ID, 10_000_000, 30, custom_terms={"seats": 5})
    else:
        result = await mcp_server.a2cn_accept(SESSION_ID)
    expected = {
        ("offer", "network"): "offer_send_failed",
        ("offer", "http_json"): "offer_rejected_by_server",
        ("offer", "http_text"): "offer_rejected_by_server",
        ("accept", "network"): "acceptance_failed",
        ("accept", "http_json"): "acceptance_rejected_by_server",
        ("accept", "http_text"): "acceptance_rejected_by_server",
    }
    assert result["error"] == expected[(action, failure)]
    assert entry["status"] == "NEGOTIATING"
    if failure == "http_text":
        assert result["detail"] == {}
    await entry["http_client"].aclose()


@pytest.mark.asyncio
async def test_mcp_acceptance_remains_completed_when_record_fetch_fails(monkeypatch):
    entry = _seed_session(cp_offer=SAMPLE_CP_OFFER)
    monkeypatch.setattr(entry["client"], "send_acceptance", AsyncMock())
    monkeypatch.setattr(entry["client"], "get_transaction_record", AsyncMock(side_effect=ConnectionError("offline")))
    result = await mcp_server.a2cn_accept(SESSION_ID)
    assert result["status"] == "COMPLETED"
    assert result["transaction_record"] == {}
    assert entry["status"] == "COMPLETED"
    await entry["http_client"].aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["version", "http", "network"])
async def test_mcp_rejection_failure_leaves_session_active(failure):
    entry = _seed_session(cp_offer=SAMPLE_CP_OFFER)
    if failure == "version":
        entry["client"]._sessions[SESSION_ID]["session_init"]["protocol_version"] = "0.2"
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(url__regex=rf"{BASE_URL}/sessions/.+/messages")
        if failure == "network":
            route.mock(side_effect=httpx.ConnectError("offline"))
        else:
            route.mock(return_value=httpx.Response(503, text="unavailable"))
        result = await mcp_server.a2cn_reject(SESSION_ID, "outside budget")
    assert result["error"] == "rejection_failed"
    assert entry["status"] == "NEGOTIATING"
    await entry["http_client"].aclose()


def test_did_web_paths_are_resolved_to_https():
    assert mcp_server._did_to_base_url("did:web:company.example:team:agents") == "https://company.example/team/agents"


@pytest.mark.parametrize("http_mode", [False, True])
def test_mcp_cli_selects_the_requested_transport(monkeypatch, http_mode):
    import runpy
    import uvicorn
    from mcp.server.fastmcp import FastMCP

    calls = []
    monkeypatch.setattr(FastMCP, "run", lambda _server, **kwargs: calls.append(("stdio", kwargs)))
    monkeypatch.setattr(FastMCP, "streamable_http_app", lambda _server: "test-app")
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: calls.append((app, kwargs)))
    monkeypatch.setattr(sys, "argv", ["mcp_server.py", "--http", "--port", "8123"] if http_mode else ["mcp_server.py"])
    runpy.run_path(str(_REPO_PY / "mcp_server.py"), run_name="__main__")
    expected = [("test-app", {"host": "0.0.0.0", "port": 8123})] if http_mode else [("stdio", {"transport": "stdio"})]
    assert calls == expected
