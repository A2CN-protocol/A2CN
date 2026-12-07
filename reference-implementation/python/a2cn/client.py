"""
A2CN Initiator Client (Section 3.1, 6, 7)

Implements the buyer-side agent:
  - fetch_discovery
  - initiate_session
  - send_offer
  - send_acceptance
"""

from __future__ import annotations

import uuid
import secrets
from datetime import datetime, timezone, timedelta
from typing import Any, Callable, Awaitable

import httpx

from a2cn.authority import (
    AuthorityStatusError,
    fetch_mandate_status_receipt,
    verify_mandate_status_receipt,
)
from a2cn.crypto import (
    EllipticCurvePrivateKey,
    hash_object,
    sign_jws,
)
from a2cn.messages import (
    PROTOCOL_ACT_VERSION,
    negotiated_protocol_version,
    protocol_act_object,
    signed_act_hash,
)
from a2cn.record import generate_transaction_record
from a2cn.session import (
    A2CNError,
    SessionState,
    check_fixed_money_params,
    check_session_versions,
    check_offer_money_params,
)

A2CN_CONTENT_TYPE = "application/a2cn+json"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _expires_at(seconds: int) -> str:
    t = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class A2CNClient:
    """
    Buyer-side A2CN client. Holds identity info and a live httpx.AsyncClient.
    """

    def __init__(
        self,
        agent_info: dict,
        private_key: EllipticCurvePrivateKey,
        mandate: dict,
        http_client: httpx.AsyncClient | None = None,
        auth_token: str | None = None,  # TODO v0.3: generate DID-based JWT locally
        authority_status_provider: Callable[[dict, str], Awaitable[tuple[dict, Any]]] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.agent_info = agent_info
        self.private_key = private_key
        self.mandate = mandate
        self._http = http_client or httpx.AsyncClient()
        self.auth_token = auth_token
        self._authority_status_provider = authority_status_provider
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._authority_revisions: dict[tuple[str, str], tuple[int, str]] = {}

        # Session state maintained by the client
        self._sessions: dict[str, dict] = {}

    async def _preflight_authority(self, session_id: str, terms: dict) -> None:
        """Check the local mandate immediately before sending a signed act."""
        mandate = self.mandate
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise A2CNError("MANDATE_INVALID", "Client clock must return a timezone-aware time", 403, session_id=session_id)
        valid_until = mandate.get("valid_until")
        try:
            expiry = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
            if expiry.tzinfo is None or expiry.utcoffset() is None:
                raise ValueError
        except (AttributeError, TypeError, ValueError):
            raise A2CNError("MANDATE_INVALID", "Local mandate has no valid date-time valid_until", 403, session_id=session_id) from None
        if now.astimezone(timezone.utc) >= expiry.astimezone(timezone.utc):
            raise A2CNError("MANDATE_INVALID", f"Local mandate expired at {valid_until}", 403, session_id=session_id)

        endpoint = mandate.get("authority_status_endpoint")
        if endpoint is None:
            raise A2CNError("AUTHORITY_STATUS_UNAVAILABLE", "Local mandate has no authority status endpoint", 503, session_id=session_id)
        if mandate.get("agent_did") != self.agent_info.get("did") or not isinstance(mandate.get("agent_did"), str):
            raise A2CNError("MANDATE_INVALID", "Local mandate is not bound to this agent DID", 403, session_id=session_id)
        challenge = secrets.token_urlsafe(24)
        try:
            status = (
                await self._authority_status_provider(mandate, challenge)
                if self._authority_status_provider is not None
                else await fetch_mandate_status_receipt(mandate, challenge=challenge)
            )
            if status[0].get("challenge") != challenge:
                raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status receipt did not echo the request challenge")
            # The endpoint can issue its receipt while the request is in flight.
            # Validate at response time, including a mandate that expired while
            # waiting for the endpoint.
            now = self._clock()
            if now.tzinfo is None or now.utcoffset() is None:
                raise A2CNError("MANDATE_INVALID", "Client clock must return a timezone-aware time", 403, session_id=session_id)
            if now.astimezone(timezone.utc) >= expiry.astimezone(timezone.utc):
                raise A2CNError("MANDATE_INVALID", f"Local mandate expired at {valid_until}", 403, session_id=session_id)
            current = verify_mandate_status_receipt(mandate, status[0], status[1], now)
        except A2CNError:
            raise
        except AuthorityStatusError as exc:
            raise A2CNError(exc.code, str(exc), exc.http_status, session_id=session_id) from exc
        except Exception as exc:
            raise A2CNError("AUTHORITY_STATUS_UNAVAILABLE", "Current local authority status could not be established", 503, session_id=session_id) from exc
        authority_key = (mandate["principal_did"], mandate["mandate_id"])
        revision = status[0]["revision"]
        state_hash = hash_object({"status": status[0]["status"], "current_mandate": status[0]["current_mandate"]})
        previous = self._authority_revisions.get(authority_key)
        if previous and (revision < previous[0] or (revision == previous[0] and state_hash != previous[1])):
            raise A2CNError("AUTHORITY_STATUS_STALE", "Local authority revision moved backwards or changed without advancing", 503, session_id=session_id)
        self._authority_revisions[authority_key] = (revision, state_hash)
        if status[0].get("status") == "revoked":
            raise A2CNError("MANDATE_REVOKED", "Principal has revoked the local mandate", 403, session_id=session_id)
        deal_type = self._sessions[session_id]["session_ack"].get("session_params_accepted", {}).get("deal_type")
        if deal_type not in current.get("authorized_deal_types", []):
            raise A2CNError("MANDATE_INSUFFICIENT", f"Local mandate no longer authorizes deal type {deal_type!r}", 403, session_id=session_id)
        cap = current.get("max_commitment_value")
        total = terms.get("total_value") if isinstance(terms, dict) else None
        if cap is not None and total is not None and total > cap:
            raise A2CNError("MANDATE_INSUFFICIENT", f"Commitment total_value {total} exceeds local mandate max_commitment_value {cap}", 403, session_id=session_id)
        currency = current.get("max_commitment_currency")
        actual_currency = terms.get("currency") if isinstance(terms, dict) else None
        if currency and actual_currency != currency:
            raise A2CNError("MANDATE_INVALID", "Commitment currency does not match the local mandate", 403, session_id=session_id)

    def _auth_headers(self) -> dict:
        if self.auth_token:
            return {"Authorization": f"Bearer {self.auth_token}"}
        return {}

    async def fetch_discovery(self, base_url: str) -> dict:
        """
        Fetch the discovery document at {base_url}/.well-known/a2cn-agent.
        Section 4.3.
        """
        url = f"{base_url}/.well-known/a2cn-agent"
        response = await self._http.get(url)
        response.raise_for_status()
        return response.json()

    async def initiate_session(
        self,
        endpoint: str,
        responder_did: str,
        session_params: dict,
    ) -> dict:
        """
        Send a SessionInit and return the SessionAck dict.
        Section 6.3.
        """
        message_id = str(uuid.uuid4())

        session_init = {
            "message_type": "session_init",
            "message_id": message_id,
            "protocol_version": PROTOCOL_ACT_VERSION,
            "session_params": session_params,
            "initiator": self.agent_info,
            "initiator_mandate": self.mandate,
        }

        headers = {
            "Content-Type": A2CN_CONTENT_TYPE,
            "Idempotency-Key": message_id,
            **self._auth_headers(),
        }

        resp = await self._http.post(
            f"{endpoint}/sessions",
            json=session_init,
            headers=headers,
        )
        resp.raise_for_status()
        ack = resp.json()
        if not isinstance(ack, dict):
            raise A2CNError("INVALID_REQUEST", "SessionAck must be a JSON object", 400)

        # The responder must state the version this client proposed (Section 12.1.7),
        # which is the current one: a live session is never established at a
        # superseded version, so no legacy replay here (Section 11.2.1). It must
        # also echo currency, and any basis it carries, unchanged (Section 6.4.1)
        check_session_versions(session_init, ack)
        check_fixed_money_params(session_params, ack.get("session_params_accepted"))

        # Cache session state
        session_id = ack["session_id"]
        self._sessions[session_id] = {
            "session_init": session_init,
            "session_ack": ack,
            "sequence_number": 0,
            "round_number": 0,
            "current_turn": "initiator",
            "offer_chain": [],
            "message_log": [],
            "latest_offer": None,
        }

        return ack

    async def send_offer(
        self,
        endpoint: str,
        responder_did: str,
        session_id: str,
        terms: dict,
        in_reply_to: str | None = None,
    ) -> dict:
        """
        Construct, sign, and send an Offer or Counteroffer.
        Section 7.1 + 7.3.
        """
        state = self._sessions[session_id]
        # Check the terms before the counters move, so a refused offer leaves
        # nothing to undo and the corrected one goes out in the same round (Section 7.2)
        check_offer_money_params(
            state["session_ack"]["session_params_accepted"], terms, session_id=session_id
        )
        await self._preflight_authority(session_id, terms)
        state["sequence_number"] += 1
        state["round_number"] += 1

        round_number = state["round_number"]
        sequence_number = state["sequence_number"]
        message_type = "offer" if round_number == 1 else "counteroffer"
        message_id = str(uuid.uuid4())
        timestamp = _now()
        expires_at = _expires_at(state["session_ack"]["session_params_accepted"]["round_timeout_seconds"])

        # Build protocol act object (Section 7.3.1)
        protocol_act = protocol_act_object(
            protocol_version=negotiated_protocol_version(
                state["session_init"], state["session_ack"]
            ),
            session_id=session_id,
            round_number=round_number,
            sequence_number=sequence_number,
            message_type=message_type,
            sender_did=self.agent_info["did"],
            timestamp=timestamp,
            expires_at=expires_at,
            terms=terms,
        )

        protocol_act_hash = hash_object(protocol_act)
        protocol_act_signature = sign_jws(
            protocol_act_hash,
            self.private_key,
            kid=self.agent_info["verification_method"],
        )

        offer = {
            "message_type": message_type,
            "message_id": message_id,
            "session_id": session_id,
            "round_number": round_number,
            "sequence_number": sequence_number,
            "sender_did": self.agent_info["did"],
            "sender_agent_id": self.agent_info["agent_id"],
            "sender_verification_method": self.agent_info["verification_method"],
            "timestamp": timestamp,
            "expires_at": expires_at,
            "terms": terms,
            "protocol_act_hash": protocol_act_hash,
            "protocol_act_signature": protocol_act_signature,
        }
        if in_reply_to:
            offer["in_reply_to"] = in_reply_to

        headers = {
            "Content-Type": A2CN_CONTENT_TYPE,
            "Idempotency-Key": message_id,
            **self._auth_headers(),
        }

        resp = await self._http.post(
            f"{endpoint}/sessions/{session_id}/messages",
            json=offer,
            headers=headers,
        )
        resp.raise_for_status()

        state["offer_chain"].append(protocol_act_hash)
        state["message_log"].append(offer)
        state["latest_offer"] = offer

        return resp.json()

    async def send_acceptance(
        self,
        endpoint: str,
        responder_did: str,
        session_id: str,
        offer: dict,
    ) -> dict:
        """
        Sign and send an Acceptance for the given offer dict.
        Section 7.4.
        """
        state = self._sessions[session_id]
        # The offer may never have passed the receive check: a caller can hand over
        # any dict, and a message whose message_type is not exactly offer or
        # counteroffer is recorded unchecked. Hold its terms to the session before
        # the counters move, so a refused acceptance leaves nothing to undo (Section 7.2)
        check_offer_money_params(
            state["session_ack"]["session_params_accepted"],
            offer.get("terms"),
            session_id=session_id,
            message_id=offer.get("message_id"),
        )
        await self._preflight_authority(session_id, offer.get("terms") or {})
        state["sequence_number"] += 1
        sequence_number = state["sequence_number"]
        round_number = state["round_number"]
        message_id = str(uuid.uuid4())
        timestamp = _now()

        accepted_offer_id = offer["message_id"]
        accepted_hash = offer["protocol_act_hash"]

        acceptance = {
            "message_type": "acceptance",
            "message_id": message_id,
            "session_id": session_id,
            "in_reply_to": accepted_offer_id,
            "round_number": round_number,
            "sequence_number": sequence_number,
            "accepted_offer_id": accepted_offer_id,
            "accepted_protocol_act_hash": accepted_hash,
            "sender_did": self.agent_info["did"],
            "sender_agent_id": self.agent_info["agent_id"],
            "sender_verification_method": self.agent_info["verification_method"],
            "timestamp": timestamp,
        }

        # Signed over the act's own envelope (Section 7.3.1): the common header
        # plus an acceptance's payload, accepted_offer_id and
        # accepted_protocol_act_hash. The act is built first so that what is
        # signed is rebuilt from the very message that goes on the wire.
        acceptance["acceptance_signature"] = sign_jws(
            signed_act_hash(
                acceptance,
                version_when_absent=negotiated_protocol_version(
                    state["session_init"], state["session_ack"]
                ),
            ),
            self.private_key,
            kid=self.agent_info["verification_method"],
        )

        headers = {
            "Content-Type": A2CN_CONTENT_TYPE,
            "Idempotency-Key": message_id,
            **self._auth_headers(),
        }

        resp = await self._http.post(
            f"{endpoint}/sessions/{session_id}/messages",
            json=acceptance,
            headers=headers,
        )
        resp.raise_for_status()
        state["message_log"].append(acceptance)
        return resp.json()

    async def get_session_state(self, endpoint: str, session_id: str) -> dict:
        resp = await self._http.get(f"{endpoint}/sessions/{session_id}")
        resp.raise_for_status()
        return resp.json()

    async def get_transaction_record(self, endpoint: str, session_id: str) -> dict:
        resp = await self._http.get(f"{endpoint}/sessions/{session_id}/record")
        resp.raise_for_status()
        return resp.json()

    def build_client_side_record(self, session_id: str) -> dict:
        """
        Build the transaction record from client-side state.
        Used to assert identical record_hash with the server's record.
        """
        state = self._sessions[session_id]

        # Build a minimal Session-like object for generate_transaction_record
        mock_session = _MockSession(
            session_id=session_id,
            session_init=state["session_init"],
            session_ack=state["session_ack"],
            message_log=state["message_log"],
            offer_chain=state["offer_chain"],
        )
        return generate_transaction_record(mock_session)

    def process_incoming(self, session_id: str, message: dict) -> None:
        """
        Record an incoming message from the counterparty into client-side session state.
        Must be called for every received offer/counteroffer/acceptance so that
        build_client_side_record() produces the correct offer_chain_hash.
        Fix 5.8: replaces manual state patching in examples.
        """
        if message.get("session_id") and message["session_id"] != session_id:
            raise ValueError(
                f"Message session_id mismatch: expected {session_id!r}, "
                f"got {message['session_id']!r}"
            )
        state = self._sessions[session_id]
        msg_type = message.get("message_type", "")

        if msg_type in ("offer", "counteroffer"):
            # The initiator is a receiver too: before recording an offer, refuse it
            # if its terms break the session's currency or basis (Section 7.2)
            check_offer_money_params(
                state["session_ack"]["session_params_accepted"],
                message.get("terms"),
                session_id=session_id,
                message_id=message.get("message_id"),
            )

        state["message_log"].append(message)

        if msg_type in ("offer", "counteroffer"):
            pah = message.get("protocol_act_hash")
            if pah:
                state["offer_chain"].append(pah)
            state["sequence_number"] = message.get("sequence_number", state["sequence_number"])
            state["round_number"] = message.get("round_number", state["round_number"])
            state["latest_offer"] = message
            # Flip turn back to initiator after a responder counteroffer
            state["current_turn"] = "initiator"
        elif msg_type == "acceptance":
            state["sequence_number"] = message.get("sequence_number", state["sequence_number"])
            state["current_turn"] = "none"

    async def close(self) -> None:
        await self._http.aclose()


class _MockSession:
    """Minimal Session-like object for client-side record generation."""

    def __init__(
        self,
        session_id: str,
        session_init: dict,
        session_ack: dict,
        message_log: list[dict],
        offer_chain: list[str],
    ) -> None:
        self.session_id = session_id
        self._session_init = session_init
        self._session_ack = session_ack
        self._message_log = message_log
        self._offer_chain = offer_chain
        self.state = SessionState.COMPLETED
        self.session_created_at = session_ack.get("session_created_at", "")

        # Find final offer and acceptance from message log
        acceptance = next(
            (m for m in reversed(message_log) if m.get("message_type") == "acceptance"),
            None,
        )
        accepted_offer_id = acceptance.get("accepted_offer_id") if acceptance else None
        final_offer = next(
            (m for m in message_log if m.get("message_id") == accepted_offer_id),
            None,
        )

        self._final_offer = final_offer
        self._final_acceptance = acceptance
        self.round_number = max(
            (m.get("round_number", 0) for m in message_log if "round_number" in m),
            default=0,
        )

        # Extract party info
        self.initiator_mandate = session_init.get("initiator_mandate", {})
        self.responder_mandate = session_ack.get("responder_mandate", {})
        self.session_params = session_ack.get("session_params_accepted", {})
