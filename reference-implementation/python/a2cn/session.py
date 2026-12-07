"""
A2CN Session State Machine (Section 8)

Maintains the authoritative session state for the responder side.
Enforces:
  - Turn-taking (Section 3.2)
  - Sequence number ordering (Section 7.1)
  - State machine transitions (Section 8.3–8.4)
  - Idempotency (Section 6.1)
"""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from a2cn.authority import AuthorityStatusError, verify_mandate_status_receipt
from a2cn.crypto import hash_object, verify_approval_receipt_signature, verify_jws
from a2cn.did import did_document_is_for, get_public_key, get_verification_method
from a2cn.errors import A2CNError, _now as _now  # re-exported; see the note further down
from a2cn.line_items import (
    SUPPORTED_SESSION_CURRENCIES,
    session_currency_is_supported,
    terms_line_item_violation,
)
from a2cn.messages import (
    ESTABLISHMENT_WIRE_VERSIONS,
    PROTOCOL_ACT_VERSION,
    RESERVED_WIRE_KEYS,
    SIGNED_ACT_SIGNATURE_FIELDS,
    _is_act_integer,
    negotiated_protocol_version,
    protocol_act_object,
    signed_act_hash,
)


# ---------------------------------------------------------------------------
# States (Section 8.2)
# ---------------------------------------------------------------------------

class SessionState:
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    NEGOTIATING = "NEGOTIATING"
    AWAITING_HUMAN_APPROVAL = "AWAITING_HUMAN_APPROVAL"
    COMPLETED = "COMPLETED"
    REJECTED_FINAL = "REJECTED_FINAL"
    WITHDRAWN = "WITHDRAWN"
    TIMED_OUT = "TIMED_OUT"
    IMPASSE = "IMPASSE"      # v0.2.0: consecutive non-moving rounds exceeded threshold
    ERROR = "ERROR"

    TERMINAL = {COMPLETED, REJECTED_FINAL, WITHDRAWN, TIMED_OUT, IMPASSE, ERROR}


# ---------------------------------------------------------------------------
# Session data container
# ---------------------------------------------------------------------------

@dataclass
class Session:
    # Identity
    session_id: str
    protocol_version: str = PROTOCOL_ACT_VERSION

    # State machine
    state: str = SessionState.PENDING
    current_turn: str = "initiator"  # "initiator" | "responder" | "none"
    terminal_reason: str | None = None
    terminal_message_id: str | None = None

    # Counters
    round_number: int = 0
    max_rounds: int = 10
    sequence_number: int = 0  # last processed sequence number

    # Offer tracking
    latest_offer_id: str | None = None
    latest_offer_hash: str | None = None
    latest_offer_total_value: int | None = None  # for impasse detection / reporting

    # Human approval pause state
    approval_pending_offer_id: str | None = None
    approval_pending_offer_hash: str | None = None
    approval_pending_sender_role: str | None = None
    approval_pending_mandate: dict | None = None
    approval_receipt_id: str | None = None
    approval_receipts: list[dict] = field(default_factory=list)

    # v0.2.0: Impasse detection (OQ-005)
    impasse_threshold: int = 3                   # from session_params
    consecutive_non_moving_rounds: int = 0
    _impasse_last_total_by_role: dict[str, Any] = field(default_factory=dict)
    _impasse_unchanged_roles_this_round: set[str] = field(default_factory=set)

    # Timing
    session_created_at: str = ""
    state_updated_at: str = ""
    session_timeout_seconds: int = 3600

    # Session params (for GET /sessions/{id} response)
    session_params: dict = field(default_factory=dict)

    # Party info (from SessionInit / SessionAck)
    initiator_info: dict = field(default_factory=dict)
    responder_info: dict = field(default_factory=dict)
    initiator_mandate: dict = field(default_factory=dict)
    responder_mandate: dict = field(default_factory=dict)

    # Message store (idempotency): message_id → response dict
    _processed_messages: dict[str, dict] = field(default_factory=dict)

    # Full message history for audit log / transaction record
    _message_log: list[dict] = field(default_factory=list)

    # Offer chain (protocol_act_hash values in order, for offer_chain_hash)
    _offer_chain: list[str] = field(default_factory=list)

    # The accepted offer and acceptance messages (set on COMPLETED)
    _final_offer: dict | None = None
    _final_acceptance: dict | None = None
    _pending_acceptance: dict | None = None
    _authority_revisions: dict[tuple[str, str], int] = field(default_factory=dict)
    _authority_snapshots: dict[tuple[str, str], str] = field(default_factory=dict)

    # The SessionInit message (for audit log / transaction record)
    _session_init: dict | None = None
    _session_ack: dict | None = None

    def is_terminal(self) -> bool:
        return self.state in SessionState.TERMINAL

    def to_state_dict(self) -> dict:
        """Canonical response for GET /sessions/{session_id} (Section 8.1)."""
        return {
            "session_id": self.session_id,
            "protocol_version": self.protocol_version,
            "state": self.state,
            "current_turn": self.current_turn,
            "round_number": self.round_number,
            "max_rounds": self.max_rounds,
            "sequence_number": self.sequence_number,
            "latest_offer_id": self.latest_offer_id,
            "latest_offer_hash": self.latest_offer_hash,
            "approval_pending_offer_id": self.approval_pending_offer_id,
            "approval_pending_offer_hash": self.approval_pending_offer_hash,
            "approval_receipt_id": self.approval_receipt_id,
            "terminal_reason": self.terminal_reason,
            "terminal_message_id": self.terminal_message_id,
            "session_created_at": self.session_created_at,
            "state_updated_at": self.state_updated_at,
            "session_params": self.session_params,
        }


# ---------------------------------------------------------------------------
# Money parameters fixed at initiation (Sections 6.3.1, 6.4.1)
# ---------------------------------------------------------------------------

# session_params.basis values. A label only: nothing here converts net and gross.
SESSION_BASES = ("net", "gross")

# Section 6.4.1 also fixes deal_type and both timeouts; only the money
# parameters are checked here.
_FIXED_MONEY_PARAMS = ("currency", "basis")
_ABSENT = object()


def check_session_versions(
    session_init: Any, session_ack: Any, *, legacy_replay: bool = False
) -> str:
    """The wire version both messages agree on, or PROTOCOL_VERSION_MISMATCH (Section 12.1.7).

    A SessionAck states the version of the SessionInit it answers. A message that
    states none, states one this implementation does not recognise, or states
    another than its counterpart is refused rather than filled in, so no party
    signs under a version it did not propose.

    A new session is established only at a version in ESTABLISHMENT_WIRE_VERSIONS
    (Section 11.2.1), so a pair agreeing on a superseded version is refused as
    well. legacy_replay lifts that one refusal, and only for rebuilding a recorded
    session to verify its records; see SessionManager.create_session.
    """
    try:
        if session_ack is None:
            raise ValueError("SessionAck protocol_version must be a non-empty string")
        version = negotiated_protocol_version(session_init, session_ack)
    except ValueError as exc:
        raise A2CNError("PROTOCOL_VERSION_MISMATCH", str(exc), 400) from exc
    if not legacy_replay and version not in ESTABLISHMENT_WIRE_VERSIONS:
        raise A2CNError(
            "PROTOCOL_VERSION_MISMATCH",
            f"protocol_version {version} is recognised only for verifying records; "
            f"a new session establishes at {PROTOCOL_ACT_VERSION}",
            400,
        )
    return version


def check_fixed_money_params(proposed: Any, accepted: Any) -> None:
    """Reject malformed money parameters, or a SessionAck that changed currency or basis.

    ``proposed`` is the SessionInit's session_params and ``accepted`` the
    SessionAck's session_params_accepted; both must be objects, and each must
    carry currency, which is REQUIRED. basis is optional with no default: adding
    or altering it counts as a change, while a SessionAck that omits it (from a
    responder that predates basis) leaves the session's basis unstated. Both
    sides are validated before they are compared (Section 6.4.1), so a malformed
    value is reported as malformed, never as a change: an unrecognized basis is
    INVALID_BASIS, and a malformed currency or a part that is not an object is
    INVALID_REQUEST. SESSION_PARAM_CHANGED, naming the parameter, is left for a
    well-formed value that differs (Section 12.3).
    """
    if not isinstance(proposed, dict):
        raise A2CNError("INVALID_REQUEST", "SessionInit session_params must be an object", 400)
    currency = proposed.get("currency")
    if not isinstance(currency, str) or not currency:
        raise A2CNError(
            "INVALID_REQUEST",
            f"session_params.currency must be a non-empty string, got {currency!r}",
            400,
        )
    if "basis" in proposed and proposed["basis"] not in SESSION_BASES:
        raise A2CNError(
            "INVALID_BASIS",
            f"session_params.basis must be 'net' or 'gross', got {proposed['basis']!r}",
            400,
        )
    if not isinstance(accepted, dict):
        raise A2CNError(
            "INVALID_REQUEST", "SessionAck session_params_accepted must be an object", 400
        )
    accepted_currency = accepted.get("currency")
    if not isinstance(accepted_currency, str) or not accepted_currency:
        raise A2CNError(
            "INVALID_REQUEST",
            "session_params_accepted.currency must be a non-empty string, "
            f"got {accepted_currency!r}",
            400,
        )
    if "basis" in accepted and accepted["basis"] not in SESSION_BASES:
        raise A2CNError(
            "INVALID_BASIS",
            f"session_params_accepted.basis must be 'net' or 'gross', got {accepted['basis']!r}",
            400,
        )
    for key in _FIXED_MONEY_PARAMS:
        if key == "basis" and key not in accepted:
            continue  # unechoed: the session's basis is unstated (Section 6.4.1)
        if accepted.get(key, _ABSENT) != proposed.get(key, _ABSENT):
            raise A2CNError(
                "SESSION_PARAM_CHANGED",
                f"SessionAck changed {key}, which is fixed at session initiation",
                400,
            )


def check_offer_line_items(
    terms: Any,
    *,
    session_id: str | None = None,
    message_id: str | None = None,
) -> None:
    """Hold every line item to the pinned money keys (Section 7.2).

    ``terms.line_items`` is OPTIONAL, but where it is present it is an array,
    and every entry states its money as integer minor units under
    ``unit_price_minor`` and ``total_minor``. The bare names ``unit_price`` and
    ``total`` are refused rather than read: the two conventions differ by a
    factor of one hundred, so reading one as the other is not a rounding error
    but a hundredfold one, and it arrives looking like agreement. A line item
    that omits a pinned key is refused for the same reason — there is no second
    reading to fall back on, only a guess. Both are INVALID_LINE_ITEM
    (Section 12.3), and the message names the line and the key, so a sender can
    fix the one field rather than resend the whole offer blind.
    """
    violation = terms_line_item_violation(terms)
    if violation is not None:
        raise A2CNError(
            "INVALID_LINE_ITEM",
            violation,
            400,
            session_id=session_id,
            message_id=message_id,
        )


def check_offer_money_params(
    session_params: dict,
    terms: Any,
    *,
    session_id: str | None = None,
    message_id: str | None = None,
) -> None:
    """Hold an offer's money to the session, and to Section 7.2's spellings.

    ``session_params`` are the parameters the session fixed, as the SessionAck's
    session_params_accepted carries them. A receiver runs this on every offer
    and counteroffer, and the reference client also runs it on each offer
    before sending it. The checks are presence-aware, so an absent field is not
    the same as null, and run in this order:

    1. A terms.basis that is present must be 'net' or 'gross' (INVALID_BASIS).
    2. terms.currency must equal the session currency; absent, a different
       string, or a non-string is SESSION_PARAM_CHANGED.
    3. When the session fixed a basis, terms.basis must be present and equal
       to it; when the session fixed none, terms.basis must be absent,
       because an offer cannot introduce a basis (SESSION_PARAM_CHANGED).
    4. The session currency must be one this build can state minor amounts in
       (INVALID_LINE_ITEM). It runs after the checks above so that a
       counterparty's own mistake is reported before a limitation of ours, and
       it runs whether or not the offer carries line items: Section 7.2's money
       encoding attaches to the offer, and failing at the first offer is more
       honest than failing at the first line.
    5. Every line item states its money under the pinned keys
       (INVALID_LINE_ITEM; see check_offer_line_items). It runs last because
       the session parameters settle what the amounts are denominated in
       before there is any point checking how they are spelled.

    A terms value that is not an object carries neither field. Nothing here
    converts between currencies or between net and gross. The state machine
    does not check an acceptance again, since the offer it accepts was checked
    on receipt; the reference client checks the offer it is about to accept,
    because the offer it is handed may never have been checked.
    """
    is_object = isinstance(terms, dict)
    offered_basis = terms.get("basis", _ABSENT) if is_object else _ABSENT
    offered_currency = terms.get("currency", _ABSENT) if is_object else _ABSENT
    context = {"session_id": session_id, "message_id": message_id}

    if offered_basis is not _ABSENT and offered_basis not in SESSION_BASES:
        raise A2CNError(
            "INVALID_BASIS",
            f"terms.basis must be 'net' or 'gross', got {offered_basis!r}",
            400,
            **context,
        )

    session_currency = session_params.get("currency", _ABSENT)
    if offered_currency is _ABSENT or offered_currency != session_currency:
        stated = (
            "omits terms.currency"
            if offered_currency is _ABSENT
            else f"has terms.currency {offered_currency!r}"
        )
        raise A2CNError(
            "SESSION_PARAM_CHANGED",
            f"Offer {stated}, but the session fixed currency "
            f"{session_params.get('currency')!r} at initiation",
            400,
            **context,
        )

    session_basis = session_params.get("basis", _ABSENT)
    if session_basis is _ABSENT:
        if offered_basis is not _ABSENT:
            raise A2CNError(
                "SESSION_PARAM_CHANGED",
                f"terms.basis {offered_basis!r} adds a basis the session did not fix "
                "at initiation",
                400,
                **context,
            )
    elif offered_basis is _ABSENT or offered_basis != session_basis:
        stated = (
            "omits terms.basis"
            if offered_basis is _ABSENT
            else f"has terms.basis {offered_basis!r}"
        )
        raise A2CNError(
            "SESSION_PARAM_CHANGED",
            f"Offer {stated}, but the session fixed basis {session_basis!r} at initiation",
            400,
            **context,
        )

    if not session_currency_is_supported(session_currency):
        carried = ", ".join(sorted(SUPPORTED_SESSION_CURRENCIES))
        raise A2CNError(
            "INVALID_LINE_ITEM",
            f"a line item states its money in minor units, and this implementation "
            f"cannot establish that the minor-unit exponent of session currency "
            f"{session_currency!r} is 2; it carries {carried} (Section 7.2)",
            400,
            **context,
        )

    check_offer_line_items(terms, session_id=session_id, message_id=message_id)


# ---------------------------------------------------------------------------
# Session manager / state machine
# ---------------------------------------------------------------------------

def _wire_version(session: Session) -> str:
    """The wire version a live act of this session is signed and verified under.

    It is the version the session was negotiated at, read from the session's own
    SessionAck and SessionInit (Section 12.1.7), never the version this
    implementation happens to emit.
    """
    return negotiated_protocol_version(session._session_init, session._session_ack)


# Default for apply_approval_receipt: use the DID document registered with the
# manager, rather than one the caller resolved for this receipt.
_FROM_REGISTRY = object()


def _act_hash_or_refuse(compute, session, message_id):
    """The hash an act's signature must be over, or INVALID_SIGNATURE if it has none.

    An act holding a string that has no UTF-8 encoding (a lone surrogate) cannot
    be canonicalized (RFC 8785), so no signature can be checked against it: it
    is refused as an invalid signature, in both reference implementations,
    rather than escaping as an internal error.
    """
    try:
        return compute()
    except ValueError:
        raise A2CNError(
            "INVALID_SIGNATURE",
            "The act cannot be canonicalized (RFC 8785), so its signature cannot be checked",
            400,
            session_id=session.session_id,
            message_id=message_id,
        ) from None


class SessionManager:
    """In-memory store + state machine for all sessions."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._sessions: dict[str, Session] = {}
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        # Pre-session idempotency: message_id → response dict
        self._init_responses: dict[str, dict] = {}
        self._did_documents: dict[str, dict] = {}

    def current_time(self) -> datetime:
        """Return the receiver's trusted UTC clock used for protocol deadlines."""
        value = self._clock()
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("SessionManager clock must return a timezone-aware datetime")
        return value.astimezone(timezone.utc)

    def current_time_iso(self) -> str:
        return self.current_time().isoformat(timespec="seconds").replace("+00:00", "Z")

    def has_did_document(self, did: str) -> bool:
        """Whether a DID document is registered for ``did``."""
        return did in self._did_documents

    def register_did_document(self, did: str, did_document: dict) -> None:
        """Register a resolved DID document for protocol-act signature checks.

        A document whose ``id`` is not exactly ``did`` is kept but never used:
        each use checks it, and treats such a document as no document, because a
        document is the document of the DID it names and of no other spelling
        (Section 4.2).
        """
        self._did_documents[did] = did_document

    # ------------------------------------------------------------------
    # Session creation (on SessionInit)
    # ------------------------------------------------------------------

    def has_init_response(self, message_id: str) -> bool:
        return message_id in self._init_responses

    def get_init_response(self, message_id: str) -> dict:
        return self._init_responses[message_id]

    def store_init_response(self, message_id: str, response: dict) -> None:
        self._init_responses[message_id] = response

    def create_session(
        self,
        session_id: str,
        session_init: dict,
        session_ack: dict,
        now: str,
        *,
        legacy_replay: bool = False,
    ) -> Session:
        """Create the session a SessionInit and its SessionAck establish.

        The pair must agree on the current wire version (Sections 11.2.1 and
        12.1.7), or PROTOCOL_VERSION_MISMATCH is raised.

        legacy_replay=True is for rebuilding a recorded session, to verify the
        records it produced, and never for establishing a live one. It admits a
        pair that agrees on any version this implementation recognises, "0.2"
        included; a pair that disagrees, or names an unrecognised version, is
        refused all the same.
        """
        protocol_version = check_session_versions(
            session_init, session_ack, legacy_replay=legacy_replay
        )
        # Read accepted params — the responder may have reduced max_rounds (Section 6.4.1)
        proposed = session_init.get("session_params", {})
        accepted = session_ack.get("session_params_accepted", proposed)
        check_fixed_money_params(proposed, accepted)
        session = Session(
            session_id=session_id,
            state=SessionState.ACTIVE,
            current_turn="initiator",
            max_rounds=accepted.get("max_rounds", 10),
            session_timeout_seconds=accepted.get("session_timeout_seconds", 3600),
            impasse_threshold=accepted.get("impasse_threshold", 3),
            session_created_at=now,
            state_updated_at=now,
            session_params=deepcopy(accepted),
            initiator_info=deepcopy(session_init.get("initiator", {})),
            responder_info=deepcopy(session_ack.get("responder", {})),
            initiator_mandate=deepcopy(session_init.get("initiator_mandate", {})),
            responder_mandate=deepcopy(session_ack.get("responder_mandate", {})),
        )
        session._session_init = deepcopy(session_init)
        session._session_ack = deepcopy(session_ack)
        session.protocol_version = protocol_version
        self._sessions[session_id] = session
        return session

    def get_session(self, session_id: str) -> Session | None:
        return self._sessions.get(session_id)

    # ------------------------------------------------------------------
    # Message processing — the state machine
    # ------------------------------------------------------------------

    _VALID_MESSAGE_TYPES = frozenset(
        {"offer", "counteroffer", "acceptance", "rejection", "withdrawal"}
    )

    def _validate_message(self, session: Session, message: dict) -> None:
        """Basic type and field validation before any state-machine logic (finding 4.1)."""
        message_id = message.get("message_id")
        message_type = message.get("message_type", "")

        if message_type not in self._VALID_MESSAGE_TYPES:
            raise A2CNError(
                "WRONG_MESSAGE_TYPE",
                f"Invalid message_type: {message_type!r}",
                422,
                session_id=session.session_id,
                message_id=message_id,
            )

        sender_did = message.get("sender_did", "")
        if not isinstance(sender_did, str) or not sender_did.startswith("did:"):
            raise A2CNError(
                "INVALID_REQUEST",
                f"sender_did must be a non-empty DID string, got {sender_did!r}",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )

        # sequence_number and round_number are required on offer-type messages
        if message_type in ("offer", "counteroffer", "acceptance", "rejection"):
            seq = message.get("sequence_number")
            if not isinstance(seq, int) or seq < 1:
                raise A2CNError(
                    "INVALID_REQUEST",
                    f"sequence_number must be a positive integer, got {seq!r}",
                    400,
                    session_id=session.session_id,
                    message_id=message_id,
                )
            rnd = message.get("round_number")
            if not isinstance(rnd, int) or rnd < 1:
                raise A2CNError(
                    "INVALID_REQUEST",
                    f"round_number must be a positive integer, got {rnd!r}",
                    400,
                    session_id=session.session_id,
                    message_id=message_id,
                )

        # A withdrawal's round_number is required too, signed or not: it is part
        # of the header every signed act covers (Section 7.6), and the schema
        # requires it. It is the round in progress, so a withdrawal sent before
        # any offer carries 1. It is judged by value, as the signed act's rebuild
        # judges it, so 2.0 is the integer 2 and a bool is not a number.
        if message_type == "withdrawal":
            rnd = message.get("round_number")
            if not (_is_act_integer(rnd) and rnd >= 1):
                raise A2CNError(
                    "INVALID_REQUEST",
                    "round_number must be a positive integer on a withdrawal",
                    400,
                    session_id=session.session_id,
                    message_id=message_id,
                )

        # A wire act never carries the evidence record's own members (Section
        # 7.3.1): an act that did would read, once recorded, as a record entry
        # that states its own attribution and signature, or wraps another act.
        for field_name in sorted(RESERVED_WIRE_KEYS):
            if field_name in message:
                raise A2CNError(
                    "INVALID_REQUEST",
                    f"{message_type} carries {field_name}, "
                    "which is reserved for the evidence record",
                    400,
                    session_id=session.session_id,
                    message_id=message_id,
                )

        # Each act type has its own signature field (Section 7.3.1). A field that
        # belongs to another type is refused whatever its value, null included:
        # nothing here would verify it, while the evidence record reads it as a
        # signature claim, so admitting it would leave the session with a record
        # that cannot verify.
        own_field = SIGNED_ACT_SIGNATURE_FIELDS[message_type]
        for field_name in sorted(set(SIGNED_ACT_SIGNATURE_FIELDS.values())):
            if field_name != own_field and field_name in message:
                raise A2CNError(
                    "INVALID_SIGNATURE",
                    f"{message_type} carries {field_name}, which is not its signature field",
                    400,
                    session_id=session.session_id,
                    message_id=message_id,
                )

        # A live act is signed under the session's negotiated wire version
        # (Section 7.3.1). An act need not state it, but one that states another
        # version is refused here rather than admitted under a version it did
        # not claim (Section 12.1.7).
        if "protocol_version" in message and message["protocol_version"] != _wire_version(session):
            raise A2CNError(
                "PROTOCOL_VERSION_MISMATCH",
                "protocol_version does not match the session's negotiated version",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )

    def process_message(
        self,
        session: Session,
        message: dict,
        *,
        authority_statuses: dict[str, tuple[dict, Any]] | None = None,
    ) -> dict:
        """
        Apply a message to the session state machine.

        Returns the response dict to send back.
        Raises A2CNError on protocol violations.

        ``authority_statuses`` must come from a trusted fetcher that resolves
        the principal's current DID document and binds the response challenge;
        the state machine verifies the signatures using the supplied keys.
        """
        message_id = message.get("message_id", "")
        message_type = message.get("message_type", "")

        # Idempotency check (before validation — a retransmission should always succeed)
        if message_id in session._processed_messages:
            return session._processed_messages[message_id]

        # Input validation (finding 4.1)
        self._validate_message(session, message)

        # Session timeout check (finding 2.9)
        if session.session_created_at:
            try:
                created = datetime.fromisoformat(
                    session.session_created_at.replace("Z", "+00:00")
                )
                elapsed = (self.current_time() - created).total_seconds()
                if elapsed > session.session_timeout_seconds:
                    session.state = SessionState.TIMED_OUT
                    session.current_turn = "none"
                    session.terminal_reason = "session_timeout"
                    session.state_updated_at = self.current_time_iso()
                    raise A2CNError(
                        "SESSION_WRONG_STATE",
                        "Session has timed out",
                        409,
                        session_id=session.session_id,
                        message_id=message_id,
                    )
            except ValueError:
                pass  # unparseable timestamp — skip timeout check

        # Terminal state check
        if session.is_terminal():
            raise A2CNError(
                "SESSION_WRONG_STATE",
                f"Session is in terminal state {session.state}",
                409,
                session_id=session.session_id,
                message_id=message_id,
            )

        # Withdrawal is always allowed regardless of turn (Section 3.2)
        if message_type == "withdrawal":
            response = self._handle_withdrawal(session, message)
        elif session.state == SessionState.AWAITING_HUMAN_APPROVAL:
            raise A2CNError(
                "SESSION_WRONG_STATE",
                "Session is awaiting human approval",
                409,
                session_id=session.session_id,
                message_id=message_id,
            )
        elif message_type in ("offer", "counteroffer"):
            response = self._handle_offer(session, message, authority_statuses or {})
        elif message_type == "acceptance":
            response = self._handle_acceptance(session, message, authority_statuses or {})
        elif message_type == "rejection":
            response = self._handle_rejection(session, message)
        else:
            raise A2CNError(
                "WRONG_MESSAGE_TYPE",
                f"Unknown message type: {message_type!r}",
                422,
                session_id=session.session_id,
                message_id=message_id,
            )

        session._processed_messages[message_id] = response
        return response

    def _check_sequence(self, session: Session, message: dict) -> None:
        """Enforce strict sequence number ordering (Section 7.1)."""
        seq = message.get("sequence_number")
        if seq is None:
            raise A2CNError(
                "SEQUENCE_ERROR",
                "Missing sequence_number",
                422,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        expected = session.sequence_number + 1
        if seq != expected:
            raise A2CNError(
                "SEQUENCE_ERROR",
                f"Expected sequence_number {expected}, got {seq}",
                422,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )

    def _check_turn(self, session: Session, sender_role: str, message: dict) -> None:
        """Enforce turn-taking (Section 3.2)."""
        if session.current_turn != sender_role:
            raise A2CNError(
                "NOT_YOUR_TURN",
                f"It is {session.current_turn}'s turn, not {sender_role}'s",
                409,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )

    def _sender_role(self, session: Session, sender_did: str) -> str:
        """Return 'initiator' or 'responder' based on sender DID."""
        if sender_did == session.initiator_info.get("did"):
            return "initiator"
        if sender_did == session.responder_info.get("did"):
            return "responder"
        raise A2CNError(
            "UNAUTHORIZED_SENDER",
            f"Sender DID {sender_did!r} is not a party to this session",
            403,
            session_id=session.session_id,
        )

    def _enforce_mandate_current(self, session: Session, role: str, message: dict) -> None:
        """Re-check the session-bound mandate against receiver time for each act."""
        mandate = self._mandate_for_role(session, role)
        valid_until = mandate.get("valid_until") if isinstance(mandate, dict) else None
        try:
            expiry = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
            if expiry.tzinfo is None or expiry.utcoffset() is None:
                raise ValueError("valid_until must include a UTC offset")
        except (AttributeError, TypeError, ValueError):
            raise A2CNError(
                "MANDATE_INVALID",
                f"{role} mandate has no valid date-time valid_until",
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        if self.current_time() >= expiry.astimezone(timezone.utc):
            raise A2CNError(
                "MANDATE_INVALID",
                f"{role} mandate expired at {valid_until}",
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )

    def _verify_sender_signature(
        self,
        session: Session,
        message: dict,
        *,
        payload_hash: str,
        signature_field: str,
    ) -> None:
        sender_did = message.get("sender_did", "")
        message_id = message.get("message_id")
        verification_method = message.get("sender_verification_method", "")
        signature = message.get(signature_field, "")

        if not verification_method or not signature:
            raise A2CNError(
                "INVALID_SIGNATURE",
                f"Missing sender_verification_method or {signature_field}",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )
        if not (
            verification_method == sender_did
            or verification_method.startswith(f"{sender_did}#")
        ):
            raise A2CNError(
                "INVALID_SIGNATURE",
                "sender_verification_method is not controlled by sender_did",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )

        did_document = self._did_documents.get(sender_did)
        if not did_document_is_for(did_document, sender_did):
            raise A2CNError(
                "INVALID_SIGNATURE",
                f"No DID document registered for sender {sender_did!r}",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )

        try:
            vm = get_verification_method(did_document, verification_method)
            public_key = get_public_key(vm)
            signed_payload_hash = verify_jws(signature, public_key)
        except Exception as exc:
            raise A2CNError(
                "INVALID_SIGNATURE",
                f"{signature_field} verification failed",
                400,
                detail=str(exc),
                session_id=session.session_id,
                message_id=message_id,
            ) from exc

        if signed_payload_hash != payload_hash:
            raise A2CNError(
                "INVALID_SIGNATURE",
                f"{signature_field} payload does not match message fields",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )

    def _handle_offer(
        self,
        session: Session,
        message: dict,
        authority_statuses: dict[str, tuple[dict, Any]],
    ) -> dict:
        message_id = message.get("message_id", "")
        message_type = message.get("message_type", "")
        sender_did = message.get("sender_did", "")
        round_number = message.get("round_number")
        sequence_number = message.get("sequence_number")

        sender_role = self._sender_role(session, sender_did)

        # Turn check
        self._check_turn(session, sender_role, message)

        # Sequence check
        self._check_sequence(session, message)

        # Protocol act hash verification (finding 4.3)
        claimed_hash = message.get("protocol_act_hash")
        if not claimed_hash:
            raise A2CNError(
                "INVALID_SIGNATURE",
                "Missing protocol_act_hash",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )
        terms = message.get("terms", {})
        timestamp = message.get("timestamp", "")
        expires_at = message.get("expires_at", "")
        protocol_act = protocol_act_object(
            protocol_version=_wire_version(session),  # Section 7.3.1
            session_id=message.get("session_id", ""),
            round_number=message.get("round_number"),
            sequence_number=message.get("sequence_number"),
            message_type=message_type,
            sender_did=sender_did,
            timestamp=timestamp,
            expires_at=expires_at,
            terms=terms,
        )
        expected_hash = _act_hash_or_refuse(
            lambda: hash_object(protocol_act), session, message_id
        )
        if claimed_hash != expected_hash:
            raise A2CNError(
                "INVALID_SIGNATURE",
                "Protocol act hash does not match message fields",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )
        self._verify_sender_signature(
            session,
            message,
            payload_hash=expected_hash,
            signature_field="protocol_act_signature",
        )
        self._enforce_mandate_current(session, sender_role, message)
        current_mandate = self._current_mandate_for_role(session, sender_role, message, authority_statuses)
        # After the signature, before the mandate check and any state change (Section 7.2)
        check_offer_money_params(
            session.session_params,
            terms,
            session_id=session.session_id,
            message_id=message.get("message_id"),
        )
        self._enforce_max_commitment(session, sender_role, terms, message, current_mandate)

        # Message type check: round 1 must be "offer", round 2+ must be "counteroffer"
        if round_number == 1:
            if message_type != "offer":
                raise A2CNError(
                    "WRONG_MESSAGE_TYPE",
                    "Round 1 message must have message_type 'offer'",
                    422,
                    session_id=session.session_id,
                    message_id=message_id,
                )
            # Transition ACTIVE → NEGOTIATING
            if session.state != SessionState.ACTIVE:
                raise A2CNError(
                    "SESSION_WRONG_STATE",
                    f"Cannot send round-1 offer in state {session.state}",
                    409,
                    session_id=session.session_id,
                    message_id=message_id,
                )
        else:
            if message_type != "counteroffer":
                raise A2CNError(
                    "WRONG_MESSAGE_TYPE",
                    f"Round {round_number} message must have message_type 'counteroffer'",
                    422,
                    session_id=session.session_id,
                    message_id=message_id,
                )
            # Round number must advance by 1
            if round_number != session.round_number + 1:
                raise A2CNError(
                    "SESSION_WRONG_STATE",
                    f"Expected round_number {session.round_number + 1}, got {round_number}",
                    422,
                    session_id=session.session_id,
                    message_id=message_id,
                )
            if round_number > session.max_rounds:
                raise A2CNError(
                    "ROUND_LIMIT_EXCEEDED",
                    f"round_number {round_number} exceeds max_rounds {session.max_rounds}",
                    422,
                    session_id=session.session_id,
                    message_id=message_id,
                )

        # Update session state
        now = self.current_time_iso()
        new_total_value = (message.get("terms") or {}).get("total_value")
        session.sequence_number = sequence_number
        session.round_number = round_number
        session.latest_offer_id = message_id
        session.latest_offer_hash = message.get("protocol_act_hash")
        session.state = SessionState.NEGOTIATING
        session.state_updated_at = now

        if new_total_value is not None and _record_impasse_progress(
            session,
            sender_role,
            new_total_value,
        ):
            session.state = SessionState.IMPASSE
            session.current_turn = "none"
            session.terminal_reason = "impasse"
            session.terminal_message_id = message_id
            session.state_updated_at = now
            if message.get("protocol_act_hash"):
                session._offer_chain.append(message["protocol_act_hash"])
            session._message_log.append(message)
            session.latest_offer_total_value = new_total_value
            return session.to_state_dict()

        session.latest_offer_total_value = new_total_value

        # Flip turn to the other party
        session.current_turn = "responder" if sender_role == "initiator" else "initiator"

        # Track offer chain
        if message.get("protocol_act_hash"):
            session._offer_chain.append(message["protocol_act_hash"])

        # Log the message
        session._message_log.append(message)

        if self._requires_human_approval(session, sender_role, new_total_value):
            # The offer has been received and logged, but the sender's turn remains
            # blocked until the approval receipt is bound to this offer hash.
            self._enter_human_approval_pause(
                session,
                sender_role,
                offer_id=message_id,
                offer_hash=message.get("protocol_act_hash"),
            )

        return session.to_state_dict()

    def _verify_approval_receipt_signature(
        self, session: Session, receipt: dict, approver: str, approver_did_document: Any
    ) -> None:
        """Require the receipt to be signed by a key the named approver controls.

        The key comes from the approver's DID document, under
        ``assertionMethod`` or ``authentication``, with the same rules as act
        verification. When the approver is named by a DID URL, only that method
        is used; otherwise any such method controlled by the approver's DID may
        have signed. Every failure refuses; resolution failure is never a pass.
        """
        signature = receipt.get("signature")
        if not (
            isinstance(signature, dict)
            and isinstance(signature.get("alg"), str)
            and isinstance(signature.get("value"), str)
            and signature.get("value")
        ):
            raise A2CNError(
                "APPROVAL_RECEIPT_UNSIGNED",
                "ApprovalReceipt has no well-formed signature member",
                400,
                session_id=session.session_id,
            )

        approver_did, _, fragment = approver.partition("#")
        if approver_did_document is _FROM_REGISTRY:
            did_document = self._did_documents.get(approver_did)
        else:
            did_document = approver_did_document
        if not did_document_is_for(did_document, approver_did):
            raise A2CNError(
                "APPROVAL_RECEIPT_KEY_UNRESOLVED",
                f"No DID document is available for approver {approver_did!r}",
                400,
                session_id=session.session_id,
            )

        if fragment:
            candidates = [approver]
        else:
            candidates = []
            for relationship in ("assertionMethod", "authentication"):
                methods = did_document.get(relationship, [])
                for method in methods if isinstance(methods, list) else []:
                    method_id = method.get("id") if isinstance(method, dict) else method
                    if isinstance(method_id, str) and method_id not in candidates:
                        candidates.append(method_id)

        keys = []
        foreign = False
        for method_id in candidates:
            if not (method_id == approver_did or method_id.startswith(f"{approver_did}#")):
                foreign = True
                continue
            try:
                vm = get_verification_method(did_document, method_id)
                # A stated controller, even null, must be the approver's DID.
                if "controller" in vm and vm["controller"] != approver_did:
                    foreign = True
                    continue
                keys.append(get_public_key(vm))
            except Exception:
                continue

        if not keys:
            raise A2CNError(
                "APPROVAL_RECEIPT_SIGNER_MISMATCH" if foreign else "APPROVAL_RECEIPT_KEY_UNRESOLVED",
                (
                    "No verification key controlled by the approver DID"
                    if foreign
                    else f"No usable verification key for approver {approver!r}"
                ),
                400,
                session_id=session.session_id,
            )

        if not any(verify_approval_receipt_signature(receipt, key) for key in keys):
            raise A2CNError(
                "APPROVAL_RECEIPT_SIGNATURE_INVALID",
                "ApprovalReceipt signature does not verify against the approver's key",
                400,
                session_id=session.session_id,
            )

    def validate_authority_for_pending_acceptance(
        self,
        session: Session,
        authority_statuses: dict[str, tuple[dict, Any]],
    ) -> None:
        """Re-check both parties before an ApprovalReceipt releases a paused acceptance."""
        pending = session._pending_acceptance or {}
        self._enforce_mandate_current(session, "initiator", pending)
        self._enforce_mandate_current(session, "responder", pending)
        current = {
            role: self._current_mandate_for_role(session, role, pending, authority_statuses)
            for role in ("initiator", "responder")
        }
        offer_id = pending.get("accepted_offer_id")
        offer = next((item for item in reversed(session._message_log) if item.get("message_id") == offer_id), None)
        terms = (offer or {}).get("terms") or {}
        self._enforce_max_commitment(session, "initiator", terms, pending, current["initiator"])
        self._enforce_max_commitment(session, "responder", terms, pending, current["responder"])

    def _check_commitment_fence(self, session: Session, message: dict, statuses: dict[str, tuple[dict, Any]]) -> None:
        """Check both signed leases at one receiver time immediately before committing."""
        now = self.current_time()
        commitment = {"session_id": session.session_id, "offer_hash": message.get("accepted_protocol_act_hash")}
        deadlines = []
        for role in ("initiator", "responder"):
            mandate = self._mandate_for_role(session, role)
            status = statuses.get(role)
            if not isinstance(status, tuple) or len(status) != 2:
                raise A2CNError("AUTHORITY_STATUS_UNAVAILABLE", f"Current authority status for {role} could not be established", 503, session_id=session.session_id)
            try:
                current = verify_mandate_status_receipt(mandate, status[0], status[1], now, commitment=commitment)
                if status[0]["status"] != "active":
                    raise AuthorityStatusError("MANDATE_REVOKED", f"{role} mandate has been revoked")
                expiry = datetime.fromisoformat(mandate["valid_until"].replace("Z", "+00:00"))
                if expiry.tzinfo is None or expiry.utcoffset() is None or now >= expiry.astimezone(timezone.utc):
                    raise AuthorityStatusError("MANDATE_INVALID", f"{role} mandate is no longer valid")
                current_expiry = datetime.fromisoformat(current["valid_until"].replace("Z", "+00:00"))
                lease_expiry = datetime.fromisoformat(status[0]["commitment_lease"]["expires_at"].replace("Z", "+00:00"))
                deadlines.append((role, expiry, current_expiry, lease_expiry))
            except AuthorityStatusError as exc:
                raise A2CNError(exc.code, str(exc), exc.http_status, session_id=session.session_id, message_id=message.get("message_id")) from exc

        # Signature verification itself can take time. Re-sample once after
        # both signatures are verified, immediately before the transition.
        commit_time = self.current_time()
        for role, expiry, current_expiry, lease_expiry in deadlines:
            if commit_time >= expiry or commit_time >= current_expiry:
                raise A2CNError("MANDATE_INVALID", f"{role} mandate is no longer valid", 403, session_id=session.session_id)
            if commit_time >= lease_expiry:
                raise A2CNError("AUTHORITY_STATUS_STALE", f"{role} commitment lease expired during verification", 503, session_id=session.session_id)

    def check_approval_receipt(self, session: Session, receipt: dict) -> str:
        """Run every Section 14.1 release check except the signature.

        Returns the approver the receipt names. The server runs this before it
        resolves the approver's DID document, so a receipt that fails a check
        that needs no key never causes a fetch.
        """
        if session.state != SessionState.AWAITING_HUMAN_APPROVAL:
            raise A2CNError(
                "NOT_IN_AWAITING_HUMAN_APPROVAL",
                "Session is not awaiting human approval",
                409,
                session_id=session.session_id,
            )

        if not isinstance(receipt, dict):
            raise A2CNError(
                "APPROVAL_RECEIPT_INVALID",
                "ApprovalReceipt must be a JSON object",
                400,
                session_id=session.session_id,
            )

        scope = receipt.get("scope")
        if not isinstance(scope, dict):
            raise A2CNError(
                "APPROVAL_RECEIPT_INVALID",
                "ApprovalReceipt scope must be an object",
                400,
                session_id=session.session_id,
            )
        decision = scope.get("decision")
        if decision != "approve":
            raise A2CNError(
                "APPROVAL_RECEIPT_INVALID",
                "ApprovalReceipt decision must be 'approve'",
                400,
                session_id=session.session_id,
            )

        pending_hash = session.approval_pending_offer_hash
        offer_hash = scope.get("offer_hash")
        if not isinstance(pending_hash, str) or not pending_hash or offer_hash != pending_hash:
            raise A2CNError(
                "OFFER_HASH_MISMATCH",
                "ApprovalReceipt offer_hash does not match the paused offer",
                400,
                session_id=session.session_id,
            )

        if not _receipt_references_session(receipt, session.session_id):
            raise A2CNError(
                "APPROVAL_RECEIPT_INVALID",
                "ApprovalReceipt must reference this A2CN session",
                400,
                session_id=session.session_id,
            )

        mandate = session.approval_pending_mandate or {}
        if not _receipt_references_mandate(receipt, mandate):
            raise A2CNError(
                "APPROVAL_RECEIPT_INVALID",
                "ApprovalReceipt must reference the mandate that required approval",
                400,
                session_id=session.session_id,
            )

        # The receipt must be unexpired when the paused act is released, so an
        # expiry is required rather than optional.
        expiry = _parse_receipt_expiry(receipt.get("expires_at"))
        if expiry is None:
            raise A2CNError(
                "APPROVAL_RECEIPT_INVALID",
                "ApprovalReceipt expires_at is required, in the Section 14.1 date-time form",
                400,
                session_id=session.session_id,
            )
        if _epoch_ms(self.current_time()) > _epoch_ms(expiry):
            raise A2CNError(
                "APPROVAL_RECEIPT_EXPIRED",
                "ApprovalReceipt has expired",
                422,
                session_id=session.session_id,
            )

        approver_did = receipt_approver(receipt)
        if approver_did is None:
            raise A2CNError(
                "APPROVAL_RECEIPT_INVALID",
                "ApprovalReceipt approver must be a non-empty string",
                400,
                session_id=session.session_id,
            )
        if not _is_authorized_approver(mandate, approver_did):
            raise A2CNError(
                "UNAUTHORIZED_APPROVER",
                "ApprovalReceipt signer is not authorized by the mandate",
                403,
                session_id=session.session_id,
            )

        # An approver is never the paused party (separation is by DID, not by
        # key): a receipt the paused party signs, even validly, does not
        # release its own pause. When the paused party cannot be determined,
        # the pause stays.
        paused_party = _paused_party_did(session)
        if paused_party is None or approver_did.partition("#")[0] == paused_party:
            raise A2CNError(
                "APPROVAL_RECEIPT_SELF_APPROVAL",
                "ApprovalReceipt approver is the party whose act is paused",
                403,
                session_id=session.session_id,
            )

        # A receipt releases at most one pause in a session, so an approval
        # given for one act cannot be reused for another.
        if _receipt_already_used(session, receipt):
            raise A2CNError(
                "APPROVAL_RECEIPT_REPLAYED",
                "ApprovalReceipt has already released a pause in this session",
                409,
                session_id=session.session_id,
            )

        # The receipt names the party whose act it approves, so an approval of
        # one party's act cannot release the other party's pause on the same
        # offer.
        if not _receipt_names_paused_party(receipt, paused_party):
            raise A2CNError(
                "APPROVAL_RECEIPT_INVALID",
                "ApprovalReceipt must name the party whose act is paused",
                400,
                session_id=session.session_id,
            )

        return approver_did

    def apply_approval_receipt(
        self,
        session: Session,
        receipt: dict,
        approver_did_document: Any = _FROM_REGISTRY,
        *,
        authority_statuses: dict[str, tuple[dict, Any]] | None = None,
    ) -> dict:
        """Validate an ApprovalReceipt and release an approval pause.

        ``approver_did_document`` is the approver's DID document as the caller
        resolved it for this receipt; ``None`` means it could not be resolved.
        When the argument is omitted, the document registered with this
        manager is used.
        """
        approver_did = self.check_approval_receipt(session, receipt)
        self._verify_approval_receipt_signature(session, receipt, approver_did, approver_did_document)
        if session._pending_acceptance is not None:
            self.validate_authority_for_pending_acceptance(session, authority_statuses or {})
            self._check_commitment_fence(session, session._pending_acceptance, authority_statuses or {})

        receipt_id = _receipt_id(receipt)
        session.approval_receipt_id = receipt_id
        session.approval_receipts.append(receipt)
        if session._pending_acceptance is not None:
            pending = session._pending_acceptance
            final_offer = next(
                (
                    m for m in reversed(session._message_log)
                    if m.get("message_id") == pending.get("accepted_offer_id")
                ),
                None,
            )
            session.state = SessionState.COMPLETED
            session.current_turn = "none"
            session.terminal_reason = "acceptance"
            session.terminal_message_id = pending.get("message_id")
            session._final_offer = final_offer
            session._final_acceptance = pending
            session._message_log.append(pending)
            session._pending_acceptance = None
            self._clear_human_approval_pause(session)
            session.state_updated_at = self.current_time_iso()
            return session.to_state_dict()

        session.state = SessionState.NEGOTIATING
        session.current_turn = (
            "responder" if session.approval_pending_sender_role == "initiator" else "initiator"
        )
        self._clear_human_approval_pause(session)
        session.state_updated_at = self.current_time_iso()
        return session.to_state_dict()

    def _enter_human_approval_pause(
        self,
        session: Session,
        sender_role: str,
        *,
        offer_id: str | None,
        offer_hash: str | None,
    ) -> None:
        session.state = SessionState.AWAITING_HUMAN_APPROVAL
        session.current_turn = sender_role
        session.approval_pending_offer_id = offer_id
        session.approval_pending_offer_hash = offer_hash
        session.approval_pending_sender_role = sender_role
        session.approval_pending_mandate = self._mandate_for_role(session, sender_role)

    def _clear_human_approval_pause(self, session: Session) -> None:
        session.approval_pending_offer_id = None
        session.approval_pending_offer_hash = None
        session.approval_pending_sender_role = None
        session.approval_pending_mandate = None

    def _mandate_for_role(self, session: Session, role: str) -> dict:
        return session.initiator_mandate if role == "initiator" else session.responder_mandate

    def _current_mandate_for_role(
        self,
        session: Session,
        role: str,
        message: dict,
        authority_statuses: dict[str, tuple[dict, Any]],
    ) -> dict:
        mandate = self._mandate_for_role(session, role)
        mandate_id = mandate.get("mandate_id")
        endpoint = mandate.get("authority_status_endpoint")
        if not isinstance(mandate_id, str) or not mandate_id or not isinstance(endpoint, str) or not endpoint:
            raise A2CNError(
                "AUTHORITY_STATUS_UNAVAILABLE",
                f"{role} mandate must provide both mandate_id and authority_status_endpoint",
                503,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        party = session.initiator_info if role == "initiator" else session.responder_info
        if not isinstance(mandate.get("agent_did"), str) or mandate["agent_did"] != party.get("did"):
            raise A2CNError(
                "MANDATE_INVALID", f"{role} mandate is not bound to the session party DID", 403,
                session_id=session.session_id, message_id=message.get("message_id"),
            )
        status = authority_statuses.get(role)
        if not isinstance(status, tuple) or len(status) != 2:
            raise A2CNError(
                "AUTHORITY_STATUS_UNAVAILABLE",
                f"Current authority status for {role} could not be established",
                503,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        receipt, public_key = status
        try:
            commitment = None
            if message.get("message_type") == "acceptance":
                commitment = {"session_id": session.session_id, "offer_hash": message.get("accepted_protocol_act_hash")}
            current = verify_mandate_status_receipt(mandate, receipt, public_key, self.current_time(), commitment=commitment)
        except AuthorityStatusError as exc:
            raise A2CNError(
                exc.code,
                str(exc),
                exc.http_status,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            ) from exc
        authority_key = (mandate["principal_did"], mandate_id)
        previous_revision = session._authority_revisions.get(authority_key, 0)
        revision = receipt.get("revision", 0)
        state_hash = hash_object({"status": receipt.get("status"), "current_mandate": receipt.get("current_mandate")})
        if revision < previous_revision:
            raise A2CNError(
                "AUTHORITY_STATUS_STALE",
                "Authority status revision moved backwards",
                503,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        previous_snapshot = session._authority_snapshots.get(authority_key)
        if revision == previous_revision and previous_snapshot is not None and state_hash != previous_snapshot:
            raise A2CNError(
                "AUTHORITY_STATUS_STALE",
                "Authority state changed without increasing its revision",
                503,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        session._authority_revisions[authority_key] = revision
        session._authority_snapshots[authority_key] = state_hash
        if receipt.get("status") == "revoked":
            raise A2CNError(
                "MANDATE_REVOKED",
                f"Principal has revoked the {role} mandate",
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        deal_type = session.session_params.get("deal_type")
        if deal_type not in current.get("authorized_deal_types", []):
            raise A2CNError(
                "MANDATE_INSUFFICIENT",
                f"Current {role} mandate no longer authorizes deal type {deal_type!r}",
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        try:
            current_until = datetime.fromisoformat(current["valid_until"].replace("Z", "+00:00"))
            if current_until.tzinfo is None or current_until.utcoffset() is None:
                raise ValueError
        except (KeyError, AttributeError, TypeError, ValueError):
            raise A2CNError(
                "MANDATE_INVALID",
                f"Current {role} mandate has no valid date-time valid_until",
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            ) from None
        if self.current_time() >= current_until.astimezone(timezone.utc):
            raise A2CNError(
                "MANDATE_INVALID",
                f"Current {role} mandate expired at {current['valid_until']}",
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        return current

    def _requires_human_approval(
        self,
        session: Session,
        sender_role: str,
        total_value: int | None,
    ) -> bool:
        if total_value is None:
            return False
        mandate = self._mandate_for_role(session, sender_role)
        threshold = mandate.get("requires_human_approval_above")
        if threshold is None:
            return False
        try:
            return int(total_value) > int(threshold)
        except (TypeError, ValueError):
            return False

    def _enforce_max_commitment(
        self,
        session: Session,
        role: str,
        terms: dict,
        message: dict,
        mandate_override: dict | None = None,
    ) -> None:
        """Enforce a declared mandate's hard commitment cap before state mutation."""
        mandate = mandate_override or self._mandate_for_role(session, role)
        max_value = mandate.get("max_commitment_value")
        if max_value is None:
            return

        total_value = terms.get("total_value") if isinstance(terms, dict) else None
        if total_value is None:
            return

        expected_currency = mandate.get("max_commitment_currency")
        actual_currency = terms.get("currency") if isinstance(terms, dict) else None
        if expected_currency and actual_currency != expected_currency:
            raise A2CNError(
                "MANDATE_INVALID",
                (
                    f"Commitment currency {actual_currency!r} does not match {role} "
                    f"mandate currency {expected_currency!r}"
                ),
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )

        try:
            total = int(total_value)
            cap = int(max_value)
        except (TypeError, ValueError):
            raise A2CNError(
                "MANDATE_INVALID",
                "Commitment total_value or mandate max_commitment_value is not an integer",
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )

        if total > cap:
            raise A2CNError(
                "MANDATE_INSUFFICIENT",
                (
                    f"Commitment total_value {total} exceeds {role} mandate "
                    f"max_commitment_value {cap}"
                ),
                403,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )

    def _handle_acceptance(
        self,
        session: Session,
        message: dict,
        authority_statuses: dict[str, tuple[dict, Any]],
    ) -> dict:
        message_id = message.get("message_id", "")
        sender_did = message.get("sender_did", "")
        sequence_number = message.get("sequence_number")
        accepted_offer_id = message.get("accepted_offer_id")
        accepted_hash = message.get("accepted_protocol_act_hash")

        # State guard: acceptance only valid in NEGOTIATING (finding 2.8)
        if session.state != SessionState.NEGOTIATING:
            raise A2CNError(
                "SESSION_WRONG_STATE",
                f"Acceptance not valid in state {session.state}",
                409,
                session_id=session.session_id,
                message_id=message_id,
            )

        sender_role = self._sender_role(session, sender_did)

        # Turn check
        self._check_turn(session, sender_role, message)

        # Sequence check
        self._check_sequence(session, message)

        # The acceptance's signed act (Section 7.3.1), rebuilt from the message's
        # own fields by the same primitive the evidence and record verifiers use,
        # so all three agree on what a signature covers. An acceptance that does
        # not carry those fields cannot be rebound, and is refused rather than
        # checked against a payload assembled out of defaults.
        acceptance_payload_hash = _act_hash_or_refuse(
            lambda: signed_act_hash(message, version_when_absent=_wire_version(session)),
            session,
            message_id,
        )
        if acceptance_payload_hash is None:
            raise A2CNError(
                "INVALID_SIGNATURE",
                "Acceptance does not carry the fields its signature must cover",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )
        self._verify_sender_signature(
            session,
            message,
            payload_hash=acceptance_payload_hash,
            signature_field="acceptance_signature",
        )

        # The acceptance binds both parties. Check each session-bound mandate at
        # the receiver's commit-time clock, regardless of which party sent the offer.
        self._enforce_mandate_current(session, "initiator", message)
        self._enforce_mandate_current(session, "responder", message)
        current_mandates = {
            role: self._current_mandate_for_role(session, role, message, authority_statuses)
            for role in ("initiator", "responder")
        }

        # Offer hash match
        if accepted_offer_id != session.latest_offer_id:
            raise A2CNError(
                "OFFER_HASH_MISMATCH",
                f"accepted_offer_id {accepted_offer_id!r} does not match latest offer {session.latest_offer_id!r}",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )
        if accepted_hash != session.latest_offer_hash:
            raise A2CNError(
                "OFFER_HASH_MISMATCH",
                "accepted_protocol_act_hash does not match the latest offer's protocol_act_hash",
                400,
                session_id=session.session_id,
                message_id=message_id,
            )

        # Find the final offer from message log
        final_offer = next(
            (m for m in reversed(session._message_log) if m.get("message_id") == accepted_offer_id),
            None,
        )

        # Offer expiry check (finding 4.2)
        if final_offer:
            expires_at_str = final_offer.get("expires_at")
            if expires_at_str:
                try:
                    expires_at = datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
                    if self.current_time() > expires_at:
                        raise A2CNError(
                            "OFFER_EXPIRED",
                            f"Offer {accepted_offer_id!r} has expired",
                            422,
                            session_id=session.session_id,
                            message_id=message_id,
                        )
                except ValueError:
                    pass  # unparseable expiry — skip check

        now = self.current_time_iso()
        final_offer_total_value = None
        final_offer_terms = {}
        if final_offer:
            final_offer_terms = final_offer.get("terms") or {}
            final_offer_total_value = final_offer_terms.get("total_value")

        self._enforce_max_commitment(session, sender_role, final_offer_terms, message, current_mandates[sender_role])
        other_role = "responder" if sender_role == "initiator" else "initiator"
        self._enforce_max_commitment(session, other_role, final_offer_terms, message, current_mandates[other_role])

        if self._requires_human_approval(session, sender_role, final_offer_total_value):
            session.sequence_number = sequence_number
            session._pending_acceptance = message
            session.state_updated_at = now
            self._enter_human_approval_pause(
                session,
                sender_role,
                offer_id=accepted_offer_id,
                offer_hash=accepted_hash,
            )
            return session.to_state_dict()

        self._check_commitment_fence(session, message, authority_statuses)
        session.sequence_number = sequence_number
        session.state = SessionState.COMPLETED
        session.current_turn = "none"
        session.terminal_reason = "acceptance"
        session.terminal_message_id = message_id
        session.state_updated_at = now

        session._final_offer = final_offer
        session._final_acceptance = message
        session._message_log.append(message)

        return session.to_state_dict()

    def _verify_decline_signature(self, session: Session, message: dict) -> None:
        """Require and verify a decline's signature (Sections 7.5, 7.6).

        A party's rejection or withdrawal must be signed, exactly as its offers
        and acceptances are, and is checked the same way: a missing signature is
        refused as it is for them, never recorded as an unsigned observation.
        That path belongs only to an act observed from a party that does not
        sign (Section 9A.3), which enters a record through the evidence
        generator, not through this state machine. Nothing about the act's own
        content can turn the check off, including an act that cannot be
        rebuilt, which is refused rather than skipped.

        This runs on handler entry, ahead of the state and sequence guards. A
        withdrawal is dispatched before the turn and approval guards and its
        sequence check is conditional, so a check placed after them would miss
        the shortest path into the handler.
        """
        signature_field = SIGNED_ACT_SIGNATURE_FIELDS.get(message.get("message_type", ""))
        if signature_field is None:
            return
        # A present field that is null, empty or not a string is refused as such;
        # an absent one falls through to the same check an acceptance gets, which
        # refuses it as a missing signature.
        signature = message.get(signature_field)
        if signature_field in message and (not isinstance(signature, str) or not signature):
            raise A2CNError(
                "INVALID_SIGNATURE",
                f"{signature_field} must be a non-empty string",
                400,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )

        payload_hash = _act_hash_or_refuse(
            lambda: signed_act_hash(message, version_when_absent=_wire_version(session)),
            session,
            message.get("message_id"),
        )
        if payload_hash is None:
            raise A2CNError(
                "INVALID_SIGNATURE",
                f"Act does not carry the fields its {signature_field} must cover",
                400,
                session_id=session.session_id,
                message_id=message.get("message_id"),
            )
        self._verify_sender_signature(
            session,
            message,
            payload_hash=payload_hash,
            signature_field=signature_field,
        )

    def _handle_rejection(self, session: Session, message: dict) -> dict:
        message_id = message.get("message_id", "")
        sender_did = message.get("sender_did", "")
        sequence_number = message.get("sequence_number")

        self._verify_decline_signature(session, message)

        # State guard: rejection only valid in NEGOTIATING (finding 2.8)
        if session.state != SessionState.NEGOTIATING:
            raise A2CNError(
                "SESSION_WRONG_STATE",
                f"Rejection not valid in state {session.state}",
                409,
                session_id=session.session_id,
                message_id=message_id,
            )

        sender_role = self._sender_role(session, sender_did)

        # Turn check
        self._check_turn(session, sender_role, message)

        # Sequence check
        self._check_sequence(session, message)

        now = self.current_time_iso()
        session.sequence_number = sequence_number

        # After rejection: turn goes to the rejecting party
        session.current_turn = sender_role

        # Check if max rounds reached (Section 7.5)
        if session.round_number >= session.max_rounds:
            session.state = SessionState.REJECTED_FINAL
            session.current_turn = "none"
            session.terminal_reason = "rejection_max_rounds"
            session.terminal_message_id = message_id
        else:
            session.state = SessionState.NEGOTIATING

        session.state_updated_at = now
        session._message_log.append(message)

        return session.to_state_dict()

    def _handle_withdrawal(self, session: Session, message: dict) -> dict:
        message_id = message.get("message_id", "")
        sequence_number = message.get("sequence_number")

        self._verify_decline_signature(session, message)

        # Only a party to the session may withdraw from it (Section 7.6). A valid
        # signature proves who signed, not that the signer is a party.
        self._sender_role(session, message.get("sender_did", ""))

        # Sequence check for withdrawal (if applicable)
        if sequence_number is not None:
            self._check_sequence(session, message)
            session.sequence_number = sequence_number

        now = self.current_time_iso()
        session.state = SessionState.WITHDRAWN
        session.current_turn = "none"
        session.terminal_reason = "withdrawal"
        session.terminal_message_id = message_id
        session.state_updated_at = now
        session._message_log.append(message)

        return session.to_state_dict()


# ---------------------------------------------------------------------------
# Error type
# ---------------------------------------------------------------------------

# Error codes used in this implementation and their spec references:
#   SESSION_NOT_FOUND       — 404  — spec Section 12.3
#   SESSION_WRONG_STATE     — 409  — spec Section 12.3
#   NOT_YOUR_TURN           — 409  — spec Section 12.3
#   SEQUENCE_ERROR          — 422  — spec Section 12.3
#   OFFER_HASH_MISMATCH     — 400  — spec Section 12.3
#   OFFER_EXPIRED           — 422  — spec Section 12.3
#   ROUND_LIMIT_EXCEEDED    — 422  — spec Section 12.3
#   WRONG_MESSAGE_TYPE      — 422  — spec Section 12.3
#   INVALID_SIGNATURE       — 400  — spec Section 12.3
#   DEAL_TYPE_NOT_SUPPORTED — 403  — spec Section 12.3
#   MANDATE_INVALID         — 403  — spec Section 12.3
#   NOT_IN_AWAITING_HUMAN_APPROVAL — 409 — human approval extension
#   APPROVAL_RECEIPT_INVALID — 400 — human approval extension
#   APPROVAL_RECEIPT_EXPIRED — 422 — human approval extension
#   UNAUTHORIZED_APPROVER   — 403  — human approval extension
#   PROTOCOL_VERSION_MISMATCH — 400 — spec Section 12.3
#   UNAUTHORIZED_SENDER     — 403  — spec Section 12.3
#   INVALID_BASIS           — 400  — spec Section 12.3
#   SESSION_PARAM_CHANGED   — 400  — spec Section 12.3
#   INVALID_REQUEST         — 400  — spec Section 12.3; malformed input that fails
#                                     basic validation before any protocol logic runs


# A2CNError and _now live in a2cn.errors, and are imported at the top of this
# module and re-exported here. They moved so that modules below the state
# machine — a2cn.line_items first among them — can raise a protocol error
# without importing the state machine, which would be a cycle.
# ``from a2cn.session import A2CNError`` still resolves.


def _record_impasse_progress(session: Session, sender_role: str, new_total_value: Any) -> bool:
    """
    Track spec §8.7 soft-impasse progress.

    A non-moving full round is complete only after both parties repeat their own
    previous total_value exactly. Any party changing total_value resets the
    consecutive count.
    """
    last_total = session._impasse_last_total_by_role.get(sender_role)
    session._impasse_last_total_by_role[sender_role] = new_total_value

    if last_total is None:
        session._impasse_unchanged_roles_this_round.discard(sender_role)
        return False

    if new_total_value != last_total:
        session.consecutive_non_moving_rounds = 0
        session._impasse_unchanged_roles_this_round.clear()
        return False

    session._impasse_unchanged_roles_this_round.add(sender_role)
    if {"initiator", "responder"}.issubset(session._impasse_unchanged_roles_this_round):
        session.consecutive_non_moving_rounds += 1
        session._impasse_unchanged_roles_this_round.clear()

    return session.consecutive_non_moving_rounds >= session.impasse_threshold


def _receipt_references_session(receipt: dict, session_id: str) -> bool:
    references = receipt.get("references", [])
    if not isinstance(references, list):
        return False
    accepted_ids = {session_id, f"a2cn:session:{session_id}"}
    for ref in references:
        if not isinstance(ref, dict):
            continue
        ref_id = ref.get("id")
        if ref.get("type") == "negotiation_session" and isinstance(ref_id, str) and ref_id in accepted_ids:
            return True
    return False


def receipt_approver(receipt: dict) -> str | None:
    """The approver a receipt names, or None when it names none validly.

    ``approver_did`` is read; ``operator_did``, then ``signed_by``, only when
    every earlier member is absent. A present member that is not a non-empty
    string names no approver; it never falls through to a later member.
    """
    if not isinstance(receipt, dict):
        return None
    for member in ("approver_did", "operator_did", "signed_by"):
        if member in receipt:
            value = receipt[member]
            return value if isinstance(value, str) and value else None
    return None


def _receipt_id(receipt: dict) -> str | None:
    """The receipt's id: ``id``, else ``approval_receipt_id``, when a non-empty string."""
    for member in ("id", "approval_receipt_id"):
        value = receipt.get(member)
        if isinstance(value, str) and value:
            return value
    return None


def _receipt_names_paused_party(receipt: dict, paused_party: str) -> bool:
    """Whether references[] names the paused party, and names no one else, as paused_party."""
    references = receipt.get("references", [])
    if not isinstance(references, list):
        return False
    named = [ref.get("id") for ref in references if isinstance(ref, dict) and ref.get("type") == "paused_party"]
    return bool(named) and all(name == paused_party for name in named)


def _epoch_ms(moment: datetime) -> int:
    """Whole milliseconds since the Unix epoch, as the TypeScript implementation compares."""
    return (moment - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(milliseconds=1)


def _receipt_already_used(session: Session, receipt: dict) -> bool:
    """Whether this receipt, by its id or its signed content, already released a pause."""
    receipt_id = _receipt_id(receipt)
    content = _receipt_content_hash(receipt)
    for used in session.approval_receipts:
        used_id = _receipt_id(used)
        if receipt_id is not None and used_id == receipt_id:
            return True
        if content is not None and _receipt_content_hash(used) == content:
            return True
    return False


def _receipt_content_hash(receipt: dict) -> str | None:
    """The hash of the receipt's signed content, or None if it cannot be canonicalized."""
    try:
        return hash_object({k: v for k, v in receipt.items() if k != "signature"})
    except Exception:
        return None


def _paused_party_did(session: Session) -> str | None:
    """The DID that sent the act held for human approval, or None if unknown."""
    info = {
        "initiator": session.initiator_info,
        "responder": session.responder_info,
    }.get(session.approval_pending_sender_role or "")
    did = info.get("did") if isinstance(info, dict) else None
    return did if isinstance(did, str) and did else None


def _receipt_references_mandate(receipt: dict, mandate: dict) -> bool:
    """Whether the receipt names the mandate that required approval.

    A mandate is identified as in the compliance export (Section 10.5): by its
    ``mandate_id`` when it has one, otherwise by its ``mandate_hash``, the
    base64url SHA-256 of its JCS form. Either may carry the ``a2cn:mandate:``
    prefix.
    """
    references = receipt.get("references", [])
    if not isinstance(references, list) or not mandate:
        return False
    identifiers = {hash_object(mandate)}
    mandate_id = mandate.get("mandate_id")
    if isinstance(mandate_id, str) and mandate_id:
        identifiers.add(mandate_id)
    accepted = identifiers | {f"a2cn:mandate:{i}" for i in identifiers}
    return any(
        isinstance(ref, dict)
        and ref.get("type") == "mandate"
        and isinstance(ref.get("id"), str)
        and ref["id"] in accepted
        for ref in references
    )


# A receipt expiry is one fixed form of RFC 3339 date-time (Section 14.1):
# uppercase T and Z, seconds 00-59, at most six fractional digits, an explicit
# offset, and a real calendar date from year 0001. Both implementations accept
# exactly this form, so no value can be read differently by two verifiers.
_RECEIPT_EXPIRY_PATTERN = re.compile(
    r"\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?"
    r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)"
)


def _parse_receipt_expiry(expires_at) -> datetime | None:
    """Parse a receipt's expires_at; None when absent, malformed or zone-less."""
    if not isinstance(expires_at, str) or not _RECEIPT_EXPIRY_PATTERN.fullmatch(expires_at):
        return None
    try:
        expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    return expiry if expiry.tzinfo is not None else None


def _is_authorized_approver(mandate: dict, approver_did: str | None) -> bool:
    if not isinstance(approver_did, str) or not approver_did:
        return False
    configured = (
        mandate.get("approval_operator_dids")
        or mandate.get("trusted_approver_dids")
        or mandate.get("human_approver_dids")
        or []
    )
    # A list of DIDs only: a string here would make membership a substring test.
    if not isinstance(configured, list):
        configured = []
    if approver_did in configured:
        return True
    return approver_did == mandate.get("principal_did")
