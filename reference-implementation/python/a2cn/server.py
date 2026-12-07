"""
A2CN Responder — FastAPI server (Section 12.1.1)

Endpoints:
  POST   /sessions                              — SessionInit
  GET    /sessions/{session_id}                — Session state
  POST   /sessions/{session_id}/messages       — Send any session message
  POST   /sessions/{session_id}/approval-receipt — Release human approval pause
  GET    /sessions/{session_id}/messages       — Message history (paginated)
  GET    /sessions/{session_id}/record         — Transaction record (COMPLETED only)
  GET    /sessions/{session_id}/evidence       — Session evidence (any terminal state)
  GET    /sessions/{session_id}/audit          — Audit log (any terminal state)
  POST   /invitations                          — Receive inbound invitation (v0.2.0)
  POST   /invitations/create                   — Create outbound invitation (v0.2.0)
  POST   /invitations/{invitation_id}/accept   — Accept invitation (v0.2.0)
  POST   /invitations/{invitation_id}/decline  — Decline invitation (v0.2.0)
  GET    /invitations/{invitation_id}          — Get invitation status (v0.2.0)

JWT authentication is enforced on all state-modifying endpoints (Section 12.1.4).
All endpoints return Content-Type: application/a2cn+json.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
import jwt as pyjwt
from fastapi import BackgroundTasks, Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse

from a2cn.session import Session, SessionManager, SessionState, A2CNError, _now
from a2cn.record import generate_transaction_record, generate_audit_log
from a2cn.evidence import generate_session_evidence_record
from a2cn.invitation import InvitationStore
from a2cn.fulfillment import build_fulfillment_attestation
from a2cn.messages import (
    PROTOCOL_ACT_VERSION,
    WebhookPayload,
    INVITATION_NOT_FOUND,
    INVITATION_EXPIRED,
    INVITATION_ALREADY_ANSWERED,
    INVITATION_ID_CONFLICT,
    INVITATION_SIGNATURE_INVALID,
    INVITATION_VERSION_MISMATCH,
)
from a2cn.crypto import (
    hash_bytes,
    public_key_to_jwk,
    sign_jws,
    verify_jwt,
    verify_invitation_signature,
)
from a2cn.authority import AuthorityStatusError, fetch_mandate_status_receipt
from a2cn.did import (
    DidDocumentIdMismatch,
    check_url_host,
    did_document_is_for,
    get_public_key,
    get_verification_method,
    public_address_client,
    require_did_document_for,
    resolve_did_web,
)
from a2cn.session_store import InMemorySessionStore, SessionStore

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Application + state
# ---------------------------------------------------------------------------

A2CN_CONTENT_TYPE = "application/a2cn+json"

app = FastAPI(title="A2CN Responder", version=PROTOCOL_ACT_VERSION)
manager = SessionManager()
invitation_store = InvitationStore()

# Post-commitment data store (delivery notices, dispute notices, lifecycle status).
# Keyed by session_id → {delivery_notice, delivery_notice_message_id,
#                         acknowledgment_message_id, dispute_notice,
#                         dispute_notice_message_id, post_commitment_status}.
# Replace with a durable InMemorySessionStore subclass for production.
_session_store: InMemorySessionStore = InMemorySessionStore()

# Responder identity — injected at startup by the example script
_responder_config: dict = {}


def configure_responder(config: dict, session_store: "SessionStore | None" = None) -> None:
    """Set responder identity info (DID, agent info, mandate, private key, etc.).

    The responder's own mandate must be a declared mandate. This server
    advertises conformance level 1 (declared mandates only) and copies the
    configured mandate into every SessionAck, so a did_vc mandate here would
    present a capability the server does not have. It is refused before any
    configuration is applied.
    """
    global _responder_config, _session_store
    mandate = config.get("mandate")
    if mandate and mandate.get("mandate_type") != "declared":
        raise ValueError(
            "The responder mandate must be a declared mandate: this server "
            "advertises conformance level 1 (declared mandates only), got "
            f"mandate_type {mandate.get('mandate_type')!r}."
        )
    _responder_config = config
    agent_info = config.get("agent_info", {})
    private_key = config.get("private_key")
    did = agent_info.get("did")
    verification_method = agent_info.get("verification_method")
    if did and verification_method and private_key is not None:
        manager.register_did_document(
            did,
            {
                "id": did,
                "verificationMethod": [
                    {
                        "id": verification_method,
                        "type": "JsonWebKey2020",
                        "controller": did,
                        "publicKeyJwk": public_key_to_jwk(private_key.public_key()),
                    }
                ],
                "authentication": [verification_method],
                "assertionMethod": [verification_method],
            },
        )
    if session_store is not None:
        _session_store = session_store


def _build_fulfillment_attestation(
    session_id: str,
    pc_data: dict[str, Any],
    dispute_resolved_message: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Return a signed FulfillmentAttestation, or None if no Ed25519 key is configured."""
    agent_info = _responder_config.get("agent_info", {})
    private_key = _responder_config.get("fulfillment_private_key")
    if private_key is None:
        return None

    session_record = dict(pc_data)
    session_record["session_id"] = session_id
    return build_fulfillment_attestation(
        session_record,
        private_key=private_key,
        signer_did=agent_info.get("did"),
        dispute_resolved_message=dispute_resolved_message,
    )


# ---------------------------------------------------------------------------
# Middleware: transport auth (Section 14.1) + Content-Type enforcement
# ---------------------------------------------------------------------------

@app.middleware("http")
async def transport_auth_middleware(request: Request, call_next) -> Response:
    """
    Enforce Bearer JWT on all state-mutating requests (POST, PUT, PATCH).
    Only validates token shape here; full DID-based signature verification
    is performed by verify_jwt_auth dependency on each protected endpoint.
    Inbound invitation delivery is the cold-start exception: POST /invitations
    authenticates with invitation_signature instead of transport JWT.
    """
    if request.method in ("POST", "PUT", "PATCH"):
        if request.method == "POST" and request.url.path == "/invitations":
            return await call_next(request)
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "INVALID_JWT",
                                   "message": "Authorization: Bearer <token> header is required",
                                   "spec_ref": "Section 14.1"}},
            )
        token = auth[7:]
        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "INVALID_JWT",
                                   "message": "Bearer token is not a valid JWT",
                                   "spec_ref": "Section 14.1"}},
            )
        # Verify each segment is valid base64url
        try:
            for part in parts:
                padding = (4 - len(part) % 4) % 4
                base64.urlsafe_b64decode(part + "=" * padding)
        except Exception:
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "INVALID_JWT",
                                   "message": "Bearer token is not a valid JWT",
                                   "spec_ref": "Section 14.1"}},
            )
        request.state.bearer_token = token

    return await call_next(request)


@app.middleware("http")
async def content_type_middleware(request: Request, call_next) -> Response:
    """Set Content-Type on all A2CN responses. Discovery doc uses application/json."""
    response = await call_next(request)
    if request.url.path == "/.well-known/a2cn-agent":
        response.headers["content-type"] = "application/json"
    else:
        response.headers["content-type"] = A2CN_CONTENT_TYPE
    return response


# ---------------------------------------------------------------------------
# JWT auth — Section 12.1.4
# ---------------------------------------------------------------------------

# This server's own DID, used as JWT audience.  Override with A2CN_SERVER_DID env var
# or by setting server_module.SERVER_DID directly in tests.
SERVER_DID: str = os.environ.get("A2CN_SERVER_DID", "did:web:localhost")

# Requests to a host a caller names (did:web resolution, invitation delivery)
# go only to public hosts, through the address policy in a2cn.did. Set
# A2CN_ALLOW_PRIVATE_HOSTS=1 to allow loopback and private hosts too, for local
# development and tests only: it lets a caller make this server send requests
# to its own network.
ALLOW_PRIVATE_HOSTS: bool = os.environ.get("A2CN_ALLOW_PRIVATE_HOSTS", "").strip().lower() in (
    "1", "true", "yes",
)

# The whole invitation delivery, connection attempts included.
INVITATION_DELIVERY_TIMEOUT_SECONDS = 10.0

# The 401 for a token whose issuer's key cannot be established. The cause goes
# to the server log, never to the caller: it can carry a fetch error.
TOKEN_NOT_VERIFIED = "The bearer token could not be verified"

# Anti-replay cache: (iss, jti) → expiry timestamp
_jti_store: dict[tuple[str, str], float] = {}

# Pre-registered DID documents: did → did_document dict.
# Checked before live HTTP DID resolution — used for tests and known trading partners.
_did_doc_override: dict[str, dict] = {}


def register_did_document(did: str, did_document: dict) -> None:
    """Pre-register a DID document so JWT verification skips HTTP resolution.

    Raises DidDocumentIdMismatch (a ValueError) unless the document's ``id`` is
    exactly ``did``. A document registered under another DID is never used for
    it, here or when it is read back (Section 4.2).
    """
    require_did_document_for(did_document, did)
    _did_doc_override[did] = did_document
    manager.register_did_document(did, did_document)


def _registered_did_document(did: str) -> dict | None:
    """The operator's document for ``did``, if one is registered under it and names it."""
    document = _did_doc_override.get(did)
    return document if did_document_is_for(document, did) else None


def _clean_expired_jtis() -> None:
    """Remove expired entries from the JTI replay cache."""
    now = time.time()
    expired = [k for k, exp in list(_jti_store.items()) if exp < now]
    for k in expired:
        del _jti_store[k]


async def verify_jwt_auth(request: Request) -> dict:
    """
    FastAPI dependency: verifies ES256 Bearer JWT on every protected endpoint.

    Steps:
      1. Extract Bearer token from Authorization header.
      2. Decode unverified header/claims to get kid and iss.
      3. Resolve issuer DID document (_did_doc_override first, then HTTP).
      4. Find verification method matching kid; extract public key.
      5. Verify JWT signature, expiry, and audience (SERVER_DID).
      6. Enforce anti-replay via (iss, jti) tuple.

    Raises A2CNError("INVALID_JWT", ..., 401) on any failure.
    """
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise A2CNError("INVALID_JWT", "Missing or invalid Authorization header", 401)

    token = auth[7:]

    try:
        header = pyjwt.get_unverified_header(token)
        kid = header.get("kid", "")
        unverified = pyjwt.decode(token, options={"verify_signature": False})
        iss = unverified.get("iss", "")

        if not iss:
            raise A2CNError("INVALID_JWT", "JWT missing iss claim", 401)

        # Resolve DID document (override dict first, then HTTP)
        if iss in _did_doc_override:
            did_doc = _registered_did_document(iss)
            if did_doc is None:
                logger.warning("The DID document registered for %r does not name it", iss)
                raise A2CNError("INVALID_JWT", TOKEN_NOT_VERIFIED, 401)
        else:
            try:
                did_doc = await resolve_did_web(iss, allow_private_hosts=ALLOW_PRIVATE_HOSTS)
                manager.register_did_document(iss, did_doc)
            except Exception as exc:
                logger.warning("Could not resolve issuer DID %r: %s: %s", iss, type(exc).__name__, exc)
                raise A2CNError("INVALID_JWT", TOKEN_NOT_VERIFIED, 401)

        # Find verification method and extract public key. The document may
        # have been fetched, so its contents stay out of the response.
        try:
            vm = get_verification_method(did_doc, kid)
            pub_key = get_public_key(vm)
        except (KeyError, ValueError) as exc:
            logger.warning("No usable verification method %r for %r: %s", kid, iss, exc)
            raise A2CNError("INVALID_JWT", TOKEN_NOT_VERIFIED, 401)

        # Verify signature, expiry, and audience
        try:
            claims = verify_jwt(token, pub_key, expected_audience=SERVER_DID)
        except Exception as exc:
            raise A2CNError("INVALID_JWT", f"JWT validation failed: {exc}", 401)

        # Anti-replay: reject reuse of any (iss, jti) pair
        jti = claims.get("jti", "")
        if jti:
            _clean_expired_jtis()
            key = (iss, jti)
            if key in _jti_store:
                raise A2CNError("INVALID_JWT", "JWT already used (replay detected)", 401)
            exp = float(claims.get("exp", time.time() + 600))
            _jti_store[key] = exp

        return claims

    except A2CNError:
        raise
    except Exception as exc:
        raise A2CNError("INVALID_JWT", f"JWT processing error: {exc}", 401)


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------

def a2cn_response(data: dict, status_code: int = 200) -> Response:
    import json
    return Response(
        content=json.dumps(data),
        status_code=status_code,
        media_type=A2CN_CONTENT_TYPE,
    )


def error_response(code: str, message: str, http_status: int, detail: str = "",
                   session_id: str | None = None, message_id: str | None = None,
                   spec_ref: str | None = None) -> Response:
    import json
    error_body: dict = {
        "code": code,
        "message": message,
        "detail": detail,
        "timestamp": _now(),
        "session_id": session_id,
        "message_id": message_id,
    }
    if spec_ref is not None:
        error_body["spec_ref"] = spec_ref
    body = {"error": error_body}
    return Response(
        content=json.dumps(body),
        status_code=http_status,
        media_type=A2CN_CONTENT_TYPE,
    )


# ---------------------------------------------------------------------------
# Middleware: enforce Content-Type on all responses
# ---------------------------------------------------------------------------

@app.exception_handler(A2CNError)
async def a2cn_error_handler(request: Request, exc: A2CNError) -> Response:
    return error_response(
        exc.code, exc.message, exc.http_status,
        detail=exc.detail,
        session_id=exc.session_id,
        message_id=exc.message_id,
    )


# ---------------------------------------------------------------------------
# GET /.well-known/a2cn-agent — Discovery document (Component 1, Section 4.3)
# ---------------------------------------------------------------------------

@app.get("/.well-known/a2cn-agent")
async def get_discovery() -> Response:
    """Return the A2CN discovery document. No authentication required."""
    cfg = _responder_config
    agent_info = cfg.get("agent_info", {})
    return a2cn_response({
        "a2cn_version": PROTOCOL_ACT_VERSION,
        "agent_did": agent_info.get("did", ""),
        "conformance_level": 1,
        "deal_types": cfg.get("deal_types", ["saas_renewal"]),
        "mandate_methods": ["declared"],
        "authority_profile": "principal-status-lease-v1",
        "endpoint": agent_info.get("endpoint", ""),
        "agent_id": agent_info.get("agent_id", ""),
        "verification_method": agent_info.get("verification_method", ""),
    })


# ---------------------------------------------------------------------------
# POST /sessions — SessionInit
# ---------------------------------------------------------------------------

@app.post("/sessions")
async def create_session(request: Request, _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    # Transport auth enforced by middleware. DID-based key verification: TODO v0.3
    body = await _parse_body(request)
    message_id = body.get("message_id", "")

    # Idempotency check (Section 6.1)
    if manager.has_init_response(message_id):
        return a2cn_response(manager.get_init_response(message_id), 200)

    # Validate required fields
    _require(body, ["message_type", "message_id", "protocol_version", "session_params", "initiator", "initiator_mandate"])

    initiator_did = (body.get("initiator") or {}).get("did", "")
    if initiator_did and initiator_did != _jwt.get("iss", ""):
        return error_response("SENDER_DID_MISMATCH",
                               "JWT issuer does not match initiator.did in request body",
                               401, detail="Section 14.1", message_id=message_id)

    if body.get("message_type") != "session_init":
        return error_response("WRONG_MESSAGE_TYPE", "Expected message_type 'session_init'", 400, message_id=message_id)

    # One wire version per live session (Section 12.1.7). A peer on an earlier
    # one is refused here, on the version, rather than later on a signature
    # it cannot produce; stored acts at an earlier version still verify.
    if body.get("protocol_version") != PROTOCOL_ACT_VERSION:
        return error_response("PROTOCOL_VERSION_MISMATCH", f"Only protocol_version {PROTOCOL_ACT_VERSION!r} is supported", 400, message_id=message_id)

    session_params = body.get("session_params", {})
    cfg = _responder_config

    # Validate deal type
    supported_deal_types = cfg.get("deal_types", ["saas_renewal"])
    if session_params.get("deal_type") not in supported_deal_types:
        return error_response("DEAL_TYPE_NOT_SUPPORTED", f"Deal type '{session_params.get('deal_type')}' not supported", 403, message_id=message_id)

    # Validate mandate
    mandate = body.get("initiator_mandate", {})
    mandate_error = _validate_mandate(mandate, session_params, now=manager.current_time())
    if mandate_error:
        return error_response("MANDATE_INVALID", mandate_error, 403, message_id=message_id)

    # Build SessionAck
    session_id = str(uuid.uuid4())
    now = manager.current_time_iso()

    responder_info = cfg.get("agent_info", {})
    responder_mandate = cfg.get("mandate", {})

    session_ack = {
        "message_type": "session_ack",
        "message_id": str(uuid.uuid4()),
        "session_id": session_id,
        "in_reply_to": message_id,
        "protocol_version": PROTOCOL_ACT_VERSION,
        "session_params_accepted": {
            "deal_type": session_params["deal_type"],
            "currency": session_params.get("currency"),  # create_session rejects a missing one
            "max_rounds": min(
                session_params.get("max_rounds", 10),
                cfg.get("max_rounds_by_deal_type", {}).get(session_params["deal_type"], 10),
            ),
            "session_timeout_seconds": session_params["session_timeout_seconds"],
            "round_timeout_seconds": session_params["round_timeout_seconds"],
        },
        "responder": responder_info,
        "responder_mandate": responder_mandate,
        "session_created_at": now,
        "current_turn": "initiator",
    }

    if "impasse_threshold" in session_params:
        session_ack["session_params_accepted"]["impasse_threshold"] = session_params["impasse_threshold"]

    # Echo basis only if the initiator set it, so an absent basis stays absent.
    # create_session rejects a value outside SESSION_BASES (Section 6.3.1).
    if "basis" in session_params:
        session_ack["session_params_accepted"]["basis"] = session_params["basis"]

    # Create session
    manager.create_session(session_id, body, session_ack, now)

    manager.store_init_response(message_id, session_ack)
    return a2cn_response(session_ack, 201)


# ---------------------------------------------------------------------------
# GET /sessions/{session_id}
# ---------------------------------------------------------------------------

@app.get("/sessions/{session_id}")
async def get_session(session_id: str, request: Request,
                      _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    session = _get_session_or_404(session_id)
    return a2cn_response(session.to_state_dict())


# ---------------------------------------------------------------------------
# POST /sessions/{session_id}/messages — send any session message
# ---------------------------------------------------------------------------

@app.post("/sessions/{session_id}/messages")
async def send_message(session_id: str, request: Request,
                       _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    # Transport auth enforced by middleware. DID-based key verification: TODO v0.3
    session = _get_session_or_404(session_id)
    body = await _parse_body(request)

    # Bind JWT issuer to session and sender identity (Section 14.1)
    body_session_id = body.get("session_id")
    if body_session_id is not None and body_session_id != session_id:
        return error_response("SESSION_ID_MISMATCH",
                               "session_id in request body does not match URL path",
                               400, session_id=session_id)
    body_sender_did = body.get("sender_did", "")
    if body_sender_did and body_sender_did != _jwt.get("iss", ""):
        return error_response("SENDER_DID_MISMATCH",
                               "JWT issuer does not match sender_did in request body",
                               401, detail="Section 14.1", session_id=session_id)

    message_id = body.get("message_id", "")

    try:
        # A retry of an already processed act must not depend on current
        # availability of either party's authority endpoint.
        if message_id in session._processed_messages:
            if body_sender_did not in (session.initiator_info.get("did"), session.responder_info.get("did")) or body_sender_did != _jwt.get("iss"):
                raise A2CNError("UNAUTHORIZED_SENDER", "Sender is not a party to this session", 403, session_id=session_id)
            return a2cn_response(session._processed_messages[message_id])
        authority_statuses = {}
        if body.get("message_type") in ("offer", "counteroffer"):
            sender_did = body.get("sender_did")
            if sender_did == session.initiator_info.get("did"):
                role = "initiator"
            elif sender_did == session.responder_info.get("did"):
                role = "responder"
            else:
                role = None
            if role is not None:
                manager._enforce_mandate_current(session, role, body)
                status = await _fetch_authority_status(session, role)
                if status is not None:
                    authority_statuses[role] = status
        elif body.get("message_type") == "acceptance":
            for role in ("initiator", "responder"):
                manager._enforce_mandate_current(session, role, body)
            commitment = {"session_id": session_id, "offer_hash": body.get("accepted_protocol_act_hash")}
            for role in ("initiator", "responder"):
                status = await _fetch_authority_status(session, role, commitment=commitment)
                if status is not None:
                    authority_statuses[role] = status
        response = manager.process_message(session, body, authority_statuses=authority_statuses)
    except A2CNError as exc:
        return error_response(exc.code, exc.message, exc.http_status, exc.detail, exc.session_id, exc.message_id)

    # v0.2.0: Async webhook delivery for terminal transitions (Level 2 REQUIRED)
    if session.is_terminal():
        webhook_url = _responder_config.get("webhook_url")
        if webhook_url:
            asyncio.create_task(_fire_terminal_webhook(session, webhook_url))

    return a2cn_response(response)


async def _fetch_authority_status(session: Session, role: str, *, commitment: dict | None = None) -> tuple[dict, Any] | None:
    """Fetch a mandate's live status and resolve its principal key for this check only."""
    mandate = session.initiator_mandate if role == "initiator" else session.responder_mandate
    endpoint = mandate.get("authority_status_endpoint")
    if endpoint is None:
        return None
    try:
        principal_did = mandate.get("principal_did")
        if not isinstance(principal_did, str) or not principal_did:
            raise ValueError("mandate principal_did is missing")
        # A session's act keys may be pinned, but principal status keys must
        # follow the current DID document so key removal takes effect.
        return await fetch_mandate_status_receipt(
            mandate,
            allow_private_hosts=ALLOW_PRIVATE_HOSTS,
            commitment=commitment,
        )
    except AuthorityStatusError as exc:
        raise A2CNError(exc.code, str(exc), exc.http_status, session_id=session.session_id) from exc
    except A2CNError:
        raise
    except Exception as exc:
        logger.warning("Could not establish current authority for %s in session %s: %s", role, session.session_id, exc)
        raise A2CNError(
            "AUTHORITY_STATUS_UNAVAILABLE",
            f"Current authority status for {role} could not be established",
            503,
            session_id=session.session_id,
        ) from exc


# ---------------------------------------------------------------------------
# POST /sessions/{session_id}/approval-receipt
# ---------------------------------------------------------------------------

async def _resolve_approver_did_document(approver: str) -> dict | None:
    """The approver's DID document, resolved for this receipt alone.

    A document the operator pre-registered is used as configured. Otherwise a
    did:web approver is fetched now, for this receipt only, and is not stored,
    so a key the approver adds or removes takes effect on the next receipt.
    Any failure, or a method other than did:web, returns None, and the receipt
    is then refused because its key cannot be resolved.
    """
    approver_did = approver.partition("#")[0]
    if approver_did in _did_doc_override:
        return _registered_did_document(approver_did)
    if not approver_did.startswith("did:web:"):
        return None
    try:
        return await resolve_did_web(approver_did, allow_private_hosts=ALLOW_PRIVATE_HOSTS)
    except Exception as exc:
        logger.warning("Could not resolve approver DID %r: %s: %s", approver_did, type(exc).__name__, exc)
        return None


@app.post("/sessions/{session_id}/approval-receipt")
async def post_approval_receipt(session_id: str, request: Request,
                                _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    session = _get_session_or_404(session_id)
    body = await _parse_body(request)

    if not isinstance(body, dict):
        return error_response("APPROVAL_RECEIPT_INVALID",
                               "ApprovalReceipt must be a JSON object",
                               400, session_id=session_id)

    if body.get("session_id") is not None and body.get("session_id") != session_id:
        return error_response("SESSION_ID_MISMATCH",
                               "session_id in request body does not match URL path",
                               400, session_id=session_id)

    try:
        # Every check that needs no key runs first, so a receipt that fails one
        # never causes the approver's DID document to be fetched.
        approver = manager.check_approval_receipt(session, body)
        authority_statuses = {}
        pending = session._pending_acceptance
        commitment = ({"session_id": session_id, "offer_hash": pending.get("accepted_protocol_act_hash")} if pending else None)
        for role in ("initiator", "responder"):
            status = await _fetch_authority_status(session, role, commitment=commitment)
            if status is not None:
                authority_statuses[role] = status
        manager.validate_authority_for_pending_acceptance(session, authority_statuses)
        did_document = await _resolve_approver_did_document(approver)
        response = manager.apply_approval_receipt(
            session,
            body,
            approver_did_document=did_document,
            authority_statuses=authority_statuses,
        )
    except A2CNError as exc:
        return error_response(exc.code, exc.message, exc.http_status, exc.detail, exc.session_id, exc.message_id)

    return a2cn_response(response)


# ---------------------------------------------------------------------------
# GET /sessions/{session_id}/messages — message history
# ---------------------------------------------------------------------------

@app.get("/sessions/{session_id}/messages")
async def get_messages(session_id: str, _jwt: dict = Depends(verify_jwt_auth),
                       after_sequence: int = 0, limit: int = 50) -> Response:
    session = _get_session_or_404(session_id)
    jwt_iss = _jwt.get("iss", "")
    if jwt_iss not in (session.initiator_info.get("did"), session.responder_info.get("did")):
        return error_response("NOT_SESSION_PARTY",
                               "JWT issuer is not a party to this session",
                               403, session_id=session_id)
    all_messages = session._message_log
    filtered = [m for m in all_messages if m.get("sequence_number", 0) > after_sequence]
    page = filtered[:limit]
    next_cursor = page[-1].get("sequence_number") if len(filtered) > limit and page else None

    return a2cn_response({
        "session_id": session_id,
        "messages": page,
        "next_cursor": next_cursor,
    })


# ---------------------------------------------------------------------------
# GET /sessions/{session_id}/record — transaction record
# ---------------------------------------------------------------------------

@app.get("/sessions/{session_id}/record")
async def get_record(session_id: str, request: Request,
                     _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    session = _get_session_or_404(session_id)
    if session.state != SessionState.COMPLETED:
        return error_response(
            "SESSION_WRONG_STATE",
            "Transaction record is only available for COMPLETED sessions",
            409,
            session_id=session_id,
        )
    record = generate_transaction_record(session)
    return a2cn_response(record)


# ---------------------------------------------------------------------------
# GET /sessions/{session_id}/evidence — producer-sealed session evidence
# ---------------------------------------------------------------------------

@app.get("/sessions/{session_id}/evidence")
async def get_evidence(session_id: str, request: Request,
                       _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    session = _get_session_or_404(session_id)
    jwt_iss = _jwt.get("iss", "")
    if jwt_iss not in (session.initiator_info.get("did"), session.responder_info.get("did")):
        return error_response(
            "NOT_SESSION_PARTY",
            "JWT issuer is not a party to this session",
            403,
            session_id=session_id,
        )
    if not session.is_terminal():
        return error_response(
            "SESSION_WRONG_STATE",
            "Session evidence is only available for sessions in a terminal state",
            409,
            session_id=session_id,
        )

    agent_info = _responder_config.get("agent_info", {})
    private_key = _responder_config.get("private_key")
    producer_did = agent_info.get("did", "")
    verification_method = agent_info.get("verification_method", "")
    if private_key is None or not producer_did or not verification_method:
        return error_response(
            "INTERNAL_ERROR",
            "Server evidence signing material is not configured",
            500,
            session_id=session_id,
        )

    evidence = generate_session_evidence_record(
        session,
        producer_private_key=private_key,
        producer_did=producer_did,
        producer_agent_id=agent_info.get("agent_id", ""),
        producer_verification_method=verification_method,
    )
    return a2cn_response(evidence)


# ---------------------------------------------------------------------------
# GET /sessions/{session_id}/audit — audit log
# ---------------------------------------------------------------------------

@app.get("/sessions/{session_id}/audit")
async def get_audit(session_id: str, request: Request,
                    _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    session = _get_session_or_404(session_id)
    if not session.is_terminal():
        return error_response(
            "SESSION_WRONG_STATE",
            "Audit log is only available for sessions in a terminal state",
            409,
            session_id=session_id,
        )
    log = generate_audit_log(session)
    return a2cn_response(log)


# ---------------------------------------------------------------------------
# v0.2.0: Post-commitment lifecycle endpoints (OQ-017 resolved; Level 3 conformance)
# ---------------------------------------------------------------------------

@app.post("/sessions/{session_id}/delivery-notice")
async def post_delivery_notice(session_id: str, request: Request,
                               _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    # Transport auth enforced by middleware. DID-based key verification: TODO v0.3
    session = _get_session_or_404(session_id)
    body = await _parse_body(request)

    if body.get("session_id") is not None and body.get("session_id") != session_id:
        return error_response("SESSION_ID_MISMATCH",
                               "session_id in request body does not match URL path",
                               400, session_id=session_id)

    if body.get("message_type") != "delivery_notice":
        return error_response(
            "WRONG_MESSAGE_TYPE",
            "message_type must be 'delivery_notice'",
            400,
            session_id=session_id,
        )

    if session.state != SessionState.COMPLETED:
        return error_response(
            "SESSION_WRONG_STATE",
            "Delivery notice requires a COMPLETED session",
            409,
            session_id=session_id,
        )

    try:
        record = generate_transaction_record(session)
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Could not generate transaction record: {exc}", 500, session_id=session_id)

    if body.get("transaction_record_hash") != record["record_hash"]:
        return error_response(
            "INVALID_RECORD_HASH",
            "transaction_record_hash does not match the agreed transaction record",
            409,
            session_id=session_id,
        )

    message_id = body.get("message_id", str(uuid.uuid4()))
    pc_data = _session_store.get(session_id) or {}
    pc_data["delivery_notice"] = body
    pc_data["delivery_notice_message_id"] = message_id
    _session_store.save(session_id, pc_data)

    return a2cn_response({
        "delivery_notice_message_id": message_id,
        "session_id": session_id,
        "status": "DELIVERY_NOTICE_RECORDED",
    })


@app.post("/sessions/{session_id}/delivery-acknowledged")
async def post_delivery_acknowledged(session_id: str, request: Request,
                                     _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    # Transport auth enforced by middleware. DID-based key verification: TODO v0.3
    session = _get_session_or_404(session_id)
    body = await _parse_body(request)

    if body.get("session_id") is not None and body.get("session_id") != session_id:
        return error_response("SESSION_ID_MISMATCH",
                               "session_id in request body does not match URL path",
                               400, session_id=session_id)

    if body.get("message_type") != "delivery_acknowledged":
        return error_response(
            "WRONG_MESSAGE_TYPE",
            "message_type must be 'delivery_acknowledged'",
            400,
            session_id=session_id,
        )

    pc_data = _session_store.get(session_id) or {}

    if "delivery_notice" not in pc_data:
        return error_response(
            "NO_DELIVERY_NOTICE",
            "No delivery notice found for this session",
            409,
            session_id=session_id,
        )

    stored_notice_id = pc_data.get("delivery_notice_message_id")
    if body.get("delivery_notice_message_id") != stored_notice_id:
        return error_response(
            "INVALID_REFERENCE",
            "delivery_notice_message_id does not match the stored delivery notice",
            409,
            session_id=session_id,
        )

    try:
        record = generate_transaction_record(session)
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Could not generate transaction record: {exc}", 500, session_id=session_id)

    if body.get("transaction_record_hash") != record["record_hash"]:
        return error_response(
            "INVALID_RECORD_HASH",
            "transaction_record_hash does not match the agreed transaction record",
            409,
            session_id=session_id,
        )

    accepted = body.get("accepted", False)
    post_commitment_status = "CLOSED" if accepted else "DISPUTED"
    message_id = body.get("message_id", str(uuid.uuid4()))

    pc_data["post_commitment_status"] = post_commitment_status
    pc_data["delivery_acknowledged"] = body
    if not accepted:
        pc_data["dispute_reason"] = body.get("notes", "")
    else:
        attestation = _build_fulfillment_attestation(session_id, pc_data)
        if attestation is not None:
            pc_data["fulfillment_attestation"] = attestation
    pc_data["acknowledgment_message_id"] = message_id
    _session_store.save(session_id, pc_data)

    return a2cn_response({
        "acknowledgment_message_id": message_id,
        "session_id": session_id,
        "post_commitment_status": post_commitment_status,
    })


@app.post("/sessions/{session_id}/dispute-notice")
async def post_dispute_notice(session_id: str, request: Request,
                              _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    # Transport auth enforced by middleware. DID-based key verification: TODO v0.3
    session = _get_session_or_404(session_id)
    body = await _parse_body(request)

    if body.get("session_id") is not None and body.get("session_id") != session_id:
        return error_response("SESSION_ID_MISMATCH",
                               "session_id in request body does not match URL path",
                               400, session_id=session_id)

    if body.get("message_type") != "dispute_notice":
        return error_response(
            "WRONG_MESSAGE_TYPE",
            "message_type must be 'dispute_notice'",
            400,
            session_id=session_id,
        )

    pc_data = _session_store.get(session_id) or {}

    if session.state != SessionState.COMPLETED and "delivery_notice" not in pc_data:
        return error_response(
            "SESSION_WRONG_STATE",
            "Dispute notice requires a COMPLETED session or a recorded delivery notice",
            409,
            session_id=session_id,
        )

    try:
        record = generate_transaction_record(session)
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Could not generate transaction record: {exc}", 500, session_id=session_id)

    if body.get("transaction_record_hash") != record["record_hash"]:
        return error_response(
            "INVALID_RECORD_HASH",
            "transaction_record_hash does not match the agreed transaction record",
            409,
            session_id=session_id,
        )

    message_id = body.get("message_id", str(uuid.uuid4()))
    pc_data["dispute_notice"] = body
    pc_data["post_commitment_status"] = "DISPUTED"
    pc_data["dispute_notice_message_id"] = message_id
    _session_store.save(session_id, pc_data)

    return a2cn_response({
        "dispute_notice_message_id": message_id,
        "session_id": session_id,
        "post_commitment_status": "DISPUTED",
        "note": "Dispute recorded. Route to a designated neutral resolver or dispute resolution service.",
    })


@app.post("/sessions/{session_id}/dispute-resolved")
async def post_dispute_resolved(session_id: str, request: Request,
                                _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    # Transport auth enforced by middleware. DID-based key verification: TODO v0.3
    session = _get_session_or_404(session_id)
    body = await _parse_body(request)

    if body.get("session_id") is not None and body.get("session_id") != session_id:
        return error_response("SESSION_ID_MISMATCH",
                               "session_id in request body does not match URL path",
                               400, session_id=session_id)

    if body.get("message_type") != "dispute_resolved":
        return error_response(
            "WRONG_MESSAGE_TYPE",
            "message_type must be 'dispute_resolved'",
            400,
            session_id=session_id,
        )

    pc_data = _session_store.get(session_id) or {}

    if pc_data.get("post_commitment_status") != "DISPUTED":
        return error_response(
            "NOT_IN_DISPUTED_STATUS",
            "dispute_resolved requires an open dispute_notice",
            400,
            session_id=session_id,
            spec_ref="Section 11",
        )

    stored_dispute_id = pc_data.get("dispute_notice_message_id")
    if body.get("dispute_notice_message_id") != stored_dispute_id:
        return error_response(
            "INVALID_REFERENCE",
            "dispute_notice_message_id does not match the stored dispute notice",
            409,
            session_id=session_id,
        )

    try:
        record = generate_transaction_record(session)
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Could not generate transaction record: {exc}", 500, session_id=session_id)

    if body.get("transaction_record_hash") != record["record_hash"]:
        return error_response(
            "INVALID_RECORD_HASH",
            "transaction_record_hash does not match the agreed transaction record",
            409,
            session_id=session_id,
        )

    _VALID_OUTCOMES = frozenset({"buyer_prevails", "seller_prevails", "mutual_settlement"})
    resolution_outcome = body.get("resolution_outcome")
    if not isinstance(resolution_outcome, str) or resolution_outcome not in _VALID_OUTCOMES:
        return error_response(
            "INVALID_RESOLUTION_OUTCOME",
            "resolution_outcome must be one of: buyer_prevails, seller_prevails, mutual_settlement",
            400,
            session_id=session_id,
        )

    resolver_did = body.get("resolver_did")
    if not isinstance(resolver_did, str) or not resolver_did:
        return error_response(
            "MISSING_REQUIRED_FIELD",
            "resolver_did is required and must be a non-empty string",
            400,
            session_id=session_id,
        )

    resolution_timestamp = body.get("resolution_timestamp")
    if not isinstance(resolution_timestamp, str) or not resolution_timestamp:
        return error_response(
            "MISSING_REQUIRED_FIELD",
            "resolution_timestamp is required and must be a non-empty string",
            400,
            session_id=session_id,
        )

    message_id = body.get("message_id", str(uuid.uuid4()))

    pc_data["dispute_resolution"] = body
    pc_data["post_commitment_status"] = "RESOLVED"
    pc_data["dispute_resolved_message_id"] = message_id
    attestation = _build_fulfillment_attestation(
        session_id, pc_data, dispute_resolved_message=body
    )
    if attestation is not None:
        pc_data["fulfillment_attestation"] = attestation
    _session_store.save(session_id, pc_data)

    return a2cn_response({
        "dispute_resolved_message_id": message_id,
        "session_id": session_id,
        "resolution_outcome": resolution_outcome,
        "post_commitment_status": "RESOLVED",
    })


@app.get("/sessions/{session_id}/fulfillment-attestation")
async def get_fulfillment_attestation(session_id: str, request: Request,
                                      _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    _get_session_or_404(session_id)
    pc_data = _session_store.get(session_id) or {}
    attestation = pc_data.get("fulfillment_attestation")
    if attestation:
        return a2cn_response(attestation)

    if pc_data.get("post_commitment_status") == "DISPUTED":
        return error_response(
            "FULFILLMENT_ATTESTATION_PENDING",
            "Session is disputed and has no DISPUTE_RESOLVED attestation yet",
            409,
            session_id=session_id,
        )

    return error_response(
        "FULFILLMENT_ATTESTATION_NOT_FOUND",
        "No fulfillment attestation has been emitted for this session",
        404,
        session_id=session_id,
    )


# ---------------------------------------------------------------------------
# v0.2.0: Invitation endpoints (Component 8)
# ---------------------------------------------------------------------------

# Route order matters: /invitations/create must be declared before
# /invitations/{invitation_id} so FastAPI doesn't treat "create" as an ID.

@app.post("/invitations/create", status_code=201)
async def create_invitation_endpoint(request: Request,
                                     _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    """
    Create and sign an outbound SessionInvitation.
    The caller delivers it via their chosen channel.
    If recipient_endpoint is provided, also POSTs it directly, after the
    response has been sent.
    """
    body = await _parse_body(request)
    cfg = _responder_config
    agent_info = cfg.get("agent_info", {})
    private_key = cfg.get("private_key")

    if not private_key:
        return error_response("INTERNAL_ERROR", "Server private key not configured", 500)

    invitation = invitation_store.create_invitation(
        inviter_did=agent_info.get("did", ""),
        inviter_endpoint=agent_info.get("endpoint", ""),
        inviter_discovery_url=f"{agent_info.get('endpoint', '')}/.well-known/a2cn-agent",
        inviter_verification_method=agent_info.get("verification_method", ""),
        private_key=private_key,
        proposed_deal_type=body.get("proposed_deal_type", ""),
        proposed_session_params=body.get("proposed_session_params", {}),
        proposed_terms_summary=body.get("proposed_terms_summary", {}),
        inviter_mandate_summary=body.get("inviter_mandate_summary", {}),
        expires_hours=int(body.get("expires_hours", 24)),
        base_url=agent_info.get("endpoint", "http://localhost:8000"),
    )

    invitation_dict = invitation.to_dict()

    # Optionally deliver directly to recipient, once the response has been
    # sent: the response and its timing are the same whether delivery
    # succeeds, fails or is refused.
    response = a2cn_response(invitation_dict, 201)
    recipient_endpoint = body.get("recipient_endpoint")
    if recipient_endpoint:
        response.background = BackgroundTasks()
        response.background.add_task(_deliver_invitation, recipient_endpoint, invitation_dict)
    return response


async def _deliver_invitation(recipient_endpoint: object, invitation: dict) -> None:
    """POST an invitation to ``<recipient_endpoint>/invitations``.

    The endpoint is a host the caller names, so the request goes through the
    address policy: an http or https URL whose host is a name, not an IP
    address, and resolves only to public unicast addresses; the connection goes
    to a checked address, with no proxy and no redirect followed.
    ALLOW_PRIVATE_HOSTS lifts the address checks. A refused or failed delivery
    is logged and never raised. It runs after the response has been sent, so
    neither the response nor its timing tells a private address from an
    unreachable one.
    """
    try:
        if not isinstance(recipient_endpoint, str):
            raise ValueError("not an http or https URL")
        url = f"{recipient_endpoint}/invitations"
        check_url_host(url, allow_private_hosts=ALLOW_PRIVATE_HOSTS)
        client = (
            httpx.AsyncClient(timeout=INVITATION_DELIVERY_TIMEOUT_SECONDS)
            if ALLOW_PRIVATE_HOSTS
            else public_address_client(timeout=INVITATION_DELIVERY_TIMEOUT_SECONDS)
        )
        async with asyncio.timeout(INVITATION_DELIVERY_TIMEOUT_SECONDS):
            async with client as http:
                response = await http.post(url, json=invitation, follow_redirects=False)
    except Exception as exc:
        logger.warning(
            "Invitation not delivered to %r: %s: %s", recipient_endpoint, type(exc).__name__, exc
        )
        return
    if not response.is_success:
        logger.warning(
            "Invitation delivery to %r returned HTTP %d", recipient_endpoint, response.status_code
        )


@app.post("/invitations")
async def receive_invitation(request: Request) -> Response:
    """
    Receive an inbound SessionInvitation from a counterparty.
    Verifies the signature, then stores with PENDING status.
    """
    body = await _parse_body(request)

    if body.get("a2cn_version") != PROTOCOL_ACT_VERSION:
        return error_response(
            INVITATION_VERSION_MISMATCH,
            f"Unsupported a2cn_version: {body.get('a2cn_version')!r}",
            400,
        )

    # The id keys the stored invitation, so it must be a non-empty string:
    # neither a number that a JSON-object store would read as its string form,
    # nor absent.
    invitation_id = body.get("invitation_id")
    if not isinstance(invitation_id, str) or not invitation_id:
        return error_response("INVALID_REQUEST", "invitation_id must be a non-empty string", 400)

    # Signature verification is REQUIRED (Section 9.3)
    inviter_did = body.get("inviter_did", "")
    if not inviter_did:
        return error_response("MISSING_INVITER_DID", "inviter_did is required", 400)
    vm_id = body.get("inviter_verification_method", "")
    if not vm_id:
        return error_response("MISSING_VERIFICATION_METHOD", "inviter_verification_method is required", 400)
    if not body.get("invitation_signature"):
        return error_response("MISSING_INVITATION_SIGNATURE", "invitation_signature is required", 400)

    # Resolve DID document (_did_doc_override first, then HTTP)
    if inviter_did in _did_doc_override:
        did_doc = _registered_did_document(inviter_did)
        if did_doc is None:
            logger.warning("The DID document registered for %r does not name it", inviter_did)
            return error_response(INVITATION_SIGNATURE_INVALID, "Inviter DID not found", 403)
    else:
        try:
            did_doc = await resolve_did_web(inviter_did, allow_private_hosts=ALLOW_PRIVATE_HOSTS)
        except DidDocumentIdMismatch as exc:
            # The address serves another DID's document: this DID has none.
            logger.warning("Could not resolve inviter DID %r: %s", inviter_did, exc)
            return error_response(INVITATION_SIGNATURE_INVALID, "Inviter DID not found", 403)
        except httpx.HTTPStatusError as exc:
            logger.warning("Could not resolve inviter DID %r: %s", inviter_did, exc)
            if exc.response.status_code == 404:
                return error_response(INVITATION_SIGNATURE_INVALID, "Inviter DID not found", 403)
            return error_response("DID_RESOLUTION_FAILED", "Temporary DID resolution failure", 503)
        except Exception as exc:
            logger.warning("Could not resolve inviter DID %r: %s: %s", inviter_did, type(exc).__name__, exc)
            return error_response("DID_RESOLUTION_FAILED", "Temporary DID resolution failure", 503)

    # The document may have been fetched, so its contents stay out of the response.
    try:
        vm = get_verification_method(did_doc, vm_id)
        pub_key = get_public_key(vm)
    except (KeyError, ValueError) as exc:
        logger.warning("No usable verification method %r for %r: %s", vm_id, inviter_did, exc)
        return error_response(INVITATION_SIGNATURE_INVALID, "Verification method not found", 400)

    if not verify_invitation_signature(body, pub_key):
        return error_response(INVITATION_SIGNATURE_INVALID, "Invitation signature is invalid", 400)

    try:
        invitation_store.store_inbound(body)
    except ValueError as exc:
        code = str(exc)
        status = {
            INVITATION_EXPIRED: 410,
            INVITATION_ALREADY_ANSWERED: 409,
            INVITATION_ID_CONFLICT: 409,
        }.get(code, 400)
        return error_response(code, code.replace("_", " ").lower(), status)
    return a2cn_response({"invitation_id": body.get("invitation_id"), "status": "pending"}, 201)


@app.post("/invitations/{invitation_id}/accept")
async def accept_invitation_endpoint(invitation_id: str, request: Request,
                                     _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    """Accept a stored invitation."""
    body = await _parse_body(request)
    cfg = _responder_config
    agent_info = cfg.get("agent_info", {})
    private_key = cfg.get("private_key")

    if not private_key:
        return error_response("INTERNAL_ERROR", "Server private key not configured", 500)

    try:
        acceptance = invitation_store.accept_invitation(
            invitation_id=invitation_id,
            acceptor_did=body.get("acceptor_did", agent_info.get("did", "")),
            acceptor_a2cn_endpoint=body.get("acceptor_a2cn_endpoint", agent_info.get("endpoint", "")),
            acceptor_discovery_url=body.get(
                "acceptor_discovery_url",
                f"{agent_info.get('endpoint', '')}/.well-known/a2cn-agent",
            ),
            acceptor_verification_method=body.get(
                "acceptor_verification_method",
                agent_info.get("verification_method", ""),
            ),
            private_key=private_key,
        )
    except ValueError as exc:
        code = str(exc)
        status = {
            INVITATION_NOT_FOUND: 404,
            INVITATION_EXPIRED: 410,
            INVITATION_ALREADY_ANSWERED: 409,
        }.get(code, 400)
        return error_response(code, code.replace("_", " ").lower(), status)

    return a2cn_response(acceptance.to_dict())


@app.post("/invitations/{invitation_id}/decline")
async def decline_invitation_endpoint(invitation_id: str, request: Request,
                                      _jwt: dict = Depends(verify_jwt_auth)) -> Response:
    """Decline a stored invitation."""
    body = await _parse_body(request)

    try:
        decline = invitation_store.decline_invitation(
            invitation_id=invitation_id,
            reason_code=body.get("reason_code", "OTHER"),
            reason_message=body.get("reason_message", ""),
        )
    except ValueError as exc:
        code = str(exc)
        status = {
            INVITATION_NOT_FOUND: 404,
            INVITATION_EXPIRED: 410,
            INVITATION_ALREADY_ANSWERED: 409,
        }.get(code, 400)
        return error_response(code, code.replace("_", " ").lower(), status)

    return a2cn_response(decline.to_dict())


@app.get("/invitations/{invitation_id}")
async def get_invitation_endpoint(invitation_id: str) -> Response:
    """Get status of any invitation (inbound or outbound)."""
    entry = invitation_store.get_invitation(invitation_id)
    if entry is None:
        return error_response(INVITATION_NOT_FOUND, f"Invitation {invitation_id!r} not found", 404)
    return a2cn_response({
        "invitation_id": invitation_id,
        "status": entry["status"].value if hasattr(entry["status"], "value") else entry["status"],
        "invitation": entry["invitation"],
        "created_at": entry.get("created_at"),
        "answered_at": entry.get("answered_at"),
    })


# ---------------------------------------------------------------------------
# v0.2.0: Webhook delivery (Level 2 REQUIRED)
# ---------------------------------------------------------------------------

_TERMINAL_EVENT_MAP = {
    SessionState.COMPLETED: "session.completed",
    SessionState.REJECTED_FINAL: "session.rejected",
    SessionState.WITHDRAWN: "session.withdrawn",
    SessionState.IMPASSE: "session.impasse",
    SessionState.TIMED_OUT: "session.timed_out",
    SessionState.ERROR: "session.error",
}


async def _fire_terminal_webhook(session: Session, webhook_url: str) -> None:
    """Build and deliver a terminal-state webhook payload."""
    event_type = _TERMINAL_EVENT_MAP.get(session.state, "session.error")
    record_hash = ""
    if session.state == SessionState.COMPLETED:
        try:
            record = generate_transaction_record(session)
            record_hash = record.get("record_hash", "")
        except Exception:
            pass

    payload = WebhookPayload(
        event_type=event_type,
        session_id=session.session_id,
        occurred_at=_now(),
        session_state=session.state,
        terminal=True,
        record_hash=record_hash,
    )
    await deliver_webhook(webhook_url, event_type, session.session_id, payload.to_dict())


# Webhook signing: DID-key JWS over the exact request body hash.
# Receivers MUST verify X-A2CN-Signature against X-A2CN-Sender-Verification-Method
# before processing webhook payloads.
async def deliver_webhook(url: str, event_type: str, session_id: str, payload: dict,
                          retry_config: dict = None,
                          *,
                          sender_did: str | None = None,
                          sender_verification_method: str | None = None,
                          private_key: Any | None = None) -> None:
    """
    Attempt webhook delivery with signed headers.
    Backoff: 1s, 4s, 16s between attempts.
    Non-fatal — logs failures but does not raise.
    """
    import json
    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sender_did = sender_did or _responder_config.get("agent_info", {}).get("did", "")
    sender_verification_method = (
        sender_verification_method
        or _responder_config.get("agent_info", {}).get("verification_method", "")
    )
    private_key = private_key or _responder_config.get("private_key")
    if not sender_did or not sender_verification_method or private_key is None:
        logger.error("Webhook delivery to %s skipped: sender DID signing material is not configured", url)
        return

    body_hash = hash_bytes(body_bytes)
    signature_jws = sign_jws(body_hash, private_key, kid=sender_verification_method)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    headers = {
        "Content-Type": A2CN_CONTENT_TYPE,
        "X-A2CN-Timestamp": timestamp,
        "X-A2CN-Session-ID": session_id,
        "X-A2CN-Event-Type": event_type,
        "X-A2CN-Sender-DID": sender_did,
        "X-A2CN-Sender-Verification-Method": sender_verification_method,
        "X-A2CN-Body-SHA256": body_hash,
        "X-A2CN-Signature": signature_jws,
    }
    max_retries = (retry_config or {}).get("max_retries", 3)
    backoff_seconds = [1, 4, 16]
    for attempt in range(max_retries):
        try:
            async with httpx.AsyncClient(timeout=10.0) as http:
                resp = await http.post(url, content=body_bytes, headers=headers)
                if resp.status_code < 300:
                    return
                logger.warning("Webhook delivery attempt %d returned %d", attempt + 1, resp.status_code)
        except Exception as exc:
            logger.warning("Webhook delivery attempt %d failed: %s", attempt + 1, exc)
        if attempt < max_retries - 1:
            await asyncio.sleep(backoff_seconds[attempt])
    logger.error("Webhook delivery to %s failed after %d attempts", url, max_retries)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _parse_body(request: Request) -> dict:
    try:
        return await request.json()
    except Exception:
        raise A2CNError("INTERNAL_ERROR", "Invalid JSON in request body", 400)


def _get_session_or_404(session_id: str) -> Session:
    session = manager.get_session(session_id)
    if session is None:
        raise A2CNError("SESSION_NOT_FOUND", f"Session {session_id!r} not found", 404, session_id=session_id)
    return session


def _require(body: dict, fields: list[str]) -> None:
    for f in fields:
        if f not in body:
            raise A2CNError("INTERNAL_ERROR", f"Missing required field: {f!r}", 400)


def _validate_mandate(
    mandate: dict,
    session_params: dict,
    *,
    now: datetime | None = None,
) -> str | None:
    """Tier 1 (declared) mandate validation. Returns error string or None.

    A Tier 2 (did_vc) mandate is not verified by this implementation, so it is
    refused rather than accepted unchecked; the discovery document advertises
    conformance level 1 (declared mandates only) to match.
    """
    mandate_type = mandate.get("mandate_type")
    if mandate_type not in ("declared", "did_vc"):
        return f"Unknown mandate_type: {mandate_type!r}"

    if mandate_type == "did_vc":
        return (
            "did_vc (Tier 2) mandates are not verified by this implementation. "
            "This server advertises conformance level 1 (declared mandates only); "
            "present a declared mandate."
        )

    if mandate_type == "declared":
        mandate_id = mandate.get("mandate_id")
        authority_endpoint = mandate.get("authority_status_endpoint")
        if mandate_id is not None:
            if not isinstance(mandate_id, str) or not mandate_id:
                return "Invalid mandate_id"
        if authority_endpoint is not None:
            if mandate_id is None:
                return "authority_status_endpoint requires mandate_id"
            if not isinstance(authority_endpoint, str) or not authority_endpoint:
                return "Invalid authority_status_endpoint"
            try:
                endpoint_url = httpx.URL(authority_endpoint)
                if endpoint_url.scheme != "https" or not endpoint_url.host or endpoint_url.username or endpoint_url.password or endpoint_url.fragment:
                    return "authority_status_endpoint must be an HTTPS URL without user information or fragment"
                check_url_host(authority_endpoint, allow_private_hosts=ALLOW_PRIVATE_HOSTS)
            except Exception:
                return "Invalid authority_status_endpoint"
        valid_until = mandate.get("valid_until", "")
        try:
            expiry = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
            current_time = now or datetime.now(timezone.utc)
            if expiry.tzinfo is None or expiry.utcoffset() is None:
                return "Invalid valid_until format"
            if expiry <= current_time:
                return f"Mandate expired at {valid_until}"
        except (ValueError, AttributeError):
            return "Invalid valid_until format"

        authorized_types = mandate.get("authorized_deal_types", [])
        if session_params.get("deal_type") not in authorized_types:
            return f"Deal type '{session_params.get('deal_type')}' not in authorized_deal_types"

    return None
