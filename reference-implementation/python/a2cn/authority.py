"""Principal-signed current mandate status used at commit time."""

from __future__ import annotations

from datetime import datetime, timezone
import secrets
from typing import Any

import httpx

from a2cn.crypto import hash_object, verify_jws
from a2cn.did import (
    check_url_host,
    get_public_key,
    get_verification_method,
    parse_did_document,
    public_address_client,
    require_did_document_for,
    resolve_did_web,
)

AUTHORITY_STATUS_MAX_AGE_SECONDS = 60


class AuthorityStatusError(ValueError):
    def __init__(self, code: str, message: str, http_status: int = 403) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


def _parse_time(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", f"{field} must be a date-time")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", f"{field} must be a date-time") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", f"{field} must include a UTC offset")
    return parsed.astimezone(timezone.utc)


def verify_mandate_status_receipt(
    mandate: dict,
    receipt: Any,
    public_key,
    now: datetime,
    *,
    commitment: dict | None = None,
) -> dict:
    """Verify a signed, short-lived current mandate snapshot and return its scope."""
    if not isinstance(mandate, dict) or not isinstance(receipt, dict):
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Mandate status receipt must be an object")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")

    mandate_id = mandate.get("mandate_id")
    principal_did = mandate.get("principal_did")
    agent_id = mandate.get("agent_id")
    agent_did = mandate.get("agent_did")
    if not all(isinstance(x, str) and x for x in (mandate_id, principal_did, agent_id, agent_did)):
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Revocable mandate is missing its stable identity")

    if receipt.get("artifact_type") != "MandateStatusReceipt":
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Wrong authority status artifact type")
    if receipt.get("mandate_id") != mandate_id or receipt.get("principal_did") != principal_did or receipt.get("agent_id") != agent_id or receipt.get("agent_did") != agent_did:
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status receipt does not identify this mandate")
    if receipt.get("status") not in ("active", "revoked"):
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status must be active or revoked")
    if not isinstance(receipt.get("challenge"), str) or not receipt["challenge"]:
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status challenge is missing")
    revision = receipt.get("revision")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority revision must be a positive integer")
    verification_method = receipt.get("verification_method")
    signature = receipt.get("signature")
    if not isinstance(verification_method, str) or not verification_method.startswith(principal_did + "#") or not isinstance(signature, str):
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status signature metadata is missing")

    signed_payload = {key: value for key, value in receipt.items() if key != "signature"}
    try:
        if verify_jws(signature, public_key) != hash_object(signed_payload):
            raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status signature does not match")
    except AuthorityStatusError:
        raise
    except Exception as exc:
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status signature is invalid") from exc

    issued_at = _parse_time(receipt.get("issued_at"), "issued_at")
    expires_at = _parse_time(receipt.get("expires_at"), "expires_at")
    current_time = now.astimezone(timezone.utc)
    if issued_at > current_time or expires_at <= current_time or expires_at <= issued_at:
        raise AuthorityStatusError("AUTHORITY_STATUS_STALE", "Authority status receipt is not current", 503)
    lifetime = (expires_at - issued_at).total_seconds()
    age = (current_time - issued_at).total_seconds()
    if lifetime > AUTHORITY_STATUS_MAX_AGE_SECONDS or age > AUTHORITY_STATUS_MAX_AGE_SECONDS:
        raise AuthorityStatusError("AUTHORITY_STATUS_STALE", "Authority status receipt exceeds the 60-second freshness bound", 503)

    if commitment is not None and receipt.get("status") == "active":
        lease = receipt.get("commitment_lease")
        if not isinstance(lease, dict) or not isinstance(lease.get("lease_id"), str) or not lease["lease_id"]:
            raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "A principal-signed commitment lease is required")
        if lease.get("session_id") != commitment.get("session_id") or lease.get("offer_hash") != commitment.get("offer_hash"):
            raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Commitment lease does not match this session and offer")
        lease_until = _parse_time(lease.get("expires_at"), "commitment_lease.expires_at")
        if lease_until <= current_time or lease_until > expires_at:
            raise AuthorityStatusError("AUTHORITY_STATUS_STALE", "Commitment lease has expired or exceeds the receipt lifetime", 503)

    current_mandate = receipt.get("current_mandate")
    if not isinstance(current_mandate, dict):
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status receipt has no current mandate scope")
    for field in ("mandate_id", "principal_did", "agent_id", "agent_did"):
        if current_mandate.get(field) != mandate.get(field):
            raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", f"Current mandate {field} does not match the session mandate")
    allowed = current_mandate.get("authorized_deal_types")
    cap = current_mandate.get("max_commitment_value")
    currency = current_mandate.get("max_commitment_currency")
    original_allowed = mandate.get("authorized_deal_types")
    original_cap = mandate.get("max_commitment_value")
    original_until = _parse_time(mandate.get("valid_until"), "mandate.valid_until")
    current_until = _parse_time(current_mandate.get("valid_until"), "current_mandate.valid_until")
    if (
        not isinstance(allowed, list)
        or any(not isinstance(item, str) for item in allowed)
        or not isinstance(original_allowed, list)
        or not set(allowed).issubset(set(original_allowed))
        or isinstance(cap, bool)
        or not isinstance(cap, int)
        or cap < 0
        or isinstance(original_cap, bool)
        or not isinstance(original_cap, int)
        or cap > original_cap
        or currency != mandate.get("max_commitment_currency")
        or current_until > original_until
    ):
        raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Current authority may narrow, but cannot expand or change, the session mandate")
    if now.astimezone(timezone.utc) >= current_until:
        raise AuthorityStatusError("MANDATE_INVALID", f"Current mandate expired at {current_mandate['valid_until']}")
    return current_mandate


async def fetch_mandate_status_receipt(
    mandate: dict,
    *,
    allow_private_hosts: bool = False,
    did_document: dict | None = None,
    challenge: str | None = None,
    commitment: dict | None = None,
) -> tuple[dict, Any]:
    """Fetch a principal's current receipt and resolve its assertion key safely."""
    mandate_id = mandate.get("mandate_id")
    endpoint = mandate.get("authority_status_endpoint")
    principal_did = mandate.get("principal_did")
    if not all(isinstance(x, str) and x for x in (mandate_id, endpoint, principal_did)):
        raise AuthorityStatusError("MANDATE_INVALID", "Revocable mandate must provide mandate_id, authority_status_endpoint, and principal_did")
    try:
        url = httpx.URL(endpoint)
        if url.scheme != "https" or not url.host or url.username or url.password or url.fragment:
            raise ValueError("authority_status_endpoint must be an HTTPS URL without user information or fragment")
        check_url_host(endpoint, allow_private_hosts=allow_private_hosts)
        challenge = challenge or secrets.token_urlsafe(24)
        params = {"mandate_id": mandate_id, "challenge": challenge}
        if commitment is not None:
            params.update({"session_id": commitment["session_id"], "offer_hash": commitment["offer_hash"]})
        async with public_address_client(timeout=httpx.Timeout(5.0), follow_redirects=False) as client:
            async with client.stream(
                "GET",
                endpoint,
                params=params,
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            ) as response:
                if response.status_code != 200:
                    raise ValueError(f"authority status endpoint returned HTTP {response.status_code}")
                if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
                    raise ValueError("authority status response uses a content encoding")
                payload = bytearray()
                async for chunk in response.aiter_raw():
                    payload.extend(chunk)
                    if len(payload) > 65_536:
                        raise ValueError("authority status response is larger than 65536 bytes")
        receipt = parse_did_document(bytes(payload))
        if receipt.get("challenge") != challenge:
            raise AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status receipt did not echo the request challenge")
        if did_document is None:
            did_document = await resolve_did_web(principal_did, allow_private_hosts=allow_private_hosts)
        did_document = require_did_document_for(did_document, principal_did)
        verification_method = receipt.get("verification_method")
        if not isinstance(verification_method, str):
            raise ValueError("authority status verification_method is missing")
        method = get_verification_method(did_document, verification_method, allowed_relationships=("assertionMethod",))
        return receipt, get_public_key(method)
    except AuthorityStatusError:
        raise
    except Exception as exc:
        raise AuthorityStatusError("AUTHORITY_STATUS_UNAVAILABLE", "Current authority status could not be established", 503) from exc
