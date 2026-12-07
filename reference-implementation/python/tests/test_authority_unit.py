"""Unit coverage for the principal status trust boundary and client preflight."""

from copy import deepcopy
from datetime import timedelta
import json

import httpx
import pytest

from a2cn.authority import AuthorityStatusError, fetch_mandate_status_receipt, verify_mandate_status_receipt
from a2cn.client import A2CNClient
from a2cn.crypto import public_key_to_jwk
from a2cn.session import A2CNError
from tests.conftest import make_did_document
from tests.conformance.test_authority_fixtures import _status
from tests.test_authority_security import _resign, _strict_session
from tests.test_session import INITIATOR_DID, INITIATOR_PRIVATE_KEY, INITIATOR_PUBLIC_KEY


@pytest.fixture
def grant_and_receipt():
    _, session, clock = _strict_session()
    grant = deepcopy(session.initiator_mandate)
    receipt, public_key = _status(grant, "offerer", clock[0].isoformat())
    return grant, receipt, public_key, clock[0]


@pytest.mark.parametrize(
    ("path", "value", "code"),
    [
        ("artifact_type", "Unknown", "AUTHORITY_STATUS_INVALID"),
        ("mandate_id", "different-grant", "AUTHORITY_STATUS_INVALID"),
        ("status", "pending", "AUTHORITY_STATUS_INVALID"),
        ("challenge", "", "AUTHORITY_STATUS_INVALID"),
        ("revision", 0, "AUTHORITY_STATUS_INVALID"),
        ("revision", True, "AUTHORITY_STATUS_INVALID"),
        ("verification_method", "did:web:other.example#key", "AUTHORITY_STATUS_INVALID"),
        ("signature", None, "AUTHORITY_STATUS_INVALID"),
        ("issued_at", 1, "AUTHORITY_STATUS_INVALID"),
        ("issued_at", "not-a-date", "AUTHORITY_STATUS_INVALID"),
        ("issued_at", "2026-03-24T10:00:00", "AUTHORITY_STATUS_INVALID"),
        ("issued_at", "2026-03-24T10:00:01Z", "AUTHORITY_STATUS_STALE"),
        ("expires_at", "2026-03-24T10:00:00Z", "AUTHORITY_STATUS_STALE"),
        ("expires_at", "2026-03-24T10:01:01Z", "AUTHORITY_STATUS_STALE"),
        ("current_mandate", None, "AUTHORITY_STATUS_INVALID"),
        ("current_mandate.agent_did", "did:web:other.example", "AUTHORITY_STATUS_INVALID"),
        ("current_mandate.authorized_deal_types", ["ungranted"], "AUTHORITY_STATUS_INVALID"),
        ("current_mandate.max_commitment_value", 999_999_999, "AUTHORITY_STATUS_INVALID"),
        ("current_mandate.max_commitment_currency", "EUR", "AUTHORITY_STATUS_INVALID"),
        ("current_mandate.valid_until", "2026-03-24T09:59:59Z", "MANDATE_INVALID"),
    ],
)
def test_signed_receipts_reject_invalid_or_expanded_state(grant_and_receipt, path, value, code):
    grant, receipt, public_key, now = grant_and_receipt
    target = receipt
    parts = path.split(".")
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = value
    if path != "signature":
        _resign(receipt)
    with pytest.raises(AuthorityStatusError) as error:
        verify_mandate_status_receipt(grant, receipt, public_key, now)
    assert error.value.code == code


def test_receipt_input_and_clock_must_be_well_formed(grant_and_receipt):
    grant, receipt, public_key, now = grant_and_receipt
    for invalid_grant, invalid_receipt in ((None, receipt), (grant, [])):
        with pytest.raises(AuthorityStatusError, match="object"):
            verify_mandate_status_receipt(invalid_grant, invalid_receipt, public_key, now)
    with pytest.raises(ValueError, match="timezone-aware"):
        verify_mandate_status_receipt(grant, receipt, public_key, now.replace(tzinfo=None))
    grant.pop("agent_id")
    with pytest.raises(AuthorityStatusError, match="stable identity"):
        verify_mandate_status_receipt(grant, receipt, public_key, now)


@pytest.mark.parametrize("tamper", ["signed_payload", "signature"])
def test_receipt_signature_covers_the_entire_snapshot(grant_and_receipt, tamper):
    grant, receipt, public_key, now = grant_and_receipt
    if tamper == "signed_payload":
        receipt["issued_at"] = (now - timedelta(seconds=1)).isoformat()
    else:
        receipt["signature"] = "not-a-jws"
    with pytest.raises(AuthorityStatusError) as error:
        verify_mandate_status_receipt(grant, receipt, public_key, now)
    assert error.value.code == "AUTHORITY_STATUS_INVALID"


@pytest.mark.parametrize("change", ["missing_id", "wrong_session", "beyond_receipt"])
def test_lease_is_bound_and_cannot_outlive_its_receipt(grant_and_receipt, change):
    grant, _, public_key, now = grant_and_receipt
    binding = {"session_id": "s-1", "offer_hash": "offer-1"}
    receipt, _ = _status(grant, "offerer", now.isoformat(), commitment=binding)
    lease = receipt["commitment_lease"]
    if change == "missing_id":
        lease["lease_id"] = ""
    elif change == "wrong_session":
        lease["session_id"] = "another-session"
    else:
        lease["expires_at"] = (now + timedelta(seconds=31)).isoformat()
    _resign(receipt)
    with pytest.raises(AuthorityStatusError) as error:
        verify_mandate_status_receipt(grant, receipt, public_key, now, commitment=binding)
    assert error.value.code == ("AUTHORITY_STATUS_STALE" if change == "beyond_receipt" else "AUTHORITY_STATUS_INVALID")


class _Stream(httpx.AsyncByteStream):
    def __init__(self, content):
        self.content = content

    async def __aiter__(self):
        yield self.content


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["http", "encoding", "oversize", "challenge", "missing_key", "wrong_did", "network"])
async def test_status_fetch_rejects_bad_responses(grant_and_receipt, monkeypatch, failure):
    import a2cn.authority as authority

    grant, receipt, _, _ = grant_and_receipt
    document = make_did_document(grant["principal_did"], "status-1", public_key_to_jwk(INITIATOR_PUBLIC_KEY))
    if failure == "wrong_did":
        document["id"] = "did:web:other.example"

    def respond(request):
        if failure == "network":
            raise httpx.ConnectError("offline", request=request)
        body = deepcopy(receipt)
        body["challenge"] = "wrong" if failure == "challenge" else request.url.params["challenge"]
        if failure == "missing_key":
            body.pop("verification_method")
        payload = b"x" * 65_537 if failure == "oversize" else json.dumps(body).encode()
        return httpx.Response(
            503 if failure == "http" else 200,
            headers={"Content-Encoding": "gzip"} if failure == "encoding" else {},
            stream=_Stream(payload),
        )

    monkeypatch.setattr(
        authority, "public_address_client",
        lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(respond), **kwargs),
    )
    with pytest.raises(AuthorityStatusError) as error:
        await fetch_mandate_status_receipt(grant, did_document=document, challenge="expected")
    assert error.value.code == ("AUTHORITY_STATUS_INVALID" if failure == "challenge" else "AUTHORITY_STATUS_UNAVAILABLE")


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["http://authority.example/status", "https://user:pass@authority.example", "https://authority.example/#fragment"])
async def test_status_fetch_refuses_unsafe_endpoints(grant_and_receipt, endpoint):
    grant, _, _, _ = grant_and_receipt
    grant["authority_status_endpoint"] = endpoint
    with pytest.raises(AuthorityStatusError) as error:
        await fetch_mandate_status_receipt(grant)
    assert error.value.code == "AUTHORITY_STATUS_UNAVAILABLE"


@pytest.mark.asyncio
async def test_status_fetch_requires_a_complete_source_identity(grant_and_receipt):
    grant, _, _, _ = grant_and_receipt
    grant.pop("mandate_id")
    with pytest.raises(AuthorityStatusError) as error:
        await fetch_mandate_status_receipt(grant)
    assert error.value.code == "MANDATE_INVALID"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("clock_naive", "MANDATE_INVALID"),
        ("response_clock_naive", "MANDATE_INVALID"),
        ("invalid_expiry", "MANDATE_INVALID"),
        ("naive_expiry", "MANDATE_INVALID"),
        ("expired", "MANDATE_INVALID"),
        ("missing_endpoint", "AUTHORITY_STATUS_UNAVAILABLE"),
        ("other_agent", "MANDATE_INVALID"),
        ("wrong_challenge", "AUTHORITY_STATUS_INVALID"),
        ("provider_unavailable", "AUTHORITY_STATUS_UNAVAILABLE"),
        ("unapproved_deal_type", "MANDATE_INSUFFICIENT"),
        ("cap_exceeded", "MANDATE_INSUFFICIENT"),
        ("wrong_currency", "MANDATE_INVALID"),
    ],
)
async def test_client_preflight_fails_closed(grant_and_receipt, change, code):
    grant, _, _, now = grant_and_receipt
    if change == "invalid_expiry":
        grant["valid_until"] = "invalid"
    elif change == "naive_expiry":
        grant["valid_until"] = "2027-01-01T00:00:00"
    elif change == "expired":
        grant["valid_until"] = (now - timedelta(seconds=1)).isoformat()
    elif change == "missing_endpoint":
        grant.pop("authority_status_endpoint")
    elif change == "other_agent":
        grant["agent_did"] = "did:web:other.example"

    async def provider(mandate, challenge):
        if change == "provider_unavailable":
            raise ConnectionError("offline")
        receipt, public = _status(mandate, "offerer", now.isoformat(), challenge=challenge)
        if change == "wrong_challenge":
            receipt["challenge"] = "wrong"
        if change == "unapproved_deal_type":
            receipt["current_mandate"]["authorized_deal_types"] = []
            _resign(receipt)
        return receipt, public

    clock_calls = 0

    def client_clock():
        nonlocal clock_calls
        clock_calls += 1
        if change == "clock_naive" or (change == "response_clock_naive" and clock_calls == 2):
            return now.replace(tzinfo=None)
        return now

    client = A2CNClient(
        {"did": INITIATOR_DID}, INITIATOR_PRIVATE_KEY, grant,
        http_client=object(), authority_status_provider=provider,
        clock=client_clock,
    )
    client._sessions["s-1"] = {"session_ack": {"session_params_accepted": {"deal_type": "saas_renewal"}}}
    terms = {"total_value": 999_999_999 if change == "cap_exceeded" else 1, "currency": "EUR" if change == "wrong_currency" else "USD"}
    with pytest.raises(A2CNError) as error:
        await client._preflight_authority("s-1", terms)
    assert error.value.code == code


@pytest.mark.asyncio
async def test_client_discovery_and_session_state_use_the_configured_http_client(grant_and_receipt):
    grant, _, _, _ = grant_and_receipt
    requests = []

    def respond(request):
        requests.append(request.url.path)
        return httpx.Response(200, json={"path": request.url.path})

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(respond))
    client = A2CNClient({"did": INITIATOR_DID}, INITIATOR_PRIVATE_KEY, grant, http_client=http_client, auth_token="token")
    assert client._auth_headers() == {"Authorization": "Bearer token"}
    assert (await client.fetch_discovery("https://receiver.example"))["path"] == "/.well-known/a2cn-agent"
    assert (await client.get_session_state("https://receiver.example", "s-1"))["path"] == "/sessions/s-1"
    await client.close()
    assert http_client.is_closed
    assert requests == ["/.well-known/a2cn-agent", "/sessions/s-1"]
