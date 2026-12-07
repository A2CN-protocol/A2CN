"""Shared pytest fixtures."""

import pytest
import pytest_asyncio
import httpx
from httpx import AsyncClient, ASGITransport

from a2cn.crypto import generate_keypair, generate_ed25519_keypair, public_key_to_jwk, create_jwt


class _BearerAuth(httpx.Auth):
    """httpx.Auth that generates a fresh ES256 JWT for each request (anti-replay safe)."""

    def __init__(self, issuer_did: str, audience_did: str, private_key, kid: str) -> None:
        self._issuer = issuer_did
        self._audience = audience_did
        self._private_key = private_key
        self._kid = kid

    def auth_flow(self, request):
        token = create_jwt(
            self._issuer, self._audience, self._private_key,
            kid=self._kid, exp_seconds=3600,
        )
        request.headers["Authorization"] = f"Bearer {token}"
        yield request


# ---------------------------------------------------------------------------
# Crypto fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def keypair():
    priv, pub = generate_keypair()
    return priv, pub


@pytest.fixture
def initiator_keypair():
    return generate_keypair()


@pytest.fixture
def responder_keypair():
    return generate_keypair()


# ---------------------------------------------------------------------------
# Mock DID document fixtures (using respx in test_did.py)
# ---------------------------------------------------------------------------

INITIATOR_DID = "did:web:techcorp.example"
RESPONDER_DID = "did:web:acme-corp.com"
SERVER_DID = "did:web:localhost"


def sign_decline(act: dict, private_key, verification_method: str) -> dict:
    """A live decline as a signing party sends it: signed over its own envelope.

    A rejection or withdrawal on the wire from an A2CN party must be signed
    (Sections 7.5, 7.6), under the session's negotiated wire version.
    """
    from a2cn.crypto import sign_jws
    from a2cn.messages import PROTOCOL_ACT_VERSION, SIGNED_ACT_SIGNATURE_FIELDS, signed_act_hash

    signed = dict(act)
    signed["sender_verification_method"] = verification_method
    signed[SIGNED_ACT_SIGNATURE_FIELDS[signed["message_type"]]] = sign_jws(
        signed_act_hash(signed, version_when_absent=PROTOCOL_ACT_VERSION),
        private_key,
        kid=verification_method,
    )
    return signed


def make_did_document(did: str, key_id: str, public_key_jwk: dict) -> dict:
    """Build a minimal W3C-compliant DID document."""
    vm_id = f"{did}#{key_id}"
    return {
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/suites/jws-2020/v1",
        ],
        "id": did,
        "verificationMethod": [
            {
                "id": vm_id,
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": public_key_jwk,
            }
        ],
        "authentication": [vm_id],
        "assertionMethod": [vm_id],
    }


@pytest.fixture
def initiator_did_doc(initiator_keypair):
    priv, pub = initiator_keypair
    jwk = public_key_to_jwk(pub)
    return make_did_document(INITIATOR_DID, "key-1", jwk)


@pytest.fixture
def responder_did_doc(responder_keypair):
    priv, pub = responder_keypair
    jwk = public_key_to_jwk(pub)
    return make_did_document(RESPONDER_DID, "key-2026-01", jwk)


# ---------------------------------------------------------------------------
# FastAPI test client fixture
# ---------------------------------------------------------------------------

@pytest.fixture
def responder_config(responder_keypair):
    priv, pub = responder_keypair
    fulfillment_priv, _fulfillment_pub = generate_ed25519_keypair()
    return {
        "agent_info": {
            "organization_name": "Acme Corp",
            "did": RESPONDER_DID,
            "verification_method": f"{RESPONDER_DID}#key-2026-01",
            "agent_id": "sales-agent-acme-007",
            "endpoint": "http://localhost:8000",
        },
        "mandate": {
            "mandate_type": "declared",
            "mandate_id": "test-responder-grant",
            "authority_status_endpoint": "https://authority.example/responder",
            "agent_id": "sales-agent-acme-007",
            "agent_did": RESPONDER_DID,
            "principal_organization": "Acme Corp",
            "principal_did": RESPONDER_DID,
            "authorized_deal_types": ["saas_renewal"],
            "max_commitment_value": 20_000_000,
            "max_commitment_currency": "USD",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": "2026-12-31T00:00:00Z",
        },
        "deal_types": ["saas_renewal"],
        "max_rounds_by_deal_type": {"saas_renewal": 5},
        "private_key": priv,
        "fulfillment_private_key": fulfillment_priv,
    }


@pytest_asyncio.fixture
async def test_client(responder_config, initiator_keypair, initiator_did_doc, monkeypatch):
    """
    Fresh FastAPI test client with JWT auth auto-injected on every request.

    Each request gets a fresh JWT (unique jti) so anti-replay never fires within a test.
    """
    import importlib
    import a2cn.server as server_module
    importlib.reload(server_module)

    priv, pub = initiator_keypair
    server_module.configure_responder(responder_config)
    server_module.SERVER_DID = SERVER_DID
    server_module.register_did_document(INITIATOR_DID, initiator_did_doc)

    # Tests using this fixture exercise protocol routes with a synthetic
    # principal. Dedicated authority tests exercise the actual HTTP fetch.
    from tests.synthetic_authority import _enrich, _receipt

    async def synthetic_status(session, role, *, commitment=None):
        party = session.initiator_info if role == "initiator" else session.responder_info
        mandate = session.initiator_mandate if role == "initiator" else session.responder_mandate
        _enrich(mandate, party, session.session_params, role)
        return _receipt(mandate, server_module.manager.current_time(), commitment=commitment)

    monkeypatch.setattr(server_module, "_fetch_authority_status", synthetic_status)

    auth = _BearerAuth(INITIATOR_DID, SERVER_DID, priv, kid=f"{INITIATOR_DID}#key-1")
    transport = ASGITransport(app=server_module.app)
    async with AsyncClient(transport=transport, base_url="http://test", auth=auth) as client:
        yield client


@pytest_asyncio.fixture
async def raw_test_client(responder_config):
    """
    Fresh FastAPI test client with no Authorization header — for negative auth tests.
    """
    import importlib
    import a2cn.server as server_module
    importlib.reload(server_module)

    server_module.configure_responder(responder_config)
    server_module.SERVER_DID = SERVER_DID

    transport = ASGITransport(app=server_module.app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


@pytest_asyncio.fixture
async def responder_test_client(test_client, responder_keypair, responder_did_doc):
    """
    Test client authenticating as RESPONDER_DID on the same server instance as test_client.
    Use alongside test_client to simulate two-party protocol exchanges (e.g. acceptance).
    """
    import a2cn.server as server_module

    priv, pub = responder_keypair
    # Register the responder's DID document so the server can verify RESPONDER JWT signatures.
    server_module.register_did_document(RESPONDER_DID, responder_did_doc)

    auth = _BearerAuth(RESPONDER_DID, SERVER_DID, priv, kid=f"{RESPONDER_DID}#key-2026-01")
    transport = ASGITransport(app=server_module.app)
    async with AsyncClient(transport=transport, base_url="http://test", auth=auth) as client:
        yield client


# ---------------------------------------------------------------------------
# Session init helper
# ---------------------------------------------------------------------------

def make_session_init(message_id: str | None = None) -> dict:
    import uuid
    return {
        "message_type": "session_init",
        "message_id": message_id or str(uuid.uuid4()),
        "protocol_version": "0.3",
        "session_params": {
            "deal_type": "saas_renewal",
            "currency": "USD",
            "subject": "Test negotiation",
            "max_rounds": 4,
            "session_timeout_seconds": 3600,
            "round_timeout_seconds": 900,
        },
        "initiator": {
            "organization_name": "TechCorp Inc",
            "did": INITIATOR_DID,
            "verification_method": f"{INITIATOR_DID}#key-1",
            "agent_id": "test-agent",
            "endpoint": "https://techcorp.example/api/a2cn",
        },
        "initiator_mandate": {
            "mandate_type": "declared",
            "mandate_id": "test-initiator-grant",
            "authority_status_endpoint": "https://authority.example/initiator",
            "agent_id": "test-agent",
            "agent_did": INITIATOR_DID,
            "principal_organization": "TechCorp Inc",
            "principal_did": INITIATOR_DID,
            "authorized_deal_types": ["saas_renewal"],
            "max_commitment_value": 15_000_000,
            "max_commitment_currency": "USD",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": "2026-12-31T00:00:00Z",
        },
    }
