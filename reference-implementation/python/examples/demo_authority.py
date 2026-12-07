"""In-process, immutable demo grants. This is not a production authority store."""
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager

from a2cn.crypto import hash_object, sign_jws


def demo_status(mandate, private_key, public_key, challenge, commitment=None):
    now = datetime.now(timezone.utc)
    expires = (now + timedelta(seconds=30)).isoformat()
    fields = ("mandate_id", "principal_did", "agent_id", "agent_did", "authorized_deal_types", "max_commitment_value", "max_commitment_currency", "valid_until")
    method = f"{mandate['principal_did']}#key-1"
    receipt = {
        "artifact_type": "MandateStatusReceipt",
        **{field: mandate[field] for field in ("mandate_id", "principal_did", "agent_id", "agent_did")},
        "revision": 1,
        "status": "active",
        "challenge": challenge,
        "current_mandate": {field: mandate[field] for field in fields},
        "issued_at": now.isoformat(),
        "expires_at": expires,
        "verification_method": method,
    }
    if commitment:
        receipt["commitment_lease"] = {"lease_id": "immutable-demo-grant", **commitment, "expires_at": expires}
    receipt["signature"] = sign_jws(hash_object(receipt), private_key, kid=method)
    return receipt, public_key


class DemoAuthority:
    """Immutable local grants for a two-party example; no production durability."""

    def __init__(self, server, buyer_keys, seller_keys):
        self.server = server
        self.keys = {"initiator": buyer_keys, "responder": seller_keys}

    async def fetch(self, session, role, *, commitment=None):
        grant = session.initiator_mandate if role == "initiator" else session.responder_mandate
        return demo_status(grant, *self.keys[role], "demo-challenge", commitment)

    async def buyer_status(self, grant, challenge):
        return demo_status(grant, *self.keys["initiator"], challenge)

    async def statuses(self, session, message):
        commitment = ({"session_id": session.session_id, "offer_hash": message["accepted_protocol_act_hash"]}
                      if message.get("message_type") == "acceptance" else None)
        roles = ("initiator", "responder") if commitment else ("responder",)
        return {role: await self.fetch(session, role, commitment=commitment) for role in roles}

    @asynccontextmanager
    async def bind(self, client_module=None):
        original = self.server._fetch_authority_status
        original_provider = getattr(client_module, "_authority_status_provider", None) if client_module else None
        self.server._fetch_authority_status = self.fetch
        if client_module:
            client_module._authority_status_provider = self.buyer_status
        try:
            yield self
        finally:
            self.server._fetch_authority_status = original
            if client_module:
                client_module._authority_status_provider = original_provider
