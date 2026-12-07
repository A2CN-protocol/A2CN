"""Synthetic signed authority for tests of unrelated state-machine behavior.

These helpers supply the new live-authority preconditions to older tests. They
do not replace the production verifier; security/conformance tests use the
production classes directly and control their own status source.
"""

from copy import deepcopy
from datetime import timedelta

from a2cn.client import A2CNClient
from a2cn.crypto import generate_keypair, hash_object, sign_jws
from a2cn.session import SessionManager

_PRIVATE_KEY, _PUBLIC_KEY = generate_keypair()


def _enrich(mandate, party, params, role):
    mandate.setdefault("mandate_id", f"synthetic-{role}")
    mandate.setdefault("authority_status_endpoint", "https://authority.example/status")
    mandate.setdefault("principal_did", party.get("did", "did:web:synthetic.example"))
    mandate.setdefault("agent_id", party.get("agent_id") or f"synthetic-{role}")
    mandate.setdefault("agent_did", party.get("did"))
    mandate.setdefault("authorized_deal_types", [params.get("deal_type", "saas_renewal")])
    mandate.setdefault("max_commitment_value", 9_007_199_254_740_991)
    mandate.setdefault("max_commitment_currency", params.get("currency", "USD"))
    mandate.setdefault("valid_until", "2100-01-01T00:00:00Z")
    return mandate


def _receipt(mandate, now, *, revision=1, challenge="synthetic-challenge", commitment=None):
    fields = ("mandate_id", "principal_did", "agent_id", "agent_did", "authorized_deal_types", "max_commitment_value", "max_commitment_currency", "valid_until")
    current = {field: deepcopy(mandate[field]) for field in fields}
    method = f"{mandate['principal_did']}#synthetic-status"
    receipt = {
        "artifact_type": "MandateStatusReceipt",
        **{field: mandate[field] for field in ("mandate_id", "principal_did", "agent_id", "agent_did")},
        "revision": revision,
        "status": "active",
        "challenge": challenge,
        "current_mandate": current,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=30)).isoformat(),
        "verification_method": method,
    }
    if commitment is not None:
        receipt["commitment_lease"] = {"lease_id": "synthetic-lease", **commitment, "expires_at": receipt["expires_at"]}
    receipt["signature"] = sign_jws(hash_object(receipt), _PRIVATE_KEY, kid=method)
    return receipt, _PUBLIC_KEY


class SyntheticAuthoritySessionManager(SessionManager):
    """Run the real state machine with synthetic principals for unrelated tests."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._test_authority_revisions = {}

    def _synthetic_statuses(self, session, message):
        result = {}
        for role in ("initiator", "responder"):
            party = session.initiator_info if role == "initiator" else session.responder_info
            mandate = session.initiator_mandate if role == "initiator" else session.responder_mandate
            _enrich(mandate, party, session.session_params, role)
            key = (mandate["principal_did"], mandate["mandate_id"])
            scope = {field: mandate[field] for field in ("agent_id", "agent_did", "authorized_deal_types", "max_commitment_value", "max_commitment_currency", "valid_until")}
            digest = hash_object(scope)
            previous_digest, revision = self._test_authority_revisions.get(key, (None, 0))
            if previous_digest != digest:
                revision += 1
            self._test_authority_revisions[key] = (digest, revision)
            commitment = ({"session_id": session.session_id, "offer_hash": message.get("accepted_protocol_act_hash")}
                          if message.get("message_type") == "acceptance" else None)
            result[role] = _receipt(mandate, self.current_time(), revision=revision, commitment=commitment)
        return result

    def process_message(self, session, message, *, authority_statuses=None):
        if authority_statuses is None and message.get("message_type") in ("offer", "counteroffer", "acceptance"):
            authority_statuses = self._synthetic_statuses(session, message)
        return super().process_message(session, message, authority_statuses=authority_statuses)

    def apply_approval_receipt(self, session, receipt, *args, authority_statuses=None, **kwargs):
        if authority_statuses is None and session._pending_acceptance is not None:
            authority_statuses = self._synthetic_statuses(session, session._pending_acceptance)
        return super().apply_approval_receipt(session, receipt, *args, authority_statuses=authority_statuses, **kwargs)


class SyntheticAuthorityClient(A2CNClient):
    """Use a signed local status source in tests unrelated to authority."""

    async def _preflight_authority(self, session_id, terms):
        endpoint = self.mandate.get("authority_status_endpoint")
        if self._authority_status_provider is None and (not endpoint or endpoint.startswith("https://authority.example/")):
            self.mandate = deepcopy(self.mandate)
            params = self._sessions[session_id]["session_ack"].get("session_params_accepted", {})
            _enrich(self.mandate, self.agent_info, params, "client")

            async def provider(mandate, challenge):
                return _receipt(mandate, self._clock(), challenge=challenge)

            self._authority_status_provider = provider
        return await super()._preflight_authority(session_id, terms)
