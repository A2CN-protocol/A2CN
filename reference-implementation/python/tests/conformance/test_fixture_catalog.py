"""Static checks for shared conformance fixture catalog."""

import json
from pathlib import Path


FIXTURE_DIR = Path(__file__).parents[4] / "spec" / "conformance-fixtures"

EXPECTED_FIXTURES = {
    "session_mandate_expired_at_act_time",
    "commit_with_valid_authority",
    "commit_after_mandate_expired",
    "commit_after_own_authority_revoked",
    "commit_after_counterparty_authority_revoked",
    "commit_after_counterparty_authority_narrowed",
    "commit_with_stale_authority_state",
    "commit_with_authority_state_unavailable",
    "approval_does_not_revive_revoked_authority",
    "hitl_threshold_crossing",
    "counterparty_outside_allowed_list",
    "payment_terms_drift_mid_negotiation",
    "partial_acceptance_unresolved_constraint",
    "reputation_score_cannot_expand_authority",
    "offer_basis_diverges_from_session",
    "offer_currency_diverges_from_session",
    "offer_line_item_uses_bare_money_key",
}


def test_conformance_fixture_catalog_complete():
    fixture_ids = {
        path.stem
        for path in FIXTURE_DIR.glob("*.json")
    }

    assert fixture_ids == EXPECTED_FIXTURES


def test_conformance_fixtures_have_required_shape():
    for path in FIXTURE_DIR.glob("*.json"):
        fixture = json.loads(path.read_text())

        assert fixture["id"] == path.stem
        assert fixture["status"] in {"active", "known_gap"}
        assert fixture["summary"]
        assert isinstance(fixture["given"], dict)
        assert isinstance(fixture["expect"], dict)
        assert "accepted" in fixture["expect"]
        if fixture["status"] == "known_gap":
            assert isinstance(fixture.get("current_behavior"), dict)
            assert "accepted" in fixture["current_behavior"]
