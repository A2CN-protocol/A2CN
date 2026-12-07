# A2CN Conformance Fixtures

These fixtures describe a setup, stimulus, and expected protocol outcome.
Every fixture marked `active` is executed by both the Python and TypeScript
reference conformance runners.

Status values:

- `active`: expected behavior is normative for the current protocol surface.
- `known_gap`: the runner asserts the fixture's `current_behavior`, which records
  what the current implementation does. `expect` records the intended behavior
  once that gap is closed; closing it requires an explicit status change.

## Fixtures

| Fixture | Status | Expected outcome |
|---------|--------|------------------|
| `session_mandate_expired_at_act_time` | `active` | Reject a signed offer when the sender's mandate has expired at receiver time |
| `commit_with_valid_authority` | `active` | Complete acceptance while both mandates remain valid and the accepted total stays within both caps |
| `commit_after_mandate_expired` | `active` | Refuse acceptance when a party's mandate expires after session start but before commit |
| `commit_after_own_authority_revoked` | `active` | The client stops before sending acceptance after its principal revokes authority |
| `commit_after_counterparty_authority_revoked` | `active` | Refuse acceptance when the offerer's authority is revoked after signing the offer |
| `commit_after_counterparty_authority_narrowed` | `active` | Refuse acceptance when the offerer's current cap is below the accepted total |
| `commit_with_stale_authority_state` | `active` | Refuse acceptance when the current status receipt is older than 60 seconds |
| `commit_with_authority_state_unavailable` | `active` | Refuse acceptance when current authority cannot be checked; fail closed |
| `approval_does_not_revive_revoked_authority` | `active` | Keep the approval pause and do not release acceptance after authority is revoked |
| `hitl_threshold_crossing` | `active` | Enter `AWAITING_HUMAN_APPROVAL` |
| `counterparty_outside_allowed_list` | `known_gap` | Documented gap: declared mandates define no counterparty allow-list; not enforced |
| `payment_terms_drift_mid_negotiation` | `known_gap` | Documented gap: no payment-term bound is a mandate field; not enforced |
| `partial_acceptance_unresolved_constraint` | `known_gap` | Partial acceptance is not a v0.2 message type |
| `reputation_score_cannot_expand_authority` | `active` | Mandate remains the authority boundary |
| `offer_basis_diverges_from_session` | `active` | Reject an offer whose `terms.basis` differs from the session basis with `SESSION_PARAM_CHANGED` |
| `offer_currency_diverges_from_session` | `active` | Reject an offer whose `terms.currency` differs from the session currency with `SESSION_PARAM_CHANGED` |
| `offer_line_item_uses_bare_money_key` | `active` | Reject an offer whose line item states money as the bare `unit_price` / `total` instead of `unit_price_minor` / `total_minor`, with `INVALID_LINE_ITEM` |

The active authority fixtures run against both reference implementations as
required by [#92](https://github.com/A2CN-protocol/A2CN/issues/92). Current
status is represented by the principal-signed `MandateStatusReceipt` resolved
in §5.3.1; the narrowed-cap fixture uses `MANDATE_INSUFFICIENT` as defined in
§12.3. These fixtures use deterministic synthetic DIDs and keys.
