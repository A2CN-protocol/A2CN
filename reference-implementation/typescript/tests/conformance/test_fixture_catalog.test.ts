/** Static checks for shared conformance fixture catalog. */

import { readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { expect, test } from "vitest";
import { SPEC_DIR } from "../support/paths.js";

const FIXTURE_DIR = join(
  SPEC_DIR,
  "conformance-fixtures",
);

const EXPECTED_FIXTURES = new Set([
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
]);

function fixtureJsonFiles(): string[] {
  return readdirSync(FIXTURE_DIR).filter((name) => name.endsWith(".json"));
}

test("conformance fixture catalog complete", () => {
  const fixtureIds = new Set(fixtureJsonFiles().map((name) => basename(name, ".json")));

  expect(fixtureIds).toEqual(EXPECTED_FIXTURES);
});

test("conformance fixtures have required shape", () => {
  for (const name of fixtureJsonFiles()) {
    const fixture = JSON.parse(readFileSync(join(FIXTURE_DIR, name), "utf-8"));

    expect(fixture.id).toBe(basename(name, ".json"));
    expect(["active", "known_gap"]).toContain(fixture.status);
    expect(fixture.summary).toBeTruthy();
    expect(typeof fixture.given).toBe("object");
    expect(typeof fixture.expect).toBe("object");
    expect("accepted" in fixture.expect).toBe(true);
    if (fixture.status === "known_gap") {
      expect(typeof fixture.current_behavior).toBe("object");
      expect("accepted" in fixture.current_behavior).toBe(true);
    }
  }
});
