/** Unit tests for signed authority evidence and the client's local preflight. */

import { expect, test } from "vitest";

import { AuthorityStatusError, fetchMandateStatusReceipt, verifyMandateStatusReceipt } from "../src/a2cn/authority.js";
import { A2CNClient } from "../src/a2cn/client.js";
import { generateKeypair, hashObject, publicKeyToJwk, signJws } from "../src/a2cn/crypto.js";
import type { Dict } from "../src/a2cn/messages.js";
import { makeDidDocument } from "./conftest.js";

const keys = generateKeypair();
const now = new Date("2026-03-24T10:00:00Z");
const principal = "did:web:principal.example";
const agent = "did:web:agent.example";

function grant(): Dict {
  return {
    mandate_id: "grant-1", principal_did: principal, agent_id: "agent-1", agent_did: agent,
    authority_status_endpoint: "https://authority.example/status", authorized_deal_types: ["saas_renewal"],
    max_commitment_value: 100, max_commitment_currency: "USD", valid_until: "2027-01-01T00:00:00Z",
  };
}

function signedReceipt(mandate: Dict, challenge = "challenge"): Dict {
  const receipt: Dict = {
    artifact_type: "MandateStatusReceipt", mandate_id: mandate.mandate_id, principal_did: mandate.principal_did,
    agent_id: mandate.agent_id, agent_did: mandate.agent_did, revision: 1, status: "active", challenge,
    current_mandate: {
      mandate_id: mandate.mandate_id, principal_did: mandate.principal_did, agent_id: mandate.agent_id,
      agent_did: mandate.agent_did, authorized_deal_types: mandate.authorized_deal_types,
      max_commitment_value: mandate.max_commitment_value, max_commitment_currency: mandate.max_commitment_currency,
      valid_until: mandate.valid_until,
    },
    issued_at: now.toISOString(), expires_at: "2026-03-24T10:00:30Z",
    verification_method: `${principal}#status-1`,
  };
  return resign(receipt);
}

function resign(receipt: Dict): Dict {
  const { signature: _signature, ...payload } = receipt;
  receipt.signature = signJws(hashObject(payload), keys.privateKey, receipt.verification_method as string);
  return receipt;
}

test.each([
  ["artifact_type", "Unknown", "AUTHORITY_STATUS_INVALID"],
  ["mandate_id", "other", "AUTHORITY_STATUS_INVALID"],
  ["status", "pending", "AUTHORITY_STATUS_INVALID"],
  ["challenge", "", "AUTHORITY_STATUS_INVALID"],
  ["revision", 0, "AUTHORITY_STATUS_INVALID"],
  ["verification_method", "did:web:other.example#key", "AUTHORITY_STATUS_INVALID"],
  ["signature", null, "AUTHORITY_STATUS_INVALID"],
  ["issued_at", 1, "AUTHORITY_STATUS_INVALID"],
  ["issued_at", "not-a-date", "AUTHORITY_STATUS_INVALID"],
  ["issued_at", "2026-03-24T10:00:00", "AUTHORITY_STATUS_INVALID"],
  ["issued_at", "2026-03-24T10:00:01Z", "AUTHORITY_STATUS_STALE"],
  ["expires_at", "2026-03-24T10:00:00Z", "AUTHORITY_STATUS_STALE"],
  ["expires_at", "2026-03-24T10:01:01Z", "AUTHORITY_STATUS_STALE"],
  ["current_mandate", null, "AUTHORITY_STATUS_INVALID"],
  ["current_mandate.agent_did", "did:web:other.example", "AUTHORITY_STATUS_INVALID"],
  ["current_mandate.authorized_deal_types", ["ungranted"], "AUTHORITY_STATUS_INVALID"],
  ["current_mandate.max_commitment_value", 101, "AUTHORITY_STATUS_INVALID"],
  ["current_mandate.max_commitment_currency", "EUR", "AUTHORITY_STATUS_INVALID"],
  ["current_mandate.valid_until", "2026-03-24T09:59:59Z", "MANDATE_INVALID"],
] as const)("signed receipt rejects %s with %s", (path, value, code) => {
  const mandate = grant();
  const receipt = signedReceipt(mandate);
  const [first, second] = path.split(".");
  if (second) (receipt[first] as Dict)[second] = value;
  else receipt[first] = value;
  if (path !== "signature") resign(receipt);
  expect(() => verifyMandateStatusReceipt(mandate, receipt, keys.publicKey, now))
    .toThrowError(expect.objectContaining({ code }));
});

test("receipt object, grant identity and signature are mandatory", () => {
  const mandate = grant();
  const receipt = signedReceipt(mandate);
  expect(() => verifyMandateStatusReceipt(mandate, [], keys.publicKey, now)).toThrow(AuthorityStatusError);
  delete mandate.agent_id;
  expect(() => verifyMandateStatusReceipt(mandate, receipt, keys.publicKey, now)).toThrow(/stable identity/);
  const validGrant = grant();
  const changed = signedReceipt(validGrant);
  changed.issued_at = "2026-03-24T09:59:59Z";
  expect(() => verifyMandateStatusReceipt(validGrant, changed, keys.publicKey, now)).toThrow(/signature/);
  changed.signature = "not-a-jws";
  expect(() => verifyMandateStatusReceipt(validGrant, changed, keys.publicKey, now)).toThrow(/signature/);
});

test.each(["missing", "wrong_session", "beyond_receipt"])("lease rejects %s", (change) => {
  const mandate = grant();
  const receipt = signedReceipt(mandate);
  const binding = { session_id: "s-1", offer_hash: "offer-1" };
  receipt.commitment_lease = { lease_id: "lease-1", ...binding, expires_at: receipt.expires_at };
  const lease = receipt.commitment_lease as Dict;
  if (change === "missing") delete receipt.commitment_lease;
  if (change === "wrong_session") lease.session_id = "other";
  if (change === "beyond_receipt") lease.expires_at = "2026-03-24T10:00:31Z";
  resign(receipt);
  expect(() => verifyMandateStatusReceipt(mandate, receipt, keys.publicKey, now, binding))
    .toThrowError(expect.objectContaining({ code: change === "beyond_receipt" ? "AUTHORITY_STATUS_STALE" : "AUTHORITY_STATUS_INVALID" }));
});

test.each(["http", "encoding", "oversize", "challenge", "missing_key", "wrong_did", "network", "empty_body"])(
  "status fetch rejects %s", async (failure) => {
    const mandate = grant();
    const document = makeDidDocument(principal, "status-1", publicKeyToJwk(keys.publicKey));
    if (failure === "wrong_did") document.id = "did:web:other.example";
    const fetchFn = async (input: string | URL | Request): Promise<Response> => {
      if (failure === "network") throw new Error("offline");
      if (failure === "http") return new Response("offline", { status: 503 });
      if (failure === "empty_body") return new Response(null, { status: 204 });
      const challenge = new URL(String(input)).searchParams.get("challenge")!;
      const receipt = signedReceipt(mandate, failure === "challenge" ? "wrong" : challenge);
      if (failure === "missing_key") delete receipt.verification_method;
      const body = failure === "oversize" ? "x".repeat(65_537) : JSON.stringify(receipt);
      return new Response(body, { headers: failure === "encoding" ? { "content-encoding": "gzip" } : {} });
    };
    await expect(fetchMandateStatusReceipt(mandate, { fetchFn, didDocument: document, challenge: "expected" }))
      .rejects.toMatchObject({ code: failure === "challenge" ? "AUTHORITY_STATUS_INVALID" : "AUTHORITY_STATUS_UNAVAILABLE" });
  },
);

test.each(["http://authority.example/status", "https://user:pass@authority.example", "https://authority.example/#fragment"])(
  "status fetch refuses unsafe endpoint %s", async (endpoint) => {
    const mandate = grant();
    mandate.authority_status_endpoint = endpoint;
    await expect(fetchMandateStatusReceipt(mandate)).rejects.toMatchObject({ code: "AUTHORITY_STATUS_UNAVAILABLE" });
  },
);

test("status fetch requires a complete source identity", async () => {
  const mandate = grant();
  delete mandate.mandate_id;
  await expect(fetchMandateStatusReceipt(mandate)).rejects.toMatchObject({ code: "MANDATE_INVALID" });
});

test.each([
  ["invalid_clock", "MANDATE_INVALID"], ["invalid_expiry", "MANDATE_INVALID"], ["expired", "MANDATE_INVALID"],
  ["missing_endpoint", "AUTHORITY_STATUS_UNAVAILABLE"], ["other_agent", "MANDATE_INVALID"],
  ["wrong_challenge", "AUTHORITY_STATUS_INVALID"], ["provider_unavailable", "AUTHORITY_STATUS_UNAVAILABLE"],
  ["unapproved_deal_type", "MANDATE_INSUFFICIENT"], ["cap_exceeded", "MANDATE_INSUFFICIENT"],
  ["wrong_currency", "MANDATE_INVALID"],
] as const)("client preflight fails closed for %s", async (change, code) => {
  const mandate = grant();
  if (change === "invalid_expiry") mandate.valid_until = "invalid";
  if (change === "expired") mandate.valid_until = "2026-03-24T09:59:59Z";
  if (change === "missing_endpoint") delete mandate.authority_status_endpoint;
  if (change === "other_agent") mandate.agent_did = "did:web:other.example";
  const client = new A2CNClient({
    agentInfo: { did: agent }, privateKey: keys.privateKey, mandate,
    clock: () => change === "invalid_clock" ? new Date(NaN) : now,
    authorityStatusProvider: async (value, challenge) => {
      if (change === "provider_unavailable") throw new Error("offline");
      const receipt = signedReceipt(value, change === "wrong_challenge" ? "wrong" : challenge);
      if (change === "unapproved_deal_type") {
        (receipt.current_mandate as Dict).authorized_deal_types = [];
        resign(receipt);
      }
      return { receipt, publicKey: keys.publicKey };
    },
  });
  client._sessions["s-1"] = {
    session_init: {}, session_ack: { session_params_accepted: { deal_type: "saas_renewal" } },
    sequence_number: 0, round_number: 0, current_turn: "initiator", offer_chain: [], message_log: [], latest_offer: null,
  };
  const preflight = client as unknown as { preflightAuthority: (id: string, terms: Dict) => Promise<void> };
  const terms = { total_value: change === "cap_exceeded" ? 101 : 1, currency: change === "wrong_currency" ? "EUR" : "USD" };
  await expect(preflight.preflightAuthority("s-1", terms)).rejects.toMatchObject({ code });
});
