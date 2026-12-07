/** Validate declared authority at the real session HTTP boundary. */

import { expect, test } from "vitest";

import type { Dict } from "../src/a2cn/messages.js";
import { Session, SessionManager } from "../src/a2cn/session.js";
import { INITIATOR_DID, freshServer, makeSessionInit } from "./conftest.js";

test.each([
  ["type", "Unknown mandate_type"],
  ["empty_id", "Invalid mandate_id"],
  ["missing_id", "authority_status_endpoint requires mandate_id"],
  ["empty_endpoint", "Invalid authority_status_endpoint"],
  ["http_endpoint", "must be an HTTPS URL"],
  ["ip_endpoint", "Invalid authority_status_endpoint"],
  ["naive_expiry", "Invalid valid_until format"],
  ["bad_expiry", "Invalid valid_until format"],
  ["expired", "Mandate expired"],
  ["deal_type", "not in authorized_deal_types"],
] as const)("session init rejects %s authority", async (change, message) => {
  const server = freshServer({ syntheticAuthority: false });
  const body = makeSessionInit();
  const mandate = body.initiator_mandate as Dict;
  mandate.valid_until = "2100-01-01T00:00:00Z";
  mandate.mandate_id = "grant-1";
  mandate.authority_status_endpoint = "https://authority.example/status";
  if (change === "type") mandate.mandate_type = "unknown";
  if (change === "empty_id") mandate.mandate_id = "";
  if (change === "missing_id") delete mandate.mandate_id;
  if (change === "empty_endpoint") mandate.authority_status_endpoint = "";
  if (change === "http_endpoint") mandate.authority_status_endpoint = "http://authority.example/status";
  if (change === "ip_endpoint") mandate.authority_status_endpoint = "https://127.0.0.1/status";
  if (change === "naive_expiry") mandate.valid_until = "2100-01-01T00:00:00";
  if (change === "bad_expiry") mandate.valid_until = "not-a-date";
  if (change === "expired") mandate.valid_until = "2000-01-01T00:00:00Z";
  if (change === "deal_type") mandate.authorized_deal_types = [];
  const response = await server.client.post("/sessions", {
    json: body, headers: { "Content-Type": "application/a2cn+json", "Idempotency-Key": body.message_id as string },
  });
  expect(response.statusCode).toBe(403);
  expect((response.json().error as Dict).code).toBe("MANDATE_INVALID");
  expect((response.json().error as Dict).message).toContain(message);
});

test("an explicit non-UTC offset remains valid at session admission", async () => {
  const server = freshServer({ syntheticAuthority: false });
  const body = makeSessionInit();
  (body.initiator_mandate as Dict).valid_until = "2100-01-01T08:00:00+08:00";
  const response = await server.client.post("/sessions", {
    json: body, headers: { "Content-Type": "application/a2cn+json", "Idempotency-Key": body.message_id as string },
  });
  expect(response.statusCode).toBe(201);
});

test("act-time mandate checks reject a missing UTC offset", () => {
  const manager = new SessionManager({ clock: () => new Date("2026-03-24T10:00:00Z") });
  const session = new Session({ session_id: "s-1", initiator_mandate: { valid_until: "2100-01-01T00:00:00" } });
  expect(() => manager.enforceMandateCurrent(session, "initiator", { message_id: "m-1" }))
    .toThrowError(expect.objectContaining({ code: "MANDATE_INVALID" }));
  session.initiator_mandate.valid_until = "2100-01-01T08:00:00+08:00";
  expect(() => manager.enforceMandateCurrent(session, "initiator", { message_id: "m-2" })).not.toThrow();
});

test("a grant without a principal cannot authorize an offer", async () => {
  const server = freshServer({ syntheticAuthority: false });
  const body = makeSessionInit();
  const mandate = body.initiator_mandate as Dict;
  mandate.mandate_id = "grant-1";
  mandate.agent_did = INITIATOR_DID;
  mandate.authority_status_endpoint = "https://authority.example/status";
  delete mandate.principal_did;
  const created = await server.client.post("/sessions", {
    json: body, headers: { "Content-Type": "application/a2cn+json", "Idempotency-Key": body.message_id as string },
  });
  expect(created.statusCode).toBe(201);
  const sessionId = created.json().session_id as string;
  const message = { message_type: "offer", message_id: "offer-1", session_id: sessionId, sender_did: INITIATOR_DID };
  const result = await server.client.post(`/sessions/${sessionId}/messages`, {
    json: message, headers: { "Content-Type": "application/a2cn+json", "Idempotency-Key": message.message_id },
  });
  expect(result.statusCode).toBe(503);
  expect((result.json().error as Dict).code).toBe("AUTHORITY_STATUS_UNAVAILABLE");
  expect(server.ctx.manager.getSession(sessionId)!.state).toBe("ACTIVE");
});
