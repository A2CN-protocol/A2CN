/** HTTP-level validation for authentication and invitation identity failures. */

import { expect, test } from "vitest";

import { generateKeypair, publicKeyToJwk } from "../src/a2cn/crypto.js";
import type { Dict } from "../src/a2cn/messages.js";
import { freshServer, makeDidDocument, makeSessionInit } from "./conftest.js";

test.each(["not-a-jwt", "a.b.c", "e30.e30.bad"])("invalid bearer token %s cannot create a session", async (token) => {
  const server = freshServer();
  const body = makeSessionInit();
  const response = await server.rawClient.post("/sessions", {
    json: body, headers: { Authorization: `Bearer ${token}`, "Idempotency-Key": body.message_id as string },
  });
  expect(response.statusCode).toBe(401);
  expect((response.json().error as Dict).code).toBe("INVALID_JWT");
});

test.each([
  ["inviter_did", "MISSING_INVITER_DID"],
  ["inviter_verification_method", "MISSING_VERIFICATION_METHOD"],
  ["invitation_signature", "MISSING_INVITATION_SIGNATURE"],
] as const)("invitation requires %s", async (missing, code) => {
  const server = freshServer();
  const invitation: Dict = {
    a2cn_version: "0.3", invitation_id: "invite-1", inviter_did: "did:web:inviter.example",
    inviter_verification_method: "did:web:inviter.example#key-1", invitation_signature: "signed",
  };
  delete invitation[missing];
  const response = await server.rawClient.post("/invitations", { json: invitation });
  expect(response.statusCode).toBe(400);
  expect((response.json().error as Dict).code).toBe(code);
});

test.each([[404, "INVITATION_SIGNATURE_INVALID"], [503, "DID_RESOLUTION_FAILED"]] as const)(
  "invitation refuses an HTTP %s DID document", async (httpStatus, code) => {
    const server = freshServer();
    server.ctx.publicFetchFn = async () => new Response("unavailable", { status: httpStatus });
    const invitation = {
      a2cn_version: "0.3", invitation_id: "invite-1", inviter_did: "did:web:inviter.example",
      inviter_verification_method: "did:web:inviter.example#key-1", invitation_signature: "signed",
    };
    const response = await server.rawClient.post("/invitations", { json: invitation });
    expect(response.statusCode).toBe(httpStatus === 404 ? 403 : 503);
    expect((response.json().error as Dict).code).toBe(code);
  },
);

test("invitation cannot name a key absent from the inviter's DID document", async () => {
  const server = freshServer();
  const inviter = "did:web:inviter.example";
  const keys = generateKeypair();
  server.ctx.registerDidDocument(inviter, makeDidDocument(inviter, "actual-key", publicKeyToJwk(keys.publicKey)));
  const response = await server.rawClient.post("/invitations", { json: {
    a2cn_version: "0.3", invitation_id: "invite-1", inviter_did: inviter,
    inviter_verification_method: `${inviter}#missing-key`, invitation_signature: "signed",
  } });
  expect(response.statusCode).toBe(400);
  expect((response.json().error as Dict).code).toBe("INVITATION_SIGNATURE_INVALID");
});
