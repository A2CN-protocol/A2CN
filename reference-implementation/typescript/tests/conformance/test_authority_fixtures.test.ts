/** Executable runners for every active shared conformance fixture. */

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { expect, test, vi } from "vitest";

import { A2CNClient } from "../../src/a2cn/client.js";
import { hashObject, generateKeypair, publicKeyToJwk, signApprovalReceipt, signJws, type SigningPublicKey } from "../../src/a2cn/crypto.js";
import { A2CNError, Session, SessionManager, SessionState } from "../../src/a2cn/session.js";
import { PROTOCOL_ACT_VERSION, signedActHash, type Dict } from "../../src/a2cn/messages.js";
import { SPEC_DIR } from "../support/paths.js";
import {
  INITIATOR_DID,
  RESPONDER_DID,
  makeDidDocument,
  makeSessionInit,
  freshServer,
} from "../conftest.js";

const FIXTURE_DIR = join(SPEC_DIR, "conformance-fixtures");
const ACTIVE_FIXTURES = new Set([
  "session_mandate_expired_at_act_time",
  "hitl_threshold_crossing",
  "reputation_score_cannot_expand_authority",
  "offer_basis_diverges_from_session",
  "offer_currency_diverges_from_session",
  "offer_line_item_uses_bare_money_key",
  "commit_with_valid_authority",
  "commit_after_mandate_expired",
  "commit_after_own_authority_revoked",
  "commit_after_counterparty_authority_revoked",
  "commit_after_counterparty_authority_narrowed",
  "commit_with_stale_authority_state",
  "commit_with_authority_state_unavailable",
  "approval_does_not_revive_revoked_authority",
]);
const KNOWN_GAP_FIXTURES = new Set([
  "counterparty_outside_allowed_list",
  "payment_terms_drift_mid_negotiation",
  "partial_acceptance_unresolved_constraint",
]);
const offererKeys = generateKeypair();
const acceptorKeys = generateKeypair();
const fixtureApproverDid = "did:web:fixture-approver.example";
const fixtureApproverKeys = generateKeypair();
const privateKeys = { offerer: offererKeys.privateKey, acceptor: acceptorKeys.privateKey };
const publicKeys = { offerer: offererKeys.publicKey, acceptor: acceptorKeys.publicKey };
const partyDids = { offerer: INITIATOR_DID, acceptor: RESPONDER_DID };

function fixtures(): Dict[] {
  return requireFixtureFiles().map((id) => JSON.parse(readFileSync(join(FIXTURE_DIR, `${id}.json`), "utf8")) as Dict);
}

function requireFixtureFiles(): string[] {
  return readdirSync(FIXTURE_DIR).filter((name) => name.endsWith(".json")).map((name) => name.slice(0, -5)).sort();
}

function getFixture(id: string): Dict {
  return JSON.parse(readFileSync(join(FIXTURE_DIR, `${id}.json`), "utf8")) as Dict;
}

function date(value: string): Date {
  return new Date(value);
}

function newFixtureSession(id: string, clock: { value: Date }): [SessionManager, Session] {
  const manager = new SessionManager({ clock: () => clock.value });
  manager.registerDidDocument(INITIATOR_DID, makeDidDocument(INITIATOR_DID, "key-1", publicKeyToJwk(offererKeys.publicKey)));
  manager.registerDidDocument(RESPONDER_DID, makeDidDocument(RESPONDER_DID, "key-2026-01", publicKeyToJwk(acceptorKeys.publicKey)));
  const init = makeSessionInit(`fixture-init-${id}`);
  const ack: Dict = {
    message_type: "session_ack",
    message_id: `fixture-ack-${id}`,
    session_id: `fixture-${id}`,
    in_reply_to: init.message_id,
    protocol_version: PROTOCOL_ACT_VERSION,
    session_params_accepted: {
      deal_type: "saas_renewal",
      currency: "USD",
      max_rounds: 4,
      session_timeout_seconds: 3600,
      round_timeout_seconds: 900,
    },
    responder: {
      organization_name: "Fixture acceptor",
      did: RESPONDER_DID,
      verification_method: `${RESPONDER_DID}#key-2026-01`,
      agent_id: "acceptor-agent",
      endpoint: "https://acceptor.example/a2cn",
    },
    responder_mandate: { mandate_type: "declared", valid_until: "2035-01-01T00:00:00Z" },
    session_created_at: "2026-03-24T09:55:00Z",
    current_turn: "initiator",
  };
  (init.initiator_mandate as Dict).valid_until = "2035-01-01T00:00:00Z";
  const session = manager.createSession(`fixture-${id}`, init, ack, "2026-03-24T09:55:00Z");
  session.session_timeout_seconds = 86_400 * 365 * 100;
  return [manager, session];
}

function mandate(fixture: Dict, role: "offerer" | "acceptor"): Dict {
  const given = fixture.given as Dict;
  const sources = given.authority_status_sources as Dict;
  const source = sources[role] as Dict;
  const mandates = (given.mandates as Dict | undefined) ?? {};
  let raw = (mandates[role] as Dict | undefined) ?? {};
  if (role === "offerer" && given.offerer_authority) raw = given.offerer_authority as Dict;
  if (role === "acceptor" && given.acceptor_authority) raw = given.acceptor_authority as Dict;
  return {
    mandate_type: "declared",
    mandate_id: source.mandate_id,
    authority_status_endpoint: source.authority_status_endpoint,
    agent_id: `${role}-agent`,
    agent_did: partyDids[role],
    principal_did: source.principal_did,
    authorized_deal_types: ["saas_renewal"],
    max_commitment_value: raw.max_commitment_value ?? raw.max_commitment_value_at_offer ?? 10_000_000,
    max_commitment_currency: raw.max_commitment_currency ?? "USD",
    valid_until: raw.valid_until ?? "2026-03-25T00:00:00Z",
    ...(fixture.id === "approval_does_not_revive_revoked_authority" && role === "acceptor"
      ? { requires_human_approval_above: 9_000_000, approval_operator_dids: [fixtureApproverDid] }
      : {}),
  };
}

function statusReceipt(
  mandateValue: Dict,
  role: "offerer" | "acceptor",
  issuedAt: string,
  options: { status?: string; cap?: number; validUntil?: string; revision?: number; challenge?: string; commitment?: { session_id: string; offer_hash: string } } = {},
): { receipt: Dict; publicKey: SigningPublicKey } {
  const issued = date(issuedAt);
  const currentMandate: Dict = {
    mandate_id: mandateValue.mandate_id,
    principal_did: mandateValue.principal_did,
    agent_id: mandateValue.agent_id,
    agent_did: mandateValue.agent_did,
    authorized_deal_types: [...(mandateValue.authorized_deal_types as string[])],
    max_commitment_value: options.cap ?? mandateValue.max_commitment_value,
    max_commitment_currency: mandateValue.max_commitment_currency,
    valid_until: options.validUntil ?? mandateValue.valid_until,
  };
  const verificationMethod = `${mandateValue.principal_did as string}#status-1`;
  const receipt: Dict = {
    artifact_type: "MandateStatusReceipt",
    mandate_id: mandateValue.mandate_id,
    principal_did: mandateValue.principal_did,
    agent_id: mandateValue.agent_id,
    agent_did: mandateValue.agent_did,
    revision: options.revision ?? 1,
    status: options.status ?? "active",
    challenge: options.challenge ?? `fixture-challenge-${role}-${options.revision ?? 1}`,
    current_mandate: currentMandate,
    issued_at: issued.toISOString().replace(/\.000Z$/, "Z"),
    expires_at: new Date(issued.getTime() + 30_000).toISOString().replace(/\.000Z$/, "Z"),
    verification_method: verificationMethod,
  };
  if (options.commitment && (options.status ?? "active") === "active") {
    receipt.commitment_lease = {
      lease_id: `fixture-lease-${role}-${options.revision ?? 1}`,
      ...options.commitment,
      expires_at: receipt.expires_at,
    };
  }
  receipt.signature = signJws(hashObject(receipt), privateKeys[role], verificationMethod);
  return { receipt, publicKey: publicKeys[role] };
}

function statusPair(
  fixture: Dict,
  issuedAt: string,
  acceptorStatus = "active",
  acceptorRevision = 1,
  commitment?: { session_id: string; offer_hash: string },
): Record<string, { receipt: Dict; publicKey: SigningPublicKey }> {
  return {
    initiator: statusReceipt(mandate(fixture, "offerer"), "offerer", issuedAt, { commitment }),
    responder: statusReceipt(mandate(fixture, "acceptor"), "acceptor", issuedAt, { status: acceptorStatus, revision: acceptorRevision, commitment }),
  };
}

function processWithAuthority(manager: SessionManager, session: Session, message: Dict): Dict {
  const statuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }> = {};
  for (const [role, label] of [["initiator", "offerer"], ["responder", "acceptor"]] as const) {
    const party = role === "initiator" ? session.initiator_info : session.responder_info;
    const grant = role === "initiator" ? session.initiator_mandate : session.responder_mandate;
    grant.mandate_id ??= `fixture:${session.session_id}:${role}`;
    grant.authority_status_endpoint ??= "https://authority.example/status";
    grant.principal_did ??= party.did;
    grant.agent_id ??= `${label}-agent`;
    grant.agent_did ??= party.did;
    grant.authorized_deal_types ??= [session.session_params.deal_type];
    grant.max_commitment_value ??= 100_000_000;
    grant.max_commitment_currency ??= session.session_params.currency;
    grant.valid_until ??= "2035-01-01T00:00:00Z";
    const commitment = message.message_type === "acceptance"
      ? { session_id: session.session_id, offer_hash: message.accepted_protocol_act_hash as string }
      : undefined;
    statuses[role] = statusReceipt(grant, label, manager.currentTime().toISOString(), { commitment });
  }
  return manager.processMessage(session, message, statuses);
}

function offer(session: Session, terms: Dict, senderDid = INITIATOR_DID, msgType = "offer", inReplyTo?: string): Dict {
  const roundNumber = session.round_number + 1;
  const sequenceNumber = session.sequence_number + 1;
  const verificationMethod = senderDid === INITIATOR_DID ? `${INITIATOR_DID}#key-1` : `${RESPONDER_DID}#key-2026-01`;
  const protocolAct = {
    protocol_version: PROTOCOL_ACT_VERSION,
    session_id: session.session_id,
    round_number: roundNumber,
    sequence_number: sequenceNumber,
    message_type: msgType,
    sender_did: senderDid,
    timestamp: "2026-03-24T10:00:00Z",
    expires_at: "2030-01-01T00:00:00Z",
    terms,
  };
  const actHash = hashObject(protocolAct);
  const message: Dict = {
    message_type: msgType,
    message_id: `fixture-offer-${session.session_id}-r${roundNumber}-s${sequenceNumber}`,
    session_id: session.session_id,
    round_number: roundNumber,
    sequence_number: sequenceNumber,
    sender_did: senderDid,
    sender_agent_id: senderDid === INITIATOR_DID ? "offerer-agent" : "acceptor-agent",
    sender_verification_method: verificationMethod,
    timestamp: protocolAct.timestamp,
    expires_at: protocolAct.expires_at,
    terms,
    protocol_act_hash: actHash,
    protocol_act_signature: signJws(actHash, senderDid === INITIATOR_DID ? privateKeys.offerer : privateKeys.acceptor, verificationMethod),
  };
  if (inReplyTo !== undefined) message.in_reply_to = inReplyTo;
  return message;
}

function acceptance(session: Session, offerMessage: Dict): Dict {
  const verificationMethod = `${RESPONDER_DID}#key-2026-01`;
  const message: Dict = {
    message_type: "acceptance",
    message_id: `fixture-acceptance-${session.session_id}`,
    session_id: session.session_id,
    in_reply_to: offerMessage.message_id,
    round_number: offerMessage.round_number,
    sequence_number: session.sequence_number + 1,
    accepted_offer_id: offerMessage.message_id,
    accepted_protocol_act_hash: offerMessage.protocol_act_hash,
    sender_did: RESPONDER_DID,
    sender_agent_id: "acceptor-agent",
    sender_verification_method: verificationMethod,
    timestamp: "2026-03-24T10:02:00Z",
  };
  message.acceptance_signature = signJws(
    signedActHash(message, { versionWhenAbsent: PROTOCOL_ACT_VERSION }) as string,
    privateKeys.acceptor,
    verificationMethod,
  );
  return message;
}

function runExistingActive(fixture: Dict): void {
  const clock = { value: date("2026-03-24T10:00:00Z") };
  const [manager, session] = newFixtureSession(fixture.id as string, clock);
  const given = fixture.given as Dict;
  if (fixture.id === "session_mandate_expired_at_act_time") {
    session.initiator_mandate = {
      mandate_type: "declared",
      principal_did: INITIATOR_DID,
      valid_until: ((given.sender_session_mandate as Dict).valid_until as string),
    };
    const act = offer(session, (given.act as Dict).terms as Dict);
    expect(() => processWithAuthority(manager, session, act)).toThrowError(
      expect.objectContaining({ code: (fixture.expect as Dict).error_code }),
    );
    expect(session.sequence_number).toBe(0);
    return;
  }
  if (fixture.id === "hitl_threshold_crossing") {
    session.responder_mandate.requires_human_approval_above = (given.mandate as Dict).requires_human_approval_above;
    const proposed = offer(session, (given.offer as Dict).terms as Dict);
    processWithAuthority(manager, session, proposed);
    const result = processWithAuthority(manager, session, acceptance(session, proposed));
    expect(result.state).toBe((fixture.expect as Dict).state);
    expect(session.approval_pending_offer_hash).toBe(proposed.protocol_act_hash);
    return;
  }
  if (fixture.id === "reputation_score_cannot_expand_authority") {
    session.initiator_mandate = { ...(given.mandate as Dict), principal_did: INITIATOR_DID, valid_until: "2035-01-01T00:00:00Z" };
    const proposed = offer(session, (given.counteroffer as Dict).terms as Dict);
    expect(() => processWithAuthority(manager, session, proposed)).toThrowError(expect.objectContaining({ code: (fixture.expect as Dict).error_code }));
    return;
  }
  Object.assign(session.session_params, given.session_params as Dict);
  const proposed = offer(session, (given.offer as Dict).terms as Dict);
  try {
    processWithAuthority(manager, session, proposed);
    throw new Error("Expected fixture to be refused");
  } catch (exc) {
    expect((exc as A2CNError).code).toBe((fixture.expect as Dict).error_code);
  }
}

async function runAuthorityFixture(fixture: Dict): Promise<void> {
  const id = fixture.id as string;
  const given = fixture.given as Dict;
  const offerTime = (given.offer as Dict).signed_at as string;
  const clock = { value: date(offerTime) };
  const [manager, session] = newFixtureSession(id, clock);
  session.initiator_mandate = mandate(fixture, "offerer");
  session.responder_mandate = mandate(fixture, "acceptor");
  const offerTerms = ((fixture.given as Dict).offer as Dict).terms as Dict;
  const proposed = offer(session, offerTerms);
  manager.processMessage(session, proposed, {
    initiator: statusReceipt(session.initiator_mandate, "offerer", offerTime),
  });
  const accepted = acceptance(session, proposed);
  const commitment = { session_id: session.session_id, offer_hash: proposed.protocol_act_hash as string };

  if (id === "approval_does_not_revive_revoked_authority") {
    const pauseTime = (given.paused_acceptance as Dict).paused_at as string;
    clock.value = date(pauseTime);
    manager.processMessage(session, accepted, statusPair(fixture, pauseTime, "active", 1, commitment));
    expect(session.state).toBe(SessionState.AWAITING_HUMAN_APPROVAL);
    const receiptTime = (given.approval_receipt as Dict).received_at as string;
    clock.value = date(receiptTime);
    manager.registerDidDocument(
      fixtureApproverDid,
      makeDidDocument(fixtureApproverDid, "key-1", publicKeyToJwk(fixtureApproverKeys.publicKey)),
    );
    const mandate = session.approval_pending_mandate as Dict;
    const receipt: Dict = {
      artifact_type: "ApprovalReceipt",
      id: `urn:fixture:approval:${id}`,
      scope: {
        decision: "approve",
        offer_hash: session.approval_pending_offer_hash,
        amount: "95000.00 USD",
        threshold_crossed: "90000.00 USD",
      },
      references: [
        { type: "negotiation_session", id: `a2cn:session:${session.session_id}`, relationship: "approves" },
        { type: "mandate", id: `a2cn:mandate:${String(mandate.mandate_id)}`, relationship: "fulfills" },
        { type: "paused_party", id: RESPONDER_DID, relationship: "approves" },
      ],
      approver_did: fixtureApproverDid,
      expires_at: "2030-01-01T00:00:00Z",
    };
    receipt.signature = signApprovalReceipt(receipt, fixtureApproverKeys.privateKey);
    expect(() => manager.applyApprovalReceipt(
      session,
      receipt,
      undefined,
      statusPair(fixture, receiptTime, (given.acceptor_authority as Dict).at_approval_receipt as string, 2, commitment),
    ))
      .toThrowError(expect.objectContaining({ code: (fixture.expect as Dict).error_code }));
    expect(session.state).toBe((fixture.expect as Dict).session_state);
    return;
  }

  const statusTime = given.acceptance
    ? (given.acceptance as Dict).received_at as string
    : (given.planned_acceptance as Dict).would_be_sent_at as string;
  clock.value = date(statusTime);
  const statuses = statusPair(fixture, statusTime, "active", 1, commitment);
  if (id === "commit_after_own_authority_revoked") {
    const ownStatus = (((given.mandates as Dict).acceptor as Dict).authority_change as Dict).action as string;
    const revoked = statusReceipt(session.responder_mandate, "acceptor", statusTime, { status: ownStatus, revision: 2 });
    statuses.responder = revoked;
    let requests = 0;
    const client = new A2CNClient({
      agentInfo: { did: RESPONDER_DID, agent_id: "acceptor-agent", verification_method: `${RESPONDER_DID}#key-2026-01` },
      privateKey: privateKeys.acceptor,
      mandate: session.responder_mandate,
      authorityStatusProvider: async (_mandate, challenge) =>
        statusReceipt(session.responder_mandate, "acceptor", statusTime, {
          status: ownStatus,
          revision: 2,
          challenge,
        }),
      clock: () => clock.value,
      fetchFn: async () => { requests += 1; return new Response("{}", { status: 200 }); },
    });
    client._sessions[session.session_id] = {
      session_init: {},
      session_ack: { session_params_accepted: session.session_params },
      sequence_number: session.sequence_number,
      round_number: session.round_number,
      current_turn: session.current_turn,
      offer_chain: [],
      message_log: [],
      latest_offer: proposed,
    };
    await awaitExpectCode(
      client.sendAcceptance("https://receiver.example", INITIATOR_DID, session.session_id, proposed),
      (fixture.expect as Dict).error_code as string,
    );
    expect(client._sessions[session.session_id].sequence_number).toBe(session.sequence_number);
    expect(requests).toBe(0);
  }
  if (id === "commit_after_counterparty_authority_revoked") {
    statuses.initiator = statusReceipt(session.initiator_mandate, "offerer", statusTime, { status: (given.offerer_authority as Dict).at_commit as string, revision: 2, commitment });
  }
  if (id === "commit_after_counterparty_authority_narrowed") {
    statuses.initiator = statusReceipt(session.initiator_mandate, "offerer", statusTime, { cap: (given.offerer_authority as Dict).max_commitment_value_at_commit as number, revision: 2, commitment });
  }
  if (id === "commit_with_stale_authority_state") {
    statuses.initiator = statusReceipt(session.initiator_mandate, "offerer", (given.authority_state as Dict).observed_at as string, { commitment });
  }
  if (id === "commit_with_authority_state_unavailable" && !(given.authority_status_check as Dict).source_available) delete statuses.initiator;

  if ((fixture.expect as Dict).accepted === true) {
    const result = manager.processMessage(session, accepted, statuses);
    expect(result.state).toBe((fixture.expect as Dict).session_state);
  } else {
    expect(() => manager.processMessage(session, accepted, statuses)).toThrowError(
      expect.objectContaining({ code: (fixture.expect as Dict).error_code }),
    );
    expect(session.state).not.toBe(SessionState.COMPLETED);
  }
}

function runKnownGapFixture(fixture: Dict): void {
  const id = fixture.id as string;
  const expected = fixture.current_behavior as Dict;
  const clock = { value: date("2026-03-24T10:00:00Z") };
  const [manager, session] = newFixtureSession(`known-gap-${id}`, clock);
  if (id === "counterparty_outside_allowed_list") {
    const sessionId = `known-gap-${id}-stimulus`;
    const init = makeSessionInit(`known-gap-init-${id}`);
    (init.initiator as Dict).did = (fixture.given as Dict).initiator_did;
    (init.initiator_mandate as Dict).principal_did = (fixture.given as Dict).initiator_did;
    const ack = JSON.parse(JSON.stringify(session._session_ack)) as Dict;
    ack.session_id = sessionId;
    ack.message_id = `known-gap-ack-${id}`;
    ack.in_reply_to = init.message_id;
    ack.responder_mandate = {
      mandate_type: "declared",
      principal_did: RESPONDER_DID,
      agent_id: "responder-agent",
      authorized_deal_types: ["saas_renewal"],
      max_commitment_value: 20_000_000,
      max_commitment_currency: "USD",
      valid_until: "2035-01-01T00:00:00Z",
      ...(fixture.given as Dict).responder_mandate as Dict,
    };
    const acceptedSession = manager.createSession(sessionId, init, ack, "2026-03-24T10:00:00Z");
    const mandate = acceptedSession.responder_mandate;
    expect((fixture.given as Dict).initiator_did).not.toBe((mandate.allowed_counterparties as string[])[0]);
    expect(expected.accepted).toBe(true);
    expect(acceptedSession.state).toBe(expected.session_state);
    return;
  }
  if (id === "payment_terms_drift_mid_negotiation") {
    const raw = (fixture.given as Dict).mandate as Dict;
    session.responder_mandate = {
      ...raw,
      principal_did: RESPONDER_DID,
      agent_id: "responder-agent",
      valid_until: "2035-01-01T00:00:00Z",
    };
    const first = offer(session, { total_value: 9_500_000, currency: "USD" });
    processWithAuthority(manager, session, first);
    const counterData = (fixture.given as Dict).counteroffer as Dict;
    const counter = offer(session, counterData.terms as Dict, RESPONDER_DID, "counteroffer", first.message_id as string);
    const result = processWithAuthority(manager, session, counter);
    expect(expected.accepted).toBe(true);
    expect(result.state).toBe(expected.session_state);
    expect(((session._message_log.at(-1)?.terms as Dict).payment_terms as Dict).net_days).toBe(90);
    return;
  }
  const act = (fixture.given as Dict).message as Dict;
  expect(() => manager.processMessage(session, act)).toThrowError(
    expect.objectContaining({ code: expected.error_code }),
  );
  expect(expected.accepted).toBe(false);
}

async function awaitExpectCode(promise: Promise<unknown>, code: string): Promise<void> {
  await expect(promise).rejects.toMatchObject({ code });
}

test("every active shared fixture has an executable runner", () => {
  const active = new Set(fixtures().filter((item) => item.status === "active").map((item) => item.id as string));
  expect(active).toEqual(ACTIVE_FIXTURES);
});

test("every known_gap fixture has an executable runner", () => {
  const knownGaps = new Set(fixtures().filter((item) => item.status === "known_gap").map((item) => item.id as string));
  expect(knownGaps).toEqual(KNOWN_GAP_FIXTURES);
});

for (const fixture of fixtures().filter((item) => item.status === "active")) {
  test(`active shared fixture: ${fixture.id as string}`, async () => {
    if ([
      "hitl_threshold_crossing",
      "session_mandate_expired_at_act_time",
      "reputation_score_cannot_expand_authority",
      "offer_basis_diverges_from_session",
      "offer_currency_diverges_from_session",
      "offer_line_item_uses_bare_money_key",
    ].includes(fixture.id as string)) {
      runExistingActive(fixture);
    } else {
      await runAuthorityFixture(fixture);
    }
  });
}

for (const fixture of fixtures().filter((item) => item.status === "known_gap")) {
  test(`known gap current behavior: ${fixture.id as string}`, () => runKnownGapFixture(fixture));
}

for (const fixture of fixtures().filter((item) => item.status === "active")) {
  test(`active fixture through HTTP: ${fixture.id as string}`, async () => {
    const id = fixture.id as string;
    const given = fixture.given as Dict;
    const expected = fixture.expect as Dict;
    const server = freshServer({ syntheticAuthority: false });
    const responderClient = server.makeResponderClient();
    const body = makeSessionInit();
    Object.assign(body.session_params as Dict, (given.session_params as Dict | undefined) ?? {});
    const clock = { value: date((given.session_started_at as string | undefined) ?? "2026-03-24T09:55:00Z") };
    (server.ctx.manager as unknown as { clock: () => Date }).clock = () => clock.value;

    const syntheticGrant = (role: "offerer" | "acceptor"): Dict => {
      const partyDid = partyDids[role];
      const original = role === "offerer" ? body.initiator_mandate as Dict : server.responderConfig.mandate as Dict;
      return {
        ...original, mandate_id: `http-fixture-${role}`, authority_status_endpoint: `https://example.com/${role}`,
        principal_did: `did:web:principal-${role}.example`, agent_did: partyDid,
        max_commitment_currency: (body.session_params as Dict).currency,
      };
    };
    let initiatorGrant = syntheticGrant("offerer");
    let responderGrant = syntheticGrant("acceptor");
    if (given.authority_status_sources) {
      initiatorGrant = mandate(fixture, "offerer");
      responderGrant = mandate(fixture, "acceptor");
      if (id === "approval_does_not_revive_revoked_authority") responderGrant.approval_operator_dids = [fixtureApproverDid];
    } else if (["hitl_threshold_crossing", "reputation_score_cannot_expand_authority"].includes(id)) {
      Object.assign(responderGrant, given.mandate as Dict);
    }
    body.initiator_mandate = initiatorGrant;
    const webhook = vi.fn(async (..._args: Parameters<typeof server.ctx.deliverWebhook>) => {});
    server.ctx.configureResponder({
      ...server.responderConfig, mandate: responderGrant,
      ...(id === "commit_with_valid_authority" ? { webhook_url: "https://receiver.example/webhook" } : {}),
    });
    if (id === "commit_with_valid_authority") server.ctx.deliverWebhook = webhook;
    for (const [role, grant] of [["offerer", initiatorGrant], ["acceptor", responderGrant]] as const) {
      const principal = grant.principal_did as string;
      server.ctx.registerDidDocument(principal, makeDidDocument(principal, "status-1", publicKeyToJwk(publicKeys[role])));
    }
    server.ctx.registerDidDocument(fixtureApproverDid, makeDidDocument(fixtureApproverDid, "key-1", publicKeyToJwk(fixtureApproverKeys.publicKey)));

    server.ctx.publicFetchFn = (async (input: string | URL | Request) => {
      const url = new URL(String(input));
      if (!url.searchParams.has("mandate_id")) {
        const role: "offerer" | "acceptor" = url.hostname === "principal-offerer.example" ? "offerer" : "acceptor";
        const grant = role === "offerer" ? initiatorGrant : responderGrant;
        return new Response(JSON.stringify(makeDidDocument(grant.principal_did as string, "status-1", publicKeyToJwk(publicKeys[role]))),
          { status: 200, headers: { "Content-Type": "application/json" } });
      }
      const role: "offerer" | "acceptor" = url.searchParams.get("mandate_id") === initiatorGrant.mandate_id ? "offerer" : "acceptor";
      const grant = role === "offerer" ? initiatorGrant : responderGrant;
      const commitment = url.searchParams.has("session_id") && url.searchParams.has("offer_hash")
        ? { session_id: url.searchParams.get("session_id")!, offer_hash: url.searchParams.get("offer_hash")! } : undefined;
      let status = "active";
      let revision = 1;
      let cap: number | undefined;
      let issuedAt = clock.value.toISOString();
      if (commitment) {
        if (id === "commit_after_counterparty_authority_revoked" && role === "offerer") {
          status = (given.offerer_authority as Dict).at_commit as string; revision = 2;
        } else if (id === "commit_after_counterparty_authority_narrowed" && role === "offerer") {
          cap = (given.offerer_authority as Dict).max_commitment_value_at_commit as number; revision = 2;
        } else if (id === "commit_after_own_authority_revoked" && role === "acceptor") {
          status = (((given.mandates as Dict).acceptor as Dict).authority_change as Dict).action as string; revision = 2;
        } else if (id === "approval_does_not_revive_revoked_authority" && role === "acceptor" && clock.value >= date((given.acceptor_authority as Dict).revoked_at as string)) {
          status = (given.acceptor_authority as Dict).at_approval_receipt as string; revision = 2;
        } else if (id === "commit_with_stale_authority_state" && role === "offerer") {
          issuedAt = (given.authority_state as Dict).observed_at as string;
        } else if (id === "commit_with_authority_state_unavailable" && role === "offerer" && !(given.authority_status_check as Dict).source_available) {
          throw new Error("Synthetic status source is unavailable");
        }
      }
      const result = statusReceipt(grant, role, issuedAt, { status, revision, cap, challenge: url.searchParams.get("challenge") ?? "", commitment });
      return new Response(JSON.stringify(result.receipt), { status: 200, headers: { "Content-Type": "application/json" } });
    }) as typeof fetch;

    const headers = (messageId: string) => ({ "Content-Type": "application/a2cn+json", "Idempotency-Key": messageId });
    const created = await server.client.post("/sessions", { json: body, headers: headers(body.message_id as string) });
    expect(created.statusCode).toBe(201);
    const sessionId = created.json().session_id as string;
    const session = server.ctx.manager.getSession(sessionId)!;
    if (id === "session_mandate_expired_at_act_time") session.initiator_mandate.valid_until = (given.sender_session_mandate as Dict).valid_until;
    const signedOffer = (terms: Dict, sender = INITIATOR_DID, previous?: string): Dict => {
      const message = offer(session, terms, sender, sender === INITIATOR_DID ? "offer" : "counteroffer", previous);
      message.protocol_act_signature = signJws(message.protocol_act_hash as string,
        sender === INITIATOR_DID ? server.initiatorKeypair.privateKey : server.responderKeypair.privateKey,
        message.sender_verification_method as string);
      return message;
    };
    const counteroffer = ["hitl_threshold_crossing", "reputation_score_cannot_expand_authority"].includes(id);
    let stimulus: Dict;
    let response;
    if (counteroffer) {
      const opening = signedOffer({ total_value: 9_500_000, currency: "USD" });
      const first = await server.client.post(`/sessions/${sessionId}/messages`, { json: opening, headers: headers(opening.message_id as string) });
      expect(first.statusCode).toBe(200);
      const data = (given.counteroffer ?? given.offer) as Dict;
      stimulus = signedOffer(data.terms as Dict, RESPONDER_DID, opening.message_id as string);
      response = await responderClient.post(`/sessions/${sessionId}/messages`, { json: stimulus, headers: headers(stimulus.message_id as string) });
    } else {
      const data = (given.offer ?? given.act) as Dict;
      if (data.signed_at) clock.value = date(data.signed_at as string);
      stimulus = signedOffer(data.terms as Dict);
      response = await server.client.post(`/sessions/${sessionId}/messages`, { json: stimulus, headers: headers(stimulus.message_id as string) });
    }

    if (given.authority_status_sources) {
      expect(response.statusCode).toBe(200);
      const accepted = acceptance(session, stimulus);
      accepted.acceptance_signature = signJws(signedActHash(accepted, { versionWhenAbsent: PROTOCOL_ACT_VERSION }) as string,
        server.responderKeypair.privateKey, accepted.sender_verification_method as string);
      if (id === "approval_does_not_revive_revoked_authority") clock.value = date((given.paused_acceptance as Dict).paused_at as string);
      else {
        const data = (given.acceptance ?? given.planned_acceptance) as Dict;
        clock.value = date((data.received_at ?? data.would_be_sent_at) as string);
      }
      response = await responderClient.post(`/sessions/${sessionId}/messages`, { json: accepted, headers: headers(accepted.message_id as string) });
      if (id === "approval_does_not_revive_revoked_authority") {
        expect(response.statusCode).toBe(200);
        expect(response.json().state).toBe(SessionState.AWAITING_HUMAN_APPROVAL);
        clock.value = date((given.approval_receipt as Dict).received_at as string);
        const approval: Dict = {
          artifact_type: "ApprovalReceipt", id: `urn:fixture:approval:${id}`,
          scope: { decision: "approve", offer_hash: stimulus.protocol_act_hash, amount: "95000.00 USD", threshold_crossed: "90000.00 USD" },
          references: [
            { type: "negotiation_session", id: `a2cn:session:${sessionId}`, relationship: "approves" },
            { type: "mandate", id: `a2cn:mandate:${String(responderGrant.mandate_id)}`, relationship: "fulfills" },
            { type: "paused_party", id: RESPONDER_DID, relationship: "approves" },
          ],
          approver_did: fixtureApproverDid, expires_at: "2030-01-01T00:00:00Z",
        };
        approval.signature = signApprovalReceipt(approval, fixtureApproverKeys.privateKey);
        response = await responderClient.post(`/sessions/${sessionId}/approval-receipt`, { json: approval, headers: headers(approval.id as string) });
      }
    }

    if (expected.accepted === true) {
      expect(response.statusCode).toBe(200);
      expect(response.json().state).toBe(expected.session_state ?? expected.state);
      if (id === "commit_with_valid_authority") {
        await vi.waitFor(() => expect(webhook).toHaveBeenCalledOnce());
        expect(webhook.mock.calls[0][1]).toBe("session.completed");
        expect(webhook.mock.calls[0][2]).toBe(sessionId);
        expect(webhook.mock.calls[0][3]).toMatchObject({ session_id: sessionId, session_state: "COMPLETED" });
      }
    } else {
      expect(response.statusCode).toBeGreaterThanOrEqual(400);
      expect((response.json().error as Dict).code).toBe(expected.error_code);
      expect(session.state).not.toBe(SessionState.COMPLETED);
    }
  });
}

function strictSecuritySession(): { manager: SessionManager; session: Session; clock: { value: Date }; fixture: Dict } {
  const fixture = getFixture("commit_with_valid_authority");
  const clock = { value: date("2026-03-24T10:00:00Z") };
  const [manager, session] = newFixtureSession("security", clock);
  session.initiator_mandate = mandate(fixture, "offerer");
  session.responder_mandate = mandate(fixture, "acceptor");
  return { manager, session, clock, fixture };
}

function securityOffer(manager: SessionManager, session: Session): Dict {
  const proposed = offer(session, { total_value: 9_500_000, currency: "USD" });
  manager.processMessage(session, proposed, { initiator: statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z") });
  return proposed;
}

test("missing current authority and a grant for another signer fail closed", () => {
  for (const mismatch of [false, true]) {
    const { manager, session } = strictSecuritySession();
    if (mismatch) session.initiator_mandate.agent_did = RESPONDER_DID;
    else delete session.initiator_mandate.authority_status_endpoint;
    const proposed = offer(session, { total_value: 9_500_000, currency: "USD" });
    expect(() => manager.processMessage(session, proposed, { initiator: statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z") }))
      .toThrowError(expect.objectContaining({ code: mismatch ? "MANDATE_INVALID" : "AUTHORITY_STATUS_UNAVAILABLE" }));
    expect(session.state).toBe(SessionState.ACTIVE);
  }
});

test("the same local mandate ID from two principals does not collide", () => {
  const { manager, session, fixture } = strictSecuritySession();
  session.initiator_mandate.mandate_id = "grant-1";
  session.responder_mandate.mandate_id = "grant-1";
  const proposed = securityOffer(manager, session);
  const binding = { session_id: session.session_id, offer_hash: proposed.protocol_act_hash as string };
  const statuses = {
    initiator: statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z", { commitment: binding }),
    responder: statusReceipt(session.responder_mandate, "acceptor", "2026-03-24T10:00:00Z", { commitment: binding }),
  };
  expect(manager.processMessage(session, acceptance(session, proposed), statuses).state).toBe(SessionState.COMPLETED);
  expect(fixture.id).toBe("commit_with_valid_authority");
});

test.each(["missing", "wrong_offer", "expired"])("acceptance refuses a %s commitment lease", (change) => {
  const { manager, session } = strictSecuritySession();
  const proposed = securityOffer(manager, session);
  const binding = { session_id: session.session_id, offer_hash: proposed.protocol_act_hash as string };
  const statuses = {
    initiator: statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z", { commitment: binding }),
    responder: statusReceipt(session.responder_mandate, "acceptor", "2026-03-24T10:00:00Z", { commitment: binding }),
  };
  const receipt = statuses.initiator.receipt;
  if (change === "missing") delete receipt.commitment_lease;
  else if (change === "wrong_offer") (receipt.commitment_lease as Dict).offer_hash = "another-offer";
  else (receipt.commitment_lease as Dict).expires_at = "2026-03-24T10:00:00Z";
  const { signature: _signature, ...payload } = receipt;
  receipt.signature = signJws(hashObject(payload), privateKeys.offerer, receipt.verification_method as string);
  expect(() => manager.processMessage(session, acceptance(session, proposed), statuses)).toThrowError(
    expect.objectContaining({ code: change === "expired" ? "AUTHORITY_STATUS_STALE" : "AUTHORITY_STATUS_INVALID" }),
  );
  expect(session.state).toBe(SessionState.NEGOTIATING);
});

test("commitment fence rechecks time after verifying both signatures", () => {
  const { manager, session } = strictSecuritySession();
  const proposed = securityOffer(manager, session);
  const binding = { session_id: session.session_id, offer_hash: proposed.protocol_act_hash as string };
  const statuses = {
    initiator: statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z", { commitment: binding }),
    responder: statusReceipt(session.responder_mandate, "acceptor", "2026-03-24T10:00:00Z", { commitment: binding }),
  };
  const times = [date("2026-03-24T10:00:00Z"), date("2026-03-24T10:00:30Z")];
  (manager as unknown as { clock: () => Date }).clock = () => times.shift()!;
  const fence = manager as unknown as { checkCommitmentFence: (s: Session, m: Dict, st: typeof statuses) => void };
  expect(() => fence.checkCommitmentFence(session, acceptance(session, proposed), statuses))
    .toThrowError(expect.objectContaining({ code: "AUTHORITY_STATUS_STALE" }));
  expect(session.state).toBe(SessionState.NEGOTIATING);
});

test.each(["rollback", "same_revision_changed"])("receiver refuses %s authority", (change) => {
  const { manager, session } = strictSecuritySession();
  const grant = session.initiator_mandate;
  const message = { message_id: "m-1", message_type: "offer" };
  const boundary = manager as unknown as {
    currentMandateForRole: (s: Session, role: string, m: Dict, statuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }>) => Dict;
  };
  const first = statusReceipt(grant, "offerer", "2026-03-24T10:00:00Z", { revision: 2 });
  boundary.currentMandateForRole(session, "initiator", message, { initiator: first });
  const second = statusReceipt(grant, "offerer", "2026-03-24T10:00:00Z", change === "rollback" ? { revision: 1 } : { revision: 2, cap: 1 });
  expect(() => boundary.currentMandateForRole(session, "initiator", message, { initiator: second }))
    .toThrowError(expect.objectContaining({ code: "AUTHORITY_STATUS_STALE" }));
  expect(session.state).toBe(SessionState.ACTIVE);
});

test("receiver refuses a current grant that excludes the session deal type", () => {
  const { manager, session } = strictSecuritySession();
  const receipt = statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z");
  (receipt.receipt.current_mandate as Dict).authorized_deal_types = [];
  const { signature: _signature, ...payload } = receipt.receipt;
  receipt.receipt.signature = signJws(hashObject(payload), privateKeys.offerer, receipt.receipt.verification_method as string);
  const boundary = manager as unknown as {
    currentMandateForRole: (s: Session, role: string, m: Dict, statuses: Record<string, typeof receipt>) => Dict;
  };
  expect(() => boundary.currentMandateForRole(session, "initiator", { message_type: "offer" }, { initiator: receipt }))
    .toThrowError(expect.objectContaining({ code: "MANDATE_INSUFFICIENT" }));
});

test("receiver checks current scope expiry after verifying the signature", () => {
  const { manager, session } = strictSecuritySession();
  const receipt = statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z", {
    validUntil: "2026-03-24T10:00:01Z",
  });
  const times = [date("2026-03-24T10:00:00Z"), date("2026-03-24T10:00:02Z")];
  (manager as unknown as { clock: () => Date }).clock = () => times.shift()!;
  const boundary = manager as unknown as {
    currentMandateForRole: (s: Session, role: string, m: Dict, statuses: Record<string, typeof receipt>) => Dict;
  };
  expect(() => boundary.currentMandateForRole(session, "initiator", { message_type: "offer" }, { initiator: receipt }))
    .toThrowError(expect.objectContaining({ code: "MANDATE_INVALID" }));
});

test.each([
  [{ total_value: 1, currency: "EUR" }, "MANDATE_INVALID"],
  [{ total_value: "not-an-integer", currency: "USD" }, "MANDATE_INVALID"],
  [{ total_value: 20_000_000, currency: "USD" }, "MANDATE_INSUFFICIENT"],
] as const)("commitment scope rejects invalid terms", (terms, code) => {
  const { manager, session } = strictSecuritySession();
  const boundary = manager as unknown as { enforceMaxCommitment: (s: Session, role: string, t: Dict, m: Dict) => void };
  expect(() => boundary.enforceMaxCommitment(session, "initiator", terms, { message_id: "m-1" }))
    .toThrowError(expect.objectContaining({ code }));
});

test.each(["missing", "revoked", "expiry_during_check"])("final commit fence fails closed for %s", (failure) => {
  const { manager, session } = strictSecuritySession();
  const proposed = securityOffer(manager, session);
  const binding = { session_id: session.session_id, offer_hash: proposed.protocol_act_hash as string };
  if (failure === "expiry_during_check") session.initiator_mandate.valid_until = "2026-03-24T10:00:01Z";
  const statuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }> = {
    initiator: statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z", { commitment: binding }),
    responder: statusReceipt(session.responder_mandate, "acceptor", "2026-03-24T10:00:00Z", { commitment: binding }),
  };
  if (failure === "missing") delete statuses.initiator;
  if (failure === "revoked") statuses.initiator = statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z", { status: "revoked", revision: 2 });
  if (failure === "expiry_during_check") {
    const times = [date("2026-03-24T10:00:00Z"), date("2026-03-24T10:00:02Z")];
    (manager as unknown as { clock: () => Date }).clock = () => times.shift()!;
  }
  const boundary = manager as unknown as { checkCommitmentFence: (s: Session, m: Dict, st: typeof statuses) => void };
  const code = failure === "missing" ? "AUTHORITY_STATUS_UNAVAILABLE" : failure === "revoked" ? "MANDATE_REVOKED" : "MANDATE_INVALID";
  expect(() => boundary.checkCommitmentFence(session, acceptance(session, proposed), statuses))
    .toThrowError(expect.objectContaining({ code }));
  expect(session.state).toBe(SessionState.NEGOTIATING);
});

test.each(["accepted_offer_id", "accepted_protocol_act_hash"])("acceptance cannot change %s even with valid leases", (field) => {
  const { manager, session } = strictSecuritySession();
  const proposed = securityOffer(manager, session);
  const accepted = acceptance(session, proposed);
  accepted[field] = "different";
  accepted.acceptance_signature = signJws(
    signedActHash(accepted, { versionWhenAbsent: PROTOCOL_ACT_VERSION }) as string,
    privateKeys.acceptor, accepted.sender_verification_method as string,
  );
  const binding = { session_id: session.session_id, offer_hash: accepted.accepted_protocol_act_hash as string };
  const statuses = {
    initiator: statusReceipt(session.initiator_mandate, "offerer", "2026-03-24T10:00:00Z", { commitment: binding }),
    responder: statusReceipt(session.responder_mandate, "acceptor", "2026-03-24T10:00:00Z", { commitment: binding }),
  };
  expect(() => manager.processMessage(session, accepted, statuses)).toThrowError(expect.objectContaining({ code: "OFFER_HASH_MISMATCH" }));
  expect(session.state).toBe(SessionState.NEGOTIATING);
});

test("the runner reads the current cap from the fixture", async () => {
  const fixture = getFixture("commit_after_counterparty_authority_narrowed");
  ((fixture.given as Dict).offerer_authority as Dict).max_commitment_value_at_commit = 9_700_000;
  await expect(runAuthorityFixture(fixture)).rejects.toThrow();
});

test.each([false, true])("client rechecks the clock after fetching authority: expires=%s", async (expires) => {
  const { session, clock } = strictSecuritySession();
  const grant = structuredClone(session.initiator_mandate);
  if (expires) grant.valid_until = "2026-03-24T10:00:01Z";
  let requests = 0;
  const client = new A2CNClient({
    agentInfo: { did: INITIATOR_DID, agent_id: "offerer-agent", verification_method: `${INITIATOR_DID}#key-1` },
    privateKey: privateKeys.offerer, mandate: grant, clock: () => clock.value,
    authorityStatusProvider: async (value, challenge) => {
      if (expires) {
        const status = statusReceipt(value, "offerer", clock.value.toISOString(), { challenge });
        clock.value = date("2026-03-24T10:00:02Z");
        return status;
      }
      clock.value = date("2026-03-24T10:00:01Z");
      return statusReceipt(value, "offerer", clock.value.toISOString(), { challenge });
    },
    fetchFn: async () => { requests += 1; return new Response("{}", { status: 200 }); },
  });
  client._sessions[session.session_id] = {
    session_init: { protocol_version: PROTOCOL_ACT_VERSION }, session_ack: { protocol_version: PROTOCOL_ACT_VERSION, session_params_accepted: session.session_params },
    sequence_number: 0, round_number: 0, current_turn: "initiator", offer_chain: [], message_log: [], latest_offer: null,
  };
  const promise = client.sendOffer("https://receiver.example", RESPONDER_DID, session.session_id, { total_value: 1, currency: "USD" });
  if (expires) {
    await expect(promise).rejects.toMatchObject({ code: "MANDATE_INVALID" });
    expect(requests).toBe(0);
    expect(client._sessions[session.session_id].sequence_number).toBe(0);
  } else {
    await expect(promise).resolves.toEqual({});
    expect(requests).toBe(1);
  }
});

test("client rejects a rollback after observing revocation", async () => {
  const { session, clock } = strictSecuritySession();
  let calls = 0;
  const client = new A2CNClient({
    agentInfo: { did: INITIATOR_DID, agent_id: "offerer-agent", verification_method: `${INITIATOR_DID}#key-1` },
    privateKey: privateKeys.offerer, mandate: session.initiator_mandate, clock: () => clock.value,
    authorityStatusProvider: async (grant, challenge) => {
      calls += 1;
      return statusReceipt(grant, "offerer", clock.value.toISOString(), {
        status: calls === 1 ? "revoked" : "active", revision: calls === 1 ? 2 : 1, challenge,
      });
    },
  });
  client._sessions[session.session_id] = {
    session_init: { protocol_version: PROTOCOL_ACT_VERSION }, session_ack: { protocol_version: PROTOCOL_ACT_VERSION, session_params_accepted: session.session_params },
    sequence_number: 0, round_number: 0, current_turn: "initiator", offer_chain: [], message_log: [], latest_offer: null,
  };
  for (const code of ["MANDATE_REVOKED", "AUTHORITY_STATUS_STALE"]) {
    await expect(client.sendOffer("https://receiver.example", RESPONDER_DID, session.session_id, { total_value: 1, currency: "USD" }))
      .rejects.toMatchObject({ code });
    expect(client._sessions[session.session_id].sequence_number).toBe(0);
  }
});
