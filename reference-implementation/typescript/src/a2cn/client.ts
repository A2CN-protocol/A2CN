/**
 * A2CN Initiator Client (Section 3.1, 6, 7)
 *
 * Implements the buyer-side agent:
 *   - fetchDiscovery
 *   - initiateSession
 *   - sendOffer
 *   - sendAcceptance
 */

import { randomBytes, randomUUID, type KeyObject } from "node:crypto";

import { hashObject, signJws } from "./crypto.js";
import type { SigningPublicKey } from "./crypto.js";
import { AuthorityStatusError, fetchMandateStatusReceipt, verifyMandateStatusReceipt } from "./authority.js";
import { ownGet, setOwn } from "./own.js";
import { generateTransactionRecord, type RecordSession } from "./record.js";
import {
  A2CNError,
  SessionState,
  checkFixedMoneyParams,
  checkOfferMoneyParams,
  checkSessionVersions,
} from "./session.js";
import {
  PROTOCOL_ACT_VERSION,
  negotiatedProtocolVersion,
  protocolActObject,
  signedActHash,
  type Dict,
} from "./messages.js";

export const A2CN_CONTENT_TYPE = "application/a2cn+json";

function nowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function expiresAtIso(seconds: number): string {
  return new Date(Date.now() + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export interface ClientSessionState {
  session_init: Dict;
  session_ack: Dict;
  sequence_number: number;
  round_number: number;
  current_turn: string;
  offer_chain: string[];
  message_log: Dict[];
  latest_offer: Dict | null;
}

export class HttpStatusError extends Error {
  status: number;
  body: string;

  constructor(status: number, body: string, url: string) {
    super(`HTTP ${status} for ${url}: ${body}`);
    this.name = "HttpStatusError";
    this.status = status;
    this.body = body;
  }
}

/**
 * Buyer-side A2CN client. Holds identity info and a fetch implementation.
 */
export class A2CNClient {
  agentInfo: Dict;
  privateKey: KeyObject;
  mandate: Dict;
  authToken: string | null;
  /** Optional per-request token factory (fresh JWT per request, anti-replay safe). */
  authTokenFactory: (() => Promise<string> | string) | null;
  _http: typeof fetch;
  private authorityStatusProvider: ((mandate: Dict, challenge: string) => Promise<{ receipt: Dict; publicKey: SigningPublicKey }>) | null;
  private clock: () => Date;
  private readonly authorityRevisions = new Map<string, { revision: number; stateHash: string }>();
  _sessions: Record<string, ClientSessionState> = {};

  constructor(options: {
    agentInfo: Dict;
    privateKey: KeyObject;
    mandate: Dict;
    fetchFn?: typeof fetch;
    authToken?: string | null;
    authTokenFactory?: (() => Promise<string> | string) | null;
    authorityStatusProvider?: ((mandate: Dict, challenge: string) => Promise<{ receipt: Dict; publicKey: SigningPublicKey }>) | null;
    clock?: () => Date;
  }) {
    this.agentInfo = options.agentInfo;
    this.privateKey = options.privateKey;
    this.mandate = options.mandate;
    this._http = options.fetchFn ?? fetch;
    this.authToken = options.authToken ?? null;
    this.authTokenFactory = options.authTokenFactory ?? null;
    this.authorityStatusProvider = options.authorityStatusProvider ?? null;
    this.clock = options.clock ?? (() => new Date());
  }

  protected async preflightAuthority(sessionId: string, terms: Dict): Promise<void> {
    const mandate = this.mandate;
    const now = this.clock();
    if (Number.isNaN(now.getTime())) {
      throw new A2CNError("MANDATE_INVALID", "Client clock must return a valid Date", 403, { sessionId });
    }
    const validUntil = mandate.valid_until;
    const expiry = typeof validUntil === "string" ? Date.parse(validUntil) : NaN;
    if (Number.isNaN(expiry) || !/(?:Z|[+-]\d{2}:\d{2})$/i.test(validUntil as string)) {
      throw new A2CNError("MANDATE_INVALID", "Local mandate has no valid date-time valid_until", 403, { sessionId });
    }
    if (now.getTime() >= expiry) {
      throw new A2CNError("MANDATE_INVALID", `Local mandate expired at ${validUntil as string}`, 403, { sessionId });
    }
    const endpoint = mandate.authority_status_endpoint;
    if (endpoint === undefined) {
      throw new A2CNError("AUTHORITY_STATUS_UNAVAILABLE", "Local mandate has no authority status endpoint", 503, { sessionId });
    }
    if (typeof mandate.agent_did !== "string" || mandate.agent_did !== this.agentInfo.did) {
      throw new A2CNError("MANDATE_INVALID", "Local mandate is not bound to this agent DID", 403, { sessionId });
    }
    const challenge = randomBytes(24).toString("base64url");
    try {
      const status = this.authorityStatusProvider
        ? await this.authorityStatusProvider(mandate, challenge)
        : await fetchMandateStatusReceipt(mandate, { challenge });
      if (status.receipt.challenge !== challenge) {
        throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status receipt did not echo the request challenge");
      }
      // Re-read the clock after the request: the endpoint may have issued its
      // receipt, or the mandate may have expired, while the request was in flight.
      const responseTime = this.clock();
      if (Number.isNaN(responseTime.getTime()) || responseTime.getTime() >= expiry) {
        throw new A2CNError("MANDATE_INVALID", `Local mandate expired at ${validUntil as string}`, 403, { sessionId });
      }
      const current = verifyMandateStatusReceipt(mandate, status.receipt, status.publicKey, responseTime);
      const authorityKey = JSON.stringify([mandate.principal_did, mandate.mandate_id]);
      const revision = status.receipt.revision as number;
      const stateHash = hashObject({ status: status.receipt.status, current_mandate: status.receipt.current_mandate });
      const previous = this.authorityRevisions.get(authorityKey);
      if (previous && (revision < previous.revision || (revision === previous.revision && stateHash !== previous.stateHash))) {
        throw new A2CNError("AUTHORITY_STATUS_STALE", "Local authority revision moved backwards or changed without advancing", 503, { sessionId });
      }
      this.authorityRevisions.set(authorityKey, { revision, stateHash });
      if (status.receipt.status === "revoked") {
        throw new A2CNError("MANDATE_REVOKED", "Principal has revoked the local mandate", 403, { sessionId });
      }
      const session = ownGet(this._sessions, sessionId) as ClientSessionState;
      const dealType = (session.session_ack.session_params_accepted as Dict).deal_type;
      if (!(current.authorized_deal_types as unknown[]).includes(dealType)) {
        throw new A2CNError("MANDATE_INSUFFICIENT", `Local mandate no longer authorizes deal type ${JSON.stringify(dealType)}`, 403, { sessionId });
      }
      const cap = current.max_commitment_value as number | undefined;
      const total = terms.total_value as number | undefined;
      if (cap !== undefined && total !== undefined && total > cap) {
        throw new A2CNError("MANDATE_INSUFFICIENT", `Commitment total_value ${total} exceeds local mandate max_commitment_value ${cap}`, 403, { sessionId });
      }
      if (current.max_commitment_currency && terms.currency !== current.max_commitment_currency) {
        throw new A2CNError("MANDATE_INVALID", "Commitment currency does not match the local mandate", 403, { sessionId });
      }
    } catch (exc) {
      if (exc instanceof A2CNError) throw exc;
      if (exc instanceof AuthorityStatusError) {
        throw new A2CNError(exc.code, exc.message, exc.httpStatus, { sessionId });
      }
      throw new A2CNError("AUTHORITY_STATUS_UNAVAILABLE", "Current local authority status could not be established", 503, {
        sessionId,
      });
    }
  }

  private async authHeaders(): Promise<Record<string, string>> {
    if (this.authTokenFactory) {
      const token = await this.authTokenFactory();
      return { Authorization: `Bearer ${token}` };
    }
    if (this.authToken) {
      return { Authorization: `Bearer ${this.authToken}` };
    }
    return {};
  }

  private async requestJson(
    url: string,
    init: { method?: string; headers?: Record<string, string>; body?: string } = {},
  ): Promise<Dict> {
    const resp = await this._http(url, init);
    const text = await resp.text();
    if (resp.status >= 400) {
      throw new HttpStatusError(resp.status, text, url);
    }
    return JSON.parse(text) as Dict;
  }

  /**
   * Fetch the discovery document at {baseUrl}/.well-known/a2cn-agent.
   * Section 4.3.
   */
  async fetchDiscovery(baseUrl: string): Promise<Dict> {
    return this.requestJson(`${baseUrl}/.well-known/a2cn-agent`);
  }

  /**
   * Send a SessionInit and return the SessionAck dict.
   * Section 6.3.
   */
  async initiateSession(endpoint: string, _responderDid: string, sessionParams: Dict): Promise<Dict> {
    const messageId = randomUUID();

    const sessionInit: Dict = {
      message_type: "session_init",
      message_id: messageId,
      protocol_version: PROTOCOL_ACT_VERSION,
      session_params: sessionParams,
      initiator: this.agentInfo,
      initiator_mandate: this.mandate,
    };

    const headers = {
      "Content-Type": A2CN_CONTENT_TYPE,
      "Idempotency-Key": messageId,
      ...(await this.authHeaders()),
    };

    const ack = await this.requestJson(`${endpoint}/sessions`, {
      method: "POST",
      headers,
      body: JSON.stringify(sessionInit),
    });

    if (ack === null || typeof ack !== "object" || Array.isArray(ack)) {
      throw new A2CNError("INVALID_REQUEST", "SessionAck must be a JSON object", 400);
    }

    // The responder must state the version this client proposed (Section 12.1.7),
    // which is the current one: a live session is never established at a
    // superseded version, so no legacy replay here (Section 11.2.1). It must
    // also echo currency, and any basis it carries, unchanged (Section 6.4.1)
    checkSessionVersions(sessionInit, ack);
    checkFixedMoneyParams(sessionParams, ack.session_params_accepted);

    // Cache session state
    const sessionId = ack.session_id as string;
    // The responder chose this id, so it is stored as an own entry whatever it is.
    setOwn(this._sessions, sessionId, {
      session_init: sessionInit,
      session_ack: ack,
      sequence_number: 0,
      round_number: 0,
      current_turn: "initiator",
      offer_chain: [],
      message_log: [],
      latest_offer: null,
    });

    return ack;
  }

  /**
   * Construct, sign, and send an Offer or Counteroffer.
   * Section 7.1 + 7.3.
   */
  async sendOffer(
    endpoint: string,
    _responderDid: string,
    sessionId: string,
    terms: Dict,
    inReplyTo: string | null = null,
  ): Promise<Dict> {
    const state = ownGet(this._sessions, sessionId) as ClientSessionState;
    // Check the terms before the counters move, so a refused offer leaves
    // nothing to undo and the corrected one goes out in the same round (Section 7.2)
    checkOfferMoneyParams(state.session_ack.session_params_accepted as Dict, terms, { sessionId });
    await this.preflightAuthority(sessionId, terms);
    state.sequence_number += 1;
    state.round_number += 1;

    const roundNumber = state.round_number;
    const sequenceNumber = state.sequence_number;
    const messageType = roundNumber === 1 ? "offer" : "counteroffer";
    const messageId = randomUUID();
    const timestamp = nowIso();
    const expiresAt = expiresAtIso(
      ((state.session_ack.session_params_accepted as Dict).round_timeout_seconds as number) ?? 900,
    );

    // Build protocol act object (Section 7.3.1)
    const protocolAct = protocolActObject({
      protocol_version: negotiatedProtocolVersion(state.session_init, state.session_ack),
      session_id: sessionId,
      round_number: roundNumber,
      sequence_number: sequenceNumber,
      message_type: messageType,
      sender_did: this.agentInfo.did,
      timestamp,
      expires_at: expiresAt,
      terms,
    });

    const protocolActHash = hashObject(protocolAct);
    const protocolActSignature = signJws(
      protocolActHash,
      this.privateKey,
      this.agentInfo.verification_method as string,
    );

    const offer: Dict = {
      message_type: messageType,
      message_id: messageId,
      session_id: sessionId,
      round_number: roundNumber,
      sequence_number: sequenceNumber,
      sender_did: this.agentInfo.did,
      sender_agent_id: this.agentInfo.agent_id,
      sender_verification_method: this.agentInfo.verification_method,
      timestamp,
      expires_at: expiresAt,
      terms,
      protocol_act_hash: protocolActHash,
      protocol_act_signature: protocolActSignature,
    };
    if (inReplyTo) {
      offer.in_reply_to = inReplyTo;
    }

    const headers = {
      "Content-Type": A2CN_CONTENT_TYPE,
      "Idempotency-Key": messageId,
      ...(await this.authHeaders()),
    };

    const result = await this.requestJson(`${endpoint}/sessions/${sessionId}/messages`, {
      method: "POST",
      headers,
      body: JSON.stringify(offer),
    });

    state.offer_chain.push(protocolActHash);
    state.message_log.push(offer);
    state.latest_offer = offer;

    return result;
  }

  /**
   * Sign and send an Acceptance for the given offer dict.
   * Section 7.4.
   */
  async sendAcceptance(
    endpoint: string,
    _responderDid: string,
    sessionId: string,
    offer: Dict,
  ): Promise<Dict> {
    const state = ownGet(this._sessions, sessionId) as ClientSessionState;
    // The offer may never have passed the receive check: a caller can hand over
    // any object, and a message whose message_type is not exactly offer or
    // counteroffer is recorded unchecked. Hold its terms to the session before
    // the counters move, so a refused acceptance leaves nothing to undo (Section 7.2)
    checkOfferMoneyParams(state.session_ack.session_params_accepted as Dict, offer.terms, {
      sessionId,
      messageId: offer.message_id as string | undefined,
    });
    await this.preflightAuthority(sessionId, (offer.terms as Dict) ?? {});
    state.sequence_number += 1;
    const sequenceNumber = state.sequence_number;
    const roundNumber = state.round_number;
    const messageId = randomUUID();
    const timestamp = nowIso();

    const acceptedOfferId = offer.message_id as string;
    const acceptedHash = offer.protocol_act_hash as string;

    const acceptance: Dict = {
      message_type: "acceptance",
      message_id: messageId,
      session_id: sessionId,
      in_reply_to: acceptedOfferId,
      round_number: roundNumber,
      sequence_number: sequenceNumber,
      accepted_offer_id: acceptedOfferId,
      accepted_protocol_act_hash: acceptedHash,
      sender_did: this.agentInfo.did,
      sender_agent_id: this.agentInfo.agent_id,
      sender_verification_method: this.agentInfo.verification_method,
      timestamp,
    };

    // Signed over the act's own envelope (Section 7.3.1): the common header plus
    // an acceptance's payload, accepted_offer_id and accepted_protocol_act_hash.
    // The act is built first so that what is signed is rebuilt from the very
    // message that goes on the wire.
    acceptance.acceptance_signature = signJws(
      signedActHash(acceptance, {
        versionWhenAbsent: negotiatedProtocolVersion(state.session_init, state.session_ack),
      }) as string,
      this.privateKey,
      this.agentInfo.verification_method as string,
    );

    const headers = {
      "Content-Type": A2CN_CONTENT_TYPE,
      "Idempotency-Key": messageId,
      ...(await this.authHeaders()),
    };

    const result = await this.requestJson(`${endpoint}/sessions/${sessionId}/messages`, {
      method: "POST",
      headers,
      body: JSON.stringify(acceptance),
    });
    state.message_log.push(acceptance);
    return result;
  }

  async getSessionState(endpoint: string, sessionId: string): Promise<Dict> {
    return this.requestJson(`${endpoint}/sessions/${sessionId}`, {
      headers: await this.authHeaders(),
    });
  }

  async getTransactionRecord(endpoint: string, sessionId: string): Promise<Dict> {
    return this.requestJson(`${endpoint}/sessions/${sessionId}/record`, {
      headers: await this.authHeaders(),
    });
  }

  /**
   * Build the transaction record from client-side state.
   * Used to assert identical record_hash with the server's record.
   */
  buildClientSideRecord(sessionId: string): Dict {
    const state = ownGet(this._sessions, sessionId) as ClientSessionState;

    // Build a minimal Session-like object for generateTransactionRecord
    const mockSession = new MockSession(
      sessionId,
      state.session_init,
      state.session_ack,
      state.message_log,
      state.offer_chain,
    );
    return generateTransactionRecord(mockSession);
  }

  /**
   * Record an incoming message from the counterparty into client-side session state.
   * Must be called for every received offer/counteroffer/acceptance so that
   * buildClientSideRecord() produces the correct offer_chain_hash.
   * Fix 5.8: replaces manual state patching in examples.
   */
  processIncoming(sessionId: string, message: Dict): void {
    if (message.session_id && message.session_id !== sessionId) {
      throw new Error(
        `Message session_id mismatch: expected ${JSON.stringify(sessionId)}, ` +
          `got ${JSON.stringify(message.session_id)}`,
      );
    }
    const state = ownGet(this._sessions, sessionId) as ClientSessionState;
    const msgType = (message.message_type as string) ?? "";

    if (msgType === "offer" || msgType === "counteroffer") {
      // The initiator is a receiver too: before recording an offer, refuse it
      // if its terms break the session's currency or basis (Section 7.2)
      checkOfferMoneyParams(state.session_ack.session_params_accepted as Dict, message.terms, {
        sessionId,
        messageId: message.message_id as string | undefined,
      });
    }

    state.message_log.push(message);

    if (msgType === "offer" || msgType === "counteroffer") {
      const pah = message.protocol_act_hash as string | undefined;
      if (pah) {
        state.offer_chain.push(pah);
      }
      state.sequence_number = (message.sequence_number as number) ?? state.sequence_number;
      state.round_number = (message.round_number as number) ?? state.round_number;
      state.latest_offer = message;
      // Flip turn back to initiator after a responder counteroffer
      state.current_turn = "initiator";
    } else if (msgType === "acceptance") {
      state.sequence_number = (message.sequence_number as number) ?? state.sequence_number;
      state.current_turn = "none";
    }
  }

  async close(): Promise<void> {
    // fetch has no persistent connection object to close
  }
}

/** Minimal Session-like object for client-side record generation. */
export class MockSession implements RecordSession {
  session_id: string;
  _session_init: Dict;
  _session_ack: Dict;
  _message_log: Dict[];
  _offer_chain: string[];
  state: string;
  session_created_at: string;
  _final_offer: Dict | null;
  _final_acceptance: Dict | null;
  round_number: number;
  initiator_mandate: Dict;
  responder_mandate: Dict;
  session_params: Dict;
  terminal_message_id: string | null = null;
  approval_receipts: Dict[] = [];

  constructor(
    sessionId: string,
    sessionInit: Dict,
    sessionAck: Dict,
    messageLog: Dict[],
    offerChain: string[],
  ) {
    this.session_id = sessionId;
    this._session_init = sessionInit;
    this._session_ack = sessionAck;
    this._message_log = messageLog;
    this._offer_chain = offerChain;
    this.state = SessionState.COMPLETED;
    this.session_created_at = (sessionAck.session_created_at as string) ?? "";

    // Find final offer and acceptance from message log
    const acceptance =
      [...messageLog].reverse().find((m) => m.message_type === "acceptance") ?? null;
    const acceptedOfferId = acceptance ? (acceptance.accepted_offer_id as string) : null;
    const finalOffer = messageLog.find((m) => m.message_id === acceptedOfferId) ?? null;

    this._final_offer = finalOffer;
    this._final_acceptance = acceptance;
    this.round_number = Math.max(
      0,
      ...messageLog.filter((m) => "round_number" in m).map((m) => (m.round_number as number) ?? 0),
    );

    // Extract party info
    this.initiator_mandate = (sessionInit.initiator_mandate as Dict) ?? {};
    this.responder_mandate = (sessionAck.responder_mandate as Dict) ?? {};
    this.session_params = (sessionAck.session_params_accepted as Dict) ?? {};
  }
}
