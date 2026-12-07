/**
 * A2CN Session State Machine (Section 8)
 *
 * Maintains the authoritative session state for the responder side.
 * Enforces:
 *   - Turn-taking (Section 3.2)
 *   - Sequence number ordering (Section 7.1)
 *   - State machine transitions (Section 8.3–8.4)
 *   - Idempotency (Section 6.1)
 */

import { hashObject, verifyApprovalReceiptSignature, verifyJws } from "./crypto.js";
import { didDocumentIsFor, getPublicKey, getVerificationMethod, type DidDocument } from "./did.js";
import { A2CNError, now } from "./errors.js";
import { hasOwn, ownGet, setOwn } from "./own.js";
import {
  SUPPORTED_SESSION_CURRENCIES,
  sessionCurrencyIsSupported,
  termsLineItemViolation,
} from "./line_items.js";
import {
  ESTABLISHMENT_WIRE_VERSIONS,
  PROTOCOL_ACT_VERSION,
  RESERVED_WIRE_KEYS,
  SIGNED_ACT_SIGNATURE_FIELDS,
  isActInteger,
  negotiatedProtocolVersion,
  protocolActObject,
  signedActHash,
  type Dict,
} from "./messages.js";
import { AuthorityStatusError, verifyMandateStatusReceipt } from "./authority.js";
import type { SigningPublicKey } from "./crypto.js";

// Re-exported: see the note beside their old home further down this file.
export { A2CNError, now };

// ---------------------------------------------------------------------------
// States (Section 8.2)
// ---------------------------------------------------------------------------

export const SessionState = {
  PENDING: "PENDING",
  ACTIVE: "ACTIVE",
  NEGOTIATING: "NEGOTIATING",
  AWAITING_HUMAN_APPROVAL: "AWAITING_HUMAN_APPROVAL",
  COMPLETED: "COMPLETED",
  REJECTED_FINAL: "REJECTED_FINAL",
  WITHDRAWN: "WITHDRAWN",
  TIMED_OUT: "TIMED_OUT",
  IMPASSE: "IMPASSE", // v0.2.0: consecutive non-moving rounds exceeded threshold
  ERROR: "ERROR",

  TERMINAL: new Set([
    "COMPLETED",
    "REJECTED_FINAL",
    "WITHDRAWN",
    "TIMED_OUT",
    "IMPASSE",
    "ERROR",
  ]),
} as const;

// ---------------------------------------------------------------------------
// Session data container
// ---------------------------------------------------------------------------

export class Session {
  // Identity
  session_id: string;
  protocol_version = PROTOCOL_ACT_VERSION;

  // State machine
  state: string = SessionState.PENDING;
  current_turn = "initiator"; // "initiator" | "responder" | "none"
  terminal_reason: string | null = null;
  terminal_message_id: string | null = null;

  // Counters
  round_number = 0;
  max_rounds = 10;
  sequence_number = 0; // last processed sequence number

  // Offer tracking
  latest_offer_id: string | null = null;
  latest_offer_hash: string | null = null;
  latest_offer_total_value: number | null = null; // for impasse detection / reporting

  // Human approval pause state
  approval_pending_offer_id: string | null = null;
  approval_pending_offer_hash: string | null = null;
  approval_pending_sender_role: string | null = null;
  approval_pending_mandate: Dict | null = null;
  approval_receipt_id: string | null = null;
  approval_receipts: Dict[] = [];

  // v0.2.0: Impasse detection (OQ-005)
  impasse_threshold = 3; // from session_params
  consecutive_non_moving_rounds = 0;
  _impasse_last_total_by_role: Record<string, unknown> = {};
  _impasse_unchanged_roles_this_round: Set<string> = new Set();

  // Timing
  session_created_at = "";
  state_updated_at = "";
  session_timeout_seconds = 3600;

  // Session params (for GET /sessions/{id} response)
  session_params: Dict = {};

  // Party info (from SessionInit / SessionAck)
  initiator_info: Dict = {};
  responder_info: Dict = {};
  initiator_mandate: Dict = {};
  responder_mandate: Dict = {};

  // Message store (idempotency): message_id → response dict
  _processed_messages: Record<string, Dict> = {};

  // Full message history for audit log / transaction record
  _message_log: Dict[] = [];

  // Offer chain (protocol_act_hash values in order, for offer_chain_hash)
  _offer_chain: string[] = [];

  // The accepted offer and acceptance messages (set on COMPLETED)
  _final_offer: Dict | null = null;
  _final_acceptance: Dict | null = null;
  _pending_acceptance: Dict | null = null;
  _authority_revisions: Record<string, number> = {};
  _authority_snapshots: Record<string, string> = {};

  // The SessionInit message (for audit log / transaction record)
  _session_init: Dict | null = null;
  _session_ack: Dict | null = null;

  constructor(props: { session_id: string } & Partial<Session>) {
    this.session_id = props.session_id;
    Object.assign(this, props);
  }

  isTerminal(): boolean {
    return SessionState.TERMINAL.has(this.state);
  }

  /** Canonical response for GET /sessions/{session_id} (Section 8.1). */
  toStateDict(): Dict {
    return {
      session_id: this.session_id,
      protocol_version: this.protocol_version,
      state: this.state,
      current_turn: this.current_turn,
      round_number: this.round_number,
      max_rounds: this.max_rounds,
      sequence_number: this.sequence_number,
      latest_offer_id: this.latest_offer_id,
      latest_offer_hash: this.latest_offer_hash,
      approval_pending_offer_id: this.approval_pending_offer_id,
      approval_pending_offer_hash: this.approval_pending_offer_hash,
      approval_receipt_id: this.approval_receipt_id,
      terminal_reason: this.terminal_reason,
      terminal_message_id: this.terminal_message_id,
      session_created_at: this.session_created_at,
      state_updated_at: this.state_updated_at,
      session_params: this.session_params,
    };
  }
}

// ---------------------------------------------------------------------------
// Money parameters fixed at initiation (Sections 6.3.1, 6.4.1)
// ---------------------------------------------------------------------------

/** session_params.basis values. A label only: nothing here converts net and gross. */
export const SESSION_BASES: readonly string[] = ["net", "gross"];

// Section 6.4.1 also fixes deal_type and both timeouts; only the money
// parameters are checked here.
const FIXED_MONEY_PARAMS = ["currency", "basis"] as const;

function isJsonObject(value: unknown): value is Dict {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Reject malformed money parameters, or a SessionAck that changed currency or basis.
 *
 * `proposed` is the SessionInit's session_params and `accepted` the SessionAck's
 * session_params_accepted; both must be objects, and each must carry currency,
 * which is REQUIRED. basis is optional with no default: adding or altering it
 * counts as a change, while a SessionAck that omits it (from a responder that
 * predates basis) leaves the session's basis unstated. Both sides are validated
 * before they are compared (Section 6.4.1), so a malformed value is reported as
 * malformed, never as a change: an unrecognized basis is INVALID_BASIS, and a
 * malformed currency or a part that is not an object is INVALID_REQUEST.
 * SESSION_PARAM_CHANGED, naming the parameter, is left for a well-formed value
 * that differs (Section 12.3).
 */
/**
 * The wire version both messages agree on, or PROTOCOL_VERSION_MISMATCH (Section 12.1.7).
 *
 * A SessionAck states the version of the SessionInit it answers. A message that
 * states none, states one this implementation does not recognise, or states
 * another than its counterpart is refused rather than filled in, so no party
 * signs under a version it did not propose.
 *
 * A new session is established only at a version in ESTABLISHMENT_WIRE_VERSIONS
 * (Section 11.2.1), so a pair agreeing on a superseded version is refused as
 * well. legacyReplay lifts that one refusal, and only for rebuilding a recorded
 * session to verify its records; see SessionManager.createSession.
 */
export function checkSessionVersions(
  sessionInit: unknown,
  sessionAck: unknown,
  { legacyReplay = false }: { legacyReplay?: boolean } = {},
): string {
  let version: string;
  try {
    if (sessionAck === null || sessionAck === undefined) {
      throw new Error("SessionAck protocol_version must be a non-empty string");
    }
    version = negotiatedProtocolVersion(sessionInit, sessionAck);
  } catch (exc) {
    throw new A2CNError("PROTOCOL_VERSION_MISMATCH", (exc as Error).message, 400);
  }
  if (!legacyReplay && !ESTABLISHMENT_WIRE_VERSIONS.includes(version)) {
    throw new A2CNError(
      "PROTOCOL_VERSION_MISMATCH",
      `protocol_version ${version} is recognised only for verifying records; ` +
        `a new session establishes at ${PROTOCOL_ACT_VERSION}`,
      400,
    );
  }
  return version;
}

export function checkFixedMoneyParams(proposed: unknown, accepted: unknown): asserts accepted is Dict {
  if (!isJsonObject(proposed)) {
    throw new A2CNError("INVALID_REQUEST", "SessionInit session_params must be an object", 400);
  }
  if (typeof proposed.currency !== "string" || proposed.currency === "") {
    throw new A2CNError(
      "INVALID_REQUEST",
      `session_params.currency must be a non-empty string, got ${JSON.stringify(proposed.currency)}`,
      400,
    );
  }
  if (proposed.basis !== undefined && !SESSION_BASES.includes(proposed.basis as string)) {
    throw new A2CNError(
      "INVALID_BASIS",
      `session_params.basis must be 'net' or 'gross', got ${JSON.stringify(proposed.basis)}`,
      400,
    );
  }
  if (!isJsonObject(accepted)) {
    throw new A2CNError("INVALID_REQUEST", "SessionAck session_params_accepted must be an object", 400);
  }
  if (typeof accepted.currency !== "string" || accepted.currency === "") {
    throw new A2CNError(
      "INVALID_REQUEST",
      "session_params_accepted.currency must be a non-empty string, " +
        `got ${JSON.stringify(accepted.currency)}`,
      400,
    );
  }
  if (accepted.basis !== undefined && !SESSION_BASES.includes(accepted.basis as string)) {
    throw new A2CNError(
      "INVALID_BASIS",
      `session_params_accepted.basis must be 'net' or 'gross', got ${JSON.stringify(accepted.basis)}`,
      400,
    );
  }
  for (const key of FIXED_MONEY_PARAMS) {
    if (key === "basis" && accepted.basis === undefined) {
      continue; // unechoed: the session's basis is unstated (Section 6.4.1)
    }
    if (accepted[key] !== proposed[key]) {
      throw new A2CNError(
        "SESSION_PARAM_CHANGED",
        `SessionAck changed ${key}, which is fixed at session initiation`,
        400,
      );
    }
  }
}

/**
 * Hold every line item to the pinned money keys (Section 7.2).
 *
 * `terms.line_items` is OPTIONAL, but where it is present it is an array, and
 * every entry states its money as integer minor units under `unit_price_minor`
 * and `total_minor`. The bare names `unit_price` and `total` are refused rather
 * than read: the two conventions differ by a factor of one hundred, so reading
 * one as the other is not a rounding error but a hundredfold one, and it
 * arrives looking like agreement. A line item that omits a pinned key is
 * refused for the same reason — there is no second reading to fall back on,
 * only a guess. Both are `INVALID_LINE_ITEM` (Section 12.3), and the message
 * names the line and the key, so a sender can fix the one field rather than
 * resend the whole offer blind.
 */
export function checkOfferLineItems(
  terms: unknown,
  context: { sessionId?: string | null; messageId?: string | null } = {},
): void {
  const violation = termsLineItemViolation(terms);
  if (violation !== null) {
    throw new A2CNError("INVALID_LINE_ITEM", violation, 400, context);
  }
}

/**
 * Hold an offer's money to the session, and to Section 7.2's spellings.
 *
 * `sessionParams` are the parameters the session fixed, as the SessionAck's
 * session_params_accepted carries them. A receiver runs this on every offer and
 * counteroffer, and the reference client also runs it on each offer before
 * sending it. The checks are presence-aware, so an absent field is not the same
 * as null, and run in this order:
 *
 * 1. A terms.basis that is present must be 'net' or 'gross' (INVALID_BASIS).
 * 2. terms.currency must equal the session currency; absent, a different
 *    string, or a non-string is SESSION_PARAM_CHANGED.
 * 3. When the session fixed a basis, terms.basis must be present and equal to
 *    it; when the session fixed none, terms.basis must be absent, because an
 *    offer cannot introduce a basis (SESSION_PARAM_CHANGED).
 * 4. The session currency must be one this build can state minor amounts in
 *    (INVALID_LINE_ITEM). It runs after the checks above so that a
 *    counterparty's own mistake is reported before a limitation of ours, and it
 *    runs whether or not the offer carries line items: Section 7.2's money
 *    encoding attaches to the offer, and failing at the first offer is more
 *    honest than failing at the first line.
 * 5. Every line item states its money under the pinned keys
 *    (INVALID_LINE_ITEM; see checkOfferLineItems). It runs last because the
 *    session parameters settle what the amounts are denominated in before
 *    there is any point checking how they are spelled.
 *
 * A terms value that is not an object carries neither field. Nothing here
 * converts between currencies or between net and gross. The state machine does
 * not check an acceptance again, since the offer it accepts was checked on
 * receipt; the reference client checks the offer it is about to accept, because
 * the offer it is handed may never have been checked.
 */
export function checkOfferMoneyParams(
  sessionParams: Dict,
  terms: unknown,
  context: { sessionId?: string | null; messageId?: string | null } = {},
): void {
  const fields: Dict = isJsonObject(terms) ? terms : {};
  const offeredBasis = fields.basis;
  const offeredCurrency = fields.currency;

  if (offeredBasis !== undefined && !SESSION_BASES.includes(offeredBasis as string)) {
    throw new A2CNError(
      "INVALID_BASIS",
      `terms.basis must be 'net' or 'gross', got ${JSON.stringify(offeredBasis)}`,
      400,
      context,
    );
  }

  const sessionCurrency = sessionParams.currency;
  if (offeredCurrency === undefined || offeredCurrency !== sessionCurrency) {
    const stated =
      offeredCurrency === undefined
        ? "omits terms.currency"
        : `has terms.currency ${JSON.stringify(offeredCurrency)}`;
    throw new A2CNError(
      "SESSION_PARAM_CHANGED",
      `Offer ${stated}, but the session fixed currency ${JSON.stringify(sessionCurrency)} ` +
        "at initiation",
      400,
      context,
    );
  }

  const sessionBasis = sessionParams.basis;
  if (sessionBasis === undefined) {
    if (offeredBasis !== undefined) {
      throw new A2CNError(
        "SESSION_PARAM_CHANGED",
        `terms.basis ${JSON.stringify(offeredBasis)} adds a basis the session did not fix ` +
          "at initiation",
        400,
        context,
      );
    }
  } else if (offeredBasis === undefined || offeredBasis !== sessionBasis) {
    const stated =
      offeredBasis === undefined
        ? "omits terms.basis"
        : `has terms.basis ${JSON.stringify(offeredBasis)}`;
    throw new A2CNError(
      "SESSION_PARAM_CHANGED",
      `Offer ${stated}, but the session fixed basis ${JSON.stringify(sessionBasis)} at initiation`,
      400,
      context,
    );
  }

  if (!sessionCurrencyIsSupported(sessionCurrency)) {
    const carried = [...SUPPORTED_SESSION_CURRENCIES].sort().join(", ");
    throw new A2CNError(
      "INVALID_LINE_ITEM",
      "a line item states its money in minor units, and this implementation cannot " +
        `establish that the minor-unit exponent of session currency ` +
        `${JSON.stringify(sessionCurrency)} is 2; it carries ${carried} (Section 7.2)`,
      400,
      context,
    );
  }

  checkOfferLineItems(terms, context);
}

// ---------------------------------------------------------------------------
// Session manager / state machine
// ---------------------------------------------------------------------------

const VALID_MESSAGE_TYPES = new Set([
  "offer",
  "counteroffer",
  "acceptance",
  "rejection",
  "withdrawal",
]);

/** In-memory store + state machine for all sessions. */
/**
 * The wire version a live act of this session is signed and verified under.
 *
 * It is the version the session was negotiated at, read from the session's own
 * SessionAck and SessionInit (Section 12.1.7), never the version this
 * implementation happens to emit.
 */
function wireVersion(session: Session): string {
  return negotiatedProtocolVersion(session._session_init, session._session_ack);
}

// Default for applyApprovalReceipt: use the DID document registered with the
// manager, rather than one the caller resolved for this receipt.
const FROM_REGISTRY: unique symbol = Symbol("FROM_REGISTRY");

/**
 * The hash an act's signature must be over, or INVALID_SIGNATURE if it has none.
 *
 * An act holding a string that has no UTF-8 encoding (a lone surrogate) cannot
 * be canonicalized (RFC 8785), so no signature can be checked against it: it is
 * refused as an invalid signature, in both reference implementations, rather
 * than escaping as an internal error.
 */
function actHashOrRefuse<T>(compute: () => T, session: Session, messageId: string | undefined): T {
  try {
    return compute();
  } catch {
    throw new A2CNError("INVALID_SIGNATURE", "The act cannot be canonicalized (RFC 8785), so its signature cannot be checked", 400, {
      sessionId: session.session_id,
      messageId,
    });
  }
}

export class SessionManager {
  _sessions: Record<string, Session> = {};
  // Pre-session idempotency: message_id → response dict
  _init_responses: Record<string, Dict> = {};
  _did_documents: Record<string, Dict> = {};
  private readonly clock: () => Date;

  constructor(options: { clock?: () => Date } = {}) {
    this.clock = options.clock ?? (() => new Date(Date.now()));
  }

  currentTime(): Date {
    const value = this.clock();
    if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
      throw new Error("SessionManager clock must return a valid Date");
    }
    return new Date(value.getTime());
  }

  currentTimeIso(): string {
    return this.currentTime().toISOString().replace(/\.000Z$/, "Z");
  }

  /**
   * Register a resolved DID document for protocol-act signature checks.
   *
   * A document whose `id` is not exactly `did` is kept but never used: each use
   * checks it, and treats such a document as no document, because a document is
   * the document of the DID it names and of no other spelling (Section 4.2).
   */
  registerDidDocument(did: string, didDocument: Dict): void {
    setOwn(this._did_documents, did, didDocument);
  }

  /** Whether a DID document is registered for `did`. */
  hasDidDocument(did: string): boolean {
    return hasOwn(this._did_documents, did);
  }

  // ------------------------------------------------------------------
  // Session creation (on SessionInit)
  // ------------------------------------------------------------------

  hasInitResponse(messageId: string): boolean {
    return hasOwn(this._init_responses, messageId);
  }

  getInitResponse(messageId: string): Dict {
    return ownGet(this._init_responses, messageId) as Dict;
  }

  storeInitResponse(messageId: string, response: Dict): void {
    setOwn(this._init_responses, messageId, response);
  }

  /**
   * Create the session a SessionInit and its SessionAck establish.
   *
   * The pair must agree on the current wire version (Sections 11.2.1 and
   * 12.1.7), or PROTOCOL_VERSION_MISMATCH is thrown.
   *
   * legacyReplay: true is for rebuilding a recorded session, to verify the
   * records it produced, and never for establishing a live one. It admits a pair
   * that agrees on any version this implementation recognises, "0.2" included; a
   * pair that disagrees, or names an unrecognised version, is refused all the
   * same.
   */
  createSession(
    sessionId: string,
    sessionInit: Dict,
    sessionAck: Dict,
    now: string,
    { legacyReplay = false }: { legacyReplay?: boolean } = {},
  ): Session {
    const protocolVersion = checkSessionVersions(sessionInit, sessionAck, { legacyReplay });
    // Read accepted params — the responder may have reduced max_rounds (Section 6.4.1)
    const proposed = sessionInit.session_params === undefined ? {} : sessionInit.session_params;
    const accepted =
      sessionAck.session_params_accepted === undefined ? proposed : sessionAck.session_params_accepted;
    checkFixedMoneyParams(proposed, accepted);
    const clone = (value: unknown): Dict => JSON.parse(JSON.stringify(value ?? {})) as Dict;
    const session = new Session({
      session_id: sessionId,
      state: SessionState.ACTIVE,
      current_turn: "initiator",
      max_rounds: (accepted.max_rounds as number) ?? 10,
      session_timeout_seconds: (accepted.session_timeout_seconds as number) ?? 3600,
      impasse_threshold: (accepted.impasse_threshold as number) ?? 3,
      session_created_at: now,
      state_updated_at: now,
      session_params: clone(accepted),
      initiator_info: clone(sessionInit.initiator),
      responder_info: clone(sessionAck.responder),
      initiator_mandate: clone(sessionInit.initiator_mandate),
      responder_mandate: clone(sessionAck.responder_mandate),
    });
    session._session_init = clone(sessionInit);
    session._session_ack = clone(sessionAck);
    session.protocol_version = protocolVersion;
    setOwn(this._sessions, sessionId, session);
    return session;
  }

  getSession(sessionId: string): Session | null {
    return ownGet(this._sessions, sessionId) ?? null;
  }

  // ------------------------------------------------------------------
  // Message processing — the state machine
  // ------------------------------------------------------------------

  /** Basic type and field validation before any state-machine logic (finding 4.1). */
  private validateMessage(session: Session, message: Dict): void {
    const messageId = message.message_id as string | undefined;
    const messageType = (message.message_type as string) ?? "";

    if (!VALID_MESSAGE_TYPES.has(messageType)) {
      throw new A2CNError("WRONG_MESSAGE_TYPE", `Invalid message_type: ${JSON.stringify(messageType)}`, 422, {
        sessionId: session.session_id,
        messageId,
      });
    }

    const senderDid = (message.sender_did as string) ?? "";
    if (typeof senderDid !== "string" || !senderDid.startsWith("did:")) {
      throw new A2CNError(
        "INVALID_REQUEST",
        `sender_did must be a non-empty DID string, got ${JSON.stringify(senderDid)}`,
        400,
        { sessionId: session.session_id, messageId },
      );
    }

    // sequence_number and round_number are required on offer-type messages
    if (["offer", "counteroffer", "acceptance", "rejection"].includes(messageType)) {
      const seq = message.sequence_number;
      if (typeof seq !== "number" || !Number.isInteger(seq) || seq < 1) {
        throw new A2CNError(
          "INVALID_REQUEST",
          `sequence_number must be a positive integer, got ${JSON.stringify(seq)}`,
          400,
          { sessionId: session.session_id, messageId },
        );
      }
      const rnd = message.round_number;
      if (typeof rnd !== "number" || !Number.isInteger(rnd) || rnd < 1) {
        throw new A2CNError(
          "INVALID_REQUEST",
          `round_number must be a positive integer, got ${JSON.stringify(rnd)}`,
          400,
          { sessionId: session.session_id, messageId },
        );
      }
    }

    // A withdrawal's round_number is required too, signed or not: it is part of
    // the header every signed act covers (Section 7.6), and the schema requires
    // it. It is the round in progress, so a withdrawal sent before any offer
    // carries 1. It is judged by value, as the signed act's rebuild judges it, so
    // 2.0 is the integer 2 and a boolean is not a number.
    if (messageType === "withdrawal") {
      const rnd = message.round_number;
      if (!(isActInteger(rnd) && rnd >= 1)) {
        throw new A2CNError(
          "INVALID_REQUEST",
          "round_number must be a positive integer on a withdrawal",
          400,
          { sessionId: session.session_id, messageId },
        );
      }
    }

    // A wire act never carries the evidence record's own members (Section 7.3.1): an
    // act that did would read, once recorded, as a record entry that states its
    // own attribution and signature, or wraps another act. Checked with `in`, so a
    // key a library caller's object inherits through its prototype is refused too:
    // any property read sees it, though JSON cannot produce it.
    for (const fieldName of [...RESERVED_WIRE_KEYS].sort()) {
      if (fieldName in message) {
        throw new A2CNError(
          "INVALID_REQUEST",
          `${messageType} carries ${fieldName}, which is reserved for the evidence record`,
          400,
          { sessionId: session.session_id, messageId },
        );
      }
    }

    // Each act type has its own signature field (Section 7.3.1). A field that
    // belongs to another type is refused whatever its value, null included:
    // nothing here would verify it, while the evidence record reads it as a
    // signature claim, so admitting it would leave the session with a record
    // that cannot verify.
    const ownField = ownGet(SIGNED_ACT_SIGNATURE_FIELDS, messageType);
    for (const fieldName of [...new Set(Object.values(SIGNED_ACT_SIGNATURE_FIELDS))].sort()) {
      if (fieldName !== ownField && Object.prototype.hasOwnProperty.call(message, fieldName)) {
        throw new A2CNError(
          "INVALID_SIGNATURE",
          `${messageType} carries ${fieldName}, which is not its signature field`,
          400,
          { sessionId: session.session_id, messageId },
        );
      }
    }

    // A live act is signed under the session's negotiated wire version
    // (Section 7.3.1). An act need not state it, but one that states another
    // version is refused here rather than admitted under a version it did not
    // claim (Section 12.1.7).
    if (
      Object.prototype.hasOwnProperty.call(message, "protocol_version") &&
      message.protocol_version !== wireVersion(session)
    ) {
      throw new A2CNError(
        "PROTOCOL_VERSION_MISMATCH",
        "protocol_version does not match the session's negotiated version",
        400,
        { sessionId: session.session_id, messageId },
      );
    }
  }

  /**
   * Apply a message to the session state machine.
   *
   * Returns the response dict to send back.
   * Throws A2CNError on protocol violations.
   * The caller must obtain authorityStatuses using a trusted fetcher that
   * resolves the principal's current DID document and binds the challenge;
   * this state machine verifies signatures with the supplied keys.
   */
  processMessage(
    session: Session,
    message: Dict,
    authorityStatuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }> = {},
  ): Dict {
    const messageId = (message.message_id as string) ?? "";
    const messageType = (message.message_type as string) ?? "";

    // Idempotency check (before validation — a retransmission should always succeed)
    if (hasOwn(session._processed_messages, messageId)) {
      return session._processed_messages[messageId];
    }

    // Input validation (finding 4.1)
    this.validateMessage(session, message);

    // Session timeout check (finding 2.9)
    if (session.session_created_at) {
      const createdMs = parseIsoMs(session.session_created_at);
      if (!Number.isNaN(createdMs)) {
        const elapsed = (this.currentTime().getTime() - createdMs) / 1000;
        if (elapsed > session.session_timeout_seconds) {
          session.state = SessionState.TIMED_OUT;
          session.current_turn = "none";
          session.terminal_reason = "session_timeout";
          session.state_updated_at = this.currentTimeIso();
          throw new A2CNError("SESSION_WRONG_STATE", "Session has timed out", 409, {
            sessionId: session.session_id,
            messageId,
          });
        }
      }
    }

    // Terminal state check
    if (session.isTerminal()) {
      throw new A2CNError(
        "SESSION_WRONG_STATE",
        `Session is in terminal state ${session.state}`,
        409,
        { sessionId: session.session_id, messageId },
      );
    }

    let response: Dict;
    // Withdrawal is always allowed regardless of turn (Section 3.2)
    if (messageType === "withdrawal") {
      response = this.handleWithdrawal(session, message);
    } else if (session.state === SessionState.AWAITING_HUMAN_APPROVAL) {
      throw new A2CNError("SESSION_WRONG_STATE", "Session is awaiting human approval", 409, {
        sessionId: session.session_id,
        messageId,
      });
    } else if (messageType === "offer" || messageType === "counteroffer") {
      response = this.handleOffer(session, message, authorityStatuses);
    } else if (messageType === "acceptance") {
      response = this.handleAcceptance(session, message, authorityStatuses);
    } else if (messageType === "rejection") {
      response = this.handleRejection(session, message);
    } else {
      throw new A2CNError("WRONG_MESSAGE_TYPE", `Unknown message type: ${JSON.stringify(messageType)}`, 422, {
        sessionId: session.session_id,
        messageId,
      });
    }

    setOwn(session._processed_messages, messageId, response);
    return response;
  }

  /** Enforce strict sequence number ordering (Section 7.1). */
  private checkSequence(session: Session, message: Dict): void {
    const seq = message.sequence_number as number | undefined;
    if (seq === undefined || seq === null) {
      throw new A2CNError("SEQUENCE_ERROR", "Missing sequence_number", 422, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    const expected = session.sequence_number + 1;
    if (seq !== expected) {
      throw new A2CNError(
        "SEQUENCE_ERROR",
        `Expected sequence_number ${expected}, got ${seq}`,
        422,
        { sessionId: session.session_id, messageId: message.message_id as string | undefined },
      );
    }
  }

  /** Enforce turn-taking (Section 3.2). */
  private checkTurn(session: Session, senderRole: string, message: Dict): void {
    if (session.current_turn !== senderRole) {
      throw new A2CNError(
        "NOT_YOUR_TURN",
        `It is ${session.current_turn}'s turn, not ${senderRole}'s`,
        409,
        { sessionId: session.session_id, messageId: message.message_id as string | undefined },
      );
    }
  }

  /** Return 'initiator' or 'responder' based on sender DID. */
  private senderRole(session: Session, senderDid: string): string {
    if (senderDid === session.initiator_info.did) {
      return "initiator";
    }
    if (senderDid === session.responder_info.did) {
      return "responder";
    }
    throw new A2CNError(
      "UNAUTHORIZED_SENDER",
      `Sender DID ${JSON.stringify(senderDid)} is not a party to this session`,
      403,
      { sessionId: session.session_id },
    );
  }

  enforceMandateCurrent(session: Session, role: string, message: Dict): void {
    const mandate = this.mandateForRole(session, role);
    const validUntil = mandate.valid_until;
    const expiryMs = typeof validUntil === "string" ? parseIsoMs(validUntil) : NaN;
    if (Number.isNaN(expiryMs) || typeof validUntil !== "string" || !/(?:Z|[+-]\d{2}:\d{2})$/i.test(validUntil)) {
      throw new A2CNError("MANDATE_INVALID", `${role} mandate has no valid date-time valid_until`, 403, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    if (this.currentTime().getTime() >= expiryMs) {
      throw new A2CNError("MANDATE_INVALID", `${role} mandate expired at ${validUntil}`, 403, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
  }

  private verifySenderSignature(
    session: Session,
    message: Dict,
    payloadHash: string,
    signatureField: string,
  ): void {
    const senderDid = (message.sender_did as string) ?? "";
    const messageId = message.message_id as string | undefined;
    const verificationMethod = (message.sender_verification_method as string) ?? "";
    const signature = (message[signatureField] as string) ?? "";

    if (!verificationMethod || !signature) {
      throw new A2CNError(
        "INVALID_SIGNATURE",
        `Missing sender_verification_method or ${signatureField}`,
        400,
        { sessionId: session.session_id, messageId },
      );
    }
    if (!(verificationMethod === senderDid || verificationMethod.startsWith(`${senderDid}#`))) {
      throw new A2CNError(
        "INVALID_SIGNATURE",
        "sender_verification_method is not controlled by sender_did",
        400,
        { sessionId: session.session_id, messageId },
      );
    }

    const didDocument = ownGet(this._did_documents, senderDid);
    if (!didDocumentIsFor(didDocument, senderDid)) {
      throw new A2CNError(
        "INVALID_SIGNATURE",
        `No DID document registered for sender ${JSON.stringify(senderDid)}`,
        400,
        { sessionId: session.session_id, messageId },
      );
    }

    let signedPayloadHash: string;
    try {
      const vm = getVerificationMethod(didDocument as DidDocument, verificationMethod);
      const publicKey = getPublicKey(vm);
      signedPayloadHash = verifyJws(signature, publicKey);
    } catch (exc) {
      throw new A2CNError("INVALID_SIGNATURE", `${signatureField} verification failed`, 400, {
        detail: String(exc instanceof Error ? exc.message : exc),
        sessionId: session.session_id,
        messageId,
      });
    }

    if (signedPayloadHash !== payloadHash) {
      throw new A2CNError(
        "INVALID_SIGNATURE",
        `${signatureField} payload does not match message fields`,
        400,
        { sessionId: session.session_id, messageId },
      );
    }
  }

  private handleOffer(
    session: Session,
    message: Dict,
    authorityStatuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }>,
  ): Dict {
    const messageId = (message.message_id as string) ?? "";
    const messageType = (message.message_type as string) ?? "";
    const senderDid = (message.sender_did as string) ?? "";
    const roundNumber = message.round_number as number;
    const sequenceNumber = message.sequence_number as number;

    const senderRole = this.senderRole(session, senderDid);

    // Turn check
    this.checkTurn(session, senderRole, message);

    // Sequence check
    this.checkSequence(session, message);

    // Protocol act hash verification (finding 4.3)
    const claimedHash = message.protocol_act_hash as string | undefined;
    if (!claimedHash) {
      throw new A2CNError("INVALID_SIGNATURE", "Missing protocol_act_hash", 400, {
        sessionId: session.session_id,
        messageId,
      });
    }
    const terms = (message.terms as Dict) ?? {};
    const timestamp = (message.timestamp as string) ?? "";
    const expiresAt = (message.expires_at as string) ?? "";
    const protocolAct = protocolActObject({
      protocol_version: wireVersion(session), // Section 7.3.1
      session_id: (message.session_id as string) ?? "",
      round_number: message.round_number,
      sequence_number: message.sequence_number,
      message_type: messageType,
      sender_did: senderDid,
      timestamp,
      expires_at: expiresAt,
      terms,
    });
    const expectedHash = actHashOrRefuse(() => hashObject(protocolAct), session, messageId);
    if (claimedHash !== expectedHash) {
      throw new A2CNError("INVALID_SIGNATURE", "Protocol act hash does not match message fields", 400, {
        sessionId: session.session_id,
        messageId,
      });
    }
    this.verifySenderSignature(session, message, expectedHash, "protocol_act_signature");
    this.enforceMandateCurrent(session, senderRole, message);
    const currentMandate = this.currentMandateForRole(session, senderRole, message, authorityStatuses);
    // After the signature, before the mandate check and any state change (Section 7.2)
    checkOfferMoneyParams(session.session_params, terms, {
      sessionId: session.session_id,
      messageId: message.message_id as string | undefined,
    });
    this.enforceMaxCommitment(session, senderRole, terms, message, currentMandate);

    // Message type check: round 1 must be "offer", round 2+ must be "counteroffer"
    if (roundNumber === 1) {
      if (messageType !== "offer") {
        throw new A2CNError("WRONG_MESSAGE_TYPE", "Round 1 message must have message_type 'offer'", 422, {
          sessionId: session.session_id,
          messageId,
        });
      }
      // Transition ACTIVE → NEGOTIATING
      if (session.state !== SessionState.ACTIVE) {
        throw new A2CNError(
          "SESSION_WRONG_STATE",
          `Cannot send round-1 offer in state ${session.state}`,
          409,
          { sessionId: session.session_id, messageId },
        );
      }
    } else {
      if (messageType !== "counteroffer") {
        throw new A2CNError(
          "WRONG_MESSAGE_TYPE",
          `Round ${roundNumber} message must have message_type 'counteroffer'`,
          422,
          { sessionId: session.session_id, messageId },
        );
      }
      // Round number must advance by 1
      if (roundNumber !== session.round_number + 1) {
        throw new A2CNError(
          "SESSION_WRONG_STATE",
          `Expected round_number ${session.round_number + 1}, got ${roundNumber}`,
          422,
          { sessionId: session.session_id, messageId },
        );
      }
      if (roundNumber > session.max_rounds) {
        throw new A2CNError(
          "ROUND_LIMIT_EXCEEDED",
          `round_number ${roundNumber} exceeds max_rounds ${session.max_rounds}`,
          422,
          { sessionId: session.session_id, messageId },
        );
      }
    }

    // Update session state
    const nowTs = this.currentTimeIso();
    const newTotalValue = ((message.terms as Dict) ?? {}).total_value as number | undefined;
    session.sequence_number = sequenceNumber;
    session.round_number = roundNumber;
    session.latest_offer_id = messageId;
    session.latest_offer_hash = (message.protocol_act_hash as string) ?? null;
    session.state = SessionState.NEGOTIATING;
    session.state_updated_at = nowTs;

    if (
      newTotalValue !== undefined &&
      newTotalValue !== null &&
      recordImpasseProgress(session, senderRole, newTotalValue)
    ) {
      session.state = SessionState.IMPASSE;
      session.current_turn = "none";
      session.terminal_reason = "impasse";
      session.terminal_message_id = messageId;
      session.state_updated_at = nowTs;
      if (message.protocol_act_hash) {
        session._offer_chain.push(message.protocol_act_hash as string);
      }
      session._message_log.push(message);
      session.latest_offer_total_value = newTotalValue;
      return session.toStateDict();
    }

    session.latest_offer_total_value = newTotalValue ?? null;

    // Flip turn to the other party
    session.current_turn = senderRole === "initiator" ? "responder" : "initiator";

    // Track offer chain
    if (message.protocol_act_hash) {
      session._offer_chain.push(message.protocol_act_hash as string);
    }

    // Log the message
    session._message_log.push(message);

    if (this.requiresHumanApproval(session, senderRole, newTotalValue ?? null)) {
      // The offer has been received and logged, but the sender's turn remains
      // blocked until the approval receipt is bound to this offer hash.
      this.enterHumanApprovalPause(session, senderRole, messageId, (message.protocol_act_hash as string) ?? null);
    }

    return session.toStateDict();
  }

  /** Validate an ApprovalReceipt and release an approval pause. */
  /**
   * Require the receipt to be signed by a key the named approver controls.
   *
   * The key is resolved from the approver's registered DID document, under
   * `assertionMethod` or `authentication`, with the same rules as act
   * verification. When the approver is named by a DID URL, only that method is
   * used; otherwise any such method controlled by the approver's DID may have
   * signed. Every failure refuses; resolution failure is never a pass.
   */
  private verifyApprovalReceiptSigner(
    session: Session,
    receipt: Dict,
    approver: string,
    approverDidDocument: unknown,
  ): void {
    const signature = receipt.signature;
    const wellFormed =
      signature !== null &&
      typeof signature === "object" &&
      !Array.isArray(signature) &&
      typeof (signature as Dict).alg === "string" &&
      typeof (signature as Dict).value === "string" &&
      (signature as Dict).value !== "";
    if (!wellFormed) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_UNSIGNED",
        "ApprovalReceipt has no well-formed signature member",
        400,
        { sessionId: session.session_id },
      );
    }

    const hashAt = approver.indexOf("#");
    const approverDid = hashAt === -1 ? approver : approver.slice(0, hashAt);
    const fragment = hashAt === -1 ? "" : approver.slice(hashAt + 1);
    let didDocument: unknown;
    if (approverDidDocument === FROM_REGISTRY) {
      didDocument = Object.prototype.hasOwnProperty.call(this._did_documents, approverDid)
        ? this._did_documents[approverDid]
        : undefined;
    } else {
      didDocument = approverDidDocument;
    }
    if (!didDocumentIsFor(didDocument, approverDid)) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_KEY_UNRESOLVED",
        `No DID document is available for approver ${JSON.stringify(approverDid)}`,
        400,
        { sessionId: session.session_id },
      );
    }
    const document = didDocument as Dict;

    const candidates: string[] = [];
    if (fragment) {
      candidates.push(approver);
    } else {
      for (const relationship of ["assertionMethod", "authentication"]) {
        const methods = (document[relationship] as unknown[]) ?? [];
        for (const method of Array.isArray(methods) ? methods : []) {
          const methodId =
            method !== null && typeof method === "object" ? (method as Dict).id : method;
          if (typeof methodId === "string" && !candidates.includes(methodId)) {
            candidates.push(methodId);
          }
        }
      }
    }

    const keys = [];
    let foreign = false;
    for (const methodId of candidates) {
      if (!(methodId === approverDid || methodId.startsWith(`${approverDid}#`))) {
        foreign = true;
        continue;
      }
      try {
        const vm = getVerificationMethod(document, methodId);
        // A stated controller, even null, must be the approver's DID.
        if (Object.prototype.hasOwnProperty.call(vm, "controller") && vm.controller !== approverDid) {
          foreign = true;
          continue;
        }
        keys.push(getPublicKey(vm));
      } catch {
        continue;
      }
    }

    if (keys.length === 0) {
      throw new A2CNError(
        foreign ? "APPROVAL_RECEIPT_SIGNER_MISMATCH" : "APPROVAL_RECEIPT_KEY_UNRESOLVED",
        foreign
          ? "No verification key controlled by the approver DID"
          : `No usable verification key for approver ${JSON.stringify(approver)}`,
        400,
        { sessionId: session.session_id },
      );
    }

    if (!keys.some((key) => verifyApprovalReceiptSignature(receipt, key))) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_SIGNATURE_INVALID",
        "ApprovalReceipt signature does not verify against the approver's key",
        400,
        { sessionId: session.session_id },
      );
    }
  }

  /** Re-check both parties before an ApprovalReceipt releases a paused acceptance. */
  validateAuthorityForPendingAcceptance(
    session: Session,
    authorityStatuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }>,
  ): void {
    const pending = session._pending_acceptance ?? {};
    this.enforceMandateCurrent(session, "initiator", pending);
    this.enforceMandateCurrent(session, "responder", pending);
    const current: Record<string, Dict> = {
      initiator: this.currentMandateForRole(session, "initiator", pending, authorityStatuses),
      responder: this.currentMandateForRole(session, "responder", pending, authorityStatuses),
    };
    const offerId = pending.accepted_offer_id;
    const offer = [...session._message_log].reverse().find((item) => item.message_id === offerId);
    const terms = (offer?.terms as Dict | undefined) ?? {};
    this.enforceMaxCommitment(session, "initiator", terms, pending, current.initiator);
    this.enforceMaxCommitment(session, "responder", terms, pending, current.responder);
  }

  /** Check both signed leases at one receiver time immediately before committing. */
  private checkCommitmentFence(
    session: Session, message: Dict,
    statuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }>,
  ): void {
    const now = this.currentTime();
    const commitment = { session_id: session.session_id, offer_hash: message.accepted_protocol_act_hash as string };
    const deadlines: Array<{ role: string; expiry: number; currentExpiry: number; leaseExpiry: number }> = [];
    for (const role of ["initiator", "responder"]) {
      const mandate = this.mandateForRole(session, role);
      const status = statuses[role];
      if (!status) throw new A2CNError("AUTHORITY_STATUS_UNAVAILABLE", `Current authority status for ${role} could not be established`, 503, { sessionId: session.session_id });
      try {
        const current = verifyMandateStatusReceipt(mandate, status.receipt, status.publicKey, now, commitment);
        if (status.receipt.status !== "active") {
          throw new AuthorityStatusError("MANDATE_REVOKED", `${role} mandate has been revoked`);
        }
        const expiry = typeof mandate.valid_until === "string" ? parseIsoMs(mandate.valid_until) : NaN;
        if (Number.isNaN(expiry) || now.getTime() >= expiry) {
          throw new AuthorityStatusError("MANDATE_INVALID", `${role} mandate is no longer valid`);
        }
        deadlines.push({
          role, expiry,
          currentExpiry: parseIsoMs(current.valid_until as string),
          leaseExpiry: parseIsoMs((status.receipt.commitment_lease as Dict).expires_at as string),
        });
      } catch (exc) {
        if (exc instanceof AuthorityStatusError) {
          throw new A2CNError(exc.code, exc.message, exc.httpStatus, { sessionId: session.session_id, messageId: message.message_id as string | undefined });
        }
        throw exc;
      }
    }
    // Signature verification itself can take time; check both leases again
    // at one new receiver time immediately before the transition.
    const commitTime = this.currentTime().getTime();
    for (const { role, expiry, currentExpiry, leaseExpiry } of deadlines) {
      if (commitTime >= expiry || commitTime >= currentExpiry) {
        throw new A2CNError("MANDATE_INVALID", `${role} mandate is no longer valid`, 403, { sessionId: session.session_id });
      }
      if (commitTime >= leaseExpiry) {
        throw new A2CNError("AUTHORITY_STATUS_STALE", `${role} commitment lease expired during verification`, 503, { sessionId: session.session_id });
      }
    }
  }

  /**
   * Run every Section 14.1 release check except the signature, and return the
   * approver the receipt names. The server runs this before it resolves the
   * approver's DID document, so a receipt that fails a check that needs no key
   * never causes a fetch.
   */
  checkApprovalReceipt(session: Session, receipt: Dict): string {
    if (session.state !== SessionState.AWAITING_HUMAN_APPROVAL) {
      throw new A2CNError("NOT_IN_AWAITING_HUMAN_APPROVAL", "Session is not awaiting human approval", 409, {
        sessionId: session.session_id,
      });
    }

    if (receipt === null || typeof receipt !== "object" || Array.isArray(receipt)) {
      throw new A2CNError("APPROVAL_RECEIPT_INVALID", "ApprovalReceipt must be a JSON object", 400, {
        sessionId: session.session_id,
      });
    }

    const scope = receipt.scope;
    if (scope === null || typeof scope !== "object" || Array.isArray(scope)) {
      throw new A2CNError("APPROVAL_RECEIPT_INVALID", "ApprovalReceipt scope must be an object", 400, {
        sessionId: session.session_id,
      });
    }
    const decision = ownValue(scope as Dict, "decision");
    if (decision !== "approve") {
      throw new A2CNError("APPROVAL_RECEIPT_INVALID", "ApprovalReceipt decision must be 'approve'", 400, {
        sessionId: session.session_id,
      });
    }

    const pendingHash = session.approval_pending_offer_hash;
    const offerHash = ownValue(scope as Dict, "offer_hash");
    if (typeof pendingHash !== "string" || pendingHash === "" || offerHash !== pendingHash) {
      throw new A2CNError(
        "OFFER_HASH_MISMATCH",
        "ApprovalReceipt offer_hash does not match the paused offer",
        400,
        { sessionId: session.session_id },
      );
    }

    if (!receiptReferencesSession(receipt, session.session_id)) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_INVALID",
        "ApprovalReceipt must reference this A2CN session",
        400,
        { sessionId: session.session_id },
      );
    }

    const mandate = session.approval_pending_mandate ?? {};
    if (!receiptReferencesMandate(receipt, mandate)) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_INVALID",
        "ApprovalReceipt must reference the mandate that required approval",
        400,
        { sessionId: session.session_id },
      );
    }

    // The receipt must be unexpired when the paused act is released, so an
    // expiry is required rather than optional.
    const expiryMs = parseReceiptExpiryMs(ownValue(receipt, "expires_at"));
    if (expiryMs === null) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_INVALID",
        "ApprovalReceipt expires_at is required, in the Section 14.1 date-time form",
        400,
        { sessionId: session.session_id },
      );
    }
    if (this.currentTime().getTime() > expiryMs) {
      throw new A2CNError("APPROVAL_RECEIPT_EXPIRED", "ApprovalReceipt has expired", 422, {
        sessionId: session.session_id,
      });
    }

    const approverDid = receiptApprover(receipt);
    if (approverDid === null) {
      throw new A2CNError("APPROVAL_RECEIPT_INVALID", "ApprovalReceipt approver must be a non-empty string", 400, {
        sessionId: session.session_id,
      });
    }
    if (!isAuthorizedApprover(mandate, approverDid)) {
      throw new A2CNError(
        "UNAUTHORIZED_APPROVER",
        "ApprovalReceipt signer is not authorized by the mandate",
        403,
        { sessionId: session.session_id },
      );
    }

    // An approver is never the paused party (separation is by DID, not by
    // key): a receipt the paused party signs, even validly, does not release
    // its own pause. When the paused party cannot be determined, the pause stays.
    const pausedParty = pausedPartyDid(session);
    if (pausedParty === null || approverDid.split("#")[0] === pausedParty) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_SELF_APPROVAL",
        "ApprovalReceipt approver is the party whose act is paused",
        403,
        { sessionId: session.session_id },
      );
    }

    // A receipt releases at most one pause in a session, so an approval given
    // for one act cannot be reused for another.
    if (receiptAlreadyUsed(session, receipt)) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_REPLAYED",
        "ApprovalReceipt has already released a pause in this session",
        409,
        { sessionId: session.session_id },
      );
    }

    // The receipt names the party whose act it approves, so an approval of one
    // party's act cannot release the other party's pause on the same offer.
    if (!receiptNamesPausedParty(receipt, pausedParty)) {
      throw new A2CNError(
        "APPROVAL_RECEIPT_INVALID",
        "ApprovalReceipt must name the party whose act is paused",
        400,
        { sessionId: session.session_id },
      );
    }

    return approverDid;
  }

  /**
   * Validate an ApprovalReceipt and release an approval pause.
   *
   * `approverDidDocument` is the approver's DID document as the caller resolved
   * it for this receipt; `null` means it could not be resolved. When the
   * argument is omitted, the document registered with this manager is used.
   */
  applyApprovalReceipt(
    session: Session,
    receipt: Dict,
    approverDidDocument: unknown = FROM_REGISTRY,
    authorityStatuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }> = {},
  ): Dict {
    const approverDid = this.checkApprovalReceipt(session, receipt);
    this.verifyApprovalReceiptSigner(session, receipt, approverDid, approverDidDocument);
    if (session._pending_acceptance !== null) {
      this.validateAuthorityForPendingAcceptance(session, authorityStatuses);
      this.checkCommitmentFence(session, session._pending_acceptance, authorityStatuses);
    }

    const receiptId = receiptIdOf(receipt);
    session.approval_receipt_id = receiptId;
    session.approval_receipts.push(receipt);
    if (session._pending_acceptance !== null) {
      const pending = session._pending_acceptance;
      const finalOffer =
        [...session._message_log]
          .reverse()
          .find((m) => m.message_id === pending.accepted_offer_id) ?? null;
      session.state = SessionState.COMPLETED;
      session.current_turn = "none";
      session.terminal_reason = "acceptance";
      session.terminal_message_id = (pending.message_id as string) ?? null;
      session._final_offer = finalOffer;
      session._final_acceptance = pending;
      session._message_log.push(pending);
      session._pending_acceptance = null;
      this.clearHumanApprovalPause(session);
      session.state_updated_at = this.currentTimeIso();
      return session.toStateDict();
    }

    session.state = SessionState.NEGOTIATING;
    session.current_turn =
      session.approval_pending_sender_role === "initiator" ? "responder" : "initiator";
    this.clearHumanApprovalPause(session);
    session.state_updated_at = this.currentTimeIso();
    return session.toStateDict();
  }

  private enterHumanApprovalPause(
    session: Session,
    senderRole: string,
    offerId: string | null,
    offerHash: string | null,
  ): void {
    session.state = SessionState.AWAITING_HUMAN_APPROVAL;
    session.current_turn = senderRole;
    session.approval_pending_offer_id = offerId;
    session.approval_pending_offer_hash = offerHash;
    session.approval_pending_sender_role = senderRole;
    session.approval_pending_mandate = this.mandateForRole(session, senderRole);
  }

  private clearHumanApprovalPause(session: Session): void {
    session.approval_pending_offer_id = null;
    session.approval_pending_offer_hash = null;
    session.approval_pending_sender_role = null;
    session.approval_pending_mandate = null;
  }

  private mandateForRole(session: Session, role: string): Dict {
    return role === "initiator" ? session.initiator_mandate : session.responder_mandate;
  }

  private currentMandateForRole(
    session: Session,
    role: string,
    message: Dict,
    authorityStatuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }>,
  ): Dict {
    const mandate = this.mandateForRole(session, role);
    const mandateId = mandate.mandate_id;
    const endpoint = mandate.authority_status_endpoint;
    if (typeof mandateId !== "string" || !mandateId || typeof endpoint !== "string" || !endpoint) {
      throw new A2CNError("AUTHORITY_STATUS_UNAVAILABLE", `${role} mandate must provide both mandate_id and authority_status_endpoint`, 503, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    const party = role === "initiator" ? session.initiator_info : session.responder_info;
    if (typeof mandate.agent_did !== "string" || mandate.agent_did !== party.did) {
      throw new A2CNError("MANDATE_INVALID", `${role} mandate is not bound to the session party DID`, 403, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    const status = authorityStatuses[role];
    if (!status || typeof status !== "object" || !status.receipt || !status.publicKey) {
      throw new A2CNError("AUTHORITY_STATUS_UNAVAILABLE", `Current authority status for ${role} could not be established`, 503, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    let current: Dict;
    try {
      const commitment = message.message_type === "acceptance"
        ? { session_id: session.session_id, offer_hash: message.accepted_protocol_act_hash as string }
        : undefined;
      current = verifyMandateStatusReceipt(mandate, status.receipt, status.publicKey, this.currentTime(), commitment);
    } catch (exc) {
      if (exc instanceof AuthorityStatusError) {
        throw new A2CNError(exc.code, exc.message, exc.httpStatus, {
          sessionId: session.session_id,
          messageId: message.message_id as string | undefined,
        });
      }
      throw exc;
    }
    const authorityKey = JSON.stringify([mandate.principal_did, mandateId]);
    const previousRevision = ownGet(session._authority_revisions, authorityKey) ?? 0;
    const revision = status.receipt.revision as number;
    const stateHash = hashObject({ status: status.receipt.status, current_mandate: status.receipt.current_mandate });
    if (revision < previousRevision) {
      throw new A2CNError("AUTHORITY_STATUS_STALE", "Authority status revision moved backwards", 503, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    const previousSnapshot = ownGet(session._authority_snapshots, authorityKey);
    if (revision === previousRevision && previousSnapshot !== undefined && stateHash !== previousSnapshot) {
      throw new A2CNError("AUTHORITY_STATUS_STALE", "Authority state changed without increasing its revision", 503, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    setOwn(session._authority_revisions, authorityKey, revision);
    setOwn(session._authority_snapshots, authorityKey, stateHash);
    if (status.receipt.status === "revoked") {
      throw new A2CNError("MANDATE_REVOKED", `Principal has revoked the ${role} mandate`, 403, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    const dealType = session.session_params.deal_type;
    if (!(current.authorized_deal_types as unknown[]).includes(dealType)) {
      throw new A2CNError("MANDATE_INSUFFICIENT", `Current ${role} mandate no longer authorizes deal type ${JSON.stringify(dealType)}`, 403, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    const currentUntil = typeof current.valid_until === "string" ? parseIsoMs(current.valid_until) : NaN;
    if (Number.isNaN(currentUntil)) {
      throw new A2CNError("MANDATE_INVALID", `Current ${role} mandate has no valid date-time valid_until`, 403, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    if (this.currentTime().getTime() >= currentUntil) {
      throw new A2CNError("MANDATE_INVALID", `Current ${role} mandate expired at ${current.valid_until as string}`, 403, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }
    return current;
  }

  private requiresHumanApproval(
    session: Session,
    senderRole: string,
    totalValue: number | null,
  ): boolean {
    if (totalValue === null || totalValue === undefined) {
      return false;
    }
    const mandate = this.mandateForRole(session, senderRole);
    const threshold = mandate.requires_human_approval_above;
    if (threshold === null || threshold === undefined) {
      return false;
    }
    const total = toInt(totalValue);
    const limit = toInt(threshold);
    if (total === null || limit === null) {
      return false;
    }
    return total > limit;
  }

  /** Enforce a declared mandate's hard commitment cap before state mutation. */
  private enforceMaxCommitment(
    session: Session,
    role: string,
    terms: Dict,
    message: Dict,
    mandateOverride?: Dict,
  ): void {
    const mandate = mandateOverride ?? this.mandateForRole(session, role);
    const maxValue = mandate.max_commitment_value;
    if (maxValue === null || maxValue === undefined) {
      return;
    }

    const totalValue =
      terms !== null && typeof terms === "object" ? (terms as Dict).total_value : null;
    if (totalValue === null || totalValue === undefined) {
      return;
    }

    const expectedCurrency = mandate.max_commitment_currency;
    const actualCurrency =
      terms !== null && typeof terms === "object" ? (terms as Dict).currency : null;
    if (expectedCurrency && actualCurrency !== expectedCurrency) {
      throw new A2CNError(
        "MANDATE_INVALID",
        `Commitment currency ${JSON.stringify(actualCurrency)} does not match ${role} ` +
          `mandate currency ${JSON.stringify(expectedCurrency)}`,
        403,
        { sessionId: session.session_id, messageId: message.message_id as string | undefined },
      );
    }

    const total = toInt(totalValue);
    const cap = toInt(maxValue);
    if (total === null || cap === null) {
      throw new A2CNError(
        "MANDATE_INVALID",
        "Commitment total_value or mandate max_commitment_value is not an integer",
        403,
        { sessionId: session.session_id, messageId: message.message_id as string | undefined },
      );
    }

    if (total > cap) {
      throw new A2CNError(
        "MANDATE_INSUFFICIENT",
        `Commitment total_value ${total} exceeds ${role} mandate max_commitment_value ${cap}`,
        403,
        { sessionId: session.session_id, messageId: message.message_id as string | undefined },
      );
    }
  }

  private handleAcceptance(
    session: Session,
    message: Dict,
    authorityStatuses: Record<string, { receipt: Dict; publicKey: SigningPublicKey }>,
  ): Dict {
    const messageId = (message.message_id as string) ?? "";
    const senderDid = (message.sender_did as string) ?? "";
    const sequenceNumber = message.sequence_number as number;
    const acceptedOfferId = message.accepted_offer_id as string | undefined;
    const acceptedHash = message.accepted_protocol_act_hash as string | undefined;

    // State guard: acceptance only valid in NEGOTIATING (finding 2.8)
    if (session.state !== SessionState.NEGOTIATING) {
      throw new A2CNError("SESSION_WRONG_STATE", `Acceptance not valid in state ${session.state}`, 409, {
        sessionId: session.session_id,
        messageId,
      });
    }

    const senderRole = this.senderRole(session, senderDid);

    // Turn check
    this.checkTurn(session, senderRole, message);

    // Sequence check
    this.checkSequence(session, message);

    // The acceptance's signed act (Section 7.3.1), rebuilt from the message's
    // own fields by the same primitive the evidence and record verifiers use, so
    // all three agree on what a signature covers. An acceptance that does not
    // carry those fields cannot be rebound, and is refused rather than checked
    // against a payload assembled out of defaults.
    const acceptancePayloadHash = actHashOrRefuse(
      () => signedActHash(message, { versionWhenAbsent: wireVersion(session) }),
      session,
      messageId,
    );
    if (acceptancePayloadHash === null) {
      throw new A2CNError(
        "INVALID_SIGNATURE",
        "Acceptance does not carry the fields its signature must cover",
        400,
        { sessionId: session.session_id, messageId },
      );
    }
    this.verifySenderSignature(session, message, acceptancePayloadHash, "acceptance_signature");

    // Acceptance binds both parties, so re-check both session-bound mandates
    // against the receiver's trusted clock at the commitment transition.
    this.enforceMandateCurrent(session, "initiator", message);
    this.enforceMandateCurrent(session, "responder", message);
    const currentMandates: Record<string, Dict> = {
      initiator: this.currentMandateForRole(session, "initiator", message, authorityStatuses),
      responder: this.currentMandateForRole(session, "responder", message, authorityStatuses),
    };

    // Offer hash match
    if (acceptedOfferId !== session.latest_offer_id) {
      throw new A2CNError(
        "OFFER_HASH_MISMATCH",
        `accepted_offer_id ${JSON.stringify(acceptedOfferId)} does not match latest offer ${JSON.stringify(session.latest_offer_id)}`,
        400,
        { sessionId: session.session_id, messageId },
      );
    }
    if (acceptedHash !== session.latest_offer_hash) {
      throw new A2CNError(
        "OFFER_HASH_MISMATCH",
        "accepted_protocol_act_hash does not match the latest offer's protocol_act_hash",
        400,
        { sessionId: session.session_id, messageId },
      );
    }

    // Find the final offer from message log
    const finalOffer =
      [...session._message_log].reverse().find((m) => m.message_id === acceptedOfferId) ?? null;

    // Offer expiry check (finding 4.2)
    if (finalOffer) {
      const expiresAtStr = finalOffer.expires_at as string | undefined;
      if (expiresAtStr) {
        const expiresMs = parseIsoMs(expiresAtStr);
        if (!Number.isNaN(expiresMs) && this.currentTime().getTime() > expiresMs) {
          throw new A2CNError("OFFER_EXPIRED", `Offer ${JSON.stringify(acceptedOfferId)} has expired`, 422, {
            sessionId: session.session_id,
            messageId,
          });
        }
      }
    }

    const nowTs = this.currentTimeIso();
    let finalOfferTotalValue: number | null = null;
    let finalOfferTerms: Dict = {};
    if (finalOffer) {
      finalOfferTerms = (finalOffer.terms as Dict) ?? {};
      finalOfferTotalValue = (finalOfferTerms.total_value as number | undefined) ?? null;
    }

    this.enforceMaxCommitment(session, senderRole, finalOfferTerms, message, currentMandates[senderRole]);
    const otherRole = senderRole === "initiator" ? "responder" : "initiator";
    this.enforceMaxCommitment(session, otherRole, finalOfferTerms, message, currentMandates[otherRole]);

    if (this.requiresHumanApproval(session, senderRole, finalOfferTotalValue)) {
      session.sequence_number = sequenceNumber;
      session._pending_acceptance = message;
      session.state_updated_at = nowTs;
      this.enterHumanApprovalPause(session, senderRole, acceptedOfferId ?? null, acceptedHash ?? null);
      return session.toStateDict();
    }

    this.checkCommitmentFence(session, message, authorityStatuses);
    session.sequence_number = sequenceNumber;
    session.state = SessionState.COMPLETED;
    session.current_turn = "none";
    session.terminal_reason = "acceptance";
    session.terminal_message_id = messageId;
    session.state_updated_at = nowTs;

    session._final_offer = finalOffer;
    session._final_acceptance = message;
    session._message_log.push(message);

    return session.toStateDict();
  }

  /**
   * Require and verify a decline's signature (Sections 7.5, 7.6).
   *
   * A party's rejection or withdrawal must be signed, exactly as its offers and
   * acceptances are, and is checked the same way: a missing signature is
   * refused as it is for them, never recorded as an unsigned observation. That
   * path belongs only to an act observed from a party that does not sign
   * (Section 9A.3), which enters a record through the evidence generator, not
   * through this state machine. Nothing about the act's own content can turn
   * the check off, including an act that cannot be rebuilt, which is refused
   * rather than skipped.
   *
   * This runs on handler entry, ahead of the state and sequence guards. A
   * withdrawal is dispatched before the turn and approval guards and its
   * sequence check is conditional, so a check placed after them would miss the
   * shortest path into the handler.
   */
  private verifyDeclineSignature(session: Session, message: Dict): void {
    const signatureField = ownGet(SIGNED_ACT_SIGNATURE_FIELDS, message.message_type as string);
    if (signatureField === undefined) {
      return;
    }
    // A present field that is null, empty or not a string is refused as such; an
    // absent one falls through to the same check an acceptance gets, which
    // refuses it as a missing signature.
    const signature = message[signatureField];
    if (
      Object.prototype.hasOwnProperty.call(message, signatureField) &&
      (typeof signature !== "string" || signature === "")
    ) {
      throw new A2CNError("INVALID_SIGNATURE", `${signatureField} must be a non-empty string`, 400, {
        sessionId: session.session_id,
        messageId: message.message_id as string | undefined,
      });
    }

    const payloadHash = actHashOrRefuse(
      () => signedActHash(message, { versionWhenAbsent: wireVersion(session) }),
      session,
      message.message_id as string | undefined,
    );
    if (payloadHash === null) {
      throw new A2CNError(
        "INVALID_SIGNATURE",
        `Act does not carry the fields its ${signatureField} must cover`,
        400,
        {
          sessionId: session.session_id,
          messageId: message.message_id as string | undefined,
        },
      );
    }
    this.verifySenderSignature(session, message, payloadHash, signatureField);
  }

  private handleRejection(session: Session, message: Dict): Dict {
    const messageId = (message.message_id as string) ?? "";
    const senderDid = (message.sender_did as string) ?? "";
    const sequenceNumber = message.sequence_number as number;

    this.verifyDeclineSignature(session, message);

    // State guard: rejection only valid in NEGOTIATING (finding 2.8)
    if (session.state !== SessionState.NEGOTIATING) {
      throw new A2CNError("SESSION_WRONG_STATE", `Rejection not valid in state ${session.state}`, 409, {
        sessionId: session.session_id,
        messageId,
      });
    }

    const senderRole = this.senderRole(session, senderDid);

    // Turn check
    this.checkTurn(session, senderRole, message);

    // Sequence check
    this.checkSequence(session, message);

    const nowTs = this.currentTimeIso();
    session.sequence_number = sequenceNumber;

    // After rejection: turn goes to the rejecting party
    session.current_turn = senderRole;

    // Check if max rounds reached (Section 7.5)
    if (session.round_number >= session.max_rounds) {
      session.state = SessionState.REJECTED_FINAL;
      session.current_turn = "none";
      session.terminal_reason = "rejection_max_rounds";
      session.terminal_message_id = messageId;
    } else {
      session.state = SessionState.NEGOTIATING;
    }

    session.state_updated_at = nowTs;
    session._message_log.push(message);

    return session.toStateDict();
  }

  private handleWithdrawal(session: Session, message: Dict): Dict {
    const messageId = (message.message_id as string) ?? "";
    const sequenceNumber = message.sequence_number as number | undefined;

    this.verifyDeclineSignature(session, message);

    // Only a party to the session may withdraw from it (Section 7.6). A valid
    // signature proves who signed, not that the signer is a party.
    this.senderRole(session, (message.sender_did as string) ?? "");

    // Sequence check for withdrawal (if applicable)
    if (sequenceNumber !== undefined && sequenceNumber !== null) {
      this.checkSequence(session, message);
      session.sequence_number = sequenceNumber;
    }

    const nowTs = this.currentTimeIso();
    session.state = SessionState.WITHDRAWN;
    session.current_turn = "none";
    session.terminal_reason = "withdrawal";
    session.terminal_message_id = messageId;
    session.state_updated_at = nowTs;
    session._message_log.push(message);

    return session.toStateDict();
  }
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

// Error codes used in this implementation and their spec references:
//   SESSION_NOT_FOUND       — 404  — spec Section 12.3
//   SESSION_WRONG_STATE     — 409  — spec Section 12.3
//   NOT_YOUR_TURN           — 409  — spec Section 12.3
//   SEQUENCE_ERROR          — 422  — spec Section 12.3
//   OFFER_HASH_MISMATCH     — 400  — spec Section 12.3
//   OFFER_EXPIRED           — 422  — spec Section 12.3
//   ROUND_LIMIT_EXCEEDED    — 422  — spec Section 12.3
//   WRONG_MESSAGE_TYPE      — 422  — spec Section 12.3
//   INVALID_SIGNATURE       — 400  — spec Section 12.3
//   DEAL_TYPE_NOT_SUPPORTED — 403  — spec Section 12.3
//   MANDATE_INVALID         — 403  — spec Section 12.3
//   NOT_IN_AWAITING_HUMAN_APPROVAL — 409 — human approval extension
//   APPROVAL_RECEIPT_INVALID — 400 — human approval extension
//   APPROVAL_RECEIPT_EXPIRED — 422 — human approval extension
//   UNAUTHORIZED_APPROVER   — 403  — human approval extension
//   PROTOCOL_VERSION_MISMATCH — 400 — spec Section 12.3
//   UNAUTHORIZED_SENDER     — 403  — spec Section 12.3
//   INVALID_BASIS           — 400  — spec Section 12.3
//   SESSION_PARAM_CHANGED   — 400  — spec Section 12.3
//   INVALID_REQUEST         — 400  — spec Section 12.3; malformed input that fails
//                                     basic validation before any protocol logic runs

// A2CNError and now() live in errors.ts, and are imported at the top of this
// module and re-exported there. They moved so that modules below the state
// machine — line_items.ts first among them — can throw a protocol error without
// importing the state machine, which would be a cycle.
// `import { A2CNError } from "./session.js"` still resolves.

/** Parse an ISO 8601 timestamp (Z suffix allowed) to epoch ms; NaN if invalid. */
export function parseIsoMs(ts: string): number {
  if (typeof ts !== "string" || ts === "") {
    return NaN;
  }
  return Date.parse(ts.replace("Z", "+00:00"));
}

function toInt(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return Math.trunc(value);
  }
  if (typeof value === "string" && /^-?\d+$/.test(value.trim())) {
    return parseInt(value.trim(), 10);
  }
  return null;
}

/**
 * Track spec §8.7 soft-impasse progress.
 *
 * A non-moving full round is complete only after both parties repeat their own
 * previous total_value exactly. Any party changing total_value resets the
 * consecutive count.
 */
function recordImpasseProgress(session: Session, senderRole: string, newTotalValue: unknown): boolean {
  const lastTotal = session._impasse_last_total_by_role[senderRole];
  session._impasse_last_total_by_role[senderRole] = newTotalValue;

  if (lastTotal === undefined || lastTotal === null) {
    session._impasse_unchanged_roles_this_round.delete(senderRole);
    return false;
  }

  if (newTotalValue !== lastTotal) {
    session.consecutive_non_moving_rounds = 0;
    session._impasse_unchanged_roles_this_round.clear();
    return false;
  }

  session._impasse_unchanged_roles_this_round.add(senderRole);
  if (
    session._impasse_unchanged_roles_this_round.has("initiator") &&
    session._impasse_unchanged_roles_this_round.has("responder")
  ) {
    session.consecutive_non_moving_rounds += 1;
    session._impasse_unchanged_roles_this_round.clear();
  }

  return session.consecutive_non_moving_rounds >= session.impasse_threshold;
}

function receiptReferencesSession(receipt: Dict, sessionId: string): boolean {
  const references = receipt.references;
  if (!Array.isArray(references)) {
    return false;
  }
  const acceptedIds = new Set([sessionId, `a2cn:session:${sessionId}`]);
  for (const ref of references) {
    if (ref === null || typeof ref !== "object" || Array.isArray(ref)) {
      continue;
    }
    const r = ref as Dict;
    if (r.type === "negotiation_session" && typeof r.id === "string" && acceptedIds.has(r.id)) {
      return true;
    }
  }
  return false;
}

/**
 * The approver a receipt names, or null when it names none validly.
 * `approver_did` is read; `operator_did`, then `signed_by`, only when every
 * earlier member is absent. A present member that is not a non-empty string
 * names no approver; it never falls through to a later member.
 */
export function receiptApprover(receipt: unknown): string | null {
  if (receipt === null || typeof receipt !== "object" || Array.isArray(receipt)) {
    return null;
  }
  for (const member of ["approver_did", "operator_did", "signed_by"]) {
    if (Object.prototype.hasOwnProperty.call(receipt, member)) {
      const value = (receipt as Dict)[member];
      return typeof value === "string" && value !== "" ? value : null;
    }
  }
  return null;
}

/** Whether this receipt, by its id or its signed content, already released a pause. */
/** The receipt's id: `id`, else `approval_receipt_id`, when a non-empty string. */
function receiptIdOf(receipt: Dict): string | null {
  for (const member of ["id", "approval_receipt_id"]) {
    const value = ownValue(receipt, member);
    if (typeof value === "string" && value !== "") {
      return value;
    }
  }
  return null;
}

/** Whether references[] names the paused party, and names no one else, as paused_party. */
function receiptNamesPausedParty(receipt: Dict, pausedParty: string): boolean {
  const references = receipt.references;
  if (!Array.isArray(references)) {
    return false;
  }
  const named = references
    .filter((ref) => ref !== null && typeof ref === "object" && !Array.isArray(ref) && (ref as Dict).type === "paused_party")
    .map((ref) => (ref as Dict).id);
  return named.length > 0 && named.every((name) => name === pausedParty);
}

function receiptAlreadyUsed(session: Session, receipt: Dict): boolean {
  const receiptId = receiptIdOf(receipt);
  const content = receiptContentHash(receipt);
  for (const used of session.approval_receipts as Dict[]) {
    const usedId = receiptIdOf(used);
    if (receiptId !== null && usedId === receiptId) {
      return true;
    }
    if (content !== null && receiptContentHash(used) === content) {
      return true;
    }
  }
  return false;
}

/** The hash of the receipt's signed content, or null if it cannot be canonicalized. */
function receiptContentHash(receipt: Dict): string | null {
  try {
    return hashObject(Object.fromEntries(Object.entries(receipt).filter(([k]) => k !== "signature")));
  } catch {
    return null;
  }
}

/** The DID that sent the act held for human approval, or null if unknown. */
function pausedPartyDid(session: Session): string | null {
  const role = session.approval_pending_sender_role;
  const info =
    role === "initiator" ? session.initiator_info : role === "responder" ? session.responder_info : null;
  const did = info !== null && typeof info === "object" ? (info as Dict).did : undefined;
  return typeof did === "string" && did !== "" ? did : null;
}

/**
 * Whether the receipt names the mandate that required approval. A mandate is
 * identified as in the compliance export (Section 10.5): by its `mandate_id`
 * when it has one, otherwise by its `mandate_hash`, the base64url SHA-256 of its
 * JCS form. Either may carry the `a2cn:mandate:` prefix.
 */
function receiptReferencesMandate(receipt: Dict, mandate: Dict): boolean {
  const references = receipt.references;
  if (!Array.isArray(references) || Object.keys(mandate).length === 0) {
    return false;
  }
  const identifiers = [hashObject(mandate)];
  if (typeof mandate.mandate_id === "string" && mandate.mandate_id !== "") {
    identifiers.push(mandate.mandate_id);
  }
  const accepted = new Set([...identifiers, ...identifiers.map((i) => `a2cn:mandate:${i}`)]);
  return references.some(
    (ref) =>
      ref !== null &&
      typeof ref === "object" &&
      !Array.isArray(ref) &&
      (ref as Dict).type === "mandate" &&
      typeof (ref as Dict).id === "string" &&
      accepted.has((ref as Dict).id as string),
  );
}

// A receipt expiry is one fixed form of RFC 3339 date-time (Section 14.1):
// uppercase T and Z, seconds 00-59, at most six fractional digits, an explicit
// offset, and a real calendar date from year 0001. Both implementations accept
// exactly this form, so no value can be read differently by two verifiers.
const RECEIPT_EXPIRY_PATTERN =
  /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d{1,6}))?(?:Z|([+-])([01]\d|2[0-3]):([0-5]\d))$/;

/** Parse a receipt's expires_at to epoch ms; null unless it is in the Section 14.1 form. */
function parseReceiptExpiryMs(expiresAt: unknown): number | null {
  if (typeof expiresAt !== "string") {
    return null;
  }
  const m = RECEIPT_EXPIRY_PATTERN.exec(expiresAt);
  if (m === null) {
    return null;
  }
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number);
  const daysInMonth = [31, year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (year < 1 || day > daysInMonth[month - 1]) {
    return null;
  }
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, Math.floor(Number(`0.${m[7] ?? "0"}`) * 1000));
  const offsetMinutes = m[8] === undefined ? 0 : (m[8] === "-" ? -1 : 1) * (Number(m[9]) * 60 + Number(m[10]));
  return date.getTime() - offsetMinutes * 60_000;
}

/** An own property's value, as Python's dict.get reads it; undefined when absent. */
function ownValue(obj: Dict, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

/** Truthiness as Python's `or` sees it: empty strings, arrays and objects are false. */
function isPythonTruthy(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (value !== null && typeof value === "object") {
    return Object.keys(value).length > 0;
  }
  return Boolean(value);
}

/**
 * The approver list the mandate configures, picked as the Python implementation
 * picks it: the first truthy field. Only a list counts; any other value means no
 * approvers, since a string would make membership a substring test.
 */
function configuredApprovers(mandate: Dict): unknown[] {
  for (const field of ["approval_operator_dids", "trusted_approver_dids", "human_approver_dids"]) {
    const value = mandate[field];
    if (isPythonTruthy(value)) {
      return Array.isArray(value) ? value : [];
    }
  }
  return [];
}

function isAuthorizedApprover(mandate: Dict, approverDid: unknown): boolean {
  if (typeof approverDid !== "string" || approverDid === "") {
    return false;
  }
  const configured = configuredApprovers(mandate);
  if (configured.includes(approverDid)) {
    return true;
  }
  return approverDid === mandate.principal_did;
}
