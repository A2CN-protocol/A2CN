/** Signed synthetic authority for tests of unrelated state-machine behavior.
 * The production verifier remains in use; authority tests use real classes. */
import { A2CNClient } from "../../src/a2cn/client.js";
import { generateKeypair, hashObject, signJws, type SigningPublicKey } from "../../src/a2cn/crypto.js";
import type { Dict } from "../../src/a2cn/messages.js";
import { Session, SessionManager } from "../../src/a2cn/session.js";

const keys = generateKeypair();
type Status = { receipt: Dict; publicKey: SigningPublicKey };
type Commitment = { session_id: string; offer_hash: string };
const revisions = new WeakMap<SessionManager, Map<string, { hash: string; revision: number }>>();

function enrich(mandate: Dict, party: Dict, params: Dict, role: string): void {
  mandate.mandate_id ??= `synthetic-${role}`;
  mandate.authority_status_endpoint ??= "https://authority.example/status";
  mandate.principal_did ??= party.did ?? "did:web:synthetic.example";
  mandate.agent_id ??= party.agent_id ?? `synthetic-${role}`;
  mandate.agent_did ??= party.did;
  mandate.authorized_deal_types ??= [params.deal_type ?? "saas_renewal"];
  mandate.max_commitment_value ??= Number.MAX_SAFE_INTEGER;
  mandate.max_commitment_currency ??= params.currency ?? "USD";
  mandate.valid_until ??= "2100-01-01T00:00:00Z";
}

function syntheticReceipt(mandate: Dict, now: Date, revision = 1, challenge = "synthetic-challenge", commitment?: Commitment): Status {
  const current: Dict = {};
  for (const field of ["mandate_id", "principal_did", "agent_id", "agent_did", "authorized_deal_types", "max_commitment_value", "max_commitment_currency", "valid_until"]) {
    current[field] = mandate[field];
  }
  const method = `${mandate.principal_did as string}#synthetic-status`;
  const receipt: Dict = {
    artifact_type: "MandateStatusReceipt",
    mandate_id: mandate.mandate_id, principal_did: mandate.principal_did,
    agent_id: mandate.agent_id, agent_did: mandate.agent_did,
    revision, status: "active", challenge, current_mandate: current,
    issued_at: now.toISOString(), expires_at: new Date(now.getTime() + 30_000).toISOString(),
    verification_method: method,
  };
  if (commitment) receipt.commitment_lease = { lease_id: "synthetic-lease", ...commitment, expires_at: receipt.expires_at };
  receipt.signature = signJws(hashObject(receipt), keys.privateKey, method);
  return { receipt, publicKey: keys.publicKey };
}

function syntheticStatuses(manager: SessionManager, session: Session, message: Dict): Record<string, Status> {
  let history = revisions.get(manager);
  if (!history) { history = new Map(); revisions.set(manager, history); }
  const result: Record<string, Status> = {};
  for (const role of ["initiator", "responder"] as const) {
    const party = role === "initiator" ? session.initiator_info : session.responder_info;
    const mandate = role === "initiator" ? session.initiator_mandate : session.responder_mandate;
    enrich(mandate, party, session.session_params, role);
    const key = JSON.stringify([mandate.principal_did, mandate.mandate_id]);
    const scope = Object.fromEntries(["agent_id", "agent_did", "authorized_deal_types", "max_commitment_value", "max_commitment_currency", "valid_until"].map((field) => [field, mandate[field]]));
    const hash = hashObject(scope);
    const previous = history.get(key);
    const revision = previous ? previous.revision + (previous.hash === hash ? 0 : 1) : 1;
    history.set(key, { hash, revision });
    const commitment = message.message_type === "acceptance"
      ? { session_id: session.session_id, offer_hash: message.accepted_protocol_act_hash as string }
      : undefined;
    result[role] = syntheticReceipt(mandate, manager.currentTime(), revision, undefined, commitment);
  }
  return result;
}

export class SyntheticAuthoritySessionManager extends SessionManager {
  private operationTime: Date | null = null;

  override currentTime(): Date {
    return this.operationTime === null ? super.currentTime() : new Date(this.operationTime.getTime());
  }

  override processMessage(session: Session, message: Dict, statuses?: Record<string, Status>): Dict {
    const useSynthetic = statuses === undefined && ["offer", "counteroffer", "acceptance"].includes(message.message_type as string);
    if (!useSynthetic) return super.processMessage(session, message, statuses);
    // Tests unrelated to authority use one deterministic instant per act;
    // scheduling delays must not expire their synthetic evidence mid-call.
    this.operationTime = super.currentTime();
    try {
      return super.processMessage(session, message, syntheticStatuses(this, session, message));
    } finally {
      this.operationTime = null;
    }
  }

  override applyApprovalReceipt(session: Session, receipt: Dict, document?: unknown, statuses?: Record<string, Status>): Dict {
    if (statuses !== undefined || !session._pending_acceptance) return super.applyApprovalReceipt(session, receipt, document, statuses);
    this.operationTime = super.currentTime();
    try {
      return super.applyApprovalReceipt(session, receipt, document, syntheticStatuses(this, session, session._pending_acceptance));
    } finally {
      this.operationTime = null;
    }
  }
}

export class SyntheticAuthorityClient extends A2CNClient {
  private readonly synthetic: boolean;

  constructor(options: ConstructorParameters<typeof A2CNClient>[0]) {
    const endpoint = options.mandate.authority_status_endpoint;
    const synthetic = (!endpoint || (typeof endpoint === "string" && endpoint.startsWith("https://authority.example/")))
      && !options.authorityStatusProvider;
    const clock = options.clock ?? (() => new Date());
    super({ ...options, mandate: structuredClone(options.mandate),
      authorityStatusProvider: synthetic ? async (mandate, challenge) => syntheticReceipt(mandate, clock(), 1, challenge) : options.authorityStatusProvider });
    this.synthetic = synthetic;
  }

  private prepare(sessionId: string): void {
    if (this.synthetic) enrich(this.mandate, this.agentInfo, this._sessions[sessionId].session_ack.session_params_accepted as Dict, "client");
  }

  protected override async preflightAuthority(sessionId: string, terms: Dict): Promise<void> {
    this.prepare(sessionId);
    return super.preflightAuthority(sessionId, terms);
  }
}

/** Install synthetic principals on an unrelated HTTP fixture, leaving the route and verifier active. */
export function installSyntheticAuthority(manager: SessionManager): void {
  const syntheticSessions = new WeakSet<Session>();
  const process = manager.processMessage.bind(manager);
  manager.processMessage = (session, message, statuses = {}) => {
    if (!session.initiator_mandate.authority_status_endpoint && !session.responder_mandate.authority_status_endpoint) syntheticSessions.add(session);
    if (!Object.keys(statuses).length && ["offer", "counteroffer", "acceptance"].includes(message.message_type as string)
        && syntheticSessions.has(session)) {
      statuses = syntheticStatuses(manager, session, message);
    }
    try {
      return process(session, message, statuses);
    } finally {
      if (syntheticSessions.has(session)) {
        delete session.initiator_mandate.authority_status_endpoint;
        delete session.responder_mandate.authority_status_endpoint;
      }
    }
  };
  const validate = manager.validateAuthorityForPendingAcceptance.bind(manager);
  manager.validateAuthorityForPendingAcceptance = (session, statuses) => {
    if (!Object.keys(statuses).length && syntheticSessions.has(session)) {
      Object.assign(statuses, syntheticStatuses(manager, session, session._pending_acceptance ?? {}));
    }
    try {
      return validate(session, statuses);
    } finally {
      if (syntheticSessions.has(session)) {
        delete session.initiator_mandate.authority_status_endpoint;
        delete session.responder_mandate.authority_status_endpoint;
      }
    }
  };
}
