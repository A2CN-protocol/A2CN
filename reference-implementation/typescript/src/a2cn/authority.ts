/** Principal-signed current mandate status used at commit time. */

import { randomBytes } from "node:crypto";
import { hashObject, verifyJws, type SigningPublicKey } from "./crypto.js";
import {
  checkUrlHost,
  didDocumentIsFor,
  getPublicKey,
  getVerificationMethod,
  parseDidDocument,
  publicAddressFetch,
  resolveDidWeb,
  type FetchLike,
} from "./did.js";

export const AUTHORITY_STATUS_MAX_AGE_SECONDS = 60;

export class AuthorityStatusError extends Error {
  code: string;
  httpStatus: number;

  constructor(code: string, message: string, httpStatus = 403) {
    super(message);
    this.name = "AuthorityStatusError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

type Dict = Record<string, unknown>;

function parseTime(value: unknown, field: string): number {
  if (typeof value !== "string") {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", `${field} must be a date-time`);
  }
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed) || !/(?:Z|[+-]\d{2}:\d{2})$/i.test(value)) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", `${field} must include a valid UTC offset`);
  }
  return parsed;
}

/** Verify a signed, short-lived current mandate snapshot and return its scope. */
export function verifyMandateStatusReceipt(
  mandate: Dict,
  receiptValue: unknown,
  publicKey: SigningPublicKey,
  now: Date,
  commitment?: { session_id: string; offer_hash: string },
): Dict {
  if (!receiptValue || typeof receiptValue !== "object" || Array.isArray(receiptValue)) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Mandate status receipt must be an object");
  }
  const receipt = receiptValue as Dict;
  const mandateId = mandate.mandate_id;
  const principalDid = mandate.principal_did;
  const agentId = mandate.agent_id;
  const agentDid = mandate.agent_did;
  if (![mandateId, principalDid, agentId, agentDid].every((value) => typeof value === "string" && value.length > 0)) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Revocable mandate is missing its stable identity");
  }
  if (receipt.artifact_type !== "MandateStatusReceipt") {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Wrong authority status artifact type");
  }
  if (receipt.mandate_id !== mandateId || receipt.principal_did !== principalDid || receipt.agent_id !== agentId || receipt.agent_did !== agentDid) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status receipt does not identify this mandate");
  }
  if (receipt.status !== "active" && receipt.status !== "revoked") {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status must be active or revoked");
  }
  if (typeof receipt.challenge !== "string" || receipt.challenge.length === 0) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status challenge is missing");
  }
  if (!Number.isSafeInteger(receipt.revision) || (receipt.revision as number) < 1) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority revision must be a positive integer");
  }
  if (
    typeof receipt.verification_method !== "string" ||
    !receipt.verification_method.startsWith(`${principalDid}#`) ||
    typeof receipt.signature !== "string"
  ) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status signature metadata is missing");
  }

  const { signature, ...signedPayload } = receipt;
  try {
    if (verifyJws(signature as string, publicKey) !== hashObject(signedPayload)) {
      throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status signature does not match");
    }
  } catch (exc) {
    if (exc instanceof AuthorityStatusError) throw exc;
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status signature is invalid");
  }

  const issuedAt = parseTime(receipt.issued_at, "issued_at");
  const expiresAt = parseTime(receipt.expires_at, "expires_at");
  const nowMs = now.getTime();
  if (issuedAt > nowMs || expiresAt <= nowMs || expiresAt <= issuedAt) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_STALE", "Authority status receipt is not current", 503);
  }
  const maxAgeMs = AUTHORITY_STATUS_MAX_AGE_SECONDS * 1000;
  if (expiresAt - issuedAt > maxAgeMs || nowMs - issuedAt > maxAgeMs) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_STALE", "Authority status receipt exceeds the 60-second freshness bound", 503);
  }

  if (commitment && receipt.status === "active") {
    const lease = receipt.commitment_lease;
    if (!lease || typeof lease !== "object" || Array.isArray(lease)) {
      throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "A principal-signed commitment lease is required");
    }
    const value = lease as Dict;
    if (typeof value.lease_id !== "string" || !value.lease_id || value.session_id !== commitment.session_id || value.offer_hash !== commitment.offer_hash) {
      throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Commitment lease does not match this session and offer");
    }
    const leaseUntil = parseTime(value.expires_at, "commitment_lease.expires_at");
    if (leaseUntil <= nowMs || leaseUntil > expiresAt) {
      throw new AuthorityStatusError("AUTHORITY_STATUS_STALE", "Commitment lease has expired or exceeds the receipt lifetime", 503);
    }
  }

  const currentMandate = receipt.current_mandate;
  if (!currentMandate || typeof currentMandate !== "object" || Array.isArray(currentMandate)) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status receipt has no current mandate scope");
  }
  const current = currentMandate as Dict;
  for (const field of ["mandate_id", "principal_did", "agent_id", "agent_did"]) {
    if (current[field] !== mandate[field]) {
      throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", `Current mandate ${field} does not match the session mandate`);
    }
  }
  const allowed = current.authorized_deal_types;
  const originalAllowed = mandate.authorized_deal_types;
  const cap = current.max_commitment_value;
  const originalCap = mandate.max_commitment_value;
  const currentUntil = parseTime(current.valid_until, "current_mandate.valid_until");
  const originalUntil = parseTime(mandate.valid_until, "mandate.valid_until");
  if (
    !Array.isArray(allowed) ||
    allowed.some((item) => typeof item !== "string") ||
    !Array.isArray(originalAllowed) ||
    allowed.some((item) => !originalAllowed.includes(item)) ||
    !Number.isSafeInteger(cap) ||
    (cap as number) < 0 ||
    !Number.isSafeInteger(originalCap) ||
    (originalCap as number) < 0 ||
    (cap as number) > (originalCap as number) ||
    current.max_commitment_currency !== mandate.max_commitment_currency ||
    currentUntil > originalUntil
  ) {
    throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Current authority may narrow, but cannot expand or change, the session mandate");
  }
  if (now.getTime() >= currentUntil) {
    throw new AuthorityStatusError("MANDATE_INVALID", `Current mandate expired at ${current.valid_until as string}`);
  }
  return current;
}

/** Fetch a principal's current receipt and resolve its assertion key safely. */
export async function fetchMandateStatusReceipt(
  mandate: Dict,
  options: {
    allowPrivateHosts?: boolean;
    fetchFn?: FetchLike;
    didDocument?: Dict;
    challenge?: string;
    commitment?: { session_id: string; offer_hash: string };
  } = {},
): Promise<{ receipt: Dict; publicKey: SigningPublicKey }> {
  const mandateId = mandate.mandate_id;
  const endpoint = mandate.authority_status_endpoint;
  const principalDid = mandate.principal_did;
  if (![mandateId, endpoint, principalDid].every((value) => typeof value === "string" && value.length > 0)) {
    throw new AuthorityStatusError(
      "MANDATE_INVALID",
      "Revocable mandate must provide mandate_id, authority_status_endpoint, and principal_did",
    );
  }
  try {
    const url = new URL(endpoint as string);
    if (url.protocol !== "https:" || url.username || url.password || url.hash) {
      throw new Error("authority_status_endpoint must be an HTTPS URL without user information or fragment");
    }
    checkUrlHost(endpoint as string, { allowPrivateHosts: options.allowPrivateHosts });
    const challenge = options.challenge ?? randomBytes(24).toString("base64url");
    url.searchParams.set("challenge", challenge);
    url.searchParams.set("mandate_id", mandateId as string);
    if (options.commitment) {
      url.searchParams.set("session_id", options.commitment.session_id);
      url.searchParams.set("offer_hash", options.commitment.offer_hash);
    }
    const allowPrivateHosts = options.allowPrivateHosts ?? false;
    const fetchFn = options.fetchFn ?? (allowPrivateHosts ? (fetch as FetchLike) : publicAddressFetch());
    const response = await fetchFn(url.toString(), {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(5_000),
      headers: { Accept: "application/json", "Accept-Encoding": "identity" },
    });
    if (!response.ok) throw new Error(`authority status endpoint returned HTTP ${response.status}`);
    if ((response.headers?.get("content-encoding") ?? "identity").trim().toLowerCase() !== "identity") {
      throw new Error("authority status response uses a content encoding");
    }
    if (!response.body) throw new Error("authority status response has no body");
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let length = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > 65_536) {
        await reader.cancel();
        throw new Error("authority status response is larger than 65536 bytes");
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const receipt = parseDidDocument(bytes) as Dict;
    if (receipt.challenge !== challenge) {
      throw new AuthorityStatusError("AUTHORITY_STATUS_INVALID", "Authority status receipt did not echo the request challenge");
    }
    let didDocument = options.didDocument;
    if (didDocument === undefined) {
      didDocument = (await resolveDidWeb(principalDid as string, options.fetchFn, undefined, {
        allowPrivateHosts,
      })) as Dict;
    }
    if (!didDocumentIsFor(didDocument, principalDid)) {
      throw new Error("the principal DID document does not name its DID");
    }
    if (typeof receipt.verification_method !== "string") throw new Error("authority status verification_method is missing");
    const method = getVerificationMethod(didDocument, receipt.verification_method, ["assertionMethod"]);
    return { receipt, publicKey: getPublicKey(method) };
  } catch (exc) {
    if (exc instanceof AuthorityStatusError) throw exc;
    throw new AuthorityStatusError("AUTHORITY_STATUS_UNAVAILABLE", "Current authority status could not be established", 503);
  }
}
