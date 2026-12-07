/** In-process immutable demo grants; not a production authority store. */
import type { KeyObject } from "node:crypto";
import { hashObject, signJws, type SigningPublicKey } from "../src/a2cn/crypto.js";
import type { Dict } from "../src/a2cn/messages.js";
import { publicKeyToJwk } from "../src/a2cn/crypto.js";
import type { ServerContext } from "../src/a2cn/server.js";
import type { Session } from "../src/a2cn/session.js";

export function demoStatus(
  mandate: Dict, privateKey: KeyObject, publicKey: SigningPublicKey, challenge: string,
  commitment?: { session_id: string; offer_hash: string },
): { receipt: Dict; publicKey: SigningPublicKey } {
  const now = new Date();
  const expires = new Date(now.getTime() + 30_000).toISOString();
  const current: Dict = {};
  for (const field of ["mandate_id", "principal_did", "agent_id", "agent_did", "authorized_deal_types", "max_commitment_value", "max_commitment_currency", "valid_until"]) current[field] = mandate[field];
  const method = `${mandate.principal_did as string}#key-1`;
  const receipt: Dict = {
    artifact_type: "MandateStatusReceipt", mandate_id: mandate.mandate_id,
    principal_did: mandate.principal_did, agent_id: mandate.agent_id, agent_did: mandate.agent_did,
    revision: 1, status: "active", challenge, current_mandate: current,
    issued_at: now.toISOString(), expires_at: expires, verification_method: method,
  };
  if (commitment) receipt.commitment_lease = { lease_id: "immutable-demo-grant", ...commitment, expires_at: expires };
  receipt.signature = signJws(hashObject(receipt), privateKey, method);
  return { receipt, publicKey };
}

export function installDemoAuthority(
  ctx: ServerContext, buyerGrant: Dict, sellerGrant: Dict,
  buyerKeys: { privateKey: KeyObject; publicKey: SigningPublicKey },
  sellerKeys: { privateKey: KeyObject; publicKey: SigningPublicKey },
) {
  ctx.publicFetchFn = (async (input: string | URL | Request) => {
    const url = new URL(String(input));
    const buyerHost = String(buyerGrant.principal_did).split(":")[2];
    const buyer = url.searchParams.has("mandate_id") ? url.searchParams.get("mandate_id") === buyerGrant.mandate_id : url.hostname === buyerHost;
    const grant = buyer ? buyerGrant : sellerGrant;
    const keys = buyer ? buyerKeys : sellerKeys;
    if (!url.searchParams.has("mandate_id")) {
      const method = `${grant.principal_did as string}#key-1`;
      return new Response(JSON.stringify({ id: grant.principal_did, verificationMethod: [{ id: method, type: "JsonWebKey2020", controller: grant.principal_did, publicKeyJwk: publicKeyToJwk(keys.publicKey) }], assertionMethod: [method] }), { status: 200 });
    }
    const commitment = url.searchParams.has("session_id") && url.searchParams.has("offer_hash")
      ? { session_id: url.searchParams.get("session_id")!, offer_hash: url.searchParams.get("offer_hash")! } : undefined;
    return new Response(JSON.stringify(demoStatus(grant, keys.privateKey, keys.publicKey, url.searchParams.get("challenge") ?? "", commitment).receipt), { status: 200 });
  }) as typeof fetch;

  return {
    buyerStatus: async (grant: Dict, challenge: string) => demoStatus(grant, buyerKeys.privateKey, buyerKeys.publicKey, challenge),
    statuses(session: Session, message: Dict) {
      const commitment = message.message_type === "acceptance"
        ? { session_id: session.session_id, offer_hash: message.accepted_protocol_act_hash as string } : undefined;
      return {
        ...(commitment ? { initiator: demoStatus(session.initiator_mandate, buyerKeys.privateKey, buyerKeys.publicKey, "demo-challenge", commitment) } : {}),
        responder: demoStatus(session.responder_mandate, sellerKeys.privateKey, sellerKeys.publicKey, "demo-challenge", commitment),
      };
    },
  };
}
