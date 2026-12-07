/** Exercise the actual MCP SDK request/response path using an in-memory transport. */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { expect, test, vi } from "vitest";

import { createMcpContext, runStdioServer } from "../src/mcp_server.js";

test("MCP server registers and dispatches all negotiation tools", async () => {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  vi.doMock("@modelcontextprotocol/sdk/server/stdio.js", () => ({
    StdioServerTransport: vi.fn(function () { return serverTransport; }),
  }));
  const ctx = createMcpContext();
  const discover = vi.spyOn(ctx, "a2cnDiscover").mockResolvedValue({ result: "discovered" });
  const initiate = vi.spyOn(ctx, "a2cnInitiateSession").mockResolvedValue({ result: "initiated" });
  const offer = vi.spyOn(ctx, "a2cnSendOffer").mockResolvedValue({ result: "offered" });
  const accept = vi.spyOn(ctx, "a2cnAccept").mockResolvedValue({ result: "accepted" });
  const reject = vi.spyOn(ctx, "a2cnReject").mockResolvedValue({ result: "rejected" });
  const status = vi.spyOn(ctx, "a2cnGetSessionStatus").mockResolvedValue({ result: "status" });
  const client = new Client({ name: "a2cn-test", version: "1.0.0" });

  try {
    await runStdioServer(ctx);
    await client.connect(clientTransport);
    const listed = await client.listTools();
    expect(listed.tools.map((tool) => tool.name).sort()).toEqual([
      "a2cn_accept", "a2cn_discover", "a2cn_get_session_status", "a2cn_initiate_session",
      "a2cn_reject", "a2cn_send_offer",
    ]);
    const requests = [
      { name: "a2cn_discover", arguments: { counterparty_did: "did:web:buyer.example" }, result: "discovered" },
      { name: "a2cn_initiate_session", arguments: {
        counterparty_did: "did:web:buyer.example", deal_type: "saas_renewal", my_did: ctx.agentDid,
        initial_offer_total_value_cents: 100, currency: "USD", max_rounds: 3,
        payment_terms_net_days: 30, subject: "test",
      }, result: "initiated" },
      { name: "a2cn_send_offer", arguments: { session_id: "s-1", total_value_cents: 100, payment_terms_net_days: 30 }, result: "offered" },
      { name: "a2cn_accept", arguments: { session_id: "s-1" }, result: "accepted" },
      { name: "a2cn_reject", arguments: { session_id: "s-1", reason_description: "outside budget" }, result: "rejected" },
      { name: "a2cn_get_session_status", arguments: { session_id: "s-1" }, result: "status" },
    ];
    for (const request of requests) {
      const response = await client.callTool({ name: request.name, arguments: request.arguments });
      expect(response.isError).not.toBe(true);
      expect(response.structuredContent).toEqual({ result: request.result });
    }
    expect(discover).toHaveBeenCalledWith("did:web:buyer.example");
    expect(initiate).toHaveBeenCalledOnce();
    expect(offer).toHaveBeenCalledOnce();
    expect(accept).toHaveBeenCalledWith("s-1");
    expect(reject).toHaveBeenCalledWith("s-1", "outside budget");
    expect(status).toHaveBeenCalledWith("s-1");
  } finally {
    await client.close();
    vi.doUnmock("@modelcontextprotocol/sdk/server/stdio.js");
  }
});
