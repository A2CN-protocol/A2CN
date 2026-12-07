/** Webhook retry and failure handling at the server integration boundary. */

import { expect, test, vi } from "vitest";

import { createServerContext } from "../src/a2cn/server.js";
import { freshServer } from "./conftest.js";

test("webhook retries a failed response and succeeds without changing the signed body", async () => {
  const { ctx } = freshServer();
  const warnings = vi.spyOn(console, "warn").mockImplementation(() => {});
  const requests: RequestInit[] = [];
  ctx.fetchFn = async (_input, init) => {
    requests.push(init ?? {});
    return new Response(null, { status: requests.length === 1 ? 503 : 204 });
  };
  try {
    await ctx.deliverWebhook("https://receiver.example/webhook", "session.completed", "s-1", { outcome: "completed" },
      { max_retries: 2 }, { backoffSeconds: [0] });
    expect(requests).toHaveLength(2);
    expect(requests[0].body).toEqual(requests[1].body);
    expect(requests[0].headers).toEqual(requests[1].headers);
    expect(warnings).toHaveBeenCalledOnce();
  } finally {
    warnings.mockRestore();
    await ctx.app.close();
  }
});

test("webhook reports exhausted retries without throwing", async () => {
  const { ctx } = freshServer();
  const warnings = vi.spyOn(console, "warn").mockImplementation(() => {});
  const errors = vi.spyOn(console, "error").mockImplementation(() => {});
  let attempts = 0;
  ctx.fetchFn = async () => { attempts++; throw new Error("offline"); };
  try {
    await expect(ctx.deliverWebhook("https://receiver.example/webhook", "session.error", "s-1", {},
      { max_retries: 2 }, { backoffSeconds: [0] })).resolves.toBeUndefined();
    expect(attempts).toBe(2);
    expect(warnings).toHaveBeenCalledTimes(2);
    expect(errors).toHaveBeenCalledWith(expect.stringContaining("failed after 2 attempts"));
  } finally {
    warnings.mockRestore();
    errors.mockRestore();
    await ctx.app.close();
  }
});

test("webhook requires signing material before attempting delivery", async () => {
  const ctx = createServerContext();
  const errors = vi.spyOn(console, "error").mockImplementation(() => {});
  const fetchFn = vi.fn();
  ctx.fetchFn = fetchFn;
  try {
    await ctx.deliverWebhook("https://receiver.example/webhook", "session.error", "s-1", {});
    expect(fetchFn).not.toHaveBeenCalled();
    expect(errors).toHaveBeenCalledWith(expect.stringContaining("signing material is not configured"));
  } finally {
    errors.mockRestore();
    await ctx.app.close();
  }
});
