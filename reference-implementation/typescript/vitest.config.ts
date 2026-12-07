import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts", "parity/**/*.test.ts"],
    environment: "node",
    testTimeout: 30000,
    hookTimeout: 30000,
    maxWorkers: 4,
    coverage: {
      provider: "v8",
      include: ["src/a2cn/{authority,client,server,session}.ts", "src/mcp_server.ts"],
      reporter: ["text", "json", "html"],
      thresholds: { lines: 95, statements: 95, perFile: true },
    },
  },
});
