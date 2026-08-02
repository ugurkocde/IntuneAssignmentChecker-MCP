import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it } from "vitest";

import type { AuthManager } from "../src/auth/auth-manager.js";
import { CORE_GRAPH_SCOPES } from "../src/config.js";
import { loadConfig } from "../src/config.js";
import { createMcpServer } from "../src/server.js";

describe("MCP server contract", () => {
  const closeCallbacks: Array<() => Promise<void>> = [];
  afterEach(async () => {
    await Promise.all(closeCallbacks.splice(0).map((close) => close()));
  });

  it("advertises only bounded purpose-built tools and a structured setup state", async () => {
    const authManager: Pick<AuthManager, "getStatus" | "getAccessContext"> = {
      getStatus: () =>
        Promise.resolve({
          state: "not_authenticated",
          tenantId: null,
          accountUsername: null,
          accountName: null,
          grantedScopes: [],
          requestedScopes: CORE_GRAPH_SCOPES,
          cacheBackend: "memory",
          cacheProtected: false,
          autoSignIn: true,
          message: "No cached Microsoft sign-in is available.",
        }),
      getAccessContext: () =>
        Promise.reject(new Error("Not used by this contract test.")),
    };
    const server = createMcpServer({
      config: loadConfig({}),
      authManager,
    });
    const client = new Client({ name: "contract-test", version: "1.0.0" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    closeCallbacks.push(async () => {
      await client.close();
      await server.close();
    });

    const tools = await client.listTools();
    expect(tools.tools.map((tool) => tool.name)).toEqual([
      "get_connection_status",
      "search_policies",
      "get_policy_assignments",
    ]);
    expect(tools.tools.some((tool) => /graph request/i.test(tool.name))).toBe(
      false,
    );

    const result = await client.callTool({
      name: "get_connection_status",
      arguments: {},
    });
    expect(result.structuredContent).toMatchObject({
      status: "not_authenticated",
      cacheProtected: false,
    });
  });
});
