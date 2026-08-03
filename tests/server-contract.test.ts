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
      "list_all_device_assignments",
      "list_all_user_assignments",
      "list_unassigned_policies",
      "get_policy_assignments",
    ]);
    expect(
      tools.tools.find((tool) => tool.name === "search_policies")?.description,
    ).toMatch(/id and categoryId/i);
    expect(
      tools.tools.find((tool) => tool.name === "list_all_device_assignments")
        ?.description,
    ).toMatch(/apps assigned to All Devices/i);
    expect(
      tools.tools.find((tool) => tool.name === "list_all_user_assignments")
        ?.description,
    ).toMatch(/apps assigned to All Users/i);
    expect(
      tools.tools.find((tool) => tool.name === "list_unassigned_policies")
        ?.description,
    ).toMatch(/unassigned apps/i);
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

  it("puts policy identifiers in model-visible search text", async () => {
    const policyId = "11111111-1111-4111-8111-111111111111";
    const authManager: Pick<AuthManager, "getStatus" | "getAccessContext"> = {
      getStatus: () => Promise.reject(new Error("Not used by this test.")),
      getAccessContext: () =>
        Promise.resolve({
          accessToken: "token",
          tenantId: "tenant-a",
          principalId: "principal-a",
          accountUsername: "admin@example.com",
          accountName: "Admin",
          grantedScopes: CORE_GRAPH_SCOPES,
          expiresOn: null,
        }),
    };
    const server = createMcpServer({
      config: loadConfig({}),
      authManager,
      fetchImplementation: () =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              value: [
                {
                  id: policyId,
                  name: "Endpoint security policy",
                  platforms: "windows10",
                },
              ],
            }),
            { status: 200 },
          ),
        ),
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

    const result = await client.callTool({
      name: "search_policies",
      arguments: { category: "configurationPolicy", limit: 50 },
    });
    const modelText = result.content.find((item) => item.type === "text");
    expect(modelText).toMatchObject({ type: "text" });
    if (modelText?.type === "text") {
      expect(modelText.text).toContain(`policyId: ${policyId}`);
      expect(modelText.text).toContain("category: configurationPolicy");
    }
    expect(result.structuredContent).toMatchObject({
      records: [
        {
          id: policyId,
          categoryId: "configurationPolicy",
        },
      ],
    });
  });

  it("keeps tenant-wide records compact and returns an actionable cursor error", async () => {
    const policyId = "11111111-1111-4111-8111-111111111111";
    const authManager: Pick<AuthManager, "getStatus" | "getAccessContext"> = {
      getStatus: () => Promise.reject(new Error("Not used by this test.")),
      getAccessContext: () =>
        Promise.resolve({
          accessToken: "token",
          tenantId: "tenant-a",
          principalId: "principal-a",
          accountUsername: "admin@example.com",
          accountName: "Admin",
          grantedScopes: CORE_GRAPH_SCOPES,
          expiresOn: null,
        }),
    };
    const server = createMcpServer({
      config: loadConfig({}),
      authManager,
      fetchImplementation: () =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              value: [
                {
                  id: policyId,
                  displayName: "Contoso App",
                  isAssigned: true,
                  assignments: [
                    {
                      id: "assignment-1",
                      intent: "required",
                      target: {
                        "@odata.type":
                          "#microsoft.graph.allDevicesAssignmentTarget",
                      },
                    },
                    {
                      id: "assignment-2",
                      intent: "available",
                      target: {
                        "@odata.type":
                          "#microsoft.graph.allDevicesAssignmentTarget",
                      },
                    },
                  ],
                },
                {
                  id: "22222222-2222-4222-8222-222222222222",
                  displayName: "Unassigned App",
                  isAssigned: false,
                  assignments: [],
                },
              ],
            }),
            { status: 200 },
          ),
        ),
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

    const first = await client.callTool({
      name: "list_all_device_assignments",
      arguments: { category: "application", limit: 1 },
    });
    expect(first.structuredContent).toMatchObject({
      assignments: [
        {
          policyId,
          policyName: "Contoso App",
          targetType: "AllDevices",
          intent: "required",
        },
      ],
      pageSummary: {
        assignmentRecords: 1,
        uniquePolicies: 1,
        byIntent: [{ value: "required", count: 1 }],
      },
      graphUsage: { scope: "thisToolCallOnly" },
      coverage: { continuationRequired: true },
    });
    expect(Object.keys(first.structuredContent ?? {}).sort()).toEqual(
      [
        "assignments",
        "coverage",
        "graphUsage",
        "nextCursor",
        "pageSummary",
        "resultCount",
        "schemaVersion",
        "status",
        "tenantId",
      ].sort(),
    );
    const structured = first.structuredContent as {
      readonly assignments: Array<Record<string, unknown>>;
      readonly nextCursor: unknown;
    };
    const compactRecord = structured.assignments[0];
    expect(compactRecord).not.toHaveProperty("tenantId");
    expect(compactRecord).not.toHaveProperty("reasonChain");

    const unassigned = await client.callTool({
      name: "list_unassigned_policies",
      arguments: { category: "application", limit: 50 },
    });
    expect(unassigned.structuredContent).toMatchObject({
      records: [
        {
          id: "22222222-2222-4222-8222-222222222222",
          displayName: "Unassigned App",
          categoryId: "application",
        },
      ],
      pageSummary: {
        policies: 1,
        byCategory: [{ value: "application", count: 1 }],
      },
      graphUsage: { scope: "thisToolCallOnly" },
    });
    expect(Object.keys(unassigned.structuredContent ?? {}).sort()).toEqual(
      [
        "coverage",
        "graphUsage",
        "nextCursor",
        "pageSummary",
        "records",
        "resultCount",
        "schemaVersion",
        "status",
        "tenantId",
      ].sort(),
    );
    const compactPolicy = (
      unassigned.structuredContent as {
        readonly records: Array<Record<string, unknown>>;
      }
    ).records[0];
    expect(compactPolicy).not.toHaveProperty("technology");
    expect(compactPolicy).not.toHaveProperty("graphType");
    expect(compactPolicy).not.toHaveProperty("isAssigned");

    const cursor = structured.nextCursor;
    expect(cursor).toBeTypeOf("string");
    if (typeof cursor !== "string") throw new Error("Expected a cursor.");
    const crossToolReplay = await client.callTool({
      name: "list_all_user_assignments",
      arguments: { category: "application", limit: 1, cursor },
    });
    expect(crossToolReplay.isError).toBe(true);
    expect(crossToolReplay.structuredContent).toMatchObject({
      status: "error",
      code: "invalid_cursor",
    });
    const fresh = await client.callTool({
      name: "list_all_device_assignments",
      arguments: { category: "application", limit: 1 },
    });
    const freshCursor = (fresh.structuredContent as { nextCursor?: unknown })
      .nextCursor;
    expect(freshCursor).toBeTypeOf("string");
    if (typeof freshCursor !== "string") {
      throw new Error("Expected a fresh cursor.");
    }
    const drift = await client.callTool({
      name: "list_all_device_assignments",
      arguments: {
        category: "configurationPolicy",
        limit: 1,
        cursor: freshCursor,
      },
    });
    expect(drift.isError).toBe(true);
    expect(drift.structuredContent).toMatchObject({
      status: "error",
      code: "invalid_cursor",
    });
  });
});
