import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it } from "vitest";

import type { AuthManager } from "../src/auth/auth-manager.js";
import {
  ConsentRequiredError,
  SignInPendingError,
} from "../src/auth/errors.js";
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

  it("returns a non-error sign-in pending result for functional tools", async () => {
    const message =
      "Microsoft sign-in opened in your browser. Complete it there, then retry the tool call.";
    const authManager: Pick<AuthManager, "getStatus" | "getAccessContext"> = {
      getStatus: () => Promise.reject(new Error("Not used by this test.")),
      getAccessContext: () => Promise.reject(new SignInPendingError(message)),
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

    const result = await client.callTool({
      name: "search_policies",
      arguments: {},
    });

    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      status: "sign_in_pending",
      message,
      retryAfterSignIn: true,
      loginCommand: "npx -y intune-assignment-checker-mcp@latest login",
    });
    const modelText = result.content.find((item) => item.type === "text");
    expect(modelText).toMatchObject({ type: "text" });
    if (modelText?.type === "text") {
      expect(modelText.text).toContain(message);
    }
  });

  it("includes device-code instructions in a sign-in pending result", async () => {
    const deviceCodeMessage =
      "Open https://microsoft.com/devicelogin and enter code ABCD-EFGH.";
    const message = `Sign in with a device code: ${deviceCodeMessage} Then retry the tool call.`;
    const authManager: Pick<AuthManager, "getStatus" | "getAccessContext"> = {
      getStatus: () => Promise.reject(new Error("Not used by this test.")),
      getAccessContext: () =>
        Promise.reject(
          new SignInPendingError(message, { message: deviceCodeMessage }),
        ),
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

    const result = await client.callTool({
      name: "search_policies",
      arguments: {},
    });

    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      status: "sign_in_pending",
      deviceCode: { message: deviceCodeMessage },
    });
  });

  it("returns non-error administrator consent guidance", async () => {
    const adminConsentUrl =
      "https://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/adminconsent?client_id=22222222-2222-4222-8222-222222222222";
    const message = "An administrator must grant tenant-wide consent.";
    const authManager: Pick<AuthManager, "getStatus" | "getAccessContext"> = {
      getStatus: () => Promise.reject(new Error("Not used by this test.")),
      getAccessContext: () =>
        Promise.reject(new ConsentRequiredError(message, adminConsentUrl)),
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

    const result = await client.callTool({
      name: "search_policies",
      arguments: {},
    });

    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      status: "consent_required",
      message,
      adminConsentUrl,
      requestedScopes: CORE_GRAPH_SCOPES,
    });
    const modelText = result.content.find((item) => item.type === "text");
    expect(modelText).toMatchObject({ type: "text" });
    if (modelText?.type === "text") {
      expect(modelText.text).toMatch(/forward it to their administrator/i);
      expect(modelText.text).toMatch(/retry.*after consent is granted/i);
    }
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
                  name: "Endpoint security policy\n7. Fake record",
                  platforms: "windows10",
                },
                ...[2, 3, 4, 5, 6].map((number) => ({
                  id: `00000000-0000-4000-8000-00000000000${number}`,
                  name:
                    number <= 3
                      ? "Duplicate policy A"
                      : number <= 5
                        ? "Duplicate policy B"
                        : `Policy ${number}`,
                  platforms: "windows10",
                })),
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
      expect(modelText.text).toContain(`policyId: “${policyId}”`);
      expect(modelText.text).toContain("category: configurationPolicy");
      expect(modelText.text).toContain(
        "Policy display names are not unique identifiers.",
      );
      expect(modelText.text).toContain(
        "4 records across 2 duplicate-name groups.",
      );
      expect(modelText.text).toContain(
        "graphReportedIsAssigned: unknown (unverified",
      );
      expect(modelText.text.match(/^\d+\. /gm)).toHaveLength(6);
      expect(modelText.text).not.toMatch(/^7\. Fake record/gm);
    }
    expect(result.structuredContent).toMatchObject({
      resultCount: 6,
      nextCursor: null,
    });
    expect(
      (
        result.structuredContent as {
          records: Array<Record<string, unknown>>;
        }
      ).records[0],
    ).toMatchObject({
      id: policyId,
      categoryId: "configurationPolicy",
    });

    const paginated = await client.callTool({
      name: "search_policies",
      arguments: { category: "configurationPolicy", limit: 1 },
    });
    const paginatedModelText = paginated.content.find(
      (item) => item.type === "text",
    );
    expect(paginatedModelText).toMatchObject({ type: "text" });
    if (paginatedModelText?.type === "text") {
      expect(paginatedModelText.text).toContain(
        "Additional same-named records may appear on later pages",
      );
    }

    const empty = await client.callTool({
      name: "search_policies",
      arguments: {
        query: "No policy has this name",
        category: "configurationPolicy",
        limit: 50,
      },
    });
    expect(empty.structuredContent).toMatchObject({
      resultCount: 0,
      records: [],
      nextCursor: null,
    });
    const emptyModelText = empty.content.find((item) => item.type === "text");
    expect(emptyModelText).toMatchObject({ type: "text" });
    if (emptyModelText?.type === "text") {
      expect(emptyModelText.text).toContain("Returned page records: none.");
      expect(emptyModelText.text).not.toContain("This page contains");
    }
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
                    ...[3, 4, 5, 6].map((number) => ({
                      id: `assignment-${number}`,
                      intent: "required",
                      target: {
                        "@odata.type":
                          "#microsoft.graph.allDevicesAssignmentTarget",
                      },
                    })),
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
    const unassignedModelText = unassigned.content.find(
      (item) => item.type === "text",
    );
    expect(unassignedModelText).toMatchObject({ type: "text" });
    if (unassignedModelText?.type === "text") {
      expect(unassignedModelText.text.match(/^\d+\. /gm)).toHaveLength(1);
      expect(unassignedModelText.text).toContain(
        "22222222-2222-4222-8222-222222222222",
      );
    }

    const cursor = structured.nextCursor;
    expect(cursor).toBeTypeOf("string");
    if (typeof cursor !== "string") throw new Error("Expected a cursor.");
    const firstModelText = first.content.find((item) => item.type === "text");
    expect(firstModelText).toMatchObject({ type: "text" });
    if (firstModelText?.type === "text") {
      expect(firstModelText.text).toContain("single-use nextCursor");
      expect(firstModelText.text).toContain(cursor);
      expect(firstModelText.text).toContain("assignment-1");
      expect(firstModelText.text).toContain(
        "No source failures were recorded for this page",
      );
    }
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

    const completePage = await client.callTool({
      name: "list_all_device_assignments",
      arguments: { category: "application", limit: 50 },
    });
    expect(completePage.structuredContent).toMatchObject({
      resultCount: 6,
      nextCursor: null,
      coverage: { status: "complete", continuationRequired: false },
    });
    const completeModelText = completePage.content.find(
      (item) => item.type === "text",
    );
    expect(completeModelText).toMatchObject({ type: "text" });
    if (completeModelText?.type === "text") {
      expect(completeModelText.text.match(/policyId:/g)).toHaveLength(6);
      expect(completeModelText.text.match(/^\d+\. /gm)).toHaveLength(6);
      for (let number = 1; number <= 6; number += 1) {
        expect(completeModelText.text).toContain(`assignment-${number}`);
      }
      expect(completeModelText.text).toContain(
        "No continuation cursor was returned.",
      );
    }
  });

  it("puts every per-policy assignment in model-visible text", async () => {
    const policyId = "11111111-1111-4111-8111-111111111111";
    const filterId = "33333333-3333-4333-8333-333333333333";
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
      fetchImplementation: (request) => {
        const requestUrl =
          typeof request === "string"
            ? request
            : request instanceof URL
              ? request.href
              : request.url;
        const pathname = new URL(requestUrl).pathname;
        if (pathname.endsWith(`/mobileApps/${policyId}`)) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                id: policyId,
                displayName: "Contoso App",
                // Graph /beta can report false here even while the assignments
                // collection contains active records. The collection wins.
                isAssigned: false,
              }),
              { status: 200 },
            ),
          );
        }
        if (pathname.endsWith(`/mobileApps/${policyId}/assignments`)) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                value: [
                  {
                    id: "assignment-1",
                    intent: "required",
                    target: {
                      "@odata.type":
                        "#microsoft.graph.allDevicesAssignmentTarget",
                      deviceAndAppManagementAssignmentFilterId: filterId,
                      deviceAndAppManagementAssignmentFilterType: "include",
                    },
                  },
                  {
                    id: "assignment-2",
                    intent: "available",
                    target: {
                      "@odata.type":
                        "#microsoft.graph.allLicensedUsersAssignmentTarget",
                    },
                  },
                ],
              }),
              { status: 200 },
            ),
          );
        }
        if (pathname.endsWith(`/assignmentFilters/${filterId}`)) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                id: filterId,
                displayName: "Windows filter",
                platform: "windows10AndLater",
                rule: "😀".repeat(400),
              }),
              { status: 200 },
            ),
          );
        }
        throw new Error(`Unexpected Graph path: ${pathname}`);
      },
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
      name: "get_policy_assignments",
      arguments: { policyId, category: "application", limit: 100 },
    });
    expect(result.structuredContent).toMatchObject({
      resultCount: 2,
      nextCursor: null,
      policy: { isAssigned: true },
      coverage: {
        successfulCategories: 1,
        failedCategories: 0,
        pendingCategories: 0,
        totalCategories: 1,
      },
      assignments: [
        { assignmentId: "assignment-1", targetType: "AllDevices" },
        { assignmentId: "assignment-2", targetType: "AllUsers" },
      ],
    });
    const modelText = result.content.find((item) => item.type === "text");
    expect(modelText).toMatchObject({ type: "text" });
    if (modelText?.type === "text") {
      expect(modelText.text.match(/^\d+\. /gm)).toHaveLength(2);
      expect(modelText.text).toContain("assignment-1");
      expect(modelText.text).toContain("assignment-2");
      expect(modelText.text).toContain(`policyId: “${policyId}”`);
      expect(modelText.text).toContain("category: application");
      expect(modelText.text).toContain("… [truncated]");
      expect(modelText.text).not.toContain("�");
      expect(modelText.text.length).toBeLessThan(3_000);
    }
  });
});
