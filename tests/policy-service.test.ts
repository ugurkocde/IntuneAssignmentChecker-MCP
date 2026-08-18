import { describe, expect, it, vi } from "vitest";

import { loadConfig } from "../src/config.js";
import { CursorStore } from "../src/cursors/cursor-store.js";
import { PolicyService } from "../src/policies/policy-service.js";

const policyId = "11111111-1111-4111-8111-111111111111";
const groupId = "22222222-2222-4222-8222-222222222222";
const filterId = "33333333-3333-4333-8333-333333333333";
const authorization = {
  tenantId: "tenant-a",
  principalId: "principal-a",
} as const;

function json(value: unknown, requestId?: string): Response {
  return new Response(JSON.stringify(value), {
    status: 200,
    headers: requestId === undefined ? {} : { "request-id": requestId },
  });
}

function graphError(
  status: number,
  code: string,
  requestId?: string,
): Response {
  return new Response(
    JSON.stringify({ error: { code, message: `Graph error ${code}` } }),
    {
      status,
      headers: requestId === undefined ? {} : { "request-id": requestId },
    },
  );
}

describe("PolicyService", () => {
  it("returns an opaque cursor without exposing Graph continuation state", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      json({
        value: [
          { id: policyId, name: "Alpha", platforms: "windows10" },
          {
            id: "44444444-4444-4444-8444-444444444444",
            name: "Beta",
            platforms: "windows10",
          },
        ],
      }),
    );
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });
    const first = await service.searchPolicies("token", authorization, {
      category: "configurationPolicy",
      limit: 1,
    });
    expect(first.records.map((item) => item.displayName)).toEqual(["Alpha"]);
    expect(first.nextCursor).toBeTypeOf("string");
    expect(first.nextCursor).not.toContain("Beta");
    expect(first.coverage).toMatchObject({
      status: "partial",
      continuationRequired: true,
      successfulCategories: 1,
      failedCategories: 0,
      pendingCategories: 0,
      totalCategories: 1,
    });

    await expect(
      service.searchPolicies(
        "token",
        { ...authorization, principalId: "principal-b" },
        {
          category: "configurationPolicy",
          limit: 1,
          cursor: first.nextCursor ?? "",
        },
      ),
    ).rejects.toThrow(/another authorization context/i);

    const second = await service.searchPolicies("token", authorization, {
      category: "configurationPolicy",
      limit: 1,
      cursor: first.nextCursor ?? "",
    });
    expect(second.records.map((item) => item.displayName)).toEqual(["Beta"]);
    expect(second.coverage).toMatchObject({
      status: "complete",
      continuationRequired: false,
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("does not report complete coverage before every requested category is scanned", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      json({
        value: [
          { id: policyId, name: "Alpha", platforms: "windows10" },
          {
            id: "44444444-4444-4444-8444-444444444444",
            name: "Beta",
            platforms: "windows10",
          },
        ],
      }),
    );
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });
    const result = await service.searchPolicies("token", authorization, {
      limit: 1,
    });

    expect(result.nextCursor).toBeTypeOf("string");
    expect(result.status).toBe("partial");
    expect(result.coverage).toMatchObject({
      status: "partial",
      successfulCategories: 1,
      failedCategories: 0,
      pendingCategories: 4,
      totalCategories: 5,
    });
  });

  it("uses direct category lookups for GUID searches and completes 404 categories", async () => {
    const requestedUrls: URL[] = [];
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      requestedUrls.push(url);
      if (
        url.pathname ===
        `/beta/deviceManagement/configurationPolicies/${policyId}`
      ) {
        return Promise.resolve(
          json(
            {
              id: policyId,
              name: "Direct policy",
              platforms: "windows10",
              roleScopeTagIds: ["0"],
            },
            "direct-policy-request",
          ),
        );
      }
      return Promise.resolve(
        graphError(404, "Request_ResourceNotFound", "not-found-request"),
      );
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.searchPolicies("token", authorization, {
      query: ` ${policyId} `,
      limit: 1,
    });

    expect(result.status).toBe("ok");
    expect(result.records).toHaveLength(1);
    expect(result.records[0]).toMatchObject({
      id: policyId,
      displayName: "Direct policy",
      categoryId: "configurationPolicy",
    });
    expect(result.nextCursor).toBeNull();
    expect(result.coverage).toMatchObject({
      status: "complete",
      continuationRequired: false,
      successfulCategories: 5,
      failedCategories: 0,
      pendingCategories: 0,
      totalCategories: 5,
    });
    expect(result.graphUsage).toMatchObject({ calls: 5, pages: 0 });
    expect(requestedUrls).toHaveLength(5);
    expect(
      requestedUrls.every((url) => url.pathname.endsWith(`/${policyId}`)),
    ).toBe(true);
    expect(requestedUrls[0]?.searchParams.get("$select")).toBe(
      "id,name,platforms,technologies,roleScopeTagIds",
    );
    expect(
      result.coverage.sources.find((source) => source.source === "application"),
    ).toMatchObject({ status: "possibly_rbac_filtered", code: null });
  });

  it("records non-404 GUID lookup failures and continues other categories", async () => {
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.pathname.includes("/configurationPolicies/")) {
        return Promise.resolve(
          json({ id: policyId, name: "Configuration hit" }),
        );
      }
      if (url.pathname.includes("/deviceConfigurations/")) {
        return Promise.resolve(graphError(400, "BadRequest", "bad-request"));
      }
      if (url.pathname.includes("/mobileApps/")) {
        return Promise.resolve(
          json({
            id: policyId,
            displayName: "Application hit",
            isAssigned: false,
          }),
        );
      }
      return Promise.resolve(graphError(404, "Request_ResourceNotFound"));
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.searchPolicies("token", authorization, {
      query: policyId,
      limit: 50,
    });

    expect(result.records.map((record) => record.categoryId)).toEqual([
      "configurationPolicy",
      "application",
    ]);
    expect(result.nextCursor).toBeNull();
    expect(result.coverage).toMatchObject({
      status: "partial",
      successfulCategories: 4,
      failedCategories: 1,
      pendingCategories: 0,
      totalCategories: 5,
    });
    expect(result.coverage.sources).toContainEqual(
      expect.objectContaining({
        source: "deviceConfiguration",
        status: "failed",
        code: "BadRequest",
        requestIds: ["bad-request"],
      }),
    );
    expect(fetchMock).toHaveBeenCalledTimes(5);
  });

  it("applies platform criteria to a GUID direct hit", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      json({
        "@odata.type": "#microsoft.graph.androidManagedStoreApp",
        id: policyId,
        displayName: "Android app",
        isAssigned: true,
      }),
    );
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.searchPolicies("token", authorization, {
      query: policyId,
      category: "application",
      platform: "Windows",
      limit: 50,
    });

    expect(result.records).toEqual([]);
    expect(result.resultCount).toBe(0);
    expect(result.nextCursor).toBeNull();
    expect(result.coverage).toMatchObject({
      status: "complete",
      successfulCategories: 1,
      failedCategories: 0,
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("rethrows authentication errors from GUID direct lookups", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(graphError(401, "InvalidAuthenticationToken"));
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    await expect(
      service.searchPolicies("token", authorization, {
        query: policyId,
        category: "application",
        limit: 50,
      }),
    ).rejects.toMatchObject({
      name: "GraphRequestError",
      status: 401,
      code: "InvalidAuthenticationToken",
    });
  });

  it("rejects a name-search cursor reused with a GUID query", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      json({
        value: [
          { id: policyId, name: "App Alpha" },
          {
            id: "44444444-4444-4444-8444-444444444444",
            name: "App Beta",
          },
        ],
      }),
    );
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });
    const first = await service.searchPolicies("token", authorization, {
      query: "App",
      category: "configurationPolicy",
      limit: 1,
    });

    await expect(
      service.searchPolicies("token", authorization, {
        query: policyId,
        category: "configurationPolicy",
        limit: 1,
        cursor: first.nextCursor ?? "",
      }),
    ).rejects.toThrow("The cursor does not match the supplied search filters.");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("stops GUID lookups when the Graph budget is reached", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(graphError(404, "Request_ResourceNotFound"));
    const service = new PolicyService({
      config: { ...loadConfig({}), graphMaxCalls: 1 },
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.searchPolicies("token", authorization, {
      query: policyId,
      limit: 50,
    });

    expect(result.nextCursor).toBeNull();
    expect(result.coverage).toMatchObject({
      status: "partial",
      successfulCategories: 1,
      failedCategories: 1,
      pendingCategories: 3,
      totalCategories: 5,
    });
    expect(result.coverage.sources).toContainEqual(
      expect.objectContaining({
        source: "deviceConfiguration",
        status: "partial_budget",
        code: "execution_budget_reached",
      }),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("normalizes polymorphic assignment targets, groups, and filters", async () => {
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.pathname.endsWith(`/configurationPolicies/${policyId}`)) {
        return Promise.resolve(
          json(
            {
              id: policyId,
              name: "Endpoint security policy",
              platforms: "windows10",
              roleScopeTagIds: ["0"],
            },
            "policy-request",
          ),
        );
      }
      if (
        url.pathname.endsWith(`/configurationPolicies/${policyId}/assignments`)
      ) {
        return Promise.resolve(
          json(
            {
              value: [
                {
                  id: `${policyId}_${groupId}`,
                  target: {
                    "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                    groupId,
                    deviceAndAppManagementAssignmentFilterId: filterId,
                    deviceAndAppManagementAssignmentFilterType: "include",
                  },
                },
              ],
            },
            "assignment-request",
          ),
        );
      }
      if (url.pathname.endsWith(`/groups/${groupId}`)) {
        return Promise.resolve(
          json({ id: groupId, displayName: "Pilot devices" }, "group-request"),
        );
      }
      if (url.pathname.endsWith(`/assignmentFilters/${filterId}`)) {
        return Promise.resolve(
          json(
            {
              id: filterId,
              displayName: "Windows 11",
              platform: "windows10AndLater",
              rule: '(device.osVersion -startsWith "10.0.2")',
            },
            "filter-request",
          ),
        );
      }
      return Promise.resolve(new Response("not found", { status: 404 }));
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });
    const result = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "configurationPolicy",
      limit: 100,
    });
    expect(result.status).toBe("ok");
    expect(result.assignments[0]).toMatchObject({
      assignmentMode: "Include",
      targetType: "Group",
      targetId: groupId,
      targetName: "Pilot devices",
      filterId,
      filterName: "Windows 11",
      filterMode: "include",
    });
  });

  it("does not construct lookup URLs from malformed Graph identifiers", async () => {
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.pathname.endsWith(`/configurationPolicies/${policyId}`)) {
        return Promise.resolve(
          json({
            id: policyId,
            name: "Malformed target",
            platforms: "windows10",
          }),
        );
      }
      if (
        url.pathname.endsWith(`/configurationPolicies/${policyId}/assignments`)
      ) {
        return Promise.resolve(
          json({
            value: [
              {
                id: "assignment-1",
                target: {
                  "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                  groupId: "..",
                  deviceAndAppManagementAssignmentFilterId: "..",
                  deviceAndAppManagementAssignmentFilterType: "include",
                },
              },
            ],
          }),
        );
      }
      throw new Error(`Unexpected lookup URL: ${url.href}`);
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "configurationPolicy",
      limit: 100,
    });

    expect(result.assignments[0]).toMatchObject({
      targetType: "Group",
      targetId: null,
      filterId: null,
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("does not trust a stale assigned flag when the visible collection is empty", async () => {
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.pathname.endsWith(`/mobileApps/${policyId}`)) {
        return Promise.resolve(
          json({
            id: policyId,
            displayName: "Stale assignment flag",
            isAssigned: true,
          }),
        );
      }
      if (url.pathname.endsWith(`/mobileApps/${policyId}/assignments`)) {
        return Promise.resolve(json({ value: [] }));
      }
      throw new Error(`Unexpected Graph path: ${url.pathname}`);
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "application",
      limit: 100,
    });

    expect(result.assignments).toEqual([]);
    expect(result.policy.isAssigned).toBeNull();
    expect(result.coverage.status).toBe("complete");
  });

  it("does not infer an assignment state when the collection request fails", async () => {
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.pathname.endsWith(`/mobileApps/${policyId}`)) {
        return Promise.resolve(
          json({
            id: policyId,
            displayName: "Unavailable assignments",
            isAssigned: true,
          }),
        );
      }
      if (url.pathname.endsWith(`/mobileApps/${policyId}/assignments`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "Forbidden", message: "Access denied." },
            }),
            { status: 403 },
          ),
        );
      }
      throw new Error(`Unexpected Graph path: ${url.pathname}`);
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "application",
      limit: 100,
    });

    expect(result.assignments).toEqual([]);
    expect(result.policy.isAssigned).toBeNull();
    expect(result.coverage).toMatchObject({
      status: "partial",
      failedSources: 1,
      failedCategories: 1,
      totalCategories: 1,
    });
  });

  it("preserves observed assignment state across cursor pages", async () => {
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.pathname.endsWith(`/mobileApps/${policyId}`)) {
        return Promise.resolve(
          json({
            id: policyId,
            displayName: "Paginated assignments",
            isAssigned: false,
          }),
        );
      }
      if (url.pathname.endsWith(`/mobileApps/${policyId}/assignments`)) {
        if (url.searchParams.has("$skiptoken")) {
          return Promise.resolve(json({ value: [] }));
        }
        return Promise.resolve(
          json({
            value: [
              {
                id: "assignment-1",
                intent: "required",
                target: {
                  "@odata.type": "#microsoft.graph.allDevicesAssignmentTarget",
                },
              },
            ],
            "@odata.nextLink": `https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/${policyId}/assignments?$skiptoken=page2`,
          }),
        );
      }
      throw new Error(`Unexpected Graph path: ${url.pathname}`);
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const first = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "application",
      limit: 1,
    });
    expect(first.assignments).toHaveLength(1);
    expect(first.policy.isAssigned).toBe(true);
    expect(first.nextCursor).toBeTypeOf("string");
    expect(first.coverage).toMatchObject({
      pendingCategories: 1,
      totalCategories: 1,
    });

    const second = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "application",
      limit: 1,
      cursor: first.nextCursor ?? "",
    });
    expect(second.assignments).toHaveLength(0);
    expect(second.policy.isAssigned).toBe(true);
    expect(second.nextCursor).toBeNull();
    expect(second.coverage).toMatchObject({
      successfulCategories: 1,
      totalCategories: 1,
    });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("returns a resumable cursor when the assignment call budget is reached", async () => {
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.pathname.endsWith(`/configurationPolicies/${policyId}`)) {
        return Promise.resolve(
          json({
            id: policyId,
            name: "Budgeted policy",
            platforms: "windows10",
          }),
        );
      }
      if (
        url.pathname.endsWith(`/configurationPolicies/${policyId}/assignments`)
      ) {
        return Promise.resolve(
          json({
            value: [
              {
                id: "assignment-1",
                target: {
                  "@odata.type": "#microsoft.graph.allDevicesAssignmentTarget",
                },
              },
            ],
          }),
        );
      }
      return Promise.resolve(new Response("not found", { status: 404 }));
    });
    const service = new PolicyService({
      config: { ...loadConfig({}), graphMaxCalls: 1 },
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const first = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "configurationPolicy",
      limit: 100,
    });
    expect(first.status).toBe("partial");
    expect(first.assignments).toEqual([]);
    expect(first.policy.isAssigned).toBeNull();
    expect(first.nextCursor).toBeTypeOf("string");

    const second = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "configurationPolicy",
      limit: 100,
      cursor: first.nextCursor ?? "",
    });
    expect(second.status).toBe("ok");
    expect(second.nextCursor).toBeNull();
    expect(second.policy.isAssigned).toBe(true);
    expect(second.assignments[0]).toMatchObject({
      assignmentId: "assignment-1",
      targetType: "AllDevices",
      assignmentMode: "Include",
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("keeps lookup truncation visible after successful bounded lookups", async () => {
    const groupIds = Array.from(
      { length: 21 },
      (_, index) =>
        `00000000-0000-0000-0000-${String(index + 1).padStart(12, "0")}`,
    );
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.pathname.endsWith(`/configurationPolicies/${policyId}`)) {
        return Promise.resolve(
          json({ id: policyId, name: "Many groups", platforms: "windows10" }),
        );
      }
      if (
        url.pathname.endsWith(`/configurationPolicies/${policyId}/assignments`)
      ) {
        return Promise.resolve(
          json({
            value: groupIds.map((id, index) => ({
              id: `assignment-${index + 1}`,
              target: {
                "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                groupId: id,
              },
            })),
          }),
        );
      }
      const groupId = groupIds.find((id) =>
        url.pathname.endsWith(`/groups/${id}`),
      );
      if (groupId !== undefined) {
        return Promise.resolve(json({ id: groupId, displayName: groupId }));
      }
      return Promise.resolve(new Response("not found", { status: 404 }));
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "configurationPolicy",
      limit: 100,
    });

    expect(result.status).toBe("partial");
    expect(result.coverage.sources).toContainEqual(
      expect.objectContaining({
        source: "groupLookups",
        status: "partial_budget",
        code: "lookup_limit_reached",
      }),
    );
    expect(result.assignments).toHaveLength(21);
    expect(result.assignments[20]?.targetName).toBeNull();
  });

  it("returns stale-false applications with expanded All Devices assignments", async () => {
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      expect(url.pathname).toBe("/beta/deviceAppManagement/mobileApps");
      expect(url.searchParams.get("$filter")).toBeNull();
      expect(url.searchParams.get("$top")).toBe("50");
      expect(url.searchParams.get("$expand")).toBe(
        "assignments($select=id,intent,target)",
      );
      return Promise.resolve(
        json({
          value: [
            {
              "@odata.type": "#microsoft.graph.win32LobApp",
              id: policyId,
              displayName: "Contoso App",
              isAssigned: false,
              roleScopeTagIds: ["0"],
              assignments: [
                {
                  id: "group-assignment",
                  intent: "required",
                  target: {
                    "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                    groupId,
                  },
                },
                {
                  id: "all-devices-assignment",
                  intent: "available",
                  target: {
                    "@odata.type":
                      "#microsoft.graph.allDevicesAssignmentTarget",
                    deviceAndAppManagementAssignmentFilterId: null,
                    deviceAndAppManagementAssignmentFilterType: "none",
                  },
                },
              ],
            },
          ],
        }),
      );
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.listAllDeviceAssignments(
      "token",
      authorization,
      { category: "application", limit: 50 },
    );

    expect(result.status).toBe("ok");
    expect(result.nextCursor).toBeNull();
    expect(result.assignments).toHaveLength(1);
    expect(result.assignments[0]).toMatchObject({
      categoryId: "application",
      policyId,
      policyName: "Contoso App",
      targetType: "AllDevices",
      targetName: "All Devices",
      intent: "available",
      source: "MicrosoftGraphExpandedAssignments",
    });
  });

  it("reports partial coverage when Graph omits requested assignment expansion", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      json(
        {
          value: [
            {
              id: policyId,
              displayName: "Assigned App Without Expansion",
              isAssigned: true,
            },
          ],
        },
        "inventory-request",
      ),
    );
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.listAllDeviceAssignments(
      "token",
      authorization,
      { category: "application", limit: 50 },
    );

    expect(result.status).toBe("partial");
    expect(result.assignments).toEqual([]);
    expect(result.coverage.sources).toContainEqual({
      source: "application:expandedAssignments",
      status: "failed",
      code: "missing_expanded_assignments",
      requestIds: ["inventory-request"],
    });
  });

  it("returns a resumable cursor when an All Devices inventory reaches its page budget", async () => {
    const continuation =
      "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps?$skiptoken=opaque";
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.searchParams.get("$skiptoken") === "opaque") {
        return Promise.resolve(
          json({
            value: [
              {
                "@odata.type": "#microsoft.graph.win32LobApp",
                id: policyId,
                displayName: "Paged App",
                isAssigned: true,
                assignments: [
                  {
                    id: "all-devices-assignment",
                    intent: "required",
                    target: {
                      "@odata.type":
                        "#microsoft.graph.allDevicesAssignmentTarget",
                    },
                  },
                ],
              },
            ],
          }),
        );
      }
      return Promise.resolve(
        json({
          "@odata.nextLink": continuation,
          value: [
            {
              id: "44444444-4444-4444-8444-444444444444",
              displayName: "Group-only App",
              isAssigned: true,
              assignments: [
                {
                  id: "group-assignment",
                  target: {
                    "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                    groupId,
                  },
                },
              ],
            },
          ],
        }),
      );
    });
    const service = new PolicyService({
      config: { ...loadConfig({}), graphMaxPages: 1 },
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const first = await service.listAllDeviceAssignments(
      "token",
      authorization,
      { category: "application", limit: 50 },
    );
    expect(first.status).toBe("partial");
    expect(first.assignments).toEqual([]);
    expect(first.nextCursor).toBeTypeOf("string");

    const second = await service.listAllDeviceAssignments(
      "token",
      authorization,
      {
        category: "application",
        limit: 50,
        cursor: first.nextCursor ?? "",
      },
    );
    expect(second.status).toBe("ok");
    expect(second.nextCursor).toBeNull();
    expect(second.assignments[0]).toMatchObject({
      policyName: "Paged App",
      targetType: "AllDevices",
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("uses assignment expansion safely across every default category", async () => {
    const requestedUrls: URL[] = [];
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      requestedUrls.push(new URL(requestUrl));
      return Promise.resolve(json({ value: [] }));
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.listAllDeviceAssignments(
      "token",
      authorization,
      { limit: 50 },
    );

    expect(result.status).toBe("ok");
    expect(result.coverage).toMatchObject({
      status: "complete",
      continuationRequired: false,
      successfulCategories: 5,
      totalCategories: 5,
    });
    expect(requestedUrls.map((url) => url.pathname)).toEqual([
      "/beta/deviceManagement/configurationPolicies",
      "/beta/deviceManagement/deviceConfigurations",
      "/beta/deviceManagement/deviceCompliancePolicies",
      "/beta/deviceAppManagement/mobileApps",
      "/beta/deviceAppManagement/mobileAppConfigurations",
    ]);
    for (const url of requestedUrls) {
      expect(url.searchParams.get("$expand")).toMatch(
        /^assignments\(\$select=id,/,
      );
      expect(url.searchParams.get("$filter")).toBeNull();
    }
    expect(requestedUrls[4]?.searchParams.get("$expand")).toBe(
      "assignments($select=id,target)",
    );
  });

  it("resumes nested expanded-assignment paging without claiming complete coverage", async () => {
    const firstNestedPage =
      "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/11111111-1111-4111-8111-111111111111/assignments?$skiptoken=nested-1";
    const secondNestedPage =
      "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/11111111-1111-4111-8111-111111111111/assignments?$skiptoken=nested-2";
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const url = new URL(requestUrl);
      if (url.searchParams.get("$skiptoken") === "nested-1") {
        return Promise.resolve(
          json({
            "@odata.nextLink": secondNestedPage,
            value: [
              {
                id: "group-assignment",
                target: {
                  "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                  groupId,
                },
              },
            ],
          }),
        );
      }
      if (url.searchParams.get("$skiptoken") === "nested-2") {
        return Promise.resolve(
          json({
            value: [
              {
                id: "all-devices-assignment",
                intent: "required",
                target: {
                  "@odata.type": "#microsoft.graph.allDevicesAssignmentTarget",
                },
              },
            ],
          }),
        );
      }
      return Promise.resolve(
        json({
          value: [
            {
              "@odata.type": "#microsoft.graph.win32LobApp",
              id: policyId,
              displayName: "Nested Paged App",
              isAssigned: true,
              assignments: [],
              "assignments@odata.nextLink": firstNestedPage,
            },
          ],
        }),
      );
    });
    const service = new PolicyService({
      config: { ...loadConfig({}), graphMaxPages: 2 },
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const first = await service.listAllDeviceAssignments(
      "token",
      authorization,
      { category: "application", limit: 50 },
    );
    expect(first.assignments).toEqual([]);
    expect(first.nextCursor).toBeTypeOf("string");
    expect(first.coverage).toMatchObject({
      status: "partial",
      continuationRequired: true,
    });

    const second = await service.listAllDeviceAssignments(
      "token",
      authorization,
      {
        category: "application",
        limit: 50,
        cursor: first.nextCursor ?? "",
      },
    );
    expect(second.nextCursor).toBeNull();
    expect(second.coverage).toMatchObject({
      status: "complete",
      continuationRequired: false,
    });
    expect(second.assignments[0]).toMatchObject({
      policyName: "Nested Paged App",
      targetType: "AllDevices",
      intent: "required",
    });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("lists applications directly assigned to All Users without returning All Devices targets", async () => {
    const requestUrls: string[] = [];
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      requestUrls.push(requestUrl);
      return Promise.resolve(
        json({
          value: [
            {
              id: policyId,
              displayName: "Dual-target App",
              isAssigned: true,
              assignments: [
                {
                  id: "all-users-assignment",
                  intent: "available",
                  target: {
                    "@odata.type":
                      "microsoft.graph.allLicensedUsersAssignmentTarget",
                  },
                },
                {
                  id: "all-devices-assignment",
                  intent: "required",
                  target: {
                    "@odata.type":
                      "#microsoft.graph.allDevicesAssignmentTarget",
                  },
                },
              ],
            },
          ],
        }),
      );
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.listAllUserAssignments(
      "token",
      authorization,
      { category: "application", limit: 50 },
    );

    expect(result.status).toBe("ok");
    expect(result.assignments).toHaveLength(1);
    expect(result.assignments[0]).toMatchObject({
      policyName: "Dual-target App",
      targetType: "AllUsers",
      targetName: "All Users",
      intent: "available",
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(
      new URL(requestUrls[0] ?? "").searchParams.get("$filter"),
    ).toBeNull();
  });

  it("lists only policies with an empty assignment collection", async () => {
    const unassignedId = "55555555-5555-4555-8555-555555555555";
    const requestUrls: string[] = [];
    const fetchMock = vi.fn<typeof fetch>((request) => {
      const requestUrl =
        typeof request === "string"
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      requestUrls.push(requestUrl);
      return Promise.resolve(
        json({
          value: [
            {
              id: policyId,
              displayName: "Assigned App",
              isAssigned: true,
              assignments: [
                {
                  id: "all-users-assignment",
                  target: {
                    "@odata.type":
                      "#microsoft.graph.allLicensedUsersAssignmentTarget",
                  },
                },
              ],
            },
            {
              id: unassignedId,
              displayName: "Unassigned App",
              isAssigned: false,
              assignments: [],
            },
            {
              id: "66666666-6666-4666-8666-666666666666",
              displayName: "Paged Assigned App",
              isAssigned: false,
              assignments: [],
              "assignments@odata.nextLink":
                "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/66666666-6666-4666-8666-666666666666/assignments?$skiptoken=opaque",
            },
          ],
        }),
      );
    });
    const service = new PolicyService({
      config: loadConfig({}),
      cursorStore: new CursorStore(),
      fetchImplementation: fetchMock,
    });

    const result = await service.listUnassignedPolicies(
      "token",
      authorization,
      { category: "application", limit: 50 },
    );

    expect(result.status).toBe("partial");
    expect(result.nextCursor).toBeNull();
    expect(result.records).toHaveLength(1);
    expect(result.records[0]).toMatchObject({
      id: unassignedId,
      displayName: "Unassigned App",
      categoryId: "application",
      isAssigned: false,
    });
    expect(result.coverage.sources).toContainEqual(
      expect.objectContaining({
        source: "application:expandedAssignments",
        status: "failed",
        code: "truncated_expanded_assignments",
      }),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const requestUrl = new URL(requestUrls[0] ?? "");
    expect(requestUrl.searchParams.get("$filter")).toBeNull();
    expect(requestUrl.searchParams.get("$expand")).toBe(
      "assignments($select=id,intent,target)",
    );
  });
});
