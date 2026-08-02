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
      status: "complete",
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
    expect(first.nextCursor).toBeTypeOf("string");

    const second = await service.getPolicyAssignments("token", authorization, {
      policyId,
      category: "configurationPolicy",
      limit: 100,
      cursor: first.nextCursor ?? "",
    });
    expect(second.status).toBe("ok");
    expect(second.nextCursor).toBeNull();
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
});
