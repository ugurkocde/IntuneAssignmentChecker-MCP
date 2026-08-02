import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  getCategoryDefinition,
  normalizePolicy,
  type PolicyCategory,
} from "../src/policies/categories.js";
import {
  normalizeAssignmentRecord,
  readAssignmentFilterReference,
  type AssignmentFilterDetails,
} from "../src/policies/normalize-assignment.js";

interface LookupValue {
  readonly id: string;
  readonly displayName: string;
}

interface FilterLookupValue extends LookupValue {
  readonly platform: string | null;
  readonly rule: string | null;
}

interface CanonicalRecord {
  readonly categoryId: string;
  readonly category: string;
  readonly policyId: string;
  readonly policyName: string;
  readonly platform: string | null;
  readonly roleScopeTagIds: readonly string[];
  readonly assignmentId: string | null;
  readonly assignmentMode: string;
  readonly targetType: string;
  readonly targetId: string | null;
  readonly targetName: string | null;
  readonly intent: string | null;
  readonly filterId: string | null;
  readonly filterName: string | null;
  readonly filterMode: string | null;
  readonly filterRule: string | null;
  readonly filterPlatform: string | null;
  readonly source: string;
}

interface ParityCase {
  readonly name: string;
  readonly category: PolicyCategory;
  readonly policy: Record<string, unknown>;
  readonly assignment: Record<string, unknown>;
  readonly lookups: {
    readonly groups: readonly LookupValue[];
    readonly filters: readonly FilterLookupValue[];
  };
  readonly expected: CanonicalRecord;
}

interface ParityFixture {
  readonly contractName: string;
  readonly contractVersion: number;
  readonly graphApiVersion: string;
  readonly cases: readonly ParityCase[];
}

const fixture = JSON.parse(
  readFileSync(
    new URL("./fixtures/powershell-assignment-parity.v1.json", import.meta.url),
    "utf8",
  ),
) as ParityFixture;

function canonicalize(record: ReturnType<typeof normalizeAssignmentRecord>) {
  return {
    categoryId: record.categoryId,
    category: record.category,
    policyId: record.policyId,
    policyName: record.policyName,
    platform: record.platform,
    roleScopeTagIds: record.roleScopeTagIds,
    assignmentId: record.assignmentId,
    assignmentMode: record.assignmentMode,
    targetType: record.targetType,
    targetId: record.targetId,
    targetName: record.targetName,
    intent: record.intent,
    filterId: record.filterId,
    filterName: record.filterName,
    filterMode: record.filterMode,
    filterRule: record.filterRule,
    filterPlatform: record.filterPlatform,
    source: record.source,
  };
}

describe("PowerShell assignment parity", () => {
  it("uses the expected versioned Graph beta fixture contract", () => {
    expect(fixture).toMatchObject({
      contractName: "IntuneAssignmentChecker.McpAssignmentParity",
      contractVersion: 1,
      graphApiVersion: "beta",
    });
    expect(fixture.cases.length).toBeGreaterThanOrEqual(8);
  });

  for (const parityCase of fixture.cases) {
    it(parityCase.name, () => {
      const definition = getCategoryDefinition(parityCase.category);
      const policy = normalizePolicy(definition, parityCase.policy);
      expect(policy).not.toBeNull();
      if (policy === null) return;

      const groups = new Map(
        parityCase.lookups.groups.map((group) => [group.id, group.displayName]),
      );
      const filters = new Map<string, AssignmentFilterDetails>(
        parityCase.lookups.filters.map((filter) => [
          filter.id,
          {
            displayName: filter.displayName,
            platform: filter.platform,
            rule: filter.rule,
          },
        ]),
      );
      const record = normalizeAssignmentRecord({
        tenantId: "00000000-0000-0000-0000-000000000001",
        policy,
        assignment: parityCase.assignment,
        lookups: { groups, filters },
      });

      expect(canonicalize(record)).toEqual(parityCase.expected);
    });
  }
});

describe("assignment normalization branch coverage", () => {
  it("suppresses the all-zero assignment-filter sentinel independently of mode", () => {
    expect(
      readAssignmentFilterReference({
        target: {
          deviceAndAppManagementAssignmentFilterId:
            "00000000-0000-0000-0000-000000000000",
          deviceAndAppManagementAssignmentFilterType: "include",
        },
      }),
    ).toBeNull();
  });

  it("suppresses filter mode none independently of filter id", () => {
    expect(
      readAssignmentFilterReference({
        target: {
          deviceAndAppManagementAssignmentFilterId:
            "33333333-3333-3333-3333-333333333333",
          deviceAndAppManagementAssignmentFilterType: "none",
        },
      }),
    ).toBeNull();
  });

  it("preserves an exclude filter reference", () => {
    expect(
      readAssignmentFilterReference({
        target: {
          deviceAndAppManagementAssignmentFilterId:
            "cccccccc-cccc-cccc-cccc-cccccccccccc",
          deviceAndAppManagementAssignmentFilterType: "exclude",
        },
      }),
    ).toEqual({
      filterId: "cccccccc-cccc-cccc-cccc-cccccccccccc",
      filterMode: "exclude",
    });
  });

  it("marks an unsupported target type as unknown", () => {
    const definition = getCategoryDefinition("configurationPolicy");
    const policy = normalizePolicy(definition, {
      id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
      name: "Unsupported target fixture",
      platforms: "windows10",
      roleScopeTagIds: [],
    });
    expect(policy).not.toBeNull();
    if (policy === null) return;

    const record = normalizeAssignmentRecord({
      tenantId: "00000000-0000-0000-0000-000000000001",
      policy,
      assignment: {
        id: "assignment-unsupported-target",
        target: {
          "@odata.type": "#microsoft.graph.unsupportedAssignmentTarget",
        },
      },
      lookups: { groups: new Map(), filters: new Map() },
    });

    expect(record).toMatchObject({
      assignmentMode: "Unknown",
      targetType: "Unknown",
      targetId: null,
      targetName: null,
    });
  });

  it("keeps record provenance separate from Graph assignment source", () => {
    const definition = getCategoryDefinition("application");
    const policy = normalizePolicy(definition, {
      id: "ffffffff-ffff-ffff-ffff-ffffffffffff",
      displayName: "Policy-set application",
      "@odata.type": "#microsoft.graph.win32LobApp",
      roleScopeTagIds: [],
    });
    expect(policy).not.toBeNull();
    if (policy === null) return;

    const record = normalizeAssignmentRecord({
      tenantId: "00000000-0000-0000-0000-000000000001",
      policy,
      assignment: {
        id: "assignment-policy-set-source",
        source: "policySets",
        target: {
          "@odata.type": "#microsoft.graph.allDevicesAssignmentTarget",
        },
      },
      lookups: { groups: new Map(), filters: new Map() },
    });

    expect(record.source).toBe("MicrosoftGraph");
  });
});
