import { describe, expect, it } from "vitest";

import {
  getCategoryDefinition,
  normalizePolicy,
  POLICY_CATEGORIES,
} from "../src/policies/categories.js";

describe("policy category adapters", () => {
  it("never puts @odata.type in $select because live Graph rejects it", () => {
    for (const category of POLICY_CATEGORIES) {
      expect(category.select).not.toContain("@odata.type");
      expect(category.assignmentSelect).not.toContain("@odata.type");
    }
  });

  it("still reads the automatically returned polymorphic type", () => {
    const result = normalizePolicy(
      getCategoryDefinition("deviceConfiguration"),
      {
        id: "11111111-1111-4111-8111-111111111111",
        displayName: "Quick Machine Recovery",
        "@odata.type": "#microsoft.graph.windows10CustomConfiguration",
        roleScopeTagIds: ["0"],
      },
    );
    expect(result).toMatchObject({
      graphType: "#microsoft.graph.windows10CustomConfiguration",
      platform: "Windows",
      roleScopeTagIds: ["0"],
    });
  });

  it("does not request unsupported intent data for app configuration assignments", () => {
    expect(getCategoryDefinition("application").assignmentSelect).toBe(
      "id,intent,target",
    );
    expect(getCategoryDefinition("appConfiguration").assignmentSelect).toBe(
      "id,target",
    );
  });
});
