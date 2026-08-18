import { z } from "zod";

import { sanitizeGraphText } from "../security/sanitize.js";

export const PolicyCategorySchema = z.enum([
  "configurationPolicy",
  "deviceConfiguration",
  "compliancePolicy",
  "application",
  "appConfiguration",
]);

export type PolicyCategory = z.infer<typeof PolicyCategorySchema>;

export interface PolicyCategoryDefinition {
  readonly id: PolicyCategory;
  readonly displayName: string;
  readonly path: string;
  readonly nameProperty: "name" | "displayName";
  readonly select: string;
  readonly assignmentSelect: string;
}

export interface PolicySummary {
  readonly id: string;
  readonly displayName: string;
  readonly categoryId: PolicyCategory;
  readonly category: string;
  readonly platform: string | null;
  readonly technology: string | null;
  readonly graphType: string | null;
  readonly roleScopeTagIds: readonly string[];
  readonly isAssigned: boolean | null;
}

export const POLICY_CATEGORIES: readonly PolicyCategoryDefinition[] = [
  {
    id: "configurationPolicy",
    displayName: "Settings Catalog and Endpoint Security",
    path: "/deviceManagement/configurationPolicies",
    nameProperty: "name",
    select: "id,name,platforms,technologies,roleScopeTagIds",
    assignmentSelect: "id,target",
  },
  {
    id: "deviceConfiguration",
    displayName: "Device Configuration",
    path: "/deviceManagement/deviceConfigurations",
    nameProperty: "displayName",
    select: "id,displayName,roleScopeTagIds",
    assignmentSelect: "id,target",
  },
  {
    id: "compliancePolicy",
    displayName: "Compliance Policy",
    path: "/deviceManagement/deviceCompliancePolicies",
    nameProperty: "displayName",
    select: "id,displayName,roleScopeTagIds",
    assignmentSelect: "id,target",
  },
  {
    id: "application",
    displayName: "Application",
    path: "/deviceAppManagement/mobileApps",
    nameProperty: "displayName",
    select: "id,displayName,isAssigned,roleScopeTagIds",
    assignmentSelect: "id,intent,target",
  },
  {
    id: "appConfiguration",
    displayName: "App Configuration Policy",
    path: "/deviceAppManagement/mobileAppConfigurations",
    nameProperty: "displayName",
    select: "id,displayName,roleScopeTagIds",
    assignmentSelect: "id,target",
  },
] as const;

export function getCategoryDefinition(
  category: PolicyCategory,
): PolicyCategoryDefinition {
  const definition = POLICY_CATEGORIES.find((item) => item.id === category);
  if (definition === undefined) {
    throw new Error(`Unsupported policy category: ${category}`);
  }
  return definition;
}

function readStringArray(value: unknown): readonly string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === "string")
    .map((item) => item.slice(0, 128));
}

function readPlatform(raw: Record<string, unknown>): string | null {
  const normalizePlatformName = (value: string): string => {
    const lowered = value.toLowerCase();
    if (
      lowered.includes("macos") ||
      lowered.includes("osxapp") ||
      lowered.includes(".mac")
    )
      return "macOS";
    if (lowered === "#microsoft.graph.webapp") return "Web App";
    if (lowered.includes("android")) {
      if (lowered.includes("workprofile")) return "Android Work Profile";
      if (lowered.includes("deviceowner")) return "Android Enterprise";
      return "Android";
    }
    if (
      lowered.includes("ios") ||
      lowered.includes("ipad") ||
      lowered.includes("iphone")
    )
      return "iOS/iPadOS";
    if (lowered.includes("windowsphone")) return "Windows Phone";
    if (
      lowered.includes("windows") ||
      lowered.includes("win32lobapp") ||
      lowered.includes("wingetapp") ||
      lowered.includes("microsoftstoreforbusinessapp") ||
      lowered.includes("officesuiteapp")
    )
      return "Windows";
    if (lowered.includes("aosp")) return "Android (AOSP)";
    return value;
  };
  const graphType = sanitizeGraphText(raw["@odata.type"], 160);
  if (graphType !== null) {
    const graphTypePlatform = normalizePlatformName(graphType);
    if (graphTypePlatform !== graphType) return graphTypePlatform;
  }

  const platforms = raw.platforms;
  if (typeof platforms === "string") {
    return sanitizeGraphText(normalizePlatformName(platforms), 100);
  }
  if (Array.isArray(platforms)) {
    const values = platforms.filter(
      (item): item is string => typeof item === "string",
    );
    return sanitizeGraphText(values.map(normalizePlatformName).join(", "), 100);
  }
  if (graphType === null) return "Unknown";
  if (raw.technologies !== undefined && raw.technologies !== null) {
    return "Settings Catalog";
  }
  return "Multi-Platform";
}

export function normalizePolicy(
  definition: PolicyCategoryDefinition,
  raw: Record<string, unknown>,
): PolicySummary | null {
  const id = sanitizeGraphText(raw.id, 128);
  const displayName = sanitizeGraphText(raw[definition.nameProperty], 300);
  if (id === null || displayName === null) return null;

  return {
    id,
    displayName,
    categoryId: definition.id,
    category: definition.displayName,
    platform: readPlatform(raw),
    technology: sanitizeGraphText(raw.technologies, 160),
    graphType: sanitizeGraphText(raw["@odata.type"], 200),
    roleScopeTagIds: readStringArray(raw.roleScopeTagIds),
    isAssigned: typeof raw.isAssigned === "boolean" ? raw.isAssigned : null,
  };
}

/** Platform filters are case-insensitive substrings of normalized names, so broad terms match families. */
export function matchesPolicy(
  policy: PolicySummary,
  query: string,
  platform: string | null,
): boolean {
  const normalizedQuery = query.trim().toLocaleLowerCase();
  const queryMatches =
    normalizedQuery === "" ||
    policy.displayName.toLocaleLowerCase().includes(normalizedQuery);
  const platformMatches =
    platform === null ||
    policy.platform
      ?.toLocaleLowerCase()
      .includes(platform.toLocaleLowerCase()) === true;
  return queryMatches && platformMatches;
}
