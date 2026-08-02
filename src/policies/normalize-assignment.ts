import { GUID_PATTERN } from "../config.js";
import { sanitizeGraphText } from "../security/sanitize.js";
import type { PolicySummary } from "./categories.js";
import type { AssignmentRecord } from "./types.js";

const EMPTY_FILTER_ID = "00000000-0000-0000-0000-000000000000";

export interface AssignmentFilterDetails {
  readonly displayName: string | null;
  readonly platform: string | null;
  readonly rule: string | null;
}

export interface AssignmentNormalizationLookups {
  readonly groups: ReadonlyMap<string, string>;
  readonly filters: ReadonlyMap<string, AssignmentFilterDetails>;
}

export interface AssignmentFilterReference {
  readonly filterId: string;
  readonly filterMode: string;
}

export function readObject(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};
}

export function readAssignmentFilterReference(
  assignment: Record<string, unknown>,
): AssignmentFilterReference | null {
  const target = readObject(assignment.target);
  const filterId = sanitizeGraphText(
    target.deviceAndAppManagementAssignmentFilterId,
    128,
  );
  const filterMode = sanitizeGraphText(
    target.deviceAndAppManagementAssignmentFilterType,
    100,
  );
  if (
    filterId === null ||
    !GUID_PATTERN.test(filterId) ||
    filterId === EMPTY_FILTER_ID ||
    filterMode === null ||
    filterMode.toLowerCase() === "none"
  ) {
    return null;
  }
  return { filterId, filterMode };
}

function readTargetType(target: Record<string, unknown>): {
  assignmentMode: "Include" | "Exclude" | "Unknown";
  targetType: "AllUsers" | "AllDevices" | "Group" | "Unknown";
} {
  const type =
    typeof target["@odata.type"] === "string"
      ? target["@odata.type"].toLowerCase()
      : "";
  if (type.includes("exclusiongroupassignmenttarget")) {
    return { assignmentMode: "Exclude", targetType: "Group" };
  }
  if (type.includes("groupassignmenttarget")) {
    return { assignmentMode: "Include", targetType: "Group" };
  }
  if (type.includes("alllicensedusersassignmenttarget")) {
    return { assignmentMode: "Include", targetType: "AllUsers" };
  }
  if (type.includes("alldevicesassignmenttarget")) {
    return { assignmentMode: "Include", targetType: "AllDevices" };
  }
  return { assignmentMode: "Unknown", targetType: "Unknown" };
}

export function normalizeAssignmentRecord(options: {
  readonly tenantId: string;
  readonly policy: PolicySummary;
  readonly assignment: Record<string, unknown>;
  readonly lookups: AssignmentNormalizationLookups;
  readonly source?: string;
}): AssignmentRecord {
  const { tenantId, policy, assignment, lookups } = options;
  const target = readObject(assignment.target);
  const targetDetails = readTargetType(target);
  const targetIdCandidate =
    targetDetails.targetType === "Group"
      ? sanitizeGraphText(target.groupId, 128)
      : null;
  const targetId =
    targetIdCandidate !== null && GUID_PATTERN.test(targetIdCandidate)
      ? targetIdCandidate
      : null;
  const filterReference = readAssignmentFilterReference(assignment);
  const filter =
    filterReference === null
      ? undefined
      : lookups.filters.get(filterReference.filterId);
  const targetName =
    targetDetails.targetType === "AllUsers"
      ? "All Users"
      : targetDetails.targetType === "AllDevices"
        ? "All Devices"
        : targetId === null
          ? null
          : (lookups.groups.get(targetId) ?? null);
  const assignmentReason =
    targetDetails.targetType === "AllUsers"
      ? "Assigned to all licensed users."
      : targetDetails.targetType === "AllDevices"
        ? "Assigned to all devices."
        : targetDetails.targetType === "Group"
          ? `${targetDetails.assignmentMode} assignment to group ${targetName ?? targetId ?? "(unknown)"}.`
          : "The assignment target type is not recognized.";

  return {
    schemaVersion: 1,
    tenantId,
    subjectType: null,
    subjectId: null,
    subjectName: null,
    categoryId: policy.categoryId,
    category: policy.category,
    policyId: policy.id,
    policyName: policy.displayName,
    platform: policy.platform,
    roleScopeTagIds: policy.roleScopeTagIds,
    roleScopeTags: [],
    assignmentId: sanitizeGraphText(assignment.id, 256),
    assignmentMode: targetDetails.assignmentMode,
    targetType: targetDetails.targetType,
    targetId,
    targetName,
    intent: sanitizeGraphText(assignment.intent, 100),
    filterId: filterReference?.filterId ?? null,
    filterName: filter?.displayName ?? null,
    filterMode: filterReference?.filterMode ?? null,
    filterRule: filter?.rule ?? null,
    filterPlatform: filter?.platform ?? null,
    effectiveState: null,
    reasonChain: [],
    assignmentReason:
      sanitizeGraphText(assignmentReason, 500) ?? assignmentReason,
    // This is record provenance. Graph's assignment.source describes policy-set
    // inheritance and must not be conflated with the AssignmentRecord source.
    source: sanitizeGraphText(options.source, 100) ?? "MicrosoftGraph",
  };
}
