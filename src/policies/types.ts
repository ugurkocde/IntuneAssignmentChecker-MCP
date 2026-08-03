import type { PolicyCategory, PolicySummary } from "./categories.js";

export type CoverageSourceStatus =
  | "possibly_rbac_filtered"
  | "denied_scope"
  | "partial_budget"
  | "failed";

export interface CoverageSource {
  readonly source: string;
  readonly status: CoverageSourceStatus;
  readonly code: string | null;
  readonly requestIds: readonly string[];
}

export interface Coverage {
  readonly status: "complete" | "partial";
  readonly continuationRequired: boolean;
  readonly authorizationContext: "delegated_may_be_rbac_filtered";
  readonly successfulCategories: number;
  readonly failedCategories: number;
  readonly pendingCategories: number;
  readonly totalCategories: number;
  readonly successfulSources: number;
  readonly failedSources: number;
  readonly sources: readonly CoverageSource[];
}

export interface SearchPoliciesResult {
  readonly schemaVersion: 1;
  readonly status: "ok" | "partial";
  readonly tenantId: string;
  readonly records: readonly PolicySummary[];
  readonly resultCount: number;
  readonly nextCursor: string | null;
  readonly coverage: Coverage;
  readonly graphUsage: {
    readonly calls: number;
    readonly pages: number;
    readonly elapsedMs: number;
  };
}

export interface AssignmentRecord {
  readonly schemaVersion: 1;
  readonly tenantId: string;
  readonly subjectType: null;
  readonly subjectId: null;
  readonly subjectName: null;
  readonly categoryId: PolicyCategory;
  readonly category: string;
  readonly policyId: string;
  readonly policyName: string;
  readonly platform: string | null;
  readonly roleScopeTagIds: readonly string[];
  readonly roleScopeTags: readonly string[];
  readonly assignmentId: string | null;
  readonly assignmentMode: "Include" | "Exclude" | "Unknown";
  readonly targetType: "AllUsers" | "AllDevices" | "Group" | "Unknown";
  readonly targetId: string | null;
  readonly targetName: string | null;
  readonly intent: string | null;
  readonly filterId: string | null;
  readonly filterName: string | null;
  readonly filterMode: string | null;
  readonly filterRule: string | null;
  readonly filterPlatform: string | null;
  readonly effectiveState: null;
  readonly reasonChain: readonly unknown[];
  readonly assignmentReason: string;
  readonly source: string;
}

export interface PolicyAssignmentsResult {
  readonly schemaVersion: 1;
  readonly status: "ok" | "partial";
  readonly tenantId: string;
  readonly policy: PolicySummary;
  readonly assignments: readonly AssignmentRecord[];
  readonly resultCount: number;
  readonly nextCursor: string | null;
  readonly coverage: Coverage;
  readonly graphUsage: {
    readonly calls: number;
    readonly pages: number;
    readonly elapsedMs: number;
  };
}

export interface AllDeviceAssignmentsResult {
  readonly schemaVersion: 1;
  readonly status: "ok" | "partial";
  readonly tenantId: string;
  readonly assignments: readonly AssignmentRecord[];
  readonly resultCount: number;
  readonly nextCursor: string | null;
  readonly coverage: Coverage;
  readonly graphUsage: {
    readonly calls: number;
    readonly pages: number;
    readonly elapsedMs: number;
  };
}

export type AllUserAssignmentsResult = AllDeviceAssignmentsResult;

export interface UnassignedPoliciesResult {
  readonly schemaVersion: 1;
  readonly status: "ok" | "partial";
  readonly tenantId: string;
  readonly records: readonly PolicySummary[];
  readonly resultCount: number;
  readonly nextCursor: string | null;
  readonly coverage: Coverage;
  readonly graphUsage: {
    readonly calls: number;
    readonly pages: number;
    readonly elapsedMs: number;
  };
}
