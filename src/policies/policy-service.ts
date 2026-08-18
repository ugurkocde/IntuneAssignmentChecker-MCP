import { GUID_PATTERN, type AppConfig } from "../config.js";
import { CursorError, type CursorStore } from "../cursors/cursor-store.js";
import { GraphClient } from "../graph/client.js";
import { GraphBudgetError, GraphRequestError } from "../graph/errors.js";
import { sanitizeGraphText } from "../security/sanitize.js";
import {
  getCategoryDefinition,
  matchesPolicy,
  normalizePolicy,
  POLICY_CATEGORIES,
  type PolicyCategory,
  type PolicySummary,
} from "./categories.js";
import {
  type AssignmentFilterDetails,
  normalizeAssignmentRecord,
  readAssignmentFilterReference,
  readObject,
} from "./normalize-assignment.js";
import type {
  AllDeviceAssignmentsResult,
  AllUserAssignmentsResult,
  Coverage,
  CoverageSource,
  PolicyAssignmentsResult,
  SearchPoliciesResult,
  UnassignedPoliciesResult,
} from "./types.js";

interface PolicyServiceDependencies {
  readonly config: AppConfig;
  readonly cursorStore: CursorStore;
  readonly fetchImplementation?: typeof fetch;
}

export interface SearchPoliciesInput {
  readonly query?: string;
  readonly category?: PolicyCategory;
  readonly platform?: string;
  readonly limit: number;
  readonly cursor?: string;
}

export interface GetPolicyAssignmentsInput {
  readonly policyId: string;
  readonly category: PolicyCategory;
  readonly limit: number;
  readonly cursor?: string;
}

export interface ListTargetAssignmentsInput {
  readonly category?: PolicyCategory;
  readonly platform?: string;
  readonly limit: number;
  readonly cursor?: string;
}

export interface AuthorizationPartition {
  readonly tenantId: string;
  readonly principalId: string;
}

function cursorPartition(context: AuthorizationPartition): string {
  return `${context.tenantId.toLowerCase()}:${context.principalId.toLowerCase()}`;
}

interface SearchCriteria {
  readonly query: string;
  readonly category: PolicyCategory | null;
  readonly platform: string | null;
}

interface SearchCursorState {
  readonly criteria: SearchCriteria;
  categoryIndex: number;
  nextLink: string | null;
  pending: PolicySummary[];
  coverage: CoverageSource[];
}

interface AssignmentCursorState {
  readonly policyId: string;
  readonly category: PolicyCategory;
  readonly policy: PolicySummary;
  assignmentObserved: boolean;
  nextLink: string | null;
  collectionComplete: boolean;
  pending: Record<string, unknown>[];
  coverage: CoverageSource[];
}

interface TargetAssignmentCriteria {
  readonly category: PolicyCategory | null;
  readonly platform: string | null;
}

interface PendingAssignmentRecord {
  readonly policy: PolicySummary;
  readonly assignment: Record<string, unknown>;
}

interface ExpandedAssignmentPage {
  readonly policy: PolicySummary;
  readonly nextLink: string;
}

interface TargetAssignmentCursorState {
  readonly criteria: TargetAssignmentCriteria;
  categoryIndex: number;
  nextLink: string | null;
  pending: PendingAssignmentRecord[];
  assignmentPages: ExpandedAssignmentPage[];
  coverage: CoverageSource[];
}

interface UnassignedPolicyCursorState {
  readonly criteria: TargetAssignmentCriteria;
  categoryIndex: number;
  nextLink: string | null;
  pending: PolicySummary[];
  coverage: CoverageSource[];
}

type TenantTargetType = "AllDevices" | "AllUsers";

function upsertCoverage(
  sources: CoverageSource[],
  source: CoverageSource,
): void {
  const index = sources.findIndex((item) => item.source === source.source);
  if (index === -1) sources.push(source);
  else {
    const current = sources[index];
    if (current === undefined) return;
    const priority: Record<CoverageSource["status"], number> = {
      possibly_rbac_filtered: 1,
      partial_budget: 2,
      denied_scope: 3,
      failed: 4,
    };
    const worse =
      priority[source.status] >= priority[current.status] ? source : current;
    sources[index] = {
      ...worse,
      requestIds: [...new Set([...current.requestIds, ...source.requestIds])],
    };
  }
}

function clearRetriedExecutionBudget(
  sources: CoverageSource[],
  source: string,
): void {
  const index = sources.findIndex(
    (item) =>
      item.source === source &&
      item.status === "partial_budget" &&
      item.code === "execution_budget_reached",
  );
  if (index !== -1) sources.splice(index, 1);
}

function successfulSource(
  source: string,
  requestId: string | null,
): CoverageSource {
  return {
    source,
    status: "possibly_rbac_filtered",
    code: null,
    requestIds: requestId === null ? [] : [requestId],
  };
}

function failedSource(source: string, error: unknown): CoverageSource {
  if (error instanceof GraphBudgetError) {
    return {
      source,
      status: "partial_budget",
      code: error.code,
      requestIds: [],
    };
  }
  if (error instanceof GraphRequestError) {
    return {
      source,
      status: error.isPermissionError ? "denied_scope" : "failed",
      code: error.code,
      requestIds: error.requestId === null ? [] : [error.requestId],
    };
  }
  return { source, status: "failed", code: "unexpected_error", requestIds: [] };
}

function makeCoverage(
  sources: readonly CoverageSource[],
  categoryProgress?: {
    readonly expected: readonly PolicyCategory[];
    readonly completed: readonly PolicyCategory[];
    readonly failed?: readonly PolicyCategory[];
  },
  continuationRequired = false,
): Coverage {
  const categoryIds = new Set(POLICY_CATEGORIES.map((category) => category.id));
  const failures = sources.filter((source) =>
    ["denied_scope", "partial_budget", "failed"].includes(source.status),
  );
  const categorySources = sources.filter((source) =>
    categoryIds.has(source.source as PolicyCategory),
  );
  const categoryFailures = categorySources.filter((source) =>
    failures.includes(source),
  );
  const failedCategoryIds = new Set([
    ...categoryFailures.map((source) => source.source as PolicyCategory),
    ...(categoryProgress?.failed ?? []),
  ]);
  const expectedCategories =
    categoryProgress?.expected ??
    categorySources.map((source) => source.source as PolicyCategory);
  const completedCategories = new Set(
    categoryProgress?.completed ?? expectedCategories,
  );
  const successfulCategories = expectedCategories.filter(
    (category) =>
      completedCategories.has(category) && !failedCategoryIds.has(category),
  ).length;
  const pendingCategories = expectedCategories.filter(
    (category) =>
      !completedCategories.has(category) && !failedCategoryIds.has(category),
  ).length;
  return {
    status:
      failures.length === 0 && pendingCategories === 0 && !continuationRequired
        ? "complete"
        : "partial",
    continuationRequired,
    authorizationContext: "delegated_may_be_rbac_filtered",
    successfulCategories,
    failedCategories: failedCategoryIds.size,
    pendingCategories,
    totalCategories: expectedCategories.length,
    successfulSources: sources.length - failures.length,
    failedSources: failures.length,
    sources,
  };
}

function isTenantTargetAssignment(
  assignment: Record<string, unknown>,
  targetType: TenantTargetType,
): boolean {
  const graphTargetType = sanitizeGraphText(
    readObject(assignment.target)["@odata.type"],
    200,
  );
  const expectedGraphType =
    targetType === "AllDevices"
      ? "microsoft.graph.alldevicesassignmenttarget"
      : "microsoft.graph.alllicensedusersassignmenttarget";
  return graphTargetType?.toLowerCase().replace(/^#/, "") === expectedGraphType;
}

function readExpandedAssignments(
  raw: Record<string, unknown>,
): Record<string, unknown>[] {
  return Array.isArray(raw.assignments)
    ? raw.assignments.map((assignment) => readObject(assignment))
    : [];
}

function hasExpandedAssignments(raw: Record<string, unknown>): boolean {
  return Array.isArray(raw.assignments);
}

async function mapWithConcurrency<T, R>(
  values: readonly T[],
  concurrency: number,
  callback: (value: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(values.length);
  let index = 0;
  const workers = Array.from(
    { length: Math.min(concurrency, values.length) },
    async () => {
      while (index < values.length) {
        const current = index;
        index += 1;
        const value = values[current];
        if (value !== undefined) results[current] = await callback(value);
      }
    },
  );
  await Promise.all(workers);
  return results;
}

export class PolicyService {
  constructor(private readonly dependencies: PolicyServiceDependencies) {}

  async searchPolicies(
    accessToken: string,
    authorization: AuthorizationPartition,
    input: SearchPoliciesInput,
  ): Promise<SearchPoliciesResult> {
    const { tenantId } = authorization;
    const partition = cursorPartition(authorization);
    const client = this.createClient(accessToken);
    let state: SearchCursorState;

    if (input.cursor !== undefined) {
      state = this.dependencies.cursorStore.consume<SearchCursorState>(
        "searchPolicies",
        partition,
        input.cursor,
        (candidate) =>
          this.validateSearchContinuation(candidate.criteria, input),
      );
    } else {
      state = {
        criteria: {
          query: input.query?.trim() ?? "",
          category: input.category ?? null,
          platform: input.platform?.trim() || null,
        },
        categoryIndex: 0,
        nextLink: null,
        pending: [],
        coverage: [],
      };
    }

    const categories =
      state.criteria.category === null
        ? POLICY_CATEGORIES
        : [getCategoryDefinition(state.criteria.category)];
    if (GUID_PATTERN.test(state.criteria.query)) {
      const records: PolicySummary[] = [];
      const completedCategories: PolicyCategory[] = [];

      for (const definition of categories) {
        try {
          const result = await client.getObject<Record<string, unknown>>(
            `${definition.path}/${encodeURIComponent(state.criteria.query)}`,
            { $select: definition.select },
          );
          upsertCoverage(
            state.coverage,
            successfulSource(definition.id, result.requestId),
          );
          const policy = normalizePolicy(definition, result.value);
          if (
            policy !== null &&
            matchesPolicy(policy, "", state.criteria.platform)
          ) {
            records.push(policy);
          }
          completedCategories.push(definition.id);
        } catch (error: unknown) {
          if (
            error instanceof GraphRequestError &&
            error.isAuthenticationError
          ) {
            throw error;
          }
          if (error instanceof GraphRequestError && error.status === 404) {
            upsertCoverage(
              state.coverage,
              successfulSource(definition.id, error.requestId),
            );
            completedCategories.push(definition.id);
            continue;
          }
          upsertCoverage(state.coverage, failedSource(definition.id, error));
          if (error instanceof GraphBudgetError) break;
          completedCategories.push(definition.id);
        }
      }

      const coverage = makeCoverage(state.coverage, {
        expected: categories.map((category) => category.id),
        completed: completedCategories,
      });
      return {
        schemaVersion: 1,
        status: coverage.status === "complete" ? "ok" : "partial",
        tenantId,
        records,
        resultCount: records.length,
        nextCursor: null,
        coverage,
        graphUsage: client.budget.snapshot(),
      };
    }
    if (input.cursor !== undefined) {
      const retriedCategory = categories[state.categoryIndex];
      if (retriedCategory !== undefined) {
        clearRetriedExecutionBudget(state.coverage, retriedCategory.id);
      }
    }
    const records: PolicySummary[] = [];
    let stoppedByBudget = false;

    while (records.length < input.limit) {
      while (state.pending.length > 0 && records.length < input.limit) {
        const record = state.pending.shift();
        if (record !== undefined) records.push(record);
      }
      if (
        records.length >= input.limit ||
        state.categoryIndex >= categories.length
      ) {
        break;
      }

      const definition = categories[state.categoryIndex];
      if (definition === undefined) break;
      try {
        const page = await client.getPage<Record<string, unknown>>(
          state.nextLink === null
            ? {
                path: definition.path,
                query: { $select: definition.select, $top: 100 },
              }
            : { nextLink: state.nextLink },
        );
        upsertCoverage(
          state.coverage,
          successfulSource(definition.id, page.requestId),
        );
        const matching = page.value
          .map((raw) => normalizePolicy(definition, raw))
          .filter((policy): policy is PolicySummary => policy !== null)
          .filter((policy) =>
            matchesPolicy(
              policy,
              state.criteria.query,
              state.criteria.platform,
            ),
          );
        state.pending.push(...matching);
        state.nextLink = page.nextLink;
        if (state.nextLink === null) state.categoryIndex += 1;
      } catch (error: unknown) {
        if (error instanceof GraphRequestError && error.isAuthenticationError) {
          throw error;
        }
        upsertCoverage(state.coverage, failedSource(definition.id, error));
        if (error instanceof GraphBudgetError) {
          stoppedByBudget = true;
          break;
        }
        state.nextLink = null;
        state.categoryIndex += 1;
      }
    }

    const hasMore =
      state.pending.length > 0 ||
      state.nextLink !== null ||
      state.categoryIndex < categories.length ||
      stoppedByBudget;
    const nextCursor = hasMore
      ? this.dependencies.cursorStore.create("searchPolicies", partition, state)
      : null;
    const coverage = makeCoverage(
      state.coverage,
      {
        expected: categories.map((category) => category.id),
        completed: categories
          .slice(0, state.categoryIndex)
          .map((category) => category.id),
      },
      hasMore,
    );
    return {
      schemaVersion: 1,
      status: coverage.status === "complete" ? "ok" : "partial",
      tenantId,
      records,
      resultCount: records.length,
      nextCursor,
      coverage,
      graphUsage: client.budget.snapshot(),
    };
  }

  async getPolicyAssignments(
    accessToken: string,
    authorization: AuthorizationPartition,
    input: GetPolicyAssignmentsInput,
  ): Promise<PolicyAssignmentsResult> {
    const { tenantId } = authorization;
    const partition = cursorPartition(authorization);
    const client = this.createClient(accessToken);
    const definition = getCategoryDefinition(input.category);
    let state: AssignmentCursorState;

    if (input.cursor !== undefined) {
      state = this.dependencies.cursorStore.consume<AssignmentCursorState>(
        "policyAssignments",
        partition,
        input.cursor,
        (candidate) => {
          if (
            candidate.policyId !== input.policyId ||
            candidate.category !== input.category
          ) {
            throw new CursorError(
              "The cursor does not match the requested policy.",
            );
          }
        },
      );
      clearRetriedExecutionBudget(state.coverage, "assignments");
    } else {
      const policyResponse = await client.getObject<Record<string, unknown>>(
        `${definition.path}/${encodeURIComponent(input.policyId)}`,
        { $select: definition.select },
      );
      const policy = normalizePolicy(definition, policyResponse.value);
      if (policy === null) {
        throw new GraphRequestError(
          502,
          "invalid_policy_response",
          "Microsoft Graph returned a policy without an identifier or display name.",
          policyResponse.requestId,
        );
      }
      state = {
        policyId: input.policyId,
        category: input.category,
        policy,
        assignmentObserved: false,
        nextLink: null,
        collectionComplete: false,
        pending: [],
        coverage: [successfulSource("policy", policyResponse.requestId)],
      };
    }

    let stoppedByBudget = false;
    while (state.pending.length < input.limit && !state.collectionComplete) {
      try {
        const page = await client.getPage<Record<string, unknown>>(
          state.nextLink === null
            ? {
                path: `${definition.path}/${encodeURIComponent(input.policyId)}/assignments`,
                query: { $select: definition.assignmentSelect, $top: 100 },
              }
            : { nextLink: state.nextLink },
        );
        state.pending.push(...page.value);
        state.nextLink = page.nextLink;
        state.collectionComplete = page.nextLink === null;
        upsertCoverage(
          state.coverage,
          successfulSource("assignments", page.requestId),
        );
        if (state.collectionComplete) break;
      } catch (error: unknown) {
        if (error instanceof GraphRequestError && error.isAuthenticationError) {
          throw error;
        }
        upsertCoverage(state.coverage, failedSource("assignments", error));
        if (error instanceof GraphBudgetError) {
          stoppedByBudget = true;
        } else {
          state.nextLink = null;
          state.collectionComplete = true;
        }
        break;
      }
    }

    if (state.pending.length > 0) state.assignmentObserved = true;
    // A visible assignment proves "assigned". An empty delegated collection
    // cannot prove tenant-wide absence because Intune RBAC may hide records.
    const observedIsAssigned = state.assignmentObserved ? true : null;
    const reconciledPolicy = {
      ...state.policy,
      isAssigned: observedIsAssigned,
    };

    const rawAssignments = state.pending.splice(0, input.limit);
    const lookups = await this.resolveAssignmentLookups(
      client,
      rawAssignments,
      state.coverage,
    );
    const assignments = rawAssignments.map((assignment) =>
      normalizeAssignmentRecord({
        tenantId,
        policy: reconciledPolicy,
        assignment,
        lookups,
      }),
    );
    const hasMore =
      state.pending.length > 0 || state.nextLink !== null || stoppedByBudget;
    const nextCursor = hasMore
      ? this.dependencies.cursorStore.create(
          "policyAssignments",
          partition,
          state,
        )
      : null;
    const assignmentsFailed = state.coverage.some(
      (source) =>
        source.source === "assignments" &&
        source.status !== "possibly_rbac_filtered",
    );
    const coverage = makeCoverage(
      state.coverage,
      {
        expected: [input.category],
        completed:
          state.collectionComplete && !assignmentsFailed
            ? [input.category]
            : [],
        failed: assignmentsFailed ? [input.category] : [],
      },
      hasMore,
    );
    return {
      schemaVersion: 1,
      status: coverage.status === "complete" ? "ok" : "partial",
      tenantId,
      policy: reconciledPolicy,
      assignments,
      resultCount: assignments.length,
      nextCursor,
      coverage,
      graphUsage: client.budget.snapshot(),
    };
  }

  async listAllDeviceAssignments(
    accessToken: string,
    authorization: AuthorizationPartition,
    input: ListTargetAssignmentsInput,
  ): Promise<AllDeviceAssignmentsResult> {
    return this.listTenantTargetAssignments(
      accessToken,
      authorization,
      input,
      "AllDevices",
      "allDeviceAssignments",
    );
  }

  async listAllUserAssignments(
    accessToken: string,
    authorization: AuthorizationPartition,
    input: ListTargetAssignmentsInput,
  ): Promise<AllUserAssignmentsResult> {
    return this.listTenantTargetAssignments(
      accessToken,
      authorization,
      input,
      "AllUsers",
      "allUserAssignments",
    );
  }

  private async listTenantTargetAssignments(
    accessToken: string,
    authorization: AuthorizationPartition,
    input: ListTargetAssignmentsInput,
    targetType: TenantTargetType,
    cursorKind: "allDeviceAssignments" | "allUserAssignments",
  ): Promise<AllDeviceAssignmentsResult> {
    const { tenantId } = authorization;
    const partition = cursorPartition(authorization);
    const client = this.createClient(accessToken);
    let state: TargetAssignmentCursorState;

    if (input.cursor !== undefined) {
      state =
        this.dependencies.cursorStore.consume<TargetAssignmentCursorState>(
          cursorKind,
          partition,
          input.cursor,
          (candidate) =>
            this.validateTargetContinuation(candidate.criteria, input),
        );
    } else {
      state = {
        criteria: {
          category: input.category ?? null,
          platform: input.platform?.trim() || null,
        },
        categoryIndex: 0,
        nextLink: null,
        pending: [],
        assignmentPages: [],
        coverage: [],
      };
    }

    const categories =
      state.criteria.category === null
        ? POLICY_CATEGORIES
        : [getCategoryDefinition(state.criteria.category)];
    if (input.cursor !== undefined) {
      const currentCategory = categories[state.categoryIndex];
      if (currentCategory !== undefined) {
        clearRetriedExecutionBudget(state.coverage, currentCategory.id);
      }
      const currentAssignmentPage = state.assignmentPages[0];
      if (currentAssignmentPage !== undefined) {
        clearRetriedExecutionBudget(
          state.coverage,
          `${currentAssignmentPage.policy.categoryId}:assignments`,
        );
      }
    }

    let stoppedByBudget = false;
    while (state.pending.length < input.limit) {
      const expandedAssignmentPage = state.assignmentPages[0];
      if (expandedAssignmentPage !== undefined) {
        const source = `${expandedAssignmentPage.policy.categoryId}:assignments`;
        try {
          const page = await client.getPage<Record<string, unknown>>({
            nextLink: expandedAssignmentPage.nextLink,
          });
          for (const assignment of page.value) {
            if (isTenantTargetAssignment(assignment, targetType)) {
              state.pending.push({
                policy: expandedAssignmentPage.policy,
                assignment,
              });
            }
          }
          upsertCoverage(
            state.coverage,
            successfulSource(source, page.requestId),
          );
          if (page.nextLink === null) state.assignmentPages.shift();
          else {
            state.assignmentPages[0] = {
              policy: expandedAssignmentPage.policy,
              nextLink: page.nextLink,
            };
          }
        } catch (error: unknown) {
          if (
            error instanceof GraphRequestError &&
            error.isAuthenticationError
          ) {
            throw error;
          }
          upsertCoverage(state.coverage, failedSource(source, error));
          if (error instanceof GraphBudgetError) {
            stoppedByBudget = true;
            break;
          }
          state.assignmentPages.shift();
        }
        continue;
      }

      const definition = categories[state.categoryIndex];
      if (definition === undefined) break;
      try {
        const page = await client.getPage<Record<string, unknown>>(
          state.nextLink === null
            ? {
                path: definition.path,
                query: {
                  $select: definition.select,
                  $expand: `assignments($select=${definition.assignmentSelect})`,
                  $top: 50,
                },
              }
            : { nextLink: state.nextLink },
        );
        upsertCoverage(
          state.coverage,
          successfulSource(definition.id, page.requestId),
        );
        for (const raw of page.value) {
          const policy = normalizePolicy(definition, raw);
          if (
            policy === null ||
            !matchesPolicy(policy, "", state.criteria.platform)
          ) {
            continue;
          }
          if (!hasExpandedAssignments(raw)) {
            upsertCoverage(state.coverage, {
              source: `${definition.id}:expandedAssignments`,
              status: "failed",
              code: "missing_expanded_assignments",
              requestIds: page.requestId === null ? [] : [page.requestId],
            });
            continue;
          }
          for (const assignment of readExpandedAssignments(raw)) {
            if (isTenantTargetAssignment(assignment, targetType)) {
              state.pending.push({ policy, assignment });
            }
          }
          const expandedNextLink = raw["assignments@odata.nextLink"];
          if (typeof expandedNextLink === "string") {
            state.assignmentPages.push({
              policy,
              nextLink: expandedNextLink,
            });
          }
        }
        state.nextLink = page.nextLink;
        if (page.nextLink === null) state.categoryIndex += 1;
      } catch (error: unknown) {
        if (error instanceof GraphRequestError && error.isAuthenticationError) {
          throw error;
        }
        upsertCoverage(state.coverage, failedSource(definition.id, error));
        if (error instanceof GraphBudgetError) {
          stoppedByBudget = true;
          break;
        }
        state.nextLink = null;
        state.categoryIndex += 1;
      }
    }

    const pending = state.pending.splice(0, input.limit);
    const lookups = await this.resolveAssignmentLookups(
      client,
      pending.map((item) => item.assignment),
      state.coverage,
    );
    const assignments = pending.map((item) =>
      normalizeAssignmentRecord({
        tenantId,
        policy: item.policy,
        assignment: item.assignment,
        lookups,
        source: "MicrosoftGraphExpandedAssignments",
      }),
    );
    const hasMore =
      state.pending.length > 0 ||
      state.assignmentPages.length > 0 ||
      state.nextLink !== null ||
      state.categoryIndex < categories.length ||
      stoppedByBudget;
    const nextCursor = hasMore
      ? this.dependencies.cursorStore.create(cursorKind, partition, state)
      : null;
    const coverage = makeCoverage(
      state.coverage,
      {
        expected: categories.map((category) => category.id),
        completed: categories
          .slice(0, state.categoryIndex)
          .map((category) => category.id),
      },
      hasMore,
    );
    return {
      schemaVersion: 1,
      status: coverage.status === "complete" ? "ok" : "partial",
      tenantId,
      assignments,
      resultCount: assignments.length,
      nextCursor,
      coverage,
      graphUsage: client.budget.snapshot(),
    };
  }

  async listUnassignedPolicies(
    accessToken: string,
    authorization: AuthorizationPartition,
    input: ListTargetAssignmentsInput,
  ): Promise<UnassignedPoliciesResult> {
    const { tenantId } = authorization;
    const partition = cursorPartition(authorization);
    const client = this.createClient(accessToken);
    let state: UnassignedPolicyCursorState;

    if (input.cursor !== undefined) {
      state =
        this.dependencies.cursorStore.consume<UnassignedPolicyCursorState>(
          "unassignedPolicies",
          partition,
          input.cursor,
          (candidate) =>
            this.validateTargetContinuation(candidate.criteria, input),
        );
    } else {
      state = {
        criteria: {
          category: input.category ?? null,
          platform: input.platform?.trim() || null,
        },
        categoryIndex: 0,
        nextLink: null,
        pending: [],
        coverage: [],
      };
    }

    const categories =
      state.criteria.category === null
        ? POLICY_CATEGORIES
        : [getCategoryDefinition(state.criteria.category)];
    if (input.cursor !== undefined) {
      const currentCategory = categories[state.categoryIndex];
      if (currentCategory !== undefined) {
        clearRetriedExecutionBudget(state.coverage, currentCategory.id);
      }
    }

    let stoppedByBudget = false;
    while (state.pending.length < input.limit) {
      const definition = categories[state.categoryIndex];
      if (definition === undefined) break;
      try {
        const page = await client.getPage<Record<string, unknown>>(
          state.nextLink === null
            ? {
                path: definition.path,
                query: {
                  $select: definition.select,
                  $expand: `assignments($select=${definition.assignmentSelect})`,
                  $top: 50,
                },
              }
            : { nextLink: state.nextLink },
        );
        upsertCoverage(
          state.coverage,
          successfulSource(definition.id, page.requestId),
        );
        for (const raw of page.value) {
          const policy = normalizePolicy(definition, raw);
          if (
            policy === null ||
            !matchesPolicy(policy, "", state.criteria.platform)
          ) {
            continue;
          }
          if (!hasExpandedAssignments(raw)) {
            upsertCoverage(state.coverage, {
              source: `${definition.id}:expandedAssignments`,
              status: "failed",
              code: "missing_expanded_assignments",
              requestIds: page.requestId === null ? [] : [page.requestId],
            });
            continue;
          }
          if (readExpandedAssignments(raw).length === 0) {
            if (typeof raw["assignments@odata.nextLink"] === "string") {
              upsertCoverage(state.coverage, {
                source: `${definition.id}:expandedAssignments`,
                status: "failed",
                code: "truncated_expanded_assignments",
                requestIds: page.requestId === null ? [] : [page.requestId],
              });
            } else {
              state.pending.push(policy);
            }
          }
        }
        state.nextLink = page.nextLink;
        if (page.nextLink === null) state.categoryIndex += 1;
      } catch (error: unknown) {
        if (error instanceof GraphRequestError && error.isAuthenticationError) {
          throw error;
        }
        upsertCoverage(state.coverage, failedSource(definition.id, error));
        if (error instanceof GraphBudgetError) {
          stoppedByBudget = true;
          break;
        }
        state.nextLink = null;
        state.categoryIndex += 1;
      }
    }

    const records = state.pending.splice(0, input.limit);
    const hasMore =
      state.pending.length > 0 ||
      state.nextLink !== null ||
      state.categoryIndex < categories.length ||
      stoppedByBudget;
    const nextCursor = hasMore
      ? this.dependencies.cursorStore.create(
          "unassignedPolicies",
          partition,
          state,
        )
      : null;
    const coverage = makeCoverage(
      state.coverage,
      {
        expected: categories.map((category) => category.id),
        completed: categories
          .slice(0, state.categoryIndex)
          .map((category) => category.id),
      },
      hasMore,
    );
    return {
      schemaVersion: 1,
      status: coverage.status === "complete" ? "ok" : "partial",
      tenantId,
      records,
      resultCount: records.length,
      nextCursor,
      coverage,
      graphUsage: client.budget.snapshot(),
    };
  }

  private createClient(accessToken: string): GraphClient {
    return new GraphClient({
      accessToken,
      config: this.dependencies.config,
      ...(this.dependencies.fetchImplementation === undefined
        ? {}
        : { fetchImplementation: this.dependencies.fetchImplementation }),
    });
  }

  private validateSearchContinuation(
    criteria: SearchCriteria,
    input: SearchPoliciesInput,
  ): void {
    if (
      (input.query !== undefined && input.query.trim() !== criteria.query) ||
      (input.category !== undefined && input.category !== criteria.category) ||
      (input.platform !== undefined &&
        (input.platform.trim() || null) !== criteria.platform)
    ) {
      throw new CursorError(
        "The cursor does not match the supplied search filters.",
      );
    }
  }

  private validateTargetContinuation(
    criteria: TargetAssignmentCriteria,
    input: ListTargetAssignmentsInput,
  ): void {
    if (
      (input.category !== undefined && input.category !== criteria.category) ||
      (input.platform !== undefined &&
        (input.platform.trim() || null) !== criteria.platform)
    ) {
      throw new CursorError("The cursor does not match the supplied filters.");
    }
  }

  private async resolveAssignmentLookups(
    client: GraphClient,
    assignments: readonly Record<string, unknown>[],
    coverage: CoverageSource[],
  ): Promise<{
    groups: ReadonlyMap<string, string>;
    filters: ReadonlyMap<string, AssignmentFilterDetails>;
  }> {
    const groupIds = [
      ...new Set(
        assignments
          .map((item) =>
            sanitizeGraphText(readObject(item.target).groupId, 128),
          )
          .filter((id): id is string => id !== null && GUID_PATTERN.test(id)),
      ),
    ];
    const filterIds = [
      ...new Set(
        assignments
          .map((item) => readAssignmentFilterReference(item)?.filterId)
          .filter((id): id is string => id !== undefined),
      ),
    ];

    const groups = new Map<string, string>();
    const filters = new Map<string, AssignmentFilterDetails>();
    if (groupIds.length > 20) {
      upsertCoverage(coverage, {
        source: "groupLookups",
        status: "partial_budget",
        code: "lookup_limit_reached",
        requestIds: [],
      });
    }
    if (filterIds.length > 10) {
      upsertCoverage(coverage, {
        source: "filterLookups",
        status: "partial_budget",
        code: "lookup_limit_reached",
        requestIds: [],
      });
    }

    const resolveGroup = async (id: string): Promise<void> => {
      try {
        const response = await client.getObject<Record<string, unknown>>(
          `/groups/${encodeURIComponent(id)}`,
          { $select: "id,displayName" },
        );
        const name = sanitizeGraphText(response.value.displayName, 300);
        if (name !== null) groups.set(id, name);
        upsertCoverage(
          coverage,
          successfulSource("groupLookups", response.requestId),
        );
      } catch (error: unknown) {
        upsertCoverage(coverage, failedSource("groupLookups", error));
      }
    };

    const resolveFilter = async (id: string): Promise<void> => {
      try {
        const response = await client.getObject<Record<string, unknown>>(
          `/deviceManagement/assignmentFilters/${encodeURIComponent(id)}`,
          { $select: "id,displayName,platform,rule" },
        );
        filters.set(id, {
          displayName: sanitizeGraphText(response.value.displayName, 300),
          platform: sanitizeGraphText(response.value.platform, 100),
          rule: sanitizeGraphText(response.value.rule, 1_000),
        });
        upsertCoverage(
          coverage,
          successfulSource("filterLookups", response.requestId),
        );
      } catch (error: unknown) {
        upsertCoverage(coverage, failedSource("filterLookups", error));
      }
    };

    await mapWithConcurrency(groupIds.slice(0, 20), 4, resolveGroup);
    await mapWithConcurrency(filterIds.slice(0, 10), 4, resolveFilter);
    return { groups, filters };
  }
}
