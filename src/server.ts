import { randomUUID } from "node:crypto";
import { createRequire } from "node:module";

import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";

import { AuthManager } from "./auth/auth-manager.js";
import {
  AuthConfigurationError,
  AuthRequiredError,
  MultipleAccountsError,
} from "./auth/errors.js";
import { type AppConfig, GUID_PATTERN } from "./config.js";
import { CursorStore } from "./cursors/cursor-store.js";
import { GraphRequestError } from "./graph/errors.js";
import { PolicyCategorySchema } from "./policies/categories.js";
import { PolicyService } from "./policies/policy-service.js";
import { quoteUntrusted, redactSensitiveText } from "./security/sanitize.js";

const packageMetadata = createRequire(import.meta.url)("../package.json") as {
  readonly version: string;
};

export interface ServerDependencies {
  readonly config: AppConfig;
  readonly authManager?: Pick<AuthManager, "getStatus" | "getAccessContext">;
  readonly cursorStore?: CursorStore;
  readonly fetchImplementation?: typeof fetch;
}

const GenericOutputSchema = z.looseObject({
  status: z.string(),
});

const GuidSchema = z
  .string()
  .regex(GUID_PATTERN, "Expected a GUID-form Microsoft object identifier.");

const readOnlyAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
} as const;

function toolResult(
  text: string,
  structuredContent: Record<string, unknown>,
  isError = false,
) {
  return {
    content: [{ type: "text" as const, text }],
    structuredContent,
    ...(isError ? { isError: true } : {}),
  };
}

function authRequiredResult(error: AuthRequiredError | AuthConfigurationError) {
  const notConfigured = error instanceof AuthConfigurationError;
  return toolResult(
    notConfigured
      ? "The local MCP is not configured yet. Set IAC_MCP_CLIENT_ID to the application ID of the single Intune Assignment Checker MCP registration."
      : "Microsoft sign-in is required. A browser can open automatically on the next tool call, or run `npx -y intune-assignment-checker-mcp@latest login` first.",
    {
      status: notConfigured ? "not_configured" : "auth_required",
      message: error.message,
      loginCommand: "npx -y intune-assignment-checker-mcp@latest login",
      documentationUrl:
        "https://intuneassignmentchecker.ugurkoc.de/mcp#authentication",
    },
  );
}

function errorResult(error: unknown) {
  const correlationId = randomUUID();
  if (
    error instanceof AuthRequiredError ||
    error instanceof AuthConfigurationError
  ) {
    return authRequiredResult(error);
  }
  if (error instanceof MultipleAccountsError) {
    return toolResult(error.message, {
      status: "account_selection_required",
      message: error.message,
      correlationId,
    });
  }
  if (error instanceof GraphRequestError) {
    if (error.isAuthenticationError) {
      return toolResult(
        "The Microsoft connection is no longer authorized. Run the login command and retry.",
        {
          status: "reauthorization_required",
          message: "Microsoft Graph rejected the cached access token.",
          graphCode: error.code,
          graphRequestId: error.requestId,
          correlationId,
        },
        true,
      );
    }
    process.stderr.write(
      `[iac-mcp] correlation=${correlationId} code=${error.code} graphRequestId=${error.requestId ?? "none"}\n`,
    );
    return toolResult(
      `The read-only Microsoft Graph request failed (${error.code}). Correlation ID: ${correlationId}`,
      {
        status: "error",
        code: error.code,
        httpStatus: error.status,
        message:
          "Microsoft Graph returned an error for this read-only request.",
        graphRequestId: error.requestId,
        correlationId,
      },
      true,
    );
  }
  process.stderr.write(
    `[iac-mcp] correlation=${correlationId} code=unexpected_error detail=${redactSensitiveText(error)}\n`,
  );
  return toolResult(
    `The tool could not complete. Correlation ID: ${correlationId}`,
    {
      status: "error",
      code: "unexpected_error",
      message:
        "The local MCP encountered an unexpected error. See stderr for the matching correlation ID.",
      correlationId,
    },
    true,
  );
}

export function createMcpServer(dependencies: ServerDependencies): McpServer {
  const auth = dependencies.authManager ?? new AuthManager(dependencies.config);
  const cursorStore = dependencies.cursorStore ?? new CursorStore();
  const policyService = new PolicyService({
    config: dependencies.config,
    cursorStore,
    ...(dependencies.fetchImplementation === undefined
      ? {}
      : { fetchImplementation: dependencies.fetchImplementation }),
  });
  const server = new McpServer({
    name: "intune-assignment-checker-mcp",
    version: packageMetadata.version,
  });

  server.registerTool(
    "get_connection_status",
    {
      title: "Get Intune connection status",
      description:
        "Checks local delegated Microsoft authentication without returning or logging any token.",
      inputSchema: z.object({}),
      outputSchema: GenericOutputSchema,
      annotations: readOnlyAnnotations,
    },
    async () => {
      try {
        const status = await auth.getStatus();
        return toolResult(
          status.state === "connected"
            ? `Connected to tenant ${status.tenantId ?? "(unknown)"} as ${status.accountUsername ?? "(unknown)"}. Token cache: ${status.cacheBackend}.`
            : status.message,
          { status: status.state, ...status },
        );
      } catch (error: unknown) {
        return errorResult(error);
      }
    },
  );

  server.registerTool(
    "search_policies",
    {
      title: "Search Intune policies",
      description:
        "Searches supported Intune policy and application categories through internally generated Microsoft Graph /beta requests. Results can be RBAC-filtered for the signed-in administrator.",
      inputSchema: z.object({
        query: z.string().max(200).optional(),
        category: PolicyCategorySchema.optional(),
        platform: z.string().max(100).optional(),
        limit: z.number().int().min(1).max(200).default(50),
        cursor: z.string().min(20).max(128).optional(),
      }),
      outputSchema: GenericOutputSchema,
      annotations: readOnlyAnnotations,
    },
    async ({ query, category, platform, limit, cursor }) => {
      try {
        const access = await auth.getAccessContext({
          allowInteractive: dependencies.config.autoSignIn,
        });
        const result = await policyService.searchPolicies(
          access.accessToken,
          { tenantId: access.tenantId, principalId: access.principalId },
          {
            limit,
            ...(query === undefined ? {} : { query }),
            ...(category === undefined ? {} : { category }),
            ...(platform === undefined ? {} : { platform }),
            ...(cursor === undefined ? {} : { cursor }),
          },
        );
        const examples = result.records
          .slice(0, 10)
          .map((record) => quoteUntrusted(record.displayName))
          .join(", ");
        const continuation =
          result.nextCursor === null
            ? ""
            : " More records are available through the returned cursor.";
        return toolResult(
          `Found ${result.resultCount} matching record${result.resultCount === 1 ? "" : "s"}${examples === "" ? "." : `: ${examples}.`}${continuation} Coverage: ${result.coverage.status}.`,
          result as unknown as Record<string, unknown>,
        );
      } catch (error: unknown) {
        return errorResult(error);
      }
    },
  );

  server.registerTool(
    "get_policy_assignments",
    {
      title: "Get Intune policy assignments",
      description:
        "Returns normalized include, exclude, all-user, all-device, group, intent, and assignment-filter details for one supported policy. It never accepts a Graph URL or path.",
      inputSchema: z.object({
        policyId: GuidSchema,
        category: PolicyCategorySchema,
        limit: z.number().int().min(1).max(200).default(100),
        cursor: z.string().min(20).max(128).optional(),
      }),
      outputSchema: GenericOutputSchema,
      annotations: readOnlyAnnotations,
    },
    async ({ policyId, category, limit, cursor }) => {
      try {
        const access = await auth.getAccessContext({
          allowInteractive: dependencies.config.autoSignIn,
        });
        const result = await policyService.getPolicyAssignments(
          access.accessToken,
          { tenantId: access.tenantId, principalId: access.principalId },
          {
            policyId,
            category,
            limit,
            ...(cursor === undefined ? {} : { cursor }),
          },
        );
        const continuation =
          result.nextCursor === null
            ? ""
            : " More assignments are available through the returned cursor.";
        return toolResult(
          `${quoteUntrusted(result.policy.displayName)} has ${result.resultCount} assignment record${result.resultCount === 1 ? "" : "s"} in this page.${continuation} Coverage: ${result.coverage.status}.`,
          result as unknown as Record<string, unknown>,
        );
      } catch (error: unknown) {
        return errorResult(error);
      }
    },
  );

  return server;
}
