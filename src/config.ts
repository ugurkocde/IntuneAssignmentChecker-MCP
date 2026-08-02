const GRAPH_RESOURCE = "https://graph.microsoft.com";

// Public/native OAuth client identifiers are not secrets. This is the single
// publisher-owned, multi-tenant registration used by every standard install.
export const EMBEDDED_CLIENT_ID = "e875f6aa-2948-45c4-bec5-c48e902feb29";

export const CORE_GRAPH_SCOPES = [
  `${GRAPH_RESOURCE}/DeviceManagementConfiguration.Read.All`,
  `${GRAPH_RESOURCE}/DeviceManagementApps.Read.All`,
  `${GRAPH_RESOURCE}/GroupMember.Read.All`,
] as const;

export const GUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface AppConfig {
  readonly clientId: string | null;
  readonly tenantId: string;
  readonly autoSignIn: boolean;
  readonly interactiveTimeoutMs: number;
  readonly graphRequestTimeoutMs: number;
  readonly graphExecutionTimeoutMs: number;
  readonly graphMaxCalls: number;
  readonly graphMaxPages: number;
  readonly graphMaxResponseBytes: number;
}

function parseBoolean(
  value: string | undefined,
  defaultValue: boolean,
): boolean {
  if (value === undefined || value.trim() === "") return defaultValue;
  const normalized = value.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) return true;
  if (["0", "false", "no", "off"].includes(normalized)) return false;
  throw new Error(
    "IAC_MCP_AUTO_SIGN_IN must be true/false, yes/no, on/off, or 1/0.",
  );
}

function parseBoundedInteger(
  value: string | undefined,
  defaultValue: number,
  minimum: number,
  maximum: number,
): number {
  if (value === undefined || value.trim() === "") return defaultValue;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed)
    ? Math.min(maximum, Math.max(minimum, parsed))
    : defaultValue;
}

function validateTenantId(value: string): string {
  const tenant = value.trim();
  if (tenant === "organizations" || GUID_PATTERN.test(tenant)) {
    return tenant;
  }
  throw new Error(
    "IAC_MCP_TENANT_ID must be 'organizations' or a tenant GUID.",
  );
}

export function loadConfig(
  environment: NodeJS.ProcessEnv = process.env,
): AppConfig {
  const configuredClientId = (
    environment.IAC_MCP_CLIENT_ID ?? EMBEDDED_CLIENT_ID
  ).trim();

  if (configuredClientId !== "" && !GUID_PATTERN.test(configuredClientId)) {
    throw new Error("IAC_MCP_CLIENT_ID must be an Entra application GUID.");
  }

  return {
    clientId: configuredClientId || null,
    tenantId: validateTenantId(
      environment.IAC_MCP_TENANT_ID ?? "organizations",
    ),
    autoSignIn: parseBoolean(environment.IAC_MCP_AUTO_SIGN_IN, true),
    interactiveTimeoutMs: parseBoundedInteger(
      environment.IAC_MCP_INTERACTIVE_TIMEOUT_MS,
      120_000,
      30_000,
      300_000,
    ),
    graphRequestTimeoutMs: parseBoundedInteger(
      environment.IAC_MCP_GRAPH_REQUEST_TIMEOUT_MS,
      20_000,
      1_000,
      60_000,
    ),
    graphExecutionTimeoutMs: parseBoundedInteger(
      environment.IAC_MCP_GRAPH_EXECUTION_TIMEOUT_MS,
      30_000,
      5_000,
      120_000,
    ),
    graphMaxCalls: parseBoundedInteger(
      environment.IAC_MCP_GRAPH_MAX_CALLS,
      40,
      5,
      200,
    ),
    graphMaxPages: parseBoundedInteger(
      environment.IAC_MCP_GRAPH_MAX_PAGES,
      20,
      1,
      100,
    ),
    graphMaxResponseBytes: parseBoundedInteger(
      environment.IAC_MCP_GRAPH_MAX_RESPONSE_BYTES,
      5 * 1024 * 1024,
      64 * 1024,
      20 * 1024 * 1024,
    ),
  };
}
