import { InteractionRequiredAuthError } from "@azure/msal-node";
import type { AuthenticationResult } from "@azure/msal-node";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  acquireTokenInteractive:
    vi.fn<(request: unknown) => Promise<AuthenticationResult>>(),
  acquireTokenSilent:
    vi.fn<(request: unknown) => Promise<AuthenticationResult>>(),
  getAllAccounts: vi.fn<() => Promise<unknown[]>>(),
}));

vi.mock("@azure/msal-node", () => ({
  InteractionRequiredAuthError: class InteractionRequiredAuthError extends Error {},
  PublicClientApplication: class PublicClientApplication {
    acquireTokenInteractive(request: unknown) {
      return mocks.acquireTokenInteractive(request);
    }

    acquireTokenSilent(request: unknown) {
      return mocks.acquireTokenSilent(request);
    }

    getAllAccounts() {
      return Promise.resolve(mocks.getAllAccounts());
    }
  },
}));

vi.mock("@azure/msal-node-extensions", () => ({
  DataProtectionScope: { CurrentUser: "CurrentUser" },
  PersistenceCachePlugin: class PersistenceCachePlugin {},
  PersistenceCreator: {
    createPersistence: vi
      .fn()
      .mockRejectedValue(new Error("No test keyring is available.")),
  },
}));

vi.mock("open", () => ({ default: vi.fn().mockResolvedValue(undefined) }));

import { AuthManager } from "../src/auth/auth-manager.js";
import { loadConfig } from "../src/config.js";
import { logger } from "../src/logger.js";

const TENANT_ID = "11111111-1111-4111-8111-111111111111";
const OTHER_TENANT_ID = "99999999-9999-4999-8999-999999999999";

function accountInfo(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    localAccountId: "22222222-2222-4222-8222-222222222222",
    username: "administrator@example.test",
    tenantId: TENANT_ID,
    ...overrides,
  };
}

function authenticationResult(
  overrides: Record<string, unknown> = {},
): AuthenticationResult {
  return {
    accessToken: "silent-token",
    tenantId: TENANT_ID,
    account: accountInfo(),
    scopes: ["DeviceManagementConfiguration.Read.All"],
    expiresOn: null,
    ...overrides,
  } as unknown as AuthenticationResult;
}

describe("AuthManager", () => {
  let warnSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    mocks.acquireTokenInteractive.mockReset();
    mocks.acquireTokenSilent.mockReset();
    mocks.getAllAccounts.mockReset();
    warnSpy = vi.spyOn(logger, "warn").mockImplementation(() => undefined);
  });

  afterEach(() => {
    warnSpy.mockRestore();
    vi.unstubAllEnvs();
  });

  it("starts a fresh interactive sign-in after a previous attempt times out", async () => {
    const successfulResult = authenticationResult({
      accessToken: "test-token",
    });
    mocks.acquireTokenInteractive
      .mockImplementationOnce(() => new Promise(() => undefined))
      .mockResolvedValueOnce(successfulResult);
    const auth = new AuthManager({
      ...loadConfig({}),
      interactiveTimeoutMs: 5,
    });

    await expect(auth.login("browser")).rejects.toThrow(/timed out/i);
    await expect(auth.login("browser")).resolves.toBe(successfulResult);
    expect(mocks.acquireTokenInteractive).toHaveBeenCalledTimes(2);
  });

  it("reports not_configured without a client ID", async () => {
    const auth = new AuthManager({ ...loadConfig({}), clientId: null });
    const status = await auth.getStatus();
    expect(status.state).toBe("not_configured");
    expect(status.message).toMatch(/IAC_MCP_CLIENT_ID/i);
  });

  it("reports connected when a cached silent token is available", async () => {
    mocks.getAllAccounts.mockResolvedValue([accountInfo()]);
    mocks.acquireTokenSilent.mockResolvedValue(authenticationResult());
    const auth = new AuthManager(loadConfig({}));

    const status = await auth.getStatus();

    expect(status.state).toBe("connected");
    expect(status.tenantId).toBe(TENANT_ID);
    expect(status.accountUsername).toBe("administrator@example.test");
    expect(status.cacheBackend).toBe("memory");
  });

  it("reports reauthorization_required when silent sign-in needs interaction", async () => {
    mocks.getAllAccounts.mockResolvedValue([accountInfo()]);
    mocks.acquireTokenSilent.mockRejectedValue(
      new InteractionRequiredAuthError(
        "interaction_required",
        "interaction required",
      ),
    );
    const auth = new AuthManager(loadConfig({}));

    const status = await auth.getStatus();

    expect(status.state).toBe("reauthorization_required");
    expect(status.message).toMatch(/interactive sign-in/i);
  });

  it("reports an error state when silent sign-in fails unexpectedly", async () => {
    mocks.getAllAccounts.mockResolvedValue([accountInfo()]);
    mocks.acquireTokenSilent.mockRejectedValue(new Error("keyring exploded"));
    const auth = new AuthManager(loadConfig({}));

    const status = await auth.getStatus();

    expect(status.state).toBe("error");
    expect(status.message).not.toContain("token");
  });

  it("reports multiple_accounts when several cached accounts exist", async () => {
    mocks.getAllAccounts.mockResolvedValue([
      accountInfo(),
      accountInfo({
        localAccountId: "33333333-3333-4333-8333-333333333333",
        username: "other@example.test",
      }),
    ]);
    const auth = new AuthManager(loadConfig({}));

    const status = await auth.getStatus();

    expect(status.state).toBe("multiple_accounts");
    expect(status.message).toMatch(/IAC_MCP_TENANT_ID/i);
  });

  it("selects the cached account matching a configured tenant GUID", async () => {
    mocks.getAllAccounts.mockResolvedValue([
      accountInfo({ tenantId: OTHER_TENANT_ID }),
      accountInfo(),
    ]);
    mocks.acquireTokenSilent.mockResolvedValue(authenticationResult());
    const auth = new AuthManager(loadConfig({ IAC_MCP_TENANT_ID: TENANT_ID }));

    const status = await auth.getStatus();

    const silentRequest = mocks.acquireTokenSilent.mock.calls[0]?.[0] as {
      account?: { tenantId?: string };
    };
    expect(status.state).toBe("connected");
    expect(silentRequest.account?.tenantId).toBe(TENANT_ID);
  });

  it("reports multiple_accounts when several accounts match a tenant GUID", async () => {
    mocks.getAllAccounts.mockResolvedValue([
      accountInfo(),
      accountInfo({
        localAccountId: "33333333-3333-4333-8333-333333333333",
        username: "other@example.test",
      }),
    ]);
    const auth = new AuthManager(loadConfig({ IAC_MCP_TENANT_ID: TENANT_ID }));

    const status = await auth.getStatus();

    expect(status.state).toBe("multiple_accounts");
    expect(mocks.acquireTokenSilent).not.toHaveBeenCalled();
  });

  it("falls back to not_authenticated when no account matches a tenant GUID", async () => {
    mocks.getAllAccounts.mockResolvedValue([
      accountInfo({ tenantId: OTHER_TENANT_ID }),
    ]);
    const auth = new AuthManager(loadConfig({ IAC_MCP_TENANT_ID: TENANT_ID }));

    const status = await auth.getStatus();

    expect(status.state).toBe("not_authenticated");
    expect(mocks.acquireTokenSilent).not.toHaveBeenCalled();
  });

  it("returns a silent access token and honors forceRefresh", async () => {
    mocks.getAllAccounts.mockResolvedValue([accountInfo()]);
    mocks.acquireTokenSilent.mockResolvedValue(authenticationResult());
    const auth = new AuthManager(loadConfig({}));

    const context = await auth.getAccessContext({ forceRefresh: true });

    expect(context.accessToken).toBe("silent-token");
    expect(context.tenantId).toBe(TENANT_ID);
    expect(context.principalId).toBe("22222222-2222-4222-8222-222222222222");
    expect(mocks.acquireTokenSilent).toHaveBeenCalledWith(
      expect.objectContaining({ forceRefresh: true }),
    );
  });

  it("refuses to sign in interactively when tool calls disallow it", async () => {
    mocks.getAllAccounts.mockResolvedValue([]);
    const auth = new AuthManager(loadConfig({}));

    await expect(
      auth.getAccessContext({ allowInteractive: false }),
    ).rejects.toThrow(/login.*IAC_MCP_AUTO_SIGN_IN/s);

    expect(mocks.acquireTokenInteractive).not.toHaveBeenCalled();
  });

  it("warns on stderr before opening an interactive browser from a tool call", async () => {
    vi.stubEnv("DISPLAY", ":0");
    mocks.getAllAccounts.mockResolvedValue([]);
    mocks.acquireTokenInteractive.mockResolvedValue(
      authenticationResult({ accessToken: "interactive-token" }),
    );
    const auth = new AuthManager(loadConfig({}));

    const context = await auth.getAccessContext({ allowInteractive: true });

    expect(context.accessToken).toBe("interactive-token");
    expect(warnSpy).toHaveBeenCalledWith(
      expect.stringMatching(/interactive Microsoft sign-in/i),
    );
  });
});
