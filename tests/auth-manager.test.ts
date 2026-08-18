import type { AccountInfo, AuthenticationResult } from "@azure/msal-node";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  acquireTokenInteractive:
    vi.fn<(request: unknown) => Promise<AuthenticationResult>>(),
  acquireTokenByDeviceCode:
    vi.fn<(request: unknown) => Promise<AuthenticationResult | null>>(),
  acquireTokenSilent:
    vi.fn<(request: unknown) => Promise<AuthenticationResult>>(),
  getAllAccounts: vi.fn<() => Promise<AccountInfo[]>>(),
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

    acquireTokenByDeviceCode(request: unknown) {
      return mocks.acquireTokenByDeviceCode(request);
    }

    getAllAccounts() {
      return mocks.getAllAccounts();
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

import { InteractionRequiredAuthError } from "@azure/msal-node";

import { AuthManager } from "../src/auth/auth-manager.js";
import {
  ConsentRequiredError,
  SignInPendingError,
} from "../src/auth/errors.js";
import { loadConfig } from "../src/config.js";

const account = {
  homeAccountId: "home-account",
  environment: "login.example.test",
  tenantId: "11111111-1111-4111-8111-111111111111",
  localAccountId: "22222222-2222-4222-8222-222222222222",
  username: "administrator@example.test",
} as AccountInfo;

const successfulResult = {
  accessToken: "test-token",
  tenantId: account.tenantId,
  account,
  scopes: [],
  expiresOn: null,
} as unknown as AuthenticationResult;

function deferred<T>(): {
  readonly promise: Promise<T>;
  readonly resolve: (value: T) => void;
  readonly reject: (reason: unknown) => void;
} {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

describe("AuthManager", () => {
  beforeEach(() => {
    mocks.acquireTokenInteractive.mockReset();
    mocks.acquireTokenByDeviceCode.mockReset();
    mocks.acquireTokenSilent.mockReset();
    mocks.getAllAccounts.mockReset().mockResolvedValue([]);
    vi.stubEnv("DISPLAY", ":99");
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("starts a fresh interactive sign-in after a previous attempt times out", async () => {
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

  it("starts one background browser flow and reports subsequent calls as pending", async () => {
    const interactive = deferred<AuthenticationResult>();
    mocks.getAllAccounts.mockResolvedValue([account]);
    mocks.acquireTokenSilent.mockRejectedValue(
      new InteractionRequiredAuthError(
        "interaction_required",
        "test-correlation",
      ),
    );
    mocks.acquireTokenInteractive.mockReturnValue(interactive.promise);
    const auth = new AuthManager(loadConfig({}));

    const firstError = await auth
      .getAccessContext()
      .catch((error: unknown) => error);
    expect(firstError).toBeInstanceOf(SignInPendingError);
    if (!(firstError instanceof SignInPendingError)) {
      throw new Error("Expected sign-in to be pending.");
    }
    expect(firstError.message).toMatch(/opened in your browser/i);

    const secondError = await auth
      .getAccessContext()
      .catch((error: unknown) => error);
    expect(secondError).toBeInstanceOf(SignInPendingError);
    if (!(secondError instanceof SignInPendingError)) {
      throw new Error("Expected sign-in to remain pending.");
    }
    expect(secondError.message).toMatch(/already in progress/i);

    expect(mocks.acquireTokenInteractive).toHaveBeenCalledTimes(1);
    interactive.resolve(successfulResult);
    await interactive.promise;
  });

  it("returns a silent access context after background sign-in completes", async () => {
    const interactive = deferred<AuthenticationResult>();
    mocks.getAllAccounts.mockResolvedValue([account]);
    mocks.acquireTokenSilent
      .mockRejectedValueOnce(
        new InteractionRequiredAuthError(
          "interaction_required",
          "test-correlation",
        ),
      )
      .mockResolvedValueOnce(successfulResult);
    mocks.acquireTokenInteractive.mockReturnValue(interactive.promise);
    const auth = new AuthManager(loadConfig({}));

    await expect(auth.getAccessContext()).rejects.toBeInstanceOf(
      SignInPendingError,
    );
    interactive.resolve(successfulResult);
    await new Promise<void>((resolve) => setImmediate(resolve));

    await expect(auth.getAccessContext()).resolves.toMatchObject({
      accessToken: "test-token",
      tenantId: account.tenantId,
      principalId: account.localAccountId,
    });
    expect(mocks.acquireTokenInteractive).toHaveBeenCalledTimes(1);
    expect(mocks.acquireTokenSilent).toHaveBeenCalledTimes(2);
  });

  it("starts a fresh background flow and reports the previous failure", async () => {
    const retry = deferred<AuthenticationResult>();
    mocks.getAllAccounts.mockResolvedValue([account]);
    mocks.acquireTokenSilent.mockRejectedValue(
      new InteractionRequiredAuthError(
        "interaction_required",
        "test-correlation",
      ),
    );
    mocks.acquireTokenInteractive
      .mockRejectedValueOnce(
        new Error(
          "The browser callback was closed. access_token=test-secret-token",
        ),
      )
      .mockReturnValueOnce(retry.promise);
    const auth = new AuthManager(loadConfig({}));

    await expect(auth.getAccessContext()).rejects.toBeInstanceOf(
      SignInPendingError,
    );
    await new Promise<void>((resolve) => setImmediate(resolve));

    const retryError = await auth
      .getAccessContext()
      .catch((error: unknown) => error);
    expect(retryError).toBeInstanceOf(SignInPendingError);
    if (!(retryError instanceof SignInPendingError)) {
      throw new Error("Expected a fresh sign-in attempt.");
    }
    expect(retryError.message).toMatch(
      /previous attempt failed: The browser callback was closed/i,
    );
    expect(retryError.message).toContain("[REDACTED]");
    expect(retryError.message).not.toContain("test-secret-token");
    expect(mocks.acquireTokenInteractive).toHaveBeenCalledTimes(2);
    retry.resolve(successfulResult);
    await retry.promise;
  });

  it("reports sign_in_pending while the browser flow is in flight", async () => {
    const interactive = deferred<AuthenticationResult>();
    mocks.acquireTokenInteractive.mockReturnValue(interactive.promise);
    const auth = new AuthManager(loadConfig({}));

    await expect(auth.getAccessContext()).rejects.toBeInstanceOf(
      SignInPendingError,
    );

    const status = await auth.getStatus();
    expect(status.state).toBe("sign_in_pending");
    expect(status.message).toMatch(/complete it in the browser/i);
    interactive.resolve(successfulResult);
    await interactive.promise;
  });

  it.each([
    {
      tenantId: "33333333-3333-4333-8333-333333333333",
      expectedTenant: "33333333-3333-4333-8333-333333333333",
    },
    {
      tenantId: "organizations",
      expectedTenant: "{your-tenant-id}",
    },
  ])(
    "reports consent failure once for tenant $tenantId before retrying",
    async ({ tenantId, expectedTenant }) => {
      const retry = deferred<AuthenticationResult>();
      mocks.acquireTokenInteractive
        .mockRejectedValueOnce(
          new Error(
            "AADSTS65001: The user or administrator has not consented.",
          ),
        )
        .mockReturnValueOnce(retry.promise);
      const config = loadConfig({ IAC_MCP_TENANT_ID: tenantId });
      const auth = new AuthManager(config);

      await expect(auth.getAccessContext()).rejects.toBeInstanceOf(
        SignInPendingError,
      );
      await new Promise<void>((resolve) => setImmediate(resolve));

      const consentError = await auth
        .getAccessContext()
        .catch((error: unknown) => error);
      expect(consentError).toBeInstanceOf(ConsentRequiredError);
      if (!(consentError instanceof ConsentRequiredError)) {
        throw new Error("Expected administrator consent guidance.");
      }
      expect(consentError.adminConsentUrl).toBe(
        `https://login.microsoftonline.com/${expectedTenant}/adminconsent?client_id=${config.clientId}`,
      );
      expect(consentError.message).toContain(
        "DeviceManagementConfiguration.Read.All",
      );
      if (tenantId === "organizations") {
        expect(consentError.message).toMatch(/replace.*tenant ID/i);
      }
      expect(mocks.acquireTokenInteractive).toHaveBeenCalledTimes(1);

      await expect(auth.getAccessContext()).rejects.toBeInstanceOf(
        SignInPendingError,
      );
      expect(mocks.acquireTokenInteractive).toHaveBeenCalledTimes(2);
      retry.resolve(successfulResult);
      await retry.promise;
    },
  );

  it("starts one device-code flow in headless sessions and reuses its instructions", async () => {
    vi.stubEnv("DISPLAY", "");
    vi.stubEnv("WAYLAND_DISPLAY", "");
    vi.stubEnv("WSL_DISTRO_NAME", "");
    const deviceFlow = deferred<AuthenticationResult | null>();
    const deviceCodeMessage =
      "Open https://microsoft.com/devicelogin and enter code ABCD-EFGH.";
    mocks.acquireTokenByDeviceCode.mockImplementation((request) => {
      const callback = (
        request as {
          readonly deviceCodeCallback: (response: {
            readonly message: string;
          }) => void;
        }
      ).deviceCodeCallback;
      callback({ message: deviceCodeMessage });
      return deviceFlow.promise;
    });
    const auth = new AuthManager(loadConfig({}));

    const firstError = await auth
      .getAccessContext()
      .catch((error: unknown) => error);
    expect(firstError).toBeInstanceOf(SignInPendingError);
    if (!(firstError instanceof SignInPendingError)) {
      throw new Error("Expected device-code sign-in to be pending.");
    }
    expect(firstError.message).toContain(deviceCodeMessage);
    expect(firstError.deviceCode).toEqual({ message: deviceCodeMessage });

    const status = await auth.getStatus();
    expect(status.state).toBe("sign_in_pending");
    expect(status.message).toContain(deviceCodeMessage);

    const secondError = await auth
      .getAccessContext()
      .catch((error: unknown) => error);
    expect(secondError).toBeInstanceOf(SignInPendingError);
    if (!(secondError instanceof SignInPendingError)) {
      throw new Error("Expected the device-code flow to remain pending.");
    }
    expect(secondError.message).toContain(deviceCodeMessage);
    expect(secondError.deviceCode).toEqual({ message: deviceCodeMessage });
    expect(mocks.acquireTokenByDeviceCode).toHaveBeenCalledTimes(1);

    deviceFlow.resolve(successfulResult);
    await new Promise<void>((resolve) => setImmediate(resolve));
    mocks.getAllAccounts.mockResolvedValue([account]);
    mocks.acquireTokenSilent.mockResolvedValue(successfulResult);

    await expect(auth.getAccessContext()).resolves.toMatchObject({
      accessToken: "test-token",
      principalId: account.localAccountId,
    });
    expect(mocks.acquireTokenByDeviceCode).toHaveBeenCalledTimes(1);
  });

  it("reports a previous device-code failure while starting a fresh flow", async () => {
    vi.stubEnv("DISPLAY", "");
    vi.stubEnv("WAYLAND_DISPLAY", "");
    vi.stubEnv("WSL_DISTRO_NAME", "");
    const retry = deferred<AuthenticationResult | null>();
    const retryMessage =
      "Open https://microsoft.com/devicelogin and enter code IJKL-MNOP.";
    mocks.acquireTokenByDeviceCode
      .mockRejectedValueOnce(
        new Error("Device-code polling failed. access_token=test-secret-token"),
      )
      .mockImplementationOnce((request) => {
        const callback = (
          request as {
            readonly deviceCodeCallback: (response: {
              readonly message: string;
            }) => void;
          }
        ).deviceCodeCallback;
        callback({ message: retryMessage });
        return retry.promise;
      });
    const auth = new AuthManager(loadConfig({}));

    await expect(auth.getAccessContext()).rejects.toBeInstanceOf(
      SignInPendingError,
    );
    await new Promise<void>((resolve) => setImmediate(resolve));

    const retryError = await auth
      .getAccessContext()
      .catch((error: unknown) => error);
    expect(retryError).toBeInstanceOf(SignInPendingError);
    if (!(retryError instanceof SignInPendingError)) {
      throw new Error("Expected a fresh device-code attempt.");
    }
    expect(retryError.message).toMatch(/previous attempt failed/i);
    expect(retryError.message).toContain("[REDACTED]");
    expect(retryError.message).not.toContain("test-secret-token");
    expect(retryError.message).toContain(retryMessage);
    expect(mocks.acquireTokenByDeviceCode).toHaveBeenCalledTimes(2);
    retry.resolve(successfulResult);
    await retry.promise;
  });

  it("keeps the device-code CLI hint when automatic sign-in is disabled", async () => {
    vi.stubEnv("DISPLAY", "");
    vi.stubEnv("WAYLAND_DISPLAY", "");
    vi.stubEnv("WSL_DISTRO_NAME", "");
    const auth = new AuthManager(loadConfig({ IAC_MCP_AUTO_SIGN_IN: "false" }));

    await expect(auth.getAccessContext()).rejects.toThrow(/--device-code/i);
    expect(mocks.acquireTokenByDeviceCode).not.toHaveBeenCalled();
  });

  it("prefers a working silent token over stale consent failure memory", async () => {
    mocks.acquireTokenInteractive.mockRejectedValueOnce(
      new Error("AADSTS65001: The user or administrator has not consented."),
    );
    const auth = new AuthManager(loadConfig({}));

    await expect(auth.getAccessContext()).rejects.toBeInstanceOf(
      SignInPendingError,
    );
    await new Promise<void>((resolve) => setImmediate(resolve));

    mocks.getAllAccounts.mockResolvedValue([account]);
    mocks.acquireTokenSilent.mockResolvedValue(successfulResult);
    await expect(auth.getAccessContext()).resolves.toMatchObject({
      accessToken: "test-token",
      principalId: account.localAccountId,
    });
    expect(mocks.acquireTokenInteractive).toHaveBeenCalledTimes(1);
  });
});
