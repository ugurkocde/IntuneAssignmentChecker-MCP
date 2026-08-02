import type { AuthenticationResult } from "@azure/msal-node";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  acquireTokenInteractive:
    vi.fn<(request: unknown) => Promise<AuthenticationResult>>(),
}));

vi.mock("@azure/msal-node", () => ({
  InteractionRequiredAuthError: class InteractionRequiredAuthError extends Error {},
  PublicClientApplication: class PublicClientApplication {
    acquireTokenInteractive(request: unknown) {
      return mocks.acquireTokenInteractive(request);
    }

    getAllAccounts() {
      return Promise.resolve([]);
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

describe("AuthManager", () => {
  beforeEach(() => {
    mocks.acquireTokenInteractive.mockReset();
  });

  it("starts a fresh interactive sign-in after a previous attempt times out", async () => {
    const successfulResult = {
      accessToken: "test-token",
      tenantId: "11111111-1111-4111-8111-111111111111",
      account: {
        localAccountId: "22222222-2222-4222-8222-222222222222",
        username: "administrator@example.test",
      },
      scopes: [],
      expiresOn: null,
    } as unknown as AuthenticationResult;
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
});
