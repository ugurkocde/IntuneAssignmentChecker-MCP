import { afterEach, describe, expect, it, vi } from "vitest";

import { CLI_USAGE, runCli } from "../src/cli.js";
import type { PublicConnectionStatus } from "../src/auth/auth-manager.js";

function connectedStatus(): PublicConnectionStatus {
  return {
    state: "connected",
    tenantId: "11111111-1111-4111-8111-111111111111",
    accountUsername: "administrator@example.test",
    accountName: "Administrator",
    grantedScopes: ["DeviceManagementConfiguration.Read.All"],
    requestedScopes: [],
    cacheBackend: "memory",
    cacheProtected: false,
    autoSignIn: true,
    message: "Connected.",
  };
}

function captureOutput() {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const stdoutSpy = vi
    .spyOn(process.stdout, "write")
    .mockImplementation((chunk) => {
      stdout.push(String(chunk));
      return true;
    });
  const stderrSpy = vi
    .spyOn(process.stderr, "write")
    .mockImplementation((chunk) => {
      stderr.push(String(chunk));
      return true;
    });
  return {
    stdout,
    stderr,
    restore: () => {
      stdoutSpy.mockRestore();
      stderrSpy.mockRestore();
    },
  };
}

describe("runCli", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("prints usage and exits with code 2 for unknown commands", async () => {
    const output = captureOutput();
    try {
      const exitCode = await runCli(["bogus"]);
      expect(exitCode).toBe(2);
      expect(output.stderr.join("")).toBe(CLI_USAGE);
    } finally {
      output.restore();
    }
  });

  it("exits with code 0 when the connection status is connected", async () => {
    const output = captureOutput();
    try {
      const auth = {
        getStatus: vi.fn().mockResolvedValue(connectedStatus()),
        login: vi.fn(),
        logout: vi.fn(),
      };
      const exitCode = await runCli(["status"], { auth });
      expect(exitCode).toBe(0);
      expect(JSON.parse(output.stdout.join(""))).toMatchObject({
        state: "connected",
      });
    } finally {
      output.restore();
    }
  });

  it("exits with code 1 when the connection is not established", async () => {
    const output = captureOutput();
    try {
      const auth = {
        getStatus: vi
          .fn()
          .mockResolvedValue({ ...connectedStatus(), state: "error" }),
        login: vi.fn(),
        logout: vi.fn(),
      };
      const exitCode = await runCli(["status"], { auth });
      expect(exitCode).toBe(1);
    } finally {
      output.restore();
    }
  });

  it("reports the number of removed accounts on logout", async () => {
    const output = captureOutput();
    try {
      const auth = {
        getStatus: vi.fn(),
        login: vi.fn(),
        logout: vi.fn().mockResolvedValue(2),
      };
      const exitCode = await runCli(["logout"], { auth });
      expect(exitCode).toBe(0);
      expect(output.stdout.join("")).toContain("2");
    } finally {
      output.restore();
    }
  });

  it("passes the device-code method through to login", async () => {
    const output = captureOutput();
    try {
      const auth = {
        getStatus: vi.fn(),
        login: vi
          .fn()
          .mockImplementation((_method: unknown, callback?: unknown) => {
            (callback as (response: unknown) => void)({
              message: "Enter the code A1B2C3",
            });
            return Promise.resolve({
              tenantId: "11111111-1111-4111-8111-111111111111",
              account: { username: "administrator@example.test" },
            });
          }),
        logout: vi.fn(),
      };
      const exitCode = await runCli(["login", "--device-code"], { auth });
      expect(exitCode).toBe(0);
      expect(auth.login).toHaveBeenCalledWith("deviceCode", expect.anything());
      expect(output.stderr.join("")).toContain("A1B2C3");
      expect(output.stdout.join("")).toContain("administrator@example.test");
    } finally {
      output.restore();
    }
  });

  it("returns code 1 and logs the error when a command fails", async () => {
    const output = captureOutput();
    try {
      const auth = {
        getStatus: vi.fn(),
        login: vi.fn().mockRejectedValue(new Error("sign-in failed")),
        logout: vi.fn(),
      };
      const exitCode = await runCli(["login"], { auth });
      expect(exitCode).toBe(1);
      expect(output.stderr.join("")).toContain("sign-in failed");
    } finally {
      output.restore();
    }
  });
});
