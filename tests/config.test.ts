import { describe, expect, it } from "vitest";

import { EMBEDDED_CLIENT_ID, loadConfig } from "../src/config.js";

describe("loadConfig", () => {
  it("uses the embedded production public-client ID by default", () => {
    const config = loadConfig({});
    expect(config.clientId).toBe(EMBEDDED_CLIENT_ID);
    expect(config.tenantId).toBe("organizations");
    expect(config.autoSignIn).toBe(true);
  });

  it("accepts a tenant override and browser opt-out", () => {
    const config = loadConfig({
      IAC_MCP_CLIENT_ID: "11111111-1111-4111-8111-111111111111",
      IAC_MCP_TENANT_ID: "22222222-2222-4222-8222-222222222222",
      IAC_MCP_AUTO_SIGN_IN: "false",
    });
    expect(config.clientId).toBe("11111111-1111-4111-8111-111111111111");
    expect(config.tenantId).toBe("22222222-2222-4222-8222-222222222222");
    expect(config.autoSignIn).toBe(false);
  });

  it("rejects URLs and malformed tenant identifiers", () => {
    expect(() =>
      loadConfig({ IAC_MCP_TENANT_ID: "https://evil.example/tenant" }),
    ).toThrow(/tenant/i);
    expect(() =>
      loadConfig({ IAC_MCP_TENANT_ID: "contoso.onmicrosoft.com" }),
    ).toThrow(/tenant GUID/i);
  });

  it("accepts GUID-form identifiers without imposing UUID version bits", () => {
    const config = loadConfig({
      IAC_MCP_CLIENT_ID: "00000000-0000-0000-c000-000000000000",
      IAC_MCP_TENANT_ID: "ffffffff-ffff-ffff-ffff-ffffffffffff",
    });
    expect(config.clientId).toBe("00000000-0000-0000-c000-000000000000");
    expect(config.tenantId).toBe("ffffffff-ffff-ffff-ffff-ffffffffffff");
  });

  it("rejects ambiguous automatic sign-in values", () => {
    expect(() => loadConfig({ IAC_MCP_AUTO_SIGN_IN: "flase" })).toThrow(
      /true\/false/i,
    );
  });
});
