import { describe, expect, it, vi } from "vitest";

import { loadConfig } from "../src/config.js";
import { GraphClient } from "../src/graph/client.js";
import { InvalidGraphUrlError } from "../src/graph/errors.js";

const config = loadConfig({});

function client(fetchImplementation: typeof fetch = vi.fn()): GraphClient {
  return new GraphClient({
    accessToken: "test-token",
    config,
    fetchImplementation,
    sleep: () => Promise.resolve(),
    random: () => 0,
  });
}

function clientWithConfig(
  configOverrides: Partial<typeof config>,
  fetchImplementation: typeof fetch = vi.fn(),
): GraphClient {
  return new GraphClient({
    accessToken: "test-token",
    config: { ...config, ...configOverrides },
    fetchImplementation,
    sleep: () => Promise.resolve(),
    random: () => 0,
  });
}

describe("GraphClient URL policy", () => {
  it("constructs only Microsoft Graph beta URLs", () => {
    const url = client().buildUrl("/deviceManagement/configurationPolicies", {
      $select: "id,name",
    });
    expect(url.href).toBe(
      "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies?%24select=id%2Cname",
    );
  });

  it.each([
    "https://graph.microsoft.com/v1.0/users",
    "https://evil.example/beta/users",
    "http://graph.microsoft.com/beta/users",
    "https://graph.microsoft.com.evil.example/beta/users",
  ])("rejects an untrusted nextLink: %s", (nextLink) => {
    expect(() => client().validateNextLink(nextLink)).toThrow(
      InvalidGraphUrlError,
    );
  });

  it("preserves and validates opaque beta nextLinks", async () => {
    const nextLink =
      "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies?%24skiptoken=opaque%2520value";
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({ value: [{ id: "1" }], "@odata.nextLink": nextLink }),
        {
          status: 200,
          headers: { "request-id": "request-1" },
        },
      ),
    );
    const page = await client(fetchMock).getPage<{ id: string }>({
      path: "/deviceManagement/configurationPolicies",
      query: { $top: 1 },
    });
    expect(page.nextLink).toBe(nextLink);
    expect(page.value).toEqual([{ id: "1" }]);
  });

  it("honors throttling retries without following redirects", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: { code: "TooManyRequests" } }), {
          status: 429,
          headers: { "retry-after": "0" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ value: [] }), { status: 200 }),
      );
    const graph = client(fetchMock);
    await expect(
      graph.getPage({ path: "/deviceManagement/configurationPolicies" }),
    ).resolves.toMatchObject({ value: [] });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({ redirect: "manual" });
  });

  it("checks the page budget before issuing another request", async () => {
    const nextLink =
      "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies?%24skiptoken=next";
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ value: [], "@odata.nextLink": nextLink }), {
        status: 200,
      }),
    );
    const graph = clientWithConfig({ graphMaxPages: 1 }, fetchMock);
    const first = await graph.getPage({
      path: "/deviceManagement/configurationPolicies",
    });
    await expect(
      graph.getPage({ nextLink: first.nextLink ?? "" }),
    ).rejects.toThrow(/page budget/i);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("enforces the response-size limit for streamed bodies", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ value: [{ name: "too large" }] }), {
        status: 200,
      }),
    );
    const graph = clientWithConfig({ graphMaxResponseBytes: 8 }, fetchMock);
    await expect(
      graph.getPage({ path: "/deviceManagement/configurationPolicies" }),
    ).rejects.toMatchObject({ code: "response_too_large" });
  });

  it("sanitizes Graph error codes and request IDs before surfacing them", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          error: {
            code: "BadRequest\nforged-log-line",
            message: "Request failed.",
            innerError: { "request-id": "request-1\nforged-log-line" },
          },
        }),
        { status: 400 },
      ),
    );

    await expect(
      client(fetchMock).getPage({
        path: "/deviceManagement/configurationPolicies",
      }),
    ).rejects.toMatchObject({
      code: "BadRequest forged-log-line",
      requestId: "request-1 forged-log-line",
    });
  });

  it("honors HTTP-date Retry-After headers on throttled responses", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: { code: "TooManyRequests" } }), {
          status: 429,
          headers: {
            "retry-after": "Thu, 01 Jan 1970 00:00:00 GMT",
          },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ value: [] }), { status: 200 }),
      );
    await expect(
      client(fetchMock).getPage({
        path: "/deviceManagement/configurationPolicies",
      }),
    ).resolves.toMatchObject({ value: [] });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("retries transient server errors before returning the page", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ error: { code: "InternalServerError" } }),
          { status: 500 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ value: [{ id: "1" }] }), {
          status: 200,
        }),
      );
    await expect(
      client(fetchMock).getPage({
        path: "/deviceManagement/configurationPolicies",
      }),
    ).resolves.toMatchObject({ value: [{ id: "1" }] });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("surfaces a network_error after exhausting network retries", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockRejectedValue(new TypeError("socket hang up"));
    await expect(
      client(fetchMock).getPage({
        path: "/deviceManagement/configurationPolicies",
      }),
    ).rejects.toMatchObject({ code: "network_error", status: 0 });
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it("maps non-JSON success payloads to an invalid_json error", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(
        new Response("<html>gateway timeout</html>", { status: 200 }),
      );
    await expect(
      client(fetchMock).getPage({
        path: "/deviceManagement/configurationPolicies",
      }),
    ).rejects.toMatchObject({ code: "invalid_json" });
  });
});
