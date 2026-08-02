import { randomUUID } from "node:crypto";

import type { AppConfig } from "../config.js";
import {
  redactSensitiveText,
  sanitizeGraphText,
} from "../security/sanitize.js";
import {
  GraphBudgetError,
  GraphRequestError,
  InvalidGraphUrlError,
} from "./errors.js";

export const GRAPH_ORIGIN = "https://graph.microsoft.com";
export const GRAPH_BETA_ROOT = `${GRAPH_ORIGIN}/beta`;

export interface GraphPage<T> {
  readonly value: readonly T[];
  readonly nextLink: string | null;
  readonly requestId: string | null;
}

export interface GraphClientOptions {
  readonly accessToken: string;
  readonly config: AppConfig;
  readonly fetchImplementation?: typeof fetch;
  readonly sleep?: (milliseconds: number) => Promise<void>;
  readonly random?: () => number;
}

interface GraphErrorPayload {
  readonly error?: {
    readonly code?: unknown;
    readonly message?: unknown;
    readonly innerError?: {
      readonly requestId?: unknown;
      readonly "request-id"?: unknown;
    };
  };
}

function defaultSleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function parseRetryAfter(value: string | null): number | null {
  if (value === null) return null;
  const seconds = Number.parseInt(value, 10);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1_000);
  const retryDate = Date.parse(value);
  return Number.isNaN(retryDate) ? null : Math.max(0, retryDate - Date.now());
}

function readRequestId(
  response: Response,
  payload?: GraphErrorPayload,
): string | null {
  const header =
    response.headers.get("request-id") ??
    response.headers.get("client-request-id");
  if (header !== null) return sanitizeGraphText(header, 128);
  const inner = payload?.error?.innerError;
  const candidate = inner?.requestId ?? inner?.["request-id"];
  return sanitizeGraphText(candidate, 128);
}

export class GraphBudget {
  private readonly startedAt = Date.now();
  private callCount = 0;
  private pageCount = 0;

  constructor(private readonly config: AppConfig) {}

  beforeCall(): void {
    this.assertTime();
    if (this.callCount >= this.config.graphMaxCalls) {
      throw new GraphBudgetError(
        `The Graph call budget of ${this.config.graphMaxCalls} was reached.`,
      );
    }
    this.callCount += 1;
  }

  beforePage(): void {
    this.assertTime();
    if (this.pageCount >= this.config.graphMaxPages) {
      throw new GraphBudgetError(
        `The Graph page budget of ${this.config.graphMaxPages} was reached.`,
      );
    }
    this.pageCount += 1;
  }

  remainingTimeMs(): number {
    return Math.max(
      1,
      this.config.graphExecutionTimeoutMs - (Date.now() - this.startedAt),
    );
  }

  snapshot(): { calls: number; pages: number; elapsedMs: number } {
    return {
      calls: this.callCount,
      pages: this.pageCount,
      elapsedMs: Date.now() - this.startedAt,
    };
  }

  private assertTime(): void {
    if (Date.now() - this.startedAt >= this.config.graphExecutionTimeoutMs) {
      throw new GraphBudgetError(
        `The Graph execution-time budget of ${this.config.graphExecutionTimeoutMs} ms was reached.`,
      );
    }
  }
}

export class GraphClient {
  readonly budget: GraphBudget;
  private readonly fetchImplementation: typeof fetch;
  private readonly sleep: (milliseconds: number) => Promise<void>;
  private readonly random: () => number;

  constructor(private readonly options: GraphClientOptions) {
    this.budget = new GraphBudget(options.config);
    this.fetchImplementation = options.fetchImplementation ?? fetch;
    this.sleep = options.sleep ?? defaultSleep;
    this.random = options.random ?? Math.random;
  }

  buildUrl(
    internalPath: string,
    query?: Readonly<Record<string, string | number | undefined>>,
  ): URL {
    if (
      !internalPath.startsWith("/") ||
      internalPath.includes("://") ||
      internalPath.includes("?") ||
      internalPath.includes("#")
    ) {
      throw new InvalidGraphUrlError(
        "Graph paths must be internally generated relative paths without a query string.",
      );
    }

    const url = new URL(`${GRAPH_BETA_ROOT}${internalPath}`);
    for (const [key, value] of Object.entries(query ?? {})) {
      if (value !== undefined) url.searchParams.set(key, String(value));
    }
    this.validateUrl(url);
    return url;
  }

  validateNextLink(nextLink: string): URL {
    let url: URL;
    try {
      url = new URL(nextLink);
    } catch {
      throw new InvalidGraphUrlError(
        "Graph returned an invalid continuation URL.",
      );
    }
    this.validateUrl(url);
    return url;
  }

  async getObject<T>(
    internalPath: string,
    query?: Readonly<Record<string, string | number | undefined>>,
  ): Promise<{ value: T; requestId: string | null }> {
    const response = await this.execute(this.buildUrl(internalPath, query));
    const value = (await this.readJson(response)) as T;
    return { value, requestId: readRequestId(response) };
  }

  async getPage<T>(
    target:
      | {
          readonly path: string;
          readonly query?: Readonly<
            Record<string, string | number | undefined>
          >;
        }
      | { readonly nextLink: string },
  ): Promise<GraphPage<T>> {
    this.budget.beforePage();
    const url =
      "nextLink" in target
        ? this.validateNextLink(target.nextLink)
        : this.buildUrl(target.path, target.query);
    const response = await this.execute(url);
    const payload = (await this.readJson(response)) as {
      readonly value?: unknown;
      readonly "@odata.nextLink"?: unknown;
    };
    if (!Array.isArray(payload.value)) {
      throw new GraphRequestError(
        response.status,
        "invalid_response",
        "Microsoft Graph returned a collection without a value array.",
        readRequestId(response),
      );
    }
    const nextLink = payload["@odata.nextLink"];
    if (nextLink !== undefined && typeof nextLink !== "string") {
      throw new InvalidGraphUrlError(
        "Graph returned a non-string continuation URL.",
      );
    }
    if (typeof nextLink === "string") this.validateNextLink(nextLink);
    return {
      value: payload.value as T[],
      nextLink: typeof nextLink === "string" ? nextLink : null,
      requestId: readRequestId(response),
    };
  }

  private validateUrl(url: URL): void {
    if (
      url.protocol !== "https:" ||
      url.hostname !== "graph.microsoft.com" ||
      url.port !== "" ||
      url.username !== "" ||
      url.password !== "" ||
      url.hash !== "" ||
      !(url.pathname === "/beta" || url.pathname.startsWith("/beta/"))
    ) {
      throw new InvalidGraphUrlError(
        "Graph URLs must use https://graph.microsoft.com/beta.",
      );
    }
  }

  private async execute(url: URL): Promise<Response> {
    const maximumAttempts = 4;
    let lastNetworkError: unknown;

    for (let attempt = 0; attempt < maximumAttempts; attempt += 1) {
      this.budget.beforeCall();
      const timeoutMs = Math.min(
        this.options.config.graphRequestTimeoutMs,
        this.budget.remainingTimeMs(),
      );
      try {
        const response = await this.fetchImplementation(url, {
          method: "GET",
          headers: {
            Accept: "application/json",
            Authorization: `Bearer ${this.options.accessToken}`,
            "client-request-id": randomUUID(),
            "return-client-request-id": "true",
          },
          redirect: "manual",
          signal: AbortSignal.timeout(timeoutMs),
        });

        if (response.status >= 300 && response.status < 400) {
          await response.body?.cancel();
          throw new InvalidGraphUrlError(
            "Microsoft Graph redirects are not followed automatically.",
          );
        }

        if (response.ok) return response;

        if (
          (response.status === 429 || response.status >= 500) &&
          attempt + 1 < maximumAttempts
        ) {
          const retryAfter = parseRetryAfter(
            response.headers.get("retry-after"),
          );
          const backoff = Math.min(
            30_000,
            retryAfter ?? 500 * 2 ** attempt + Math.floor(this.random() * 250),
          );
          await response.body?.cancel();
          const retryBudget = this.budget.remainingTimeMs() - 25;
          if (retryBudget <= 0) {
            throw new GraphBudgetError(
              "The Graph execution-time budget was reached before a retry could run.",
            );
          }
          const boundedBackoff = Math.min(backoff, retryBudget);
          await this.sleep(boundedBackoff);
          continue;
        }

        await this.throwGraphError(response);
      } catch (error: unknown) {
        if (
          error instanceof GraphRequestError ||
          error instanceof InvalidGraphUrlError ||
          error instanceof GraphBudgetError
        ) {
          throw error;
        }
        lastNetworkError = error;
        if (attempt + 1 >= maximumAttempts) break;
        const backoff = Math.min(
          500 * 2 ** attempt + Math.floor(this.random() * 250),
          Math.max(0, this.budget.remainingTimeMs() - 25),
        );
        if (backoff <= 0) {
          throw new GraphBudgetError(
            "The Graph execution-time budget was reached before a network retry could run.",
          );
        }
        await this.sleep(backoff);
      }
    }

    throw new GraphRequestError(
      0,
      "network_error",
      redactSensitiveText(
        lastNetworkError ?? "Microsoft Graph could not be reached.",
      ),
      null,
    );
  }

  private async readJson(response: Response): Promise<unknown> {
    const declaredLength = Number.parseInt(
      response.headers.get("content-length") ?? "0",
      10,
    );
    if (
      Number.isFinite(declaredLength) &&
      declaredLength > this.options.config.graphMaxResponseBytes
    ) {
      await response.body?.cancel();
      throw new GraphRequestError(
        response.status,
        "response_too_large",
        "Microsoft Graph returned a response larger than the configured limit.",
        readRequestId(response),
      );
    }

    const text = await this.readBoundedText(response);
    try {
      return JSON.parse(text) as unknown;
    } catch {
      throw new GraphRequestError(
        response.status,
        "invalid_json",
        "Microsoft Graph returned invalid JSON.",
        readRequestId(response),
      );
    }
  }

  private async readBoundedText(response: Response): Promise<string> {
    if (response.body === null) return "";
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let byteCount = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      byteCount += value.byteLength;
      if (byteCount > this.options.config.graphMaxResponseBytes) {
        await reader.cancel();
        throw new GraphRequestError(
          response.status,
          "response_too_large",
          "Microsoft Graph returned a response larger than the configured limit.",
          readRequestId(response),
        );
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))).toString(
      "utf8",
    );
  }

  private async throwGraphError(response: Response): Promise<never> {
    let payload: GraphErrorPayload = {};
    try {
      payload = (await this.readJson(response)) as GraphErrorPayload;
    } catch (error: unknown) {
      if (error instanceof GraphRequestError && error.code === "invalid_json") {
        throw new GraphRequestError(
          response.status,
          `http_${response.status}`,
          `Microsoft Graph returned HTTP ${response.status}.`,
          readRequestId(response),
        );
      }
      throw error;
    }
    const code =
      typeof payload.error?.code === "string"
        ? payload.error.code.slice(0, 128)
        : `http_${response.status}`;
    const message =
      typeof payload.error?.message === "string"
        ? payload.error.message
        : `Microsoft Graph returned HTTP ${response.status}.`;
    throw new GraphRequestError(
      response.status,
      code,
      message,
      readRequestId(response, payload),
    );
  }
}
