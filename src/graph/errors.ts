import { sanitizeGraphText } from "../security/sanitize.js";

export class GraphRequestError extends Error {
  readonly code: string;
  readonly requestId: string | null;

  constructor(
    readonly status: number,
    code: string,
    message: string,
    requestId: string | null,
  ) {
    super(sanitizeGraphText(message, 500) ?? "Microsoft Graph request failed.");
    this.name = "GraphRequestError";
    this.code = sanitizeGraphText(code, 128) ?? `http_${status}`;
    this.requestId = sanitizeGraphText(requestId, 128);
  }

  get isPermissionError(): boolean {
    return this.status === 403;
  }

  get isAuthenticationError(): boolean {
    return this.status === 401;
  }
}

export class GraphBudgetError extends Error {
  readonly code = "execution_budget_reached";

  constructor(message: string) {
    super(message);
    this.name = "GraphBudgetError";
  }
}

export class InvalidGraphUrlError extends Error {
  readonly code = "invalid_graph_url";

  constructor(message: string) {
    super(message);
    this.name = "InvalidGraphUrlError";
  }
}
