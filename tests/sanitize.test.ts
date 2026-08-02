import { describe, expect, it } from "vitest";

import {
  redactSensitiveText,
  sanitizeGraphText,
} from "../src/security/sanitize.js";

describe("Graph text sanitization", () => {
  it("removes control, zero-width, and bidirectional override characters", () => {
    expect(
      sanitizeGraphText("safe\u0000\u0085\u200b\u202eevil\u2066text"),
    ).toBe("safe evil text");
  });

  it("redacts authorization codes without redacting ordinary error codes", () => {
    expect(
      redactSensitiveText("code=BadRequest authorization_code=secret"),
    ).toBe("code=BadRequest [REDACTED]");
  });

  it("neutralizes control characters in unexpected error logs", () => {
    expect(redactSensitiveText("first line\nforged line\u202e")).toBe(
      "first line forged line",
    );
  });
});
