const SECRET_PATTERNS = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi,
  /\b(?:access_token|refresh_token|client_secret|authorization_code)\s*[=:]\s*[^\s,&]+/gi,
] as const;

function isUnsafeFormatCharacter(code: number): boolean {
  return (
    code === 0x200b ||
    code === 0x200e ||
    code === 0x200f ||
    (code >= 0x202a && code <= 0x202e) ||
    (code >= 0x2066 && code <= 0x2069)
  );
}

export function sanitizeGraphText(
  value: unknown,
  maximumLength = 512,
): string | null {
  if (typeof value !== "string") return null;
  const withoutControls = Array.from(value, (character) => {
    const code = character.codePointAt(0) ?? 0;
    return (code >= 0 && code <= 8) ||
      code === 11 ||
      code === 12 ||
      (code >= 14 && code <= 31) ||
      (code >= 127 && code <= 159) ||
      isUnsafeFormatCharacter(code)
      ? " "
      : character;
  }).join("");
  const sanitized = withoutControls.replace(/\s+/g, " ").trim();
  if (sanitized.length === 0) return null;
  return sanitized.slice(0, maximumLength);
}

export function redactSensitiveText(value: unknown): string {
  let text = value instanceof Error ? value.message : String(value);
  for (const pattern of SECRET_PATTERNS) {
    text = text.replace(pattern, "[REDACTED]");
  }
  return sanitizeGraphText(text, 1_000) ?? "Unknown error";
}

export function quoteUntrusted(value: string | null): string {
  if (value === null) return "(unnamed)";
  return `“${value.replace(/[“”]/g, '"')}”`;
}
