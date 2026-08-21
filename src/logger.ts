const LEVELS = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
} as const;

export type LogLevel = keyof typeof LEVELS;

function configuredLevel(): number {
  const raw = process.env.IAC_MCP_LOG_LEVEL?.trim().toLowerCase();
  if (raw === undefined || raw === "") return LEVELS.info;
  return LEVELS[raw as LogLevel] ?? LEVELS.info;
}

export function log(level: LogLevel, message: string): void {
  if (LEVELS[level] < configuredLevel()) return;
  process.stderr.write(`[iac-mcp:${level}] ${message}\n`);
}

export const logger = {
  debug: (message: string) => log("debug", message),
  info: (message: string) => log("info", message),
  warn: (message: string) => log("warn", message),
  error: (message: string) => log("error", message),
};
