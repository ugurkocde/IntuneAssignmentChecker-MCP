#!/usr/bin/env node

import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";

import { runCli } from "./cli.js";
import { loadConfig } from "./config.js";
import { logger } from "./logger.js";
import { packageVersion } from "./package-metadata.js";
import { redactSensitiveText } from "./security/sanitize.js";
import { createMcpServer } from "./server.js";

async function main(): Promise<void> {
  const command = process.argv[2];

  if (command === "--version" || command === "-v") {
    process.stdout.write(`${packageVersion}\n`);
    return;
  }

  if (["login", "logout", "status"].includes(command ?? "")) {
    process.exitCode = await runCli(process.argv.slice(2));
    return;
  }

  const config = loadConfig();
  const server = createMcpServer({ config });
  const transport = new StdioServerTransport();
  await server.connect(transport);
  logger.info(
    `intune-assignment-checker-mcp v${packageVersion} listening on stdio (autoSignIn=${config.autoSignIn}, tenant=${config.tenantId}, logLevel=${process.env.IAC_MCP_LOG_LEVEL ?? "info"})`,
  );

  const shutdown = async () => {
    await server.close();
    process.exitCode = 0;
  };
  const handleShutdown = () => {
    void shutdown().catch((error: unknown) => {
      logger.error(
        `Intune Assignment Checker MCP shutdown failed: ${redactSensitiveText(error)}`,
      );
      process.exitCode = 1;
    });
  };
  process.once("SIGINT", handleShutdown);
  process.once("SIGTERM", handleShutdown);
}

main().catch((error: unknown) => {
  // stdout is reserved for MCP JSON-RPC framing.
  process.stderr.write(
    `Intune Assignment Checker MCP failed: ${redactSensitiveText(error)}\n`,
  );
  process.exitCode = 1;
});
