#!/usr/bin/env node

import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";

import { runCli } from "./cli.js";
import { loadConfig } from "./config.js";
import { createMcpServer } from "./server.js";
import { redactSensitiveText } from "./security/sanitize.js";

async function main(): Promise<void> {
  const command = process.argv[2];
  if (["login", "logout", "status"].includes(command ?? "")) {
    process.exitCode = await runCli(process.argv.slice(2));
    return;
  }

  const server = createMcpServer({ config: loadConfig() });
  const transport = new StdioServerTransport();
  await server.connect(transport);

  const shutdown = async () => {
    await server.close();
    process.exitCode = 0;
  };
  const handleShutdown = () => {
    void shutdown().catch((error: unknown) => {
      process.stderr.write(
        `Intune Assignment Checker MCP shutdown failed: ${redactSensitiveText(error)}\n`,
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
