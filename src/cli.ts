import { AuthManager, type LoginMethod } from "./auth/auth-manager.js";
import { loadConfig } from "./config.js";
import { redactSensitiveText } from "./security/sanitize.js";

export interface CliDependencies {
  readonly auth?: Pick<AuthManager, "login" | "logout" | "getStatus">;
}

export const CLI_USAGE =
  "Usage: intune-assignment-checker-mcp [login [--device-code] | logout | status | --version]\n";

export async function runCli(
  args: readonly string[],
  dependencies: CliDependencies = {},
): Promise<number> {
  const command = args[0];
  const auth = dependencies.auth ?? new AuthManager(loadConfig());

  try {
    if (command === "login") {
      const method: LoginMethod = args.includes("--device-code")
        ? "deviceCode"
        : "browser";
      const result = await auth.login(method, (response) => {
        process.stderr.write(`${response.message}\n`);
      });
      process.stdout.write(
        `Connected to tenant ${result.tenantId} as ${result.account?.username ?? "(unknown)"}.\n`,
      );
      return 0;
    }

    if (command === "logout") {
      const count = await auth.logout();
      process.stdout.write(`Removed ${count} cached Microsoft account(s).\n`);
      return 0;
    }

    if (command === "status") {
      const status = await auth.getStatus();
      process.stdout.write(`${JSON.stringify(status, null, 2)}\n`);
      return status.state === "connected" ? 0 : 1;
    }

    process.stderr.write(CLI_USAGE);
    return 2;
  } catch (error: unknown) {
    process.stderr.write(`${redactSensitiveText(error)}\n`);
    return 1;
  }
}
