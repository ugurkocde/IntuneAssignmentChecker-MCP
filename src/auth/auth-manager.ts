import { chmod, mkdir } from "node:fs/promises";
import { homedir, platform } from "node:os";
import path from "node:path";

import {
  InteractionRequiredAuthError,
  PublicClientApplication,
  type AccountInfo,
  type AuthenticationResult,
  type Configuration,
  type ICachePlugin,
} from "@azure/msal-node";
import open from "open";

import { type AppConfig, CORE_GRAPH_SCOPES, GUID_PATTERN } from "../config.js";
import { redactSensitiveText } from "../security/sanitize.js";
import {
  AuthConfigurationError,
  AuthRequiredError,
  MultipleAccountsError,
  SignInPendingError,
} from "./errors.js";

export type CacheBackend =
  | "windows-dpapi"
  | "macos-keychain"
  | "linux-libsecret"
  | "memory";

export type ConnectionState =
  | "not_configured"
  | "not_authenticated"
  | "sign_in_pending"
  | "connected"
  | "reauthorization_required"
  | "multiple_accounts"
  | "error";

export interface PublicConnectionStatus {
  readonly state: ConnectionState;
  readonly tenantId: string | null;
  readonly accountUsername: string | null;
  readonly accountName: string | null;
  readonly grantedScopes: readonly string[];
  readonly requestedScopes: readonly string[];
  readonly cacheBackend: CacheBackend;
  readonly cacheProtected: boolean;
  readonly autoSignIn: boolean;
  readonly message: string;
}

export interface AccessContext {
  readonly accessToken: string;
  readonly tenantId: string;
  readonly principalId: string;
  readonly accountUsername: string;
  readonly accountName: string | null;
  readonly grantedScopes: readonly string[];
  readonly expiresOn: Date | null;
}

export type LoginMethod = "browser" | "deviceCode";

export interface DeviceCodeMessage {
  readonly message: string;
}

interface InitializedAuth {
  readonly application: PublicClientApplication;
  readonly cacheBackend: CacheBackend;
  readonly cacheProtected: boolean;
  readonly cacheWarning: string | null;
}

function getCacheDirectory(): string {
  if (platform() === "win32") {
    return path.join(
      process.env.LOCALAPPDATA ?? homedir(),
      "IntuneAssignmentChecker",
      "MCP",
    );
  }
  if (platform() === "darwin") {
    return path.join(
      homedir(),
      "Library",
      "Application Support",
      "IntuneAssignmentChecker",
      "MCP",
    );
  }
  return path.join(
    process.env.XDG_CONFIG_HOME ?? path.join(homedir(), ".config"),
    "intune-assignment-checker-mcp",
  );
}

function protectedBackend(): CacheBackend {
  if (platform() === "win32") return "windows-dpapi";
  if (platform() === "darwin") return "macos-keychain";
  return "linux-libsecret";
}

function canOpenInteractiveBrowser(): boolean {
  if (platform() !== "linux") return true;
  if (process.env.WSL_DISTRO_NAME) return true;
  return Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY);
}

function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  message: string,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    timer.unref();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(
          error instanceof Error
            ? error
            : new Error("Authentication failed with a non-error rejection."),
        );
      },
    );
  });
}

function summarizeInteractiveFailure(failure: string): string {
  const codePoints = Array.from(failure);
  const summary =
    codePoints.length <= 300
      ? failure
      : `${codePoints.slice(0, 300).join("")}...`;
  return /[.!?]$/u.test(summary) ? summary : `${summary}.`;
}

export class AuthManager {
  private initialized: Promise<InitializedAuth> | null = null;
  private interactive: Promise<AuthenticationResult> | null = null;
  private interactiveFailure: string | null = null;

  constructor(private readonly config: AppConfig) {}

  async getStatus(): Promise<PublicConnectionStatus> {
    if (this.config.clientId === null) {
      return this.baseStatus(
        "not_configured",
        "Set IAC_MCP_CLIENT_ID to the application ID of the single Intune Assignment Checker MCP registration.",
      );
    }

    try {
      const initialized = await this.initialize();
      if (this.interactive !== null) {
        return this.baseStatus(
          "sign_in_pending",
          "Microsoft sign-in is in progress. Complete it in the browser, then retry the tool call.",
          initialized,
        );
      }
      const account = await this.selectAccount(initialized.application);
      if (account === null) {
        return this.baseStatus(
          "not_authenticated",
          initialized.cacheWarning ??
            "No cached Microsoft sign-in is available. The first assignment tool can open browser sign-in.",
          initialized,
        );
      }

      try {
        const result = await initialized.application.acquireTokenSilent({
          account,
          scopes: [...CORE_GRAPH_SCOPES],
        });
        return this.statusFromResult(result, initialized);
      } catch (error: unknown) {
        if (error instanceof InteractionRequiredAuthError) {
          return this.baseStatus(
            "reauthorization_required",
            "The cached Microsoft connection needs interactive sign-in again.",
            initialized,
            account,
          );
        }
        return this.baseStatus(
          "error",
          `The cached connection could not be checked: ${redactSensitiveText(error)}`,
          initialized,
          account,
        );
      }
    } catch (error: unknown) {
      if (error instanceof MultipleAccountsError) {
        return this.baseStatus("multiple_accounts", error.message);
      }
      return this.baseStatus(
        "error",
        `Authentication initialization failed: ${redactSensitiveText(error)}`,
      );
    }
  }

  async getAccessContext(options?: {
    readonly allowInteractive?: boolean;
  }): Promise<AccessContext> {
    if (this.config.clientId === null) throw new AuthConfigurationError();

    const initialized = await this.initialize();
    const account = await this.selectAccount(initialized.application);
    if (account !== null) {
      try {
        const result = await initialized.application.acquireTokenSilent({
          account,
          scopes: [...CORE_GRAPH_SCOPES],
        });
        return this.toAccessContext(result);
      } catch (error: unknown) {
        if (!(error instanceof InteractionRequiredAuthError)) throw error;
      }
    }

    if (!(options?.allowInteractive ?? this.config.autoSignIn)) {
      throw new AuthRequiredError(
        "Run 'npx -y intune-assignment-checker-mcp@latest login' or enable IAC_MCP_AUTO_SIGN_IN.",
      );
    }

    if (!canOpenInteractiveBrowser()) {
      throw new AuthRequiredError(
        "No desktop browser is available. Run 'npx -y intune-assignment-checker-mcp@latest login --device-code'.",
      );
    }

    const alreadyInProgress = this.interactive !== null;
    const previousFailure = alreadyInProgress ? null : this.interactiveFailure;
    if (!alreadyInProgress) this.interactiveFailure = null;
    void this.startInteractiveSignIn(initialized.application);

    if (alreadyInProgress) {
      throw new SignInPendingError(
        "Microsoft sign-in is already in progress. Complete it in the browser, then retry the tool call.",
      );
    }
    if (previousFailure !== null) {
      throw new SignInPendingError(
        `Microsoft sign-in opened in your browser. The previous attempt failed: ${summarizeInteractiveFailure(previousFailure)} Complete sign-in in the browser, then retry the tool call.`,
      );
    }
    throw new SignInPendingError(
      "Microsoft sign-in opened in your browser. Complete it there, then retry the tool call.",
    );
  }

  async login(
    method: LoginMethod = "browser",
    onDeviceCode?: (response: DeviceCodeMessage) => void,
  ): Promise<AuthenticationResult> {
    if (this.config.clientId === null) throw new AuthConfigurationError();
    const initialized = await this.initialize();

    if (method === "deviceCode") {
      const result = await initialized.application.acquireTokenByDeviceCode({
        scopes: [...CORE_GRAPH_SCOPES],
        deviceCodeCallback: (response) => onDeviceCode?.(response),
      });
      if (result === null)
        throw new AuthRequiredError("Device-code sign-in failed.");
      return result;
    }

    return await this.startInteractiveSignIn(initialized.application);
  }

  private startInteractiveSignIn(
    application: PublicClientApplication,
  ): Promise<AuthenticationResult> {
    if (this.interactive !== null) return this.interactive;

    const acquisition = Promise.resolve().then(() =>
      application.acquireTokenInteractive({
        scopes: [...CORE_GRAPH_SCOPES],
        prompt: "select_account",
        openBrowser: async (url) => {
          await open(url, { wait: false });
        },
        successTemplate:
          "<h1>Intune Assignment Checker connected</h1><p>You can close this window and return to your AI client.</p>",
        errorTemplate:
          "<h1>Intune Assignment Checker could not connect</h1><p>Close this window and retry sign-in from your terminal.</p>",
      }),
    );
    const signIn = withTimeout(
      acquisition,
      this.config.interactiveTimeoutMs,
      "Interactive sign-in timed out. Retry sign-in to open a fresh browser callback.",
    );
    this.interactive = signIn;
    void signIn
      .then(
        () => {
          if (this.interactive !== signIn) return;
          this.interactive = null;
          this.interactiveFailure = null;
        },
        (error: unknown) => {
          if (this.interactive !== signIn) return;
          this.interactive = null;
          this.interactiveFailure = redactSensitiveText(error);
        },
      )
      .catch(() => undefined);
    return signIn;
  }

  async logout(): Promise<number> {
    if (this.config.clientId === null) throw new AuthConfigurationError();
    const { application } = await this.initialize();
    const accounts = await application.getAllAccounts();
    await Promise.all(
      accounts.map((account) => application.signOut({ account })),
    );
    return accounts.length;
  }

  private async initialize(): Promise<InitializedAuth> {
    if (this.initialized !== null) return this.initialized;
    const initialization = this.createApplication();
    this.initialized = initialization;
    try {
      return await initialization;
    } catch (error: unknown) {
      if (this.initialized === initialization) this.initialized = null;
      throw error;
    }
  }

  private async createApplication(): Promise<InitializedAuth> {
    if (this.config.clientId === null) throw new AuthConfigurationError();

    let cachePlugin: ICachePlugin | undefined;
    let cacheBackend: CacheBackend = "memory";
    let cacheProtected = false;
    let cacheWarning: string | null = null;

    try {
      const {
        DataProtectionScope,
        PersistenceCachePlugin,
        PersistenceCreator,
      } = await import("@azure/msal-node-extensions");
      const cacheDirectory = getCacheDirectory();
      await mkdir(cacheDirectory, { recursive: true, mode: 0o700 });
      if (platform() !== "win32") await chmod(cacheDirectory, 0o700);
      const persistence = await PersistenceCreator.createPersistence({
        cachePath: path.join(cacheDirectory, "msal-cache.bin"),
        dataProtectionScope: DataProtectionScope.CurrentUser,
        serviceName: "IntuneAssignmentCheckerMCP",
        accountName: this.config.clientId,
        usePlaintextFileOnLinux: false,
      });
      cachePlugin = new PersistenceCachePlugin(persistence);
      cacheBackend = protectedBackend();
      cacheProtected = true;
    } catch (error: unknown) {
      cacheWarning =
        "OS-protected token persistence is unavailable; this process will use memory-only tokens. " +
        redactSensitiveText(error);
    }

    const configuration: Configuration = {
      auth: {
        clientId: this.config.clientId,
        authority: `https://login.microsoftonline.com/${this.config.tenantId}`,
      },
      system: {
        loggerOptions: {
          piiLoggingEnabled: false,
          loggerCallback: () => undefined,
        },
      },
      ...(cachePlugin === undefined ? {} : { cache: { cachePlugin } }),
    };

    return {
      application: new PublicClientApplication(configuration),
      cacheBackend,
      cacheProtected,
      cacheWarning,
    };
  }

  private async selectAccount(
    application: PublicClientApplication,
  ): Promise<AccountInfo | null> {
    const accounts = await application.getAllAccounts();
    if (accounts.length === 0) return null;

    if (
      this.config.tenantId !== "organizations" &&
      GUID_PATTERN.test(this.config.tenantId)
    ) {
      const matching = accounts.filter(
        (account) =>
          account.tenantId.toLowerCase() === this.config.tenantId.toLowerCase(),
      );
      if (matching.length === 1) return matching[0] ?? null;
      if (matching.length > 1) throw new MultipleAccountsError();
      return null;
    }

    if (accounts.length === 1) return accounts[0] ?? null;
    throw new MultipleAccountsError();
  }

  private toAccessContext(result: AuthenticationResult): AccessContext {
    if (result.account === null || result.accessToken === "") {
      throw new AuthRequiredError(
        "Microsoft sign-in did not return an account token.",
      );
    }
    return {
      accessToken: result.accessToken,
      tenantId: result.tenantId,
      principalId: result.account.localAccountId,
      accountUsername: result.account.username,
      accountName: result.account.name ?? null,
      grantedScopes: result.scopes,
      expiresOn: result.expiresOn,
    };
  }

  private statusFromResult(
    result: AuthenticationResult,
    initialized: InitializedAuth,
  ): PublicConnectionStatus {
    const account = result.account;
    return {
      state: "connected",
      tenantId: result.tenantId,
      accountUsername: account?.username ?? null,
      accountName: account?.name ?? null,
      grantedScopes: result.scopes,
      requestedScopes: CORE_GRAPH_SCOPES,
      cacheBackend: initialized.cacheBackend,
      cacheProtected: initialized.cacheProtected,
      autoSignIn: this.config.autoSignIn,
      message:
        initialized.cacheWarning ??
        "Connected with delegated Microsoft Graph permissions.",
    };
  }

  private baseStatus(
    state: ConnectionState,
    message: string,
    initialized?: InitializedAuth,
    account?: AccountInfo,
  ): PublicConnectionStatus {
    return {
      state,
      tenantId: account?.tenantId ?? null,
      accountUsername: account?.username ?? null,
      accountName: account?.name ?? null,
      grantedScopes: [],
      requestedScopes: CORE_GRAPH_SCOPES,
      cacheBackend: initialized?.cacheBackend ?? "memory",
      cacheProtected: initialized?.cacheProtected ?? false,
      autoSignIn: this.config.autoSignIn,
      message,
    };
  }
}
