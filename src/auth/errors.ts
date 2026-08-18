export class SignInPendingError extends Error {
  readonly code = "sign_in_pending";

  constructor(
    message = "Microsoft sign-in is pending.",
    readonly deviceCode: { readonly message: string } | null = null,
  ) {
    super(message);
    this.name = "SignInPendingError";
  }
}

export class ConsentRequiredError extends Error {
  readonly code = "consent_required";

  constructor(
    message: string,
    readonly adminConsentUrl: string,
  ) {
    super(message);
    this.name = "ConsentRequiredError";
  }
}

export class AuthRequiredError extends Error {
  readonly code = "auth_required";

  constructor(message = "Microsoft sign-in is required.") {
    super(message);
    this.name = "AuthRequiredError";
  }
}

export class AuthConfigurationError extends Error {
  readonly code = "not_configured";

  constructor(
    message = "The Intune Assignment Checker MCP client ID is not configured.",
  ) {
    super(message);
    this.name = "AuthConfigurationError";
  }
}

export class MultipleAccountsError extends Error {
  readonly code = "multiple_accounts";

  constructor() {
    super(
      "Multiple cached Microsoft accounts are available. Set IAC_MCP_TENANT_ID to a tenant GUID, or run logout and then login to keep one cached account.",
    );
    this.name = "MultipleAccountsError";
  }
}
