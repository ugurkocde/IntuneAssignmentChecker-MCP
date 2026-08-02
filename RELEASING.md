# Releasing to npm

The `Publish npm package` GitHub Actions workflow is the only supported release
path. It verifies the package, checks that the release tag matches the version,
and publishes a public package with npm provenance.

## First publication

The npm package must exist before npm Trusted Publishing can be configured.
Create a granular npm access token that:

- has read and write access to `intune-assignment-checker-mcp`;
- expires as soon as practical; and
- has **Bypass two-factor authentication** enabled for non-interactive CI.

Store the token as the `NPM_TOKEN` Actions secret in
`ugurkocde/IntuneAssignmentChecker-MCP`. Do not place it in a file, command-line
argument, issue, pull request, workflow input, or chat message.

Then:

1. Update `version` in both `package.json` and `package-lock.json`.
2. Merge the reviewed release commit to `main` and wait for all checks.
3. Publish a GitHub Release with tag `v<version>` targeting that commit.
4. Wait for the `Publish npm package` workflow to finish successfully.
5. Verify the package through a clean `npx` invocation.

The workflow can be rerun manually with an existing release tag if GitHub's
release event is unavailable. npm versions are immutable, so an already
published version cannot be overwritten.

## Remove the long-lived token

After the first package version exists, configure its npm Trusted Publisher:

- Provider: GitHub Actions
- Organization or user: `ugurkocde`
- Repository: `IntuneAssignmentChecker-MCP`
- Workflow filename: `publish-npm.yml`
- Allowed action: `npm publish`

The workflow already grants `id-token: write` and uses a supported npm CLI on a
GitHub-hosted runner. Once one OIDC publication succeeds, delete the
`NPM_TOKEN` repository secret and revoke the npm access token. Future releases
will use short-lived, workflow-specific credentials.
