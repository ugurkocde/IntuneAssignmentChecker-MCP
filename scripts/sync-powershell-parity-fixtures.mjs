#!/usr/bin/env node

import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";

const checkOnly = process.argv.includes("--check");
const powershellRepository = path.resolve(
  process.env.IAC_POWERSHELL_REPO ?? "../IntuneAssignmentChecker",
);
const sourcePath = path.join(
  powershellRepository,
  "Tests",
  "Parity",
  "assignment-parity.v1.json",
);
const destinationPath = path.resolve(
  "tests/fixtures/powershell-assignment-parity.v1.json",
);

function validateFixture(text) {
  let fixture;
  try {
    fixture = JSON.parse(text);
  } catch (error) {
    throw new Error(
      `The PowerShell parity fixture is not valid JSON: ${error}`,
    );
  }
  if (
    fixture.contractName !== "IntuneAssignmentChecker.McpAssignmentParity" ||
    fixture.contractVersion !== 1 ||
    fixture.graphApiVersion !== "beta" ||
    !Array.isArray(fixture.cases) ||
    fixture.cases.length === 0
  ) {
    throw new Error(
      "The PowerShell parity fixture does not match contract version 1 for Graph beta.",
    );
  }
}

function normalizeLineEndings(text) {
  return text.replace(/\r\n/g, "\n");
}

async function main() {
  let source;
  try {
    source = await readFile(sourcePath, "utf8");
  } catch (error) {
    throw new Error(
      `Could not read ${sourcePath}. Set IAC_POWERSHELL_REPO to the PowerShell repository root. ${error}`,
    );
  }
  validateFixture(source);

  if (checkOnly) {
    let destination;
    try {
      destination = await readFile(destinationPath, "utf8");
    } catch (error) {
      throw new Error(
        `The vendored MCP fixture is missing at ${destinationPath}. Run npm run parity:sync. ${error}`,
      );
    }
    validateFixture(destination);
    if (normalizeLineEndings(source) !== normalizeLineEndings(destination)) {
      throw new Error(
        "PowerShell/MCP parity fixture drift detected. Run npm run parity:sync, update the TypeScript implementation until parity tests pass, and commit both changes.",
      );
    }
    process.stdout.write("PowerShell/MCP parity fixtures are synchronized.\n");
    return;
  }

  await mkdir(path.dirname(destinationPath), { recursive: true });
  await writeFile(destinationPath, normalizeLineEndings(source), "utf8");
  process.stdout.write(`Synchronized ${destinationPath} from ${sourcePath}.\n`);
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : error}\n`);
  process.exitCode = 1;
});
