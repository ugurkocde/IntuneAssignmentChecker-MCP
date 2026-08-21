import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

export const packageVersion = (
  require("../package.json") as { readonly version: string }
).version;

export const packageName = (
  require("../package.json") as { readonly name: string }
).name;
