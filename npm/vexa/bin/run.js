"use strict";

const { spawnSync } = require("child_process");
const path = require("path");

const PLATFORM_PACKAGES = {
  "linux-x64": "@vexasec/vexa-linux-x64",
  "linux-arm64": "@vexasec/vexa-linux-arm64",
  "darwin-x64": "@vexasec/vexa-darwin-x64",
  "darwin-arm64": "@vexasec/vexa-darwin-arm64",
  "win32-x64": "@vexasec/vexa-win32-x64",
};

const ROOT_COMMANDS = new Set(["auth", "doctor", "usage", "db", "version"]);

function resolveForwardArgs(namespace, userArgs) {
  if (!namespace) {
    return userArgs;
  }
  if (userArgs.length === 0) {
    return [namespace, "--help"];
  }
  const first = userArgs[0];
  if (first === "--version" || first === "-V") {
    return ["--version"];
  }
  if (first === "--help" || first === "-h") {
    return [namespace, "--help"];
  }
  if (first === "mcp-server" || (namespace === "sca" && first === "mcp")) {
    return ["mcp", ...userArgs.slice(1)];
  }
  if (ROOT_COMMANDS.has(first)) {
    return userArgs;
  }
  return [namespace, ...userArgs];
}

function runVexa(namespace = null, deprecatedAlias = null) {
  const key = `${process.platform}-${process.arch}`;
  const pkg = PLATFORM_PACKAGES[key];
  if (!pkg) {
    console.error(
      `Unsupported platform: ${process.platform} (${process.arch}). ` +
        `Build from source with: cargo install --git https://github.com/noviqtechnologies/vexa vexa-cli`
    );
    process.exit(1);
  }

  const exe = process.platform === "win32" ? "vexa.exe" : "vexa";
  let binPath;
  try {
    binPath = require.resolve(`${pkg}/bin/${exe}`);
  } catch {
    console.error(
      `Missing prebuilt binary package ${pkg}. ` +
        `If you installed with --no-optional, reinstall without --no-optional.`
    );
    process.exit(1);
  }

  if (
    deprecatedAlias &&
    process.stderr.isTTY &&
    process.env.VEXA_NO_DEPRECATION !== "1"
  ) {
    console.error(
      `[deprecated] '${deprecatedAlias}' is deprecated; use 'vexa ${namespace}' instead.`
    );
  }

  const forwardedArgs = resolveForwardArgs(namespace, process.argv.slice(2));
  const result = spawnSync(path.resolve(binPath), forwardedArgs, {
    stdio: "inherit",
  });

  if (result.error) {
    console.error(`Failed to launch vexa: ${result.error.message}`);
    process.exit(1);
  }

  process.exit(result.status ?? 1);
}

module.exports = { runVexa, resolveForwardArgs };
