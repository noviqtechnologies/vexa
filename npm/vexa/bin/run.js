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

function runBinary(binName) {
  const key = `${process.platform}-${process.arch}`;
  const pkg = PLATFORM_PACKAGES[key];
  if (!pkg) {
    console.error(
      `Unsupported platform: ${process.platform} (${process.arch}). ` +
        `Build from source with: cargo install --git https://github.com/noviqtechnologies/vexa`
    );
    process.exit(1);
  }

  const exe = process.platform === "win32" ? `${binName}.exe` : binName;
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

  const result = spawnSync(path.resolve(binPath), process.argv.slice(2), {
    stdio: "inherit",
  });

  if (result.error) {
    console.error(`Failed to launch ${binName}: ${result.error.message}`);
    process.exit(1);
  }

  process.exit(result.status ?? 1);
}

module.exports = { runBinary };
