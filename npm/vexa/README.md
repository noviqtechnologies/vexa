# @vexasec/vexa

Prebuilt **Vexa Security Platform** unified CLI (`vexa`) distributed via platform-specific `optionalDependencies` — zero `postinstall` scripts, works with `npm ci --ignore-scripts`.

## Usage

```bash
# Authenticate once for both SCA & Arc
npx @vexasec/vexa auth login

# Vexa SCA
npx @vexasec/vexa sca scan
npx @vexasec/vexa sca wrap npm install lodash

# Vexa Arc
npx @vexasec/vexa arc audit
npx @vexasec/vexa arc ci-report --fail-on high

# Unified MCP server
npx @vexasec/vexa mcp
```

Or install globally:

```bash
npm install -g @vexasec/vexa
vexa --version
vexa --help
```

> Legacy `vexa-sca` and `arc` commands remain available as deprecated forwarding shims during migration.

## Documentation

Full documentation: https://github.com/noviqtechnologies/vexa
