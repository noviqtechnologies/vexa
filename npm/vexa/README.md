# @vexasec/vexa

Prebuilt **Vexa Security Platform** binaries (`vexa-sca` / `vexa` / `sca` and `arc`) distributed via platform-specific `optionalDependencies` — zero `postinstall` scripts, works with `npm ci --ignore-scripts`.

## Usage

```bash
# Vexa SCA
npx @vexasec/vexa scan
npx @vexasec/vexa wrap npm install lodash

# Vexa Arc
npx -p @vexasec/vexa arc audit
npx -p @vexasec/vexa arc ci-report --fail-on high
```

Or install globally:

```bash
npm install -g @vexasec/vexa
vexa-sca --version
arc --version
```

## Documentation

Full documentation: https://github.com/noviqtechnologies/vexa
