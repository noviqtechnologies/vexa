# Vexa ARC — 1-Page Data-Flow & Residency Brief

**Product:** Vexa ARC (`C:\vexa`, Apache-2.0)  
**Optional Control Plane:** Vexa Cloud (`C:\vexa-sca-cloud`, Proprietary)  
**Audience:** Security reviewers, AppSec leads, and IT/procurement teams evaluating a local trial

---

## 1. What Stays on the Developer Workstation (Default / Local-Only Mode)

When running `vexa arc audit`, `vexa arc init`, local IDE hooks, or `vexa arc protect stdio` **without** connecting to Vexa Cloud:
- **Zero account required.**
- **Zero upload** of source code, raw prompts, file contents, database rows, full tool arguments, or unredacted secrets.
- Audit events, session taint DAG state, and `.arc/policy.json` remain strictly on the local filesystem.

---

## 2. Separate Data Flows You Must Review Independently

Local execution of Vexa ARC **does not** control every data flow on a developer workstation:
1. **Coding Agent → LLM Provider Traffic:** Claude Code, Cursor, and GitHub Copilot send prompts and context directly to their configured model endpoints under their own terms and residency settings.
2. **Optional Vexa Cloud Sync (Opt-in via `vexa auth login` / `vexa arc setup`):** When enabled, ARC transmits **metadata only** (install ID, host type, action class, rule ID, decision outcome, taint flags, policy revision hash, redacted findings, and AI-BOM metadata). Raw source code, raw prompts, and unredacted secrets are excluded.
3. **Package / Advisory Updates & Releases:** Binary installs, npm updates, and optional advisory feed checks fetch from published distribution endpoints.
4. **Support & Identity:** Auth sessions, billing (Stripe), and support tickets are processed by the optional cloud platform when used.

---

## 3. Compliance Note (No Blanket Claims)

- Vexa ARC is **not** claiming *"PDPL Certified"*, *"SDAIA Approved"*, or *"NCA ECC Compliant."*
- Under **UAE Federal Decree-Law No. 45/2021 (PDPL)** and **Saudi PDPL**, cross-border transfers are governed by regulatory conditions rather than blanket bans on every transfer. **Saudi NCA ECC-2:2024** applies to government agencies and entities owning, operating, or hosting critical national infrastructure (CNI).
- Use this brief as technical input for your **own jurisdiction-specific legal and security review**.
