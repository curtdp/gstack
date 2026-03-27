# Security Audit Report — gstack

**Date:** 2026-03-27
**Scope:** Full codebase (`browse/`, `supabase/`, `scripts/`, `bin/`, skill templates)
**Overall Rating:** 8/10 — Mature security posture with no critical vulnerabilities

---

## Executive Summary

The gstack project demonstrates strong security-by-design principles. The headless browser CLI (`browse/`) is the highest-risk component and is well-defended with localhost-only binding, cryptographic auth tokens, comprehensive URL/path validation, and Playwright sandboxing. No critical or high-severity vulnerabilities were found.

**Findings:** 0 Critical | 0 High | 3 Medium | 4 Low | 6 Informational

---

## Architecture Security Overview

| Component | Risk Profile | Key Controls |
|-----------|-------------|--------------|
| browse/ CLI + daemon | High (browser automation) | localhost binding, UUID token auth, URL/path validation, 0o600 state file |
| Supabase edge functions | Medium (public endpoints) | Input validation, field truncation, RLS policies |
| Skill templates | Low (prompt docs) | No code execution, no secrets |
| Telemetry pipeline | Low (local-first) | Opt-in sync, anonymous data, INSERT-only RLS |

---

## Findings

### MEDIUM Severity

#### M1. Supabase RLS Policies Allow Unrestricted SELECT on Telemetry

**File:** `supabase/migrations/001_telemetry.sql:49,53,59`

All three tables (`telemetry_events`, `installations`, `update_checks`) have `anon_select` policies with `USING (true)`, meaning anyone with the public anon key can read **all** telemetry data.

While the data is designed to be anonymous, the `session_id` and `installation_id` fields could be used to fingerprint usage patterns of specific installations over time.

**Recommendation:** Remove the `anon_select` policies or restrict SELECT to service-role only. The `community-pulse` edge function already uses the service-role key, so public SELECT is unnecessary.

```sql
-- Remove these:
DROP POLICY "anon_select" ON telemetry_events;
DROP POLICY "anon_select" ON installations;
DROP POLICY "anon_select" ON update_checks;
```

#### M2. Telemetry Ingest Uses Service-Role Key (Over-Privileged)

**File:** `supabase/functions/telemetry-ingest/index.ts:46-49`

The telemetry-ingest function creates a Supabase client with `SUPABASE_SERVICE_ROLE_KEY`, which bypasses all RLS policies. Since the only operations are INSERT and UPSERT on specific tables, the anon key with proper RLS would be sufficient and safer.

If the service-role key is leaked (e.g., through Supabase dashboard misconfiguration), an attacker could DELETE or UPDATE any data.

**Recommendation:** Use the anon key in edge functions where possible, or create a dedicated Postgres role with minimal privileges (INSERT-only on specific tables).

#### M3. No Rate Limiting on Edge Functions

**Files:** `supabase/functions/telemetry-ingest/index.ts`, `update-check/index.ts`

The telemetry-ingest endpoint accepts up to 100 events per request with no per-client rate limiting. An attacker could flood the database with garbage events, inflating analytics and increasing Supabase costs.

The `update-check` endpoint inserts a row on every POST with no deduplication or rate limit.

**Recommendation:**
- Add per-IP or per-installation rate limiting (e.g., via Supabase edge function middleware or Cloudflare)
- Deduplicate update_checks by `(gstack_version, os)` with a time window

---

### LOW Severity

#### L1. JSON Injection Risk in Preamble Generator

**File:** `scripts/gen-skill-docs.ts` (preamble bash generation)

The `skillName` from YAML frontmatter is interpolated into a single-quoted bash JSON string without escaping. If a skill name contained a single quote (`'`), it would break the bash string context.

**Current risk:** Very low — skill names are controlled by the repo maintainers and are simple alphanumeric identifiers.

**Recommendation:** Add `JSON.stringify()` escaping for the skill name before interpolation.

#### L2. Console/Network Buffers May Contain Sensitive Data

**Files:** `browse/src/buffers.ts`, `browse/src/server.ts:95-137`

The CircularBuffer stores raw console messages and network request/response metadata. While sensitive headers (Authorization, Cookie) are redacted in network logs, response bodies and console.log outputs may contain tokens, API keys, or PII from the browsed page.

These buffers are flushed to `.gstack/browse-*.log` files which are gitignored but not encrypted.

**Recommendation:** Document this as a known limitation. Consider adding a `--no-logs` flag to disable buffer persistence for sensitive sessions.

#### L3. Dialog Auto-Accept Could Be Exploited

**File:** `browse/src/browser-manager.ts:56-58`

Chromium dialogs (alert, confirm, prompt) are auto-accepted by default to prevent browser lockup during automated sessions. A malicious page could abuse this to auto-confirm destructive actions (e.g., "Delete your account?").

**Current mitigation:** The dialog text is logged to `browse-dialog.log`, and specific `dialog-accept`/`dialog-dismiss` commands exist for controlled interaction.

**Recommendation:** Consider adding a `--no-auto-accept` mode where dialogs pause execution until explicitly handled.

#### L4. process.argv Bounds Check Missing

**File:** `scripts/gen-skill-docs.ts` (--host argument parsing)

If `--host` is the last argument with no value following it, `process.argv[idx + 1]` returns `undefined`. The downstream validation catches this (throws on unknown host), but the error message would be confusing.

**Recommendation:** Add explicit bounds check before accessing the next argument.

---

### INFORMATIONAL

#### I1. Private IP Ranges Intentionally Allowed in URL Validation

**File:** `browse/src/url-validation.ts`

The URL validator blocks cloud metadata endpoints (169.254.169.254, fd00::, metadata.google.internal) but intentionally allows private IP ranges (10.x, 172.16.x, 192.168.x). This is a design decision — the primary use case is QA testing against local dev servers. Documented in the source as a comment at line 3.

#### I2. No Lockfile for Dependency Pinning

The project uses Bun and `.gitignore`s `bun.lock`. While this keeps the repo clean, it means builds aren't reproducible and a compromised dependency version could be pulled in.

**Recommendation:** Consider tracking `bun.lock` in version control, or use `--frozen-lockfile` in CI.

#### I3. Cookie Picker UI Uses innerHTML with Escaping

**File:** `browse/src/cookie-picker-ui.ts:310-542`

The cookie picker HTML UI uses `innerHTML` to render dynamic content. All user-visible strings pass through a custom `escHtml()` function that escapes `&`, `<`, `>`. This is adequate but not as robust as using `textContent` or a DOM API.

**Risk:** None currently — the UI runs in a localhost-only context and data comes from local browser databases.

#### I4. Hardcoded PBKDF2 Parameters for Cookie Decryption

**File:** `browse/src/cookie-import-browser.ts`

Uses PBKDF2 with SHA-1, 1003 iterations, and a hardcoded salt ("saltysalt"). These are Chromium's parameters — not a gstack choice. The weak iteration count is a Chromium limitation.

#### I5. Supabase Anon Key in Version Control

**File:** `supabase/config.sh`

The Supabase anon/publishable key is committed to the repo. This is correct and expected — anon keys are designed to be public and are protected by RLS policies.

#### I6. No CORS Restriction on Edge Functions

**Files:** `supabase/functions/*/index.ts`

Edge functions don't set CORS headers explicitly. Supabase's default CORS configuration applies. If the functions are accessible from any origin, the telemetry endpoints could be called from arbitrary web pages (though this is limited by M3's rate limiting gap).

---

## Strengths

1. **Localhost-only daemon binding** — No network exposure, `127.0.0.1` only
2. **Cryptographic auth tokens** — `crypto.randomUUID()` per server instance, stored with mode `0o600`
3. **Comprehensive URL validation** — Blocks `file://`, `javascript:`, `data:` schemes + 6 cloud metadata IP formats
4. **Path traversal protection** — Strong validation with `isPathWithin()`, blocks `..` sequences, tested for prefix collision attacks
5. **Sensitive data redaction** — Authorization headers, cookies, passwords auto-redacted in logs and command output
6. **Array-form process spawning** — All `Bun.spawn()` calls use argument arrays, never shell string interpolation
7. **Input truncation in edge functions** — All string fields `.slice(0, N)` before database insertion
8. **No eval() or dynamic code execution** — Server-side code has zero instances of `eval()`, `Function()`, or `vm.run*()`
9. **Good test coverage** — 28+ security-specific test cases for URL and path validation

---

## Recommendations Summary

| Priority | Action | Effort |
|----------|--------|--------|
| P1 | Remove `anon_select` RLS policies from telemetry tables | 5 min |
| P1 | Add rate limiting to telemetry-ingest and update-check endpoints | 1-2 hrs |
| P2 | Use anon key instead of service-role in edge functions where possible | 30 min |
| P2 | Track `bun.lock` in version control for reproducible builds | 5 min |
| P3 | JSON-escape skillName in preamble generator | 5 min |
| P3 | Add `--no-logs` flag for sensitive browse sessions | 1 hr |
| P3 | Add `--no-auto-accept` mode for dialog handling | 30 min |
