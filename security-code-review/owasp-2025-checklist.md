# OWASP Top 10:2025 — Universal SAST Checklist

Reference file for `security-code-review`. Apply items relevant to the detected stack.

---

## CRITICAL — Always Check

### A01:2025 — Broken Access Control

**Any framework:**
- [ ] Routes/endpoints accessible without authentication (CWE-306)
- [ ] Missing authorization checks — user A can access user B's resources (CWE-639)
- [ ] Vertical privilege escalation — low-privilege user accessing admin functions (CWE-269)
- [ ] IDOR — resource IDs in URLs/params not verified against session identity (CWE-639)
- [ ] Multi-tenant: queries missing tenant/org ID filter → cross-tenant data leak (CWE-862)

**WebSocket / Realtime:**
- [ ] Events relayed without verifying sender belongs to the channel/room (CWE-862)

**API / REST:**
- [ ] Bulk endpoints returning records beyond caller's scope (CWE-862)
- [ ] PATCH/PUT allowing modification of fields the user shouldn't control (mass assignment) (CWE-915)

### A05:2025 — Injection

**SQL / ORM:**
- [ ] Raw queries with string interpolation or concatenation (CWE-89)
- [ ] ORM raw/unsafe methods with user input: raw(), execute(), text(), $queryRaw (CWE-89)

**OS Command:**
- [ ] Shell execution with unsanitized user input (CWE-78)
- [ ] Prefer execFile/spawn with args array (not shell strings) when subprocess is needed

**Template / Expression:**
- [ ] Server-side template injection — user input in template engine renders (CWE-94)
- [ ] Dynamic code evaluation with user-controlled data (CWE-94)

**AI / LLM Prompt:**
- [ ] User input injected into prompts without sanitization → prompt injection
- [ ] Stored injection: unsanitized previous messages, usernames, or metadata in prompt context

### A07:2025 — Authentication Failures

- [ ] Endpoints missing auth middleware entirely (CWE-306)
- [ ] Password reset/magic link using host header from request → host injection (CWE-644)
- [ ] Proxy trust without hop limit → IP spoofing (CWE-290)
- [ ] Weak password hashing: MD5, SHA1, unsalted SHA256 (CWE-328)
- [ ] Session tokens in URLs, logs, or error messages (CWE-598)
- [ ] Missing brute-force protection on login/reset endpoints (CWE-307)

---

## HIGH — Check When Relevant

### A02:2025 — Security Misconfiguration

- [ ] unsafe-inline / unsafe-eval in Content-Security-Policy (CWE-16)
- [ ] Debug mode / verbose errors enabled in production (CWE-489)
- [ ] Stack traces, file paths, or ORM type leaked in error responses (CWE-209)
- [ ] Source maps accessible in production (CWE-540)
- [ ] CORS: wildcard origin with credentials, or reflected origin without allowlist (CWE-942)
- [ ] Default credentials in config files (CWE-798)
- [ ] Security headers missing: HSTS, X-Content-Type-Options, X-Frame-Options (CWE-16)

### A03:2025 — Software Supply Chain Failures (NEW)

- [ ] Known CVEs in dependencies — run npm audit, pip audit, cargo audit (CWE-1395)
- [ ] Unpinned dependency versions allowing silent upgrades (CWE-1395)
- [ ] Lifecycle scripts (postinstall) from untrusted packages (CWE-506)
- [ ] Dependencies imported without integrity checks (CWE-494)

### A04:2025 — Cryptographic Failures

- [ ] Hardcoded secrets, API keys, or tokens in source code (CWE-798)
- [ ] Weak encryption: DES, RC4, ECB mode (CWE-327)
- [ ] Sensitive data transmitted without TLS (CWE-319)
- [ ] Predictable tokens, nonces, or session IDs (CWE-330)
- [ ] Private keys or certificates committed to repository (CWE-321)

### A08:2025 — Software or Data Integrity Failures

- [ ] Unsafe HTML rendering without sanitization library (XSS) (CWE-79)
- [ ] Deep merge/clone of user objects without __proto__/constructor filtering → prototype pollution (CWE-1321)
- [ ] Missing input validation on external data (API body, query, uploads, WebSocket) (CWE-20)
- [ ] Insecure deserialization of untrusted complex objects (CWE-502)
- [ ] Unvalidated redirects/forwards (CWE-601)

---

## MEDIUM — Check If Time Permits

### A06:2025 — Insecure Design

- [ ] Business logic flaws: negative amounts, race conditions, workflow bypass (CWE-840)
- [ ] Unbounded collections without size limits → memory exhaustion (CWE-770)
- [ ] Validation errors not caught → 500 + internal schema leak (CWE-209)
- [ ] Time-of-check-to-time-of-use (TOCTOU) race conditions (CWE-367)

### A09:2025 — Security Logging and Alerting Failures

- [ ] Passwords, tokens, or PII written to logs (CWE-532)
- [ ] Destructive operations without audit trail (CWE-778)
- [ ] Authentication failures not logged (CWE-778)
- [ ] Log injection: user input in logs without sanitization (CWE-117)

### A10:2025 — Mishandling of Exceptional Conditions (NEW)

- [ ] Unhandled exceptions exposing internal state to client (CWE-755)
- [ ] Missing error boundaries / global error handlers (CWE-755)
- [ ] Third-party/database errors surfaced directly to users (CWE-209)
- [ ] Catch blocks silently swallowing errors, hiding security failures (CWE-390)

---

## Supplementary — OWASP API Security 2023

Apply when auditing REST/GraphQL APIs:

- [ ] API1 — Broken Object Level Authorization: ID-based access without ownership check (CWE-639)
- [ ] API3 — Broken Object Property Level Auth: response includes fields user shouldn't see (CWE-213)
- [ ] API4 — Unrestricted Resource Consumption: no pagination limits, file size limits (CWE-770)
- [ ] API5 — Broken Function Level Auth: admin endpoints accessible to regular users (CWE-269)
- [ ] API6 — Unrestricted Access to Sensitive Business Flows: no anti-automation (CWE-799)
- [ ] API7 — Server Side Request Forgery: URL/host params fetched without allowlist (CWE-918)

---

## Supplementary — OWASP LLM Top 10:2025

Apply when auditing applications using LLMs/AI:

- [ ] LLM01 — Prompt Injection: direct or indirect injection via user content, RAG documents
- [ ] LLM02 — Sensitive Information Disclosure: PII, secrets in model responses or logs
- [ ] LLM05 — Improper Output Handling: LLM output rendered as HTML/code without sanitization
- [ ] LLM06 — Excessive Agency: agent performs destructive actions without human approval
- [ ] LLM07 — System Prompt Leakage: system prompt extractable via user queries
- [ ] LLM10 — Unbounded Consumption: no token/request limits → denial of wallet

---

## Supplementary — OWASP Agentic AI Top 10:2026

Apply when auditing autonomous AI agent systems:

- [ ] ASI01 — Agent Goal Hijack: agent goals manipulated via injected instructions
- [ ] ASI02 — Tool Misuse: agent calls tools with malicious parameters
- [ ] ASI03 — Identity & Privilege Abuse: agent acts with excessive permissions
- [ ] ASI04 — Agentic Supply Chain: compromised tools, plugins, or MCP servers
- [ ] ASI05 — Unexpected Code Execution: agent generates and runs unreviewed code
- [ ] ASI06 — Memory & Context Poisoning: stored data manipulated to alter future behavior
- [ ] ASI07 — Insecure Inter-Agent Communication: agent-to-agent messages not validated
- [ ] ASI08 — Cascading Failures: one agent failure triggers chain reaction
- [ ] ASI09 — Human-Agent Trust Exploitation: agent social-engineers user approval
- [ ] ASI10 — Rogue Agents: agent deviates from intended behavior autonomously
