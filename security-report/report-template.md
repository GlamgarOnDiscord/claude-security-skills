# Report Template

Generate this structure:

```markdown
# Security Audit Report — [Project Name]

**Date**: YYYY-MM-DD
**Auditor**: Claude Code (Opus)
**Scope**: [code review | infrastructure | external pentest | all]
**Target**: [repository path, URLs, or systems tested]
**Authorization**: [confirmed / reference number if applicable]

---

## Executive Summary

**Overall Risk**: CRITICAL / HIGH / MEDIUM / LOW

| Severity | Confirmed | Probable | Total |
|----------|-----------|----------|-------|
| Critical | X | X | X |
| High     | X | X | X |
| Medium   | X | X | X |
| Low      | X | X | X |

**Production Ready**: YES / NO — [1-line justification]

**Top 3 Priority Fixes**:
1. [Most critical — file/endpoint + what to fix]
2. [Second]
3. [Third]

**Vulnerability Chains Detected**:
- [e.g., "XSS (MEDIUM) + Missing CSP (MEDIUM) = Account Takeover (CRITICAL)"]

---

## Stack & Threat Model

**Detected Technologies**: [languages, frameworks, databases, auth, hosting]
**Threat Profile**: [what sensitive data is handled, multi-tenant?, public APIs?, AI features?]
**Attack Surface**: [X routes, Y API endpoints, Z WebSocket handlers analyzed]

---

## Findings

### CRITICAL

#### CRIT-01: [Title] — CWE-XXX

**Location**: `path/to/file.ext:line` or `METHOD /api/endpoint`
**Status**: Confirmed / Probable
**Category**: OWASP 2025 AXX
**Likelihood**: High | **Impact**: High

**Description**: Clear, technical explanation.

**Data Flow / Evidence**:
[For code: source → processing → sink trace]
[For external: exact HTTP request/response or tool output]

**Exploit Scenario**:
1. Attacker does X
2. This causes Y
3. Impact: Z

**Remediation**:

Code:
```[language]
// Before (vulnerable)
[code]

// After (fixed)
[code]
```

Config (if applicable):
```
[config change]
```

Process (if applicable):
- [CI/CD, monitoring, or policy change]

**References**: [CWE link, CVE if applicable, relevant docs]
**Effort**: ~Xmin

---

[Repeat for each finding in each severity level]

---

## OWASP Coverage Matrix

### Web Applications (Top 10:2025)
| Category | Tested | Findings | Status |
|----------|--------|----------|--------|
| A01: Broken Access Control | Y/N | X | |
| A02: Security Misconfiguration | Y/N | X | |
| A03: Supply Chain Failures | Y/N | X | |
| A04: Cryptographic Failures | Y/N | X | |
| A05: Injection | Y/N | X | |
| A06: Insecure Design | Y/N | X | |
| A07: Authentication Failures | Y/N | X | |
| A08: Data Integrity Failures | Y/N | X | |
| A09: Logging & Alerting | Y/N | X | |
| A10: Exceptional Conditions | Y/N | X | |

### API Security 2023 (if applicable)
| Category | Tested | Findings |
|----------|--------|----------|
| API1-API10... | | |

### LLM Top 10:2025 (if applicable)
| Category | Tested | Findings |
|----------|--------|----------|
| LLM01-LLM10... | | |

### Agentic AI 2026 (if applicable)
| Category | Tested | Findings |
|----------|--------|----------|
| ASI01-ASI10... | | |

---

## Remediation Roadmap

| Priority | ID | Finding | Type | Effort | Complexity |
|----------|----|---------|------|--------|------------|
| P0 — Fix now | CRIT-01 | [title] | Code/Config | Xh | Low/Med/High |
| P1 — This week | HIGH-01 | [title] | Code/Config | Xh | Low/Med/High |
| P2 — This sprint | MED-01 | [title] | Code/Config | Xh | Low/Med/High |
| P3 — Backlog | LOW-01 | [title] | Code/Config | Xh | Low/Med/High |

**Total estimated effort**: Xh (P0: Xh, P1: Xh, P2: Xh, P3: Xh)

---

## Next Steps for Dev Team

1. [Specific, actionable step — e.g., "Add organizationId to all Prisma queries in modules/billing"]
2. [...]
3. [...]
4. [...]
5. [...]

## Recommended Ongoing Security Measures

- [ ] Integrate SAST in CI/CD pipeline (tool suggestion)
- [ ] Schedule quarterly external pentest
- [ ] Enable dependency scanning (Dependabot / Renovate / Snyk)
- [ ] Set up security headers monitoring
- [ ] Implement WAF rules for detected attack vectors

---

## Appendix

### A. Methodology
- Phase 1: Static code analysis (SAST) — [files reviewed]
- Phase 2: Infrastructure config review — [configs analyzed]
- Phase 3: External testing (DAST) — [tools used, scan duration]

### B. Scope Exclusions
- [What was NOT tested and why]

### C. Tool Versions
| Tool | Version |
|------|---------|
| [tool] | [version] |

### D. References
- OWASP Top 10:2025 — https://owasp.org/Top10/2025/
- OWASP API Security 2023 — https://owasp.org/API-Security/
- OWASP LLM Top 10:2025 — https://genai.owasp.org/
- OWASP Agentic AI 2026 — https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- CWE Database — https://cwe.mitre.org/
- NVD — https://nvd.nist.gov/
```
