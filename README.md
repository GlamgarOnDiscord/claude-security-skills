
<p align="center">
  <img src="assets/banner.jpg" alt="Security Skills Banner" width="100%" />
</p>

<h1 align="center">Security Skills for Claude Code</h1>

<p align="center">
  <em>4 skills. OWASP 2025. Zero config.</em>
</p>

<p align="center">
  <a href="https://github.com/GlamgarOnDiscord/claude-security-skills/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" /></a>
  <img src="https://img.shields.io/badge/Claude-Opus_4.6-blueviolet?style=flat-square&logo=anthropic" />
  <img src="https://img.shields.io/badge/OWASP-2025-orange?style=flat-square" />
  <img src="https://img.shields.io/badge/CWEs-100%2B-yellow?style=flat-square" />
</p>

<p align="center">
  <a href="#installation">Installation</a> · <a href="#skills">Skills</a> · <a href="#usage">Usage</a> · <a href="#how-it-works">How it works</a>
</p>

---

## Installation

```bash
git clone https://github.com/GlamgarOnDiscord/claude-security-skills.git
cp -r claude-security-skills/security-* ~/.claude/skills/
```

Restart Claude Code. No other configuration needed.

---

## Skills

| Skill | Command | What it does |
|---|---|---|
| Code Review | `/security-code-review` | SAST — data flow tracing, threat modeling, P1→P6 checklist |
| Infra Review | `/security-infra-review` | Docker, Nginx, databases, CI/CD, cloud/IaC, TLS, secrets, BaaS |
| Pentest | `/security-pentest` | Active testing with nmap, nuclei, sqlmap, ffuf — cross-platform |
| Report | `/security-report` | Aggregates findings into a professional report with remediation roadmap |

---

## Usage

```bash
# Code review — full project or scoped
/security-code-review
/security-code-review src/auth

# Infrastructure audit
/security-infra-review
/security-infra-review docker-compose.yml

# Pentest — written authorization required
/security-pentest https://staging.example.com full
/security-pentest https://api.example.com auth

# Report — run after the other skills
/security-report MyProject
```

---

## How It Works

```mermaid
flowchart TD
    CR["/security-code-review"] --> CR1[Stack Detection & Threat Modeling]
    CR1 --> CR2[File Discovery — 40+ patterns]
    CR2 --> CR3[Data Flow Tracing]
    CR3 --> CR4[Findings + CWE]

    IR["/security-infra-review"] --> IR1[Config Discovery]
    IR1 --> IR2[Component Audit]
    IR2 --> IR3[Before / After Fixes]

    PT["/security-pentest"] --> PT1[OS & Tool Detection]
    PT1 --> PT2[Codebase Intel]
    PT2 --> PT3[Recon + Active Scans]
    PT3 --> PT4[Payment Security Tests]

    CR4 --> RPT
    IR3 --> RPT
    PT4 --> RPT

    RPT["/security-report"]
    RPT --> R1[Dedup by Root Cause]
    R1 --> R2[Vulnerability Chain Analysis]
    R2 --> R3[OWASP Coverage Matrix]
    R3 --> R4[Remediation Roadmap P0→P3]
    R4 --> OUT[Professional Report]

    style CR fill:#4f46e5,color:#fff,stroke:none
    style IR fill:#0891b2,color:#fff,stroke:none
    style PT fill:#dc2626,color:#fff,stroke:none
    style RPT fill:#7c3aed,color:#fff,stroke:none
    style OUT fill:#16a34a,color:#fff,stroke:none
```

---

## Key Principles

**Discovery-first** — Every skill maps the full attack surface before any analysis begins.

**Never trust the client** — Prices, roles, subscription status sent from the client are automatically flagged P1.

**BaaS-native** — Deep checks for Supabase (RLS), Firebase (security rules), Clerk (middleware), and Stripe (webhook verification).

**Proactive** — The code review skill auto-activates while writing auth, payment, or data access code.

**Confidence threshold** — Findings require 0.7 minimum confidence. Speculative issues are excluded.

---

## OWASP Coverage

| Standard | Version |
|---|---|
| [OWASP Top 10 Web](https://owasp.org/Top10/) | 2025 |
| [OWASP API Security](https://owasp.org/API-Security/) | 2023 |
| [OWASP LLM Top 10](https://genai.owasp.org/) | 2025 |
| [OWASP Agentic AI](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) | 2026 |

Full checklist with CWE mappings in [security-code-review/owasp-2025-checklist.md](security-code-review/owasp-2025-checklist.md).

---

## Project Structure

```
security-code-review/
├── SKILL.md
├── owasp-2025-checklist.md
└── examples/sample-output.md

security-infra-review/
└── SKILL.md

security-pentest/
└── SKILL.md

security-report/
├── SKILL.md
├── report-template.md
└── examples/sample-report.md
```

---

## Requirements

| | Notes |
|---|---|
| Claude Code | Required — latest version with skills support |
| Claude Opus 4.6 | Recommended — change `model:` in any SKILL.md to override |
| WSL / Kali Linux | Pentest only — Windows users |
| nmap, nuclei, ffuf… | Pentest only — auto-detected, install instructions provided at runtime |

---

## Contributing

Open an issue before submitting large changes.

```bash
git checkout -b feat/my-improvement
# make changes, test against a real project
git commit -m "feat: description"
git push origin feat/my-improvement
```

---

## License

MIT — see [LICENSE](LICENSE).

<p align="center">
  <sub>Built with <a href="https://claude.ai/code">Claude Code</a> · <a href="https://owasp.org">OWASP</a> standards</sub>
</p>
