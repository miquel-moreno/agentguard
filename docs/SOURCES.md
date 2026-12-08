# Sources

Primary sources consulted during Phase 0. Re-check version-sensitive items before relying on them.

| Source | Accessed | Used for |
|---|---|---|
| Claude Code best practices — https://code.claude.com/docs/en/best-practices | 2026-12-08 | Short CLAUDE.md, deterministic enforcement, fresh-session review |
| Claude Code sandboxing — https://code.claude.com/docs/en/sandboxing | 2026-12-08 | Sandbox scope, strictAllowlist (≥ v2.1.219, user settings only), protected paths, Linux/WSL2 limits |
| Claude Code permissions — https://code.claude.com/docs/en/permissions | 2026-12-08 | Rule precedence, path anchors, limits of Bash rules |
| Claude Code hooks — https://code.claude.com/docs/en/hooks-guide | 2026-12-08 | Not used in v0.1; reserved |
| Prompting Claude Opus 5.5 — https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/prompting-claude-opus-5-5 | 2026-12-08 | Effort levels, prompt style |
| Microsoft WSL configuration — https://learn.microsoft.com/en-us/windows/wsl/wsl-config | 2026-12-08 | automount/interop isolation of the dev distro |
| Docker ECI limitations — https://docs.docker.com/enterprise/security/hardened-desktop/enhanced-container-isolation/limitations/ | 2026-12-08 | Reason for native Docker Engine instead of Docker Desktop |
| CapFence 0.9.0 (PyPI + source) — https://pypi.org/project/capfence/ | 2026-12-08 | Comparative evaluation (kept outside the repo) |

## Pending verification
- OWASP Top 10 for Agentic Applications 2026 and OWASP AI Agent/MCP guidance: map to `THREAT_MODEL.md` before v0.1.
- PostgreSQL privilege requirement for `SELECT … FOR SHARE` on the pinned version (ADR-002 item 4).
- RFC 8785 canonical JSON library choice (T-007).
