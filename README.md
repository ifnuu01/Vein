# Vein

**See the live flow inside your AI-built app.**

Vein is a lightweight, cross-platform desktop runtime flow inspector, automated anti-pattern auditor, and visual QA reporter for local development — built with **Rust**, **Tauri v2**, and **Svelte 5**.

---

## Why Vein?

AI coding assistants can generate dozens of files in minutes, making applications look functional on screen while hiding serious runtime issues underneath: N+1 SQL queries, duplicate `useEffect` fetch storms, missing auth guards, sensitive payload leaks, and slow endpoints — none of which show up in basic terminal logs.

Vein sits transparently on your local HTTP and database wire (zero code changes, zero SDK lock-in) to reveal what your application actually executes.

## Planned Core Capabilities

- **Zero-Code Wire Proxy (Language-Agnostic):** Local HTTP + PostgreSQL / MySQL / MariaDB / Redis wire proxies that work with any stack (Next.js, Vite, Express, Laravel, Python, Go, Rust, Docker/Keel) without modifying application code.
- **Action-Scoped Live Flow Canvas:** Clean, real-time visual flow maps per user action (`Browser -> HTTP API -> SQL & Redis`) with Detailed / Compact inspection modes.
- **Real-Time Runtime Audit Engine (0 Token):** Automatic detection and Flow Health Score (`0-100`) for N+1 SQL storms, duplicate fetches, slow queries/endpoints, missing auth on mutations, sensitive field leaks, payload bloat, and double-submit race conditions.
- **Before vs After Flow Diff:** Pin baseline flows before AI edits/refactors and verify measurable improvements or catch regressions immediately.
- **Visual QA Reports & Built-in MCP Server:** Export verified Markdown reports (`.md` with screenshots and execution-accurate Mermaid flow diagrams) and expose runtime audit context directly to Claude Code, Cursor, or Antigravity via MCP.

## Roadmap

- **v0.1 (MVP):** Rust HTTP + PostgreSQL/MySQL/Redis wire proxies, Action Flow Canvas, Detailed Inspector, 6-rule Runtime Audit Engine, Copy AI Fix Context, and Markdown flow report export.
- **v0.2:** Before vs After Flow Diff, auto-screenshot timeline correlation, and built-in local MCP Server.

## License

MIT — see [LICENSE](./LICENSE).
