# Vein

**Catch the AI-written bugs that corrupt data, leak data, or hide failures, with proof from runtime, before they reach production.**

Vein is a local runtime inspector and auditor for development, shipped as a **single Rust binary (`vein`) with an embedded Svelte 5 UI** for Windows, macOS and Linux (including WSL2). It sits on your app's HTTP and PostgreSQL wire, checks what actually executes against deterministic rules, and hands the evidence to your AI agent over MCP.

---

## Why Vein?

AI coding assistants make an app look finished while it quietly does the wrong thing underneath: a `DELETE` without `WHERE`, a two-table write with no transaction, a SQL error swallowed behind a 200 response, a vendor cost leaking into a client-facing API, a transaction left open, an N+1 storm on the dashboard. None of it shows on screen, and the agent cannot see it either, so it guesses.

Vein shows what really ran, flags what is dangerous, and proves whether the next edit fixed it.

## Core Capabilities

- **One env change, any stack:** point the app's URL and `DATABASE_URL` at Vein. HTTP reverse proxy plus a PostgreSQL wire proxy that handles TLS (SSL request, direct TLS, SNI for Neon and RDS), prepared statements, pipelining and transaction state. Optional `sqlcommenter` plugin for exact route attribution.
- **Deterministic rules, no LLM, three classes:**
  - **Critical:** mass write, side effect then failure, swallowed error, forbidden field on a client-facing route.
  - **High:** multi-table write without a transaction, missing tenant filter, double submit, transaction left open, runtime DDL, unauthenticated mutation, sensitive data leak.
  - **Performance:** N+1 (pool-aware), duplicate fetch (StrictMode-aware), slow DB vs app overhead, unbounded select, payload bloat.
- **Contract in `vein.yml`:** mark client-facing routes, forbidden fields, tenant columns and allowed exceptions.
- **Built for AI agents:** `vein mcp` gives Claude Code, Cursor or Antigravity seven small tools: capture, findings, request detail, and `compare_captures` to prove an edit removed a finding or did not regress.
- **Private by default:** secrets, cookies and SQL values are redacted before anything is written to disk, bound to `127.0.0.1` with a token, one isolated `.vein/` per workspace.
- **Human view and reports:** findings, request list, query waterfall, capture diff, and a Markdown report with a Mermaid diagram from real events.

**What Vein cannot know:** whether business logic computes the right number, or whether authorization checks the right role. Tenant and auth rules are heuristics and say so.

## Architecture

```text
Vein/
├── crates/
│   ├── vein-core/   # Event model, redaction, SQL/route normalizers, correlator, rules, compare
│   ├── vein-store/  # SQLite (WAL), rolling buffer, captures
│   ├── vein-http/   # HTTP reverse proxy + JSON stream scanner
│   ├── vein-pg/     # PostgreSQL wire proxy
│   ├── vein-mcp/    # MCP server (Streamable HTTP in the daemon, stdio bridge)
│   └── vein-cli/    # Binary `vein`: daemon, HTTP proxy, embedded UI, CLI
└── ui/              # Svelte 5: findings, request list, waterfall, diff
```

The full v0.1 design is kept with the local planning notes.

## Roadmap

- **v0.1:** HTTP + PostgreSQL wire proxies, Critical/High/Performance rules, `vein.yml` contract, redaction on write, `vein mcp` with capture and compare, UI and Markdown report.
- **v0.2:** Budgets and `vein check -- <test command>` for CI, Neon WebSocket (wsproxy) mode, egress proxy for outbound sends and external side effects, response assertions, on-demand `EXPLAIN`, OTLP receiver, cross-platform releases.
- **v0.3:** MySQL and Redis, Keel integration.

## License

MIT — see [LICENSE](./LICENSE).
