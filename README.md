# Vein

**Catch AI-introduced runtime bugs before they hit production.**

Vein is a lightweight, **cross-platform** local wire proxy, runtime rule engine, and MCP audit bridge shipped as a **single Rust binary (`vein`) with an embedded Web UI** that runs natively on **Windows, macOS, and Linux** (including WSL2).

---

## Why Vein?

AI coding agents can generate dozens of files in minutes, making applications look functional while hiding serious runtime bugs underneath: mass writes without `WHERE`, committed side-effects before 5xx responses, swallowed database errors, sensitive/client-facing field leaks, missing tenant filters, N+1 SQL storms, and duplicate fetches.

Vein sits on your local HTTP and PostgreSQL wire (point `DATABASE_URL` and your app URL at Vein; optional `sqlcommenter` for exact route attribution) to capture runtime evidence across any language or framework and expose it to both developers and AI agents via MCP.

## Core Capabilities (v0.1)

- **HTTP & PostgreSQL Wire Proxies:** Local `127.0.0.1` HTTP reverse proxy and PostgreSQL wire proxy (TLS + SNI, extended protocol, transaction state tracking, row counts, `COPY`, `CancelRequest`, optional `sqlcommenter`).
- **Redaction on Write:** Sensitive headers, JSON fields, secret value patterns (JWT, Stripe, AWS, Slack, GitHub), query-string tokens, and SQL bind parameters are redacted before hitting SQLite, while preserving keys and `RedactionReport` hit locations.
- **Per-Workspace Daemon & Capture Diff:** One daemon per workspace (`.vein/vein.db` in WAL mode with incremental vacuuming and rolling-buffer retention), plus `start_capture` -> edit/test -> `stop_capture` -> `compare_captures` via `vein mcp` (7 tools).
- **Runtime Rule Engine (`Critical` / `High` / `Performance`):** Structured findings with runtime evidence, root-cause explanation, and fix direction, configured via `vein.yml`.
- **Embedded Web UI & Export:** Request list, waterfall, findings, capture diff, and Markdown/Mermaid export.

### What Vein v0.1 Cannot Detect

- Business-logic correctness (planned for v0.2 response assertions).
- Full authorization correctness (only heuristic checks such as `unauthenticated-mutation` and `tenant-filter-missing`).

## Architecture

```text
Vein/
├── crates/
│   ├── vein-core/    # Event model, EventSink, redaction + RedactionReport, route/SQL normalization, correlator, rules, compare, VeinConfig
│   ├── vein-store/   # SQLite (WAL + incremental auto_vacuum), schema migrations, rolling-buffer pruning, captures, findings upsert
│   ├── vein-http/    # HTTP reverse proxy + streaming JSON metadata scanner
│   ├── vein-pg/      # PostgreSQL wire codec, session state machine, TLS + SNI listener
│   ├── vein-mcp/     # MCP Streamable HTTP server + stdio bridge
│   └── vein-cli/     # Single binary `vein`: workspace discovery, daemon lifecycle, settlement loop, UI server, CLI commands
└── ui/               # Embedded Web UI (request list, waterfall, findings, capture diff)
```

## Roadmap

- **v0.1:** HTTP reverse proxy, PostgreSQL wire proxy (TLS/SNI, extended protocol, tx status, row counts, `COPY`, cancel), optional `sqlcommenter`, rule engine (`Critical`, `High`, `Performance`), `vein.yml` contract, redaction on write, per-workspace daemon + `vein mcp` (7 tools), capture windows + `compare_captures`, embedded UI, and Markdown/Mermaid export.
- **v0.2:** `vein.yml` budgets + `vein check -- <cmd>`, Neon wsproxy mode, egress proxy (`HTTP_PROXY` + SMTP sink), lost-update detection, response assertions, on-demand `explain_query`, OTLP receiver, and cross-platform releases.
- **v0.3:** MySQL and Redis proxies, Keel integration, and optional screenshots.

## License

MIT — see [LICENSE](./LICENSE).
