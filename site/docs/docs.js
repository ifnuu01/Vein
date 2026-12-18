(() => {
  const NAV_GROUPS = [
    {
      title: 'Getting Started',
      pages: ['introduction', 'installation', 'quick-start'],
    },
    {
      title: 'Proxies & Architecture',
      pages: ['architecture', 'postgres-wire', 'mysql-wire', 'redis-wire'],
    },
    {
      title: 'Stack Guides',
      pages: ['stack-guides'],
    },
    {
      title: 'Rules & Security',
      pages: ['runtime-rules', 'redaction-security'],
    },
    {
      title: 'Reference',
      pages: ['vein-yml', 'mcp-and-ci', 'cli-reference'],
    },
  ];

  const LEGACY_HASH_MAP = {
    'demo-and-dev': 'quick-start',
    platforms: 'installation',
    'guide-nextjs': 'stack-guides',
    'guide-express': 'stack-guides',
    'guide-fastapi': 'stack-guides',
    'guide-go': 'stack-guides',
    'browser-bridge': 'stack-guides',
  };

  const RULES = [
    // Security (17)
    ['client-field-leak', 'critical', 'security', 'OWASP API3:2023, CWE-200 (on)'],
    ['mass-assignment-candidate', 'critical', 'security', 'OWASP API3:2023, CWE-915 (on)'],
    ['unauthenticated-admin-route', 'critical', 'security', 'OWASP API5:2023, CWE-306 (on)'],
    ['tenant-filter-missing', 'high', 'security', 'OWASP API1:2023, CWE-639 (on)'],
    ['unauthenticated-mutation', 'high', 'security', 'OWASP API2:2023, CWE-306 (on)'],
    ['sensitive-leak', 'high', 'security', 'A02:2025, CWE-200 (on)'],
    ['db-error-leak-in-response', 'high', 'security', 'A10:2025, CWE-209 (on)'],
    ['cors-wildcard-misconfig', 'high', 'security', 'A02:2025, CWE-942 (on)'],
    ['insecure-cookie-flags', 'high', 'security', 'CWE-614, CWE-1004 (on)'],
    ['mutation-on-get', 'high', 'security', 'RFC 9110, CWE-352 (on)'],
    ['response-status-body-mismatch', 'high', 'security', 'A10:2025, CWE-390 (on)'],
    ['unparameterized-sql', 'high', 'security', 'OWASP API8:2023, CWE-89 (on)'],
    ['missing-rate-limit-auth', 'high', 'security', 'OWASP API4:2023, CWE-307 (on)'],
    ['missing-cache-control-sensitive', 'high', 'security', 'A02:2025, CWE-524 (opt-in)'],
    ['missing-security-headers', 'high', 'security', 'A02:2025, CWE-693 (opt-in)'],
    ['open-redirect-unvalidated', 'high', 'security', 'A01:2025, CWE-601 (on)'],
    ['cookie-mutation-missing-csrf', 'high', 'security', 'A01:2025, CWE-352 (on)'],
    // Integrity (18)
    ['mass-write', 'critical', 'integrity', 'CWE-89, SQL Safety (on)'],
    ['side-effect-then-fail', 'critical', 'integrity', 'ACID, Reliability (on)'],
    ['swallowed-error', 'critical', 'integrity', 'A10:2025, CWE-390 (on)'],
    ['cached-5xx-on-idempotent-retry', 'critical', 'integrity', 'Idempotency, A10:2025 (on)'],
    ['soft-delete-filter-missing', 'critical', 'integrity', 'Data Integrity, CWE-200 (on)'],
    ['write-without-tx', 'high', 'integrity', 'ACID, MVCC (on)'],
    ['double-submit', 'high', 'integrity', 'Idempotency, CWE-362 (on)'],
    ['tx-left-open', 'high', 'integrity', 'MVCC, CWE-404 (on)'],
    ['runtime-ddl', 'high', 'integrity', 'DDL, Schema Safety (on)'],
    ['idle-in-transaction-gap', 'high', 'integrity', 'MVCC, CWE-404 (on)'],
    ['cross-connection-tx-split', 'high', 'integrity', 'MVCC, ACID, CWE-362 (on)'],
    ['connection-fanout-per-request', 'high', 'integrity', 'Pool Hygiene, CWE-400 (on)'],
    ['missing-idempotency-key', 'high', 'integrity', 'Idempotency (opt-in)'],
    ['sync-heavy-webhook-handler', 'high', 'integrity', 'Webhook Reliability (on)'],
    ['rollback-storm', 'high', 'integrity', 'MVCC, Reliability (on)'],
    ['select-for-update-contention', 'high', 'integrity', 'MVCC, Lock Contention (on)'],
    ['lost-update-missing-lock', 'high', 'integrity', 'ACID, MVCC, CWE-362 (on)'],
    ['silent-noop-mutation', 'high', 'integrity', 'API Reliability, A10:2025 (on)'],
    // Performance / SQL & ORM (15)
    ['client-polling-storm', 'high', 'performance', 'OWASP API4:2023, CWE-400 (on)'],
    ['pooler-incompatible-session-state', 'high', 'performance', 'PgBouncer, Supabase/Neon (on)'],
    ['n-plus-one', 'performance', 'performance', 'ORM N+1 (on)'],
    ['duplicate-fetch', 'performance', 'performance', 'Query Hygiene (on)'],
    ['slow-db', 'performance', 'performance', 'DB Performance (on)'],
    ['app-overhead', 'performance', 'performance', 'App Latency (on)'],
    ['unbounded-select', 'performance', 'performance', 'OWASP API4:2023 (on)'],
    ['chatty-endpoint', 'performance', 'performance', 'Round-Trip Latency (on)'],
    ['large-in-clause-params', 'performance', 'performance', 'Query Plan Cache (on)'],
    ['select-star', 'performance', 'performance', 'Query Hygiene (opt-in)'],
    ['deep-offset-pagination', 'performance', 'performance', 'Keyset Pagination (on)'],
    ['leading-wildcard-like', 'performance', 'performance', 'Indexability (on)'],
    ['unindexed-jsonb-filter', 'performance', 'performance', 'GIN Index (on)'],
    ['sequential-api-waterfall', 'performance', 'performance', 'Web Performance (on)'],
    ['overfetch-row-discard', 'performance', 'performance', 'OWASP API4:2023 (on)'],
    // Redis (4)
    ['redis-n-plus-one', 'performance', 'redis', 'Cache Round-Trips (on)'],
    ['redis-missing-ttl', 'high', 'redis', 'Memory Hygiene, CWE-770 (on)'],
    ['redis-keys-scan-blocking', 'critical', 'redis', 'Redis Availability, CWE-400 (on)'],
    ['redis-oversized-value', 'performance', 'redis', 'Cache Payload Size (on)'],
    // Hygiene (4)
    ['db-constraint-unhandled-500', 'high', 'hygiene', 'A10:2025, CWE-755 (on)'],
    ['payload-bloat', 'performance', 'hygiene', 'OWASP API4:2023 (on)'],
    ['empty-transaction-noop', 'performance', 'hygiene', 'Tx Hygiene (on)'],
    ['oversized-request-body', 'performance', 'hygiene', 'OWASP API4:2023, CWE-770 (on)'],
    // AI Agentic (6)
    ['excessive-agency-unscoped-write', 'critical', 'ai_agentic', 'OWASP LLM06:2025 (on)'],
    ['agent-pii-context-exfiltration', 'critical', 'ai_agentic', 'OWASP LLM02:2025, CWE-200 (on)'],
    ['ai-generated-raw-sql-risk', 'critical', 'ai_agentic', 'OWASP LLM05:2025, CWE-89 (on)'],
    ['agent-tool-loop-runaway', 'critical', 'ai_agentic', 'OWASP LLM10:2025 (on)'],
    ['unbounded-rag-retrieval', 'high', 'ai_agentic', 'OWASP LLM10:2025, RAG Hygiene (on)'],
    ['unthrottled-llm-endpoint', 'high', 'ai_agentic', 'OWASP LLM10:2025, CWE-770 (on)'],
  ];

  const PACK_LABELS = {
    security: 'Security',
    integrity: 'Integrity',
    performance: 'SQL & ORM',
    redis: 'Redis',
    hygiene: 'Hygiene',
    ai_agentic: 'AI Agentic',
  };

  const CHART_ARCHITECTURE = `
    <div class="docs-chart-card">
      <div class="docs-chart-title">Vein local loopback proxies &amp; redaction boundary</div>
      <svg viewBox="0 0 680 210" width="100%" role="img" aria-label="Diagram showing Local App connecting through Vein HTTP, PostgreSQL, MySQL, and Redis proxies into Vein Engine and SQLite">
        <rect x="10" y="18" width="175" height="170" rx="10" fill="none" stroke="currentColor" stroke-opacity="0.22" />
        <text x="24" y="42" fill="currentColor" font-size="12.5" font-weight="700">1. Local App</text>
        <text x="24" y="68" fill="currentColor" opacity="0.78" font-size="11.5">Browser / FE Bridge</text>
        <text x="24" y="94" fill="currentColor" opacity="0.78" font-size="11.5">API Server (Node, Py, Go)</text>
        <text x="24" y="120" fill="currentColor" opacity="0.78" font-size="11.5">ORM / DB Pool</text>
        <text x="24" y="146" fill="currentColor" opacity="0.78" font-size="11.5">Cache Client</text>

        <path d="M 185 103 L 235 103" stroke="#EA4B3E" stroke-width="1.8" />
        <rect x="235" y="18" width="210" height="170" rx="10" fill="none" stroke="#EA4B3E" stroke-opacity="0.55" />
        <text x="249" y="42" fill="currentColor" font-size="12.5" font-weight="700">2. Vein Wire Proxies</text>
        <text x="249" y="68" fill="currentColor" opacity="0.82" font-size="11.5">HTTP Reverse (:4710)</text>
        <text x="249" y="94" fill="currentColor" opacity="0.82" font-size="11.5">PostgreSQL Wire (:5433)</text>
        <text x="249" y="120" fill="currentColor" opacity="0.82" font-size="11.5">MySQL / MariaDB (:3307)</text>
        <text x="249" y="146" fill="currentColor" opacity="0.82" font-size="11.5">Redis RESP2/3 (:6389)</text>

        <path d="M 445 103 L 495 103" stroke="#EA4B3E" stroke-width="1.8" />
        <rect x="495" y="18" width="175" height="170" rx="10" fill="none" stroke="currentColor" stroke-opacity="0.22" />
        <text x="509" y="42" fill="currentColor" font-size="12.5" font-weight="700">3. Vein Engine</text>
        <text x="509" y="68" fill="currentColor" opacity="0.78" font-size="11.5">In-Memory Redaction</text>
        <text x="509" y="94" fill="currentColor" opacity="0.78" font-size="11.5">64 Runtime Rules</text>
        <text x="509" y="120" fill="currentColor" opacity="0.78" font-size="11.5">Flow Canvas (:4711)</text>
        <text x="509" y="146" fill="currentColor" opacity="0.78" font-size="11.5">MCP Bridge &amp; CI Gate</text>
      </svg>
      <div class="docs-chart-sub">Secrets, auth bytes, SQL literals, and resultset cells are scrubbed in memory before anything reaches SQLite.</div>
    </div>
  `;

  const PAGES = {
    introduction: {
      group: 'Getting Started',
      title: 'Introduction',
      lead: 'Vein is a local runtime flow inspector and anti-pattern auditor that maps every browser click down to HTTP, SQL, and cache operations before code ships.',
      html: `
        <h2 id="what-is-vein">What is Vein?</h2>
        <p>Vein runs as lightweight loopback proxies on your workstation, observing real traffic without requiring SDKs or code modifications in your application.</p>
        <ul>
          <li><strong>Zero-code integration:</strong> Point your app at Vein's HTTP (<code>:4710</code>), PostgreSQL (<code>:5433</code>), MySQL/MariaDB (<code>:3307</code>), or Redis (<code>:6389</code>) proxies, or wrap your dev server with <code>vein dev</code>.</li>
          <li><strong>64 deterministic rules:</strong> Catches N+1 queries, missing transaction boundaries, client field leaks, unparameterized SQL, Redis blocking scans, and AI agentic risks.</li>
          <li><strong>Visual Flow Canvas &amp; Diffs:</strong> Inspect 1-Endpoint Traces, App Maps, and side-by-side <code>before</code> vs <code>after</code> capture comparisons on <code>127.0.0.1:4711</code>.</li>
          <li><strong>MCP &amp; CI native:</strong> Expose compact redacted tools to Claude Code, Cursor, or Antigravity via <code>vein mcp</code> and fail CI regressions with <code>vein check</code>.</li>
        </ul>

        <h2 id="how-docs-work">How these docs are organized</h2>
        <p>Use the sidebar to jump between installation, individual wire proxies, stack integration guides, the interactive 64-rule catalog, and CLI/config references. Press <kbd class="docs-kbd">Ctrl K</kbd> anywhere to search.</p>
        ${CHART_ARCHITECTURE}
      `,
    },
    installation: {
      group: 'Getting Started',
      title: 'Installation',
      lead: 'Install the vein CLI globally via npm, build from source with Cargo, or download prebuilt release binaries.',
      html: `
        <h2 id="install-npm">Install via npm (Recommended)</h2>
        <p>The <code>vein-cli</code> npm package downloads the matching prebuilt native binary (with the embedded Web UI bundled inside) for your OS and CPU architecture.</p>
        <pre data-code-lang="bash"><code>npm install -g vein-cli
vein --version</code></pre>

        <h2 id="install-cargo">Build from source with Cargo</h2>
        <p>Requires a recent Rust toolchain and Node.js (used once at compile time to bundle the Svelte 5 Web UI).</p>
        <pre data-code-lang="bash"><code>cargo install --git https://github.com/ifnuu01/Vein vein-cli</code></pre>

        <h2 id="supported-platforms">Supported Platforms</h2>
        <div class="docs-table-wrap">
          <table class="docs-table">
            <thead>
              <tr>
                <th>OS / Architecture</th>
                <th>Release Target</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              <tr><td>Windows (x64)</td><td><code>x86_64-pc-windows-msvc</code></td><td>Supported</td></tr>
              <tr><td>macOS (Apple Silicon / arm64)</td><td><code>aarch64-apple-darwin</code></td><td>Supported</td></tr>
              <tr><td>macOS (Intel / x64)</td><td><code>x86_64-apple-darwin</code></td><td>Supported</td></tr>
              <tr><td>Linux (x64 GNU)</td><td><code>x86_64-unknown-linux-gnu</code></td><td>Supported</td></tr>
              <tr><td>Linux (arm64 GNU)</td><td><code>aarch64-unknown-linux-gnu</code></td><td>Supported</td></tr>
            </tbody>
          </table>
        </div>
      `,
    },
    'quick-start': {
      group: 'Getting Started',
      title: 'Quick Start',
      lead: 'Explore Vein in 10 seconds with an offline sandbox, scaffold vein.yml automatically, or wrap your existing dev server.',
      html: `
        <h2 id="vein-demo">1. Try Vein offline with vein demo</h2>
        <p>No local backend or database needed. <code>vein demo</code> boots an isolated temporary workspace seeded with realistic <code>before</code> vs <code>after</code> captures (N+1 queries, client field leaks, leading-wildcard LIKE, unparameterized SQL, and frontend origins) and removes the temp directory on exit.</p>
        <pre data-code-lang="bash"><code>vein demo</code></pre>

        <h2 id="vein-init">2. Scaffold vein.yml with vein init</h2>
        <p><code>vein init</code> inspects your repository (Next.js, Express, Fastify, Django, FastAPI, Go, Rust, Prisma, Drizzle) and generates a tailored <code>vein.yml</code> without overwriting existing files unless <code>--force</code> is passed.</p>
        <pre data-code-lang="bash"><code>vein init
# Non-interactive overwrite:
vein init --yes --force</code></pre>

        <h2 id="vein-dev">3. Wrap your dev server with vein dev</h2>
        <p><code>vein dev -- &lt;command&gt;</code> discovers <code>DATABASE_URL</code>, <code>MYSQL_URL</code>, and <code>REDIS_URL</code> read-only (never touching files on disk), launches Vein's loopback proxies, injects the rewritten proxy URLs and <code>VEIN_UI_URL</code> into the child process, and shuts down cleanly on Ctrl+C.</p>
        <pre data-code-lang="bash"><code>vein dev --target-http http://127.0.0.1:3000 -- npm run dev</code></pre>

        <div class="docs-callout">
          <strong>Tip:</strong> Keep sending browser or API test requests to <code>http://127.0.0.1:4710</code> so HTTP requests correlate with downstream SQL and Redis spans automatically.
        </div>
      `,
    },
    architecture: {
      group: 'Proxies & Architecture',
      title: 'How Vein Works',
      lead: 'Streaming O(1) memory wire proxies paired with time-window + traceparent correlation and SQLite retention pruning.',
      html: `
        <h2 id="wire-pipeline">Wire Proxy &amp; Correlation Pipeline</h2>
        <p>Vein terminates no external network traffic; every listener binds strictly to <code>127.0.0.1</code>.</p>
        ${CHART_ARCHITECTURE}
        <ul>
          <li><strong>HTTP Reverse Proxy (<code>:4710</code>):</strong> Captures routes, normalized route templates, status codes, headers, and bounded JSON key paths/sizes.</li>
          <li><strong>SQL Wire Proxies (PG <code>:5433</code>, MySQL <code>:3307</code>):</strong> Stream packets in bounded memory, extract AST facts via <code>sqlparser</code>, compute fingerprints, and count returned/affected rows without storing row cells.</li>
          <li><strong>Redis Wire Proxy (<code>:6389</code>):</strong> Decodes RESP2/RESP3 commands and pairs pipelined responses FIFO.</li>
          <li><strong>Correlation &amp; Settlement:</strong> Links queries and Redis commands to HTTP requests using W3C <code>traceparent</code>, <code>sqlcommenter</code> tags, open transaction affinity, and tight overlap scoring.</li>
        </ul>

        <h2 id="storage-retention">Local SQLite &amp; Pruning</h2>
        <p>Telemetry lives in <code>.vein/vein.db</code> (WAL mode with <code>INCREMENTAL</code> auto-vacuum). Rolling buffer events automatically prune by age (24h), count (50,000), and disk budget (200 MB), while pinned captures stay protected.</p>
      `,
    },
    'postgres-wire': {
      group: 'Proxies & Architecture',
      title: 'PostgreSQL & SCRAM-PLUS',
      lead: 'Full PostgreSQL v3 Simple + Extended protocol parsing, TLS MITM proxying, and automatic SCRAM-SHA-256-PLUS channel binding negotiation.',
      html: `
        <h2 id="pg-protocol">Protocol &amp; Prepared Statements</h2>
        <p>The PostgreSQL proxy on <code>127.0.0.1:5433</code> pairs <code>Parse</code>, <code>Bind</code>, <code>Describe</code>, <code>Execute</code>, and <code>Sync</code> pipelines FIFO, captures <code>COPY</code> byte counts in O(1) memory, and tracks <code>ReadyForQuery</code> transaction state (<code>idle</code>, <code>in_transaction</code>, <code>failed</code>).</p>

        <h2 id="scram-channel-binding">SCRAM-SHA-256-PLUS Negotiation</h2>
        <p>When proxying TLS against hosted Postgres providers (Supabase, Neon, RDS), TLS MITM breaks TLS channel binding (<code>SCRAM-SHA-256-PLUS</code>). Vein automatically handles this cleanly:</p>
        <ul>
          <li><code>pg.strip_channel_binding: auto</code> (default): Rewrites <code>AuthenticationSASL</code> frames to strip <code>SCRAM-SHA-256-PLUS</code> when <code>SCRAM-SHA-256</code> is also offered over proxied TLS.</li>
          <li>If the upstream enforces <code>SCRAM-SHA-256-PLUS</code> exclusively, Vein returns an actionable PostgreSQL error with explicit <code>detail</code> and <code>hint</code> diagnostics (e.g. disabling channel binding on the client or connecting without TLS proxy MITM).</li>
        </ul>
        <pre data-code-lang="yaml"><code>pg:
  strip_channel_binding: auto # auto | always | never</code></pre>
      `,
    },
    'mysql-wire': {
      group: 'Proxies & Architecture',
      title: 'MySQL & MariaDB Proxy',
      lead: 'Streaming MySQL/MariaDB wire proxy with prepared statements, CLIENT_DEPRECATE_EOF support, and MySqlDialect AST analysis.',
      html: `
        <h2 id="mysql-setup">Enable MySQL / MariaDB Proxying</h2>
        <p>Enable the MySQL proxy in <code>vein.yml</code> or set <code>MYSQL_URL</code> when running <code>vein dev</code>. Vein binds <code>127.0.0.1:3307</code> by default and accepts both <code>mysql://</code> and <code>mariadb://</code> upstream URLs.</p>
        <pre data-code-lang="yaml"><code>mysql:
  enabled: true
  listen: 3307
  upstream: "mysql://appuser:password@127.0.0.1:3306/app"</code></pre>

        <h2 id="mysql-features">Wire Protocol &amp; Dialect Details</h2>
        <ul>
          <li><strong>Prepared Statements:</strong> Tracks <code>COM_STMT_PREPARE</code>, <code>COM_STMT_EXECUTE</code>, and <code>COM_STMT_CLOSE</code> per connection without storing binary parameter payloads.</li>
          <li><strong>CLIENT_DEPRECATE_EOF:</strong> Supports both legacy <code>0xFE</code> EOF packets and modern OK-format terminators, plus multi-packet (&gt;16 MB) <code>0xFFFFFF</code> row counting in O(1) memory.</li>
          <li><strong>MySqlDialect AST &amp; Redaction:</strong> Parses backtick identifiers, <code>LIMIT offset, count</code>, and <code>ON DUPLICATE KEY UPDATE</code>, and normalizes MySQL double-quoted string literals to <code>?</code> so user data never hits disk.</li>
        </ul>
      `,
    },
    'redis-wire': {
      group: 'Proxies & Architecture',
      title: 'Redis RESP2/RESP3 Proxy',
      lead: 'Observe Redis commands, cache hit/miss ratios, payload sizes, and 4 dedicated cache anti-pattern rules.',
      html: `
        <h2 id="redis-setup">Enable Redis Proxying</h2>
        <p>Configure <code>redis:</code> in <code>vein.yml</code> (default listen port <code>127.0.0.1:6389</code>) or run with <code>REDIS_URL</code> set under <code>vein dev</code>.</p>
        <pre data-code-lang="yaml"><code>redis:
  enabled: true
  listen: 6389
  upstream: "redis://127.0.0.1:6379"
  oversized_bytes_threshold: 102400</code></pre>

        <h2 id="redis-rules">Redis Runtime Rules</h2>
        <ul>
          <li><code>redis-n-plus-one</code>: Repeated identical cache key pattern reads inside one HTTP request.</li>
          <li><code>redis-missing-ttl</code>: <code>SET</code> or <code>HSET</code> mutations executed without expiration (<code>EX</code>/<code>PX</code>/<code>EXAT</code>/<code>PXAT</code>).</li>
          <li><code>redis-keys-scan-blocking</code>: Dangerous <code>KEYS *</code> or unbounded scans in request paths.</li>
          <li><code>redis-oversized-value</code>: Cache payloads exceeding <code>redis.oversized_bytes_threshold</code> (default 100 KB).</li>
        </ul>
      `,
    },
    'stack-guides': {
      group: 'Stack Guides',
      title: 'Framework & ORM Guides',
      lead: 'Connect Next.js, Express, Fastify, FastAPI, Go, and browser click origins to Vein in under a minute.',
      html: `
        <h2 id="nextjs-prisma">Next.js + Prisma</h2>
        <pre data-code-lang="yaml"><code># vein.yml
upstream:
  app: "http://127.0.0.1:3000"
  postgres: "postgresql://postgres:postgres@127.0.0.1:5432/app"
  tls: auto</code></pre>
        <pre data-code-lang="bash"><code>vein dev --target-http http://127.0.0.1:3000 -- npm run dev</code></pre>

        <h2 id="express-drizzle">Express / Fastify + Drizzle or node-postgres</h2>
        <pre data-code-lang="bash"><code># Terminal 1: Start Vein daemon using vein.yml
vein start

# Terminal 2: Point DATABASE_URL to Vein's PG proxy port (5433)
DATABASE_URL="postgresql://postgres:postgres@127.0.0.1:5433/app" npm run dev</code></pre>

        <h2 id="fastapi-sqlalchemy">FastAPI + SQLAlchemy</h2>
        <pre data-code-lang="bash"><code>vein dev --target-http http://127.0.0.1:8000 \\
  --database-url postgresql://postgres:postgres@127.0.0.1:5432/app \\
  -- uvicorn app.main:app --reload --port 8000</code></pre>

        <h2 id="go-pgx">Go + pgx</h2>
        <pre data-code-lang="bash"><code>vein dev --target-http http://127.0.0.1:8080 -- go run ./cmd/server</code></pre>
        <div class="docs-callout">
          <strong>Parallel Attribution Tip:</strong> Append W3C <code>traceparent</code> via <code>sqlcommenter</code> (e.g. <code>/*traceparent='...'*/</code>) for 100% deterministic attribution when a route runs concurrent queries on pooled connections.
        </div>

        <h2 id="browser-bridge">Browser Bridge (/bridge.js)</h2>
        <p>Load the authenticated bridge script from your local dev page (using your workspace daemon token) to capture frontend click, form submit, and component origin metadata linked to traces via <code>traceparent</code>.</p>
        <pre data-code-lang="html"><code>&lt;script src="http://127.0.0.1:4711/bridge.js?token=YOUR_WORKSPACE_TOKEN" async&gt;&lt;/script&gt;</code></pre>
      `,
    },
    'runtime-rules': {
      group: 'Rules & Security',
      title: '64 Runtime Audit Rules',
      lead: 'Explore and filter all 64 deterministic rules across Vein’s 6 audit packs: Security, Integrity, SQL & ORM, Redis, Hygiene, and AI Agentic.',
      html: `
        <h2 id="rules-catalog">Rule Registry</h2>
        <p>Every rule runs deterministically on settled request and time-window views in under 1 ms per request. Opt-in rules can be enabled via <code>rules.enable</code> or <code>rules.strict: true</code> in <code>vein.yml</code>.</p>
        <div id="rules-root"></div>
      `,
    },
    'redaction-security': {
      group: 'Rules & Security',
      title: 'Redact-on-Write & Privacy',
      lead: 'Compile-time enforced redaction guarantees no credentials, tokens, SQL literals, or database rows ever touch disk.',
      html: `
        <h2 id="redaction-invariant">How Redact-on-Write Works</h2>
        <ul>
          <li><strong>Type-level boundary:</strong> <code>vein-store</code> persistence methods only accept <code>RedactedHttpEvent</code> and <code>RedactedQueryEvent</code> wrappers constructed exclusively inside <code>vein_core::redact</code>.</li>
          <li><strong>Auth &amp; headers:</strong> Sensitive headers (<code>Authorization</code>, <code>Cookie</code>, <code>Set-Cookie</code>, <code>X-Api-Key</code>), JWTs, Bearer tokens, AWS keys, and URL passwords are masked immediately in memory.</li>
          <li><strong>SQL &amp; wire payloads:</strong> PostgreSQL and MySQL passwords, bind parameters, single/double-quoted literals, and resultset cells are discarded or normalized to <code>$?</code>/<code>?</code> before persistence.</li>
          <li><strong>Loopback &amp; token auth:</strong> Local listeners bind exclusively to <code>127.0.0.1</code>, and UI/API/bridge endpoints enforce per-workspace bearer/cookie token authentication with strict CSP headers.</li>
        </ul>
      `,
    },
    'vein-yml': {
      group: 'Reference',
      title: 'vein.yml Configuration',
      lead: 'Strict YAML schema validated with deny_unknown_fields and exact line-number diagnostics.',
      html: `
        <h2 id="schema-example">Complete Schema</h2>
        <p>Empty or omitted <code>vein.yml</code> files fall back cleanly to built-in defaults. Unknown keys fail fast with exact key and line diagnostics.</p>
        <pre data-code-lang="yaml"><code>ports:
  http: 4710
  pg: 5433
  ui: 4711

upstream:
  app: "http://127.0.0.1:3000"
  postgres: "postgresql://postgres:postgres@127.0.0.1:5432/app"
  tls: auto # auto | require | disable

pg:
  strip_channel_binding: auto # auto | always | never

mysql:
  enabled: false
  listen: 3307
  upstream: "mysql://root:password@127.0.0.1:3306/app"

redis:
  enabled: false
  listen: 6389
  upstream: "redis://127.0.0.1:6379"
  oversized_bytes_threshold: 102400

routes:
  normalize:
    - "/api/users/:id"
    - "/api/orders/:id/items"

client_facing:
  routes:
    - "/api/portal/**"
  forbidden_fields:
    - "passwordHash"
    - "vendorCost"
    - "internalMargin"
  match: normalized # normalized | exact

ignore_tables:
  - "session"
  - "sessions"
  - "_prisma_migrations"
  - "__drizzle_migrations"
  - "drizzle.__drizzle_migrations"

tenancy:
  column: "tenant_id"
  tables:
    - "orders"
    - "invoices"

mass_write:
  max_rows: 50

allow:
  unauthenticated_mutation:
    - "POST /api/webhooks/stripe"
  unauthenticated_admin: []
  missing_idempotency: []

rules:
  disable: []
  enable:
    - "select-star"
  packs: [] # security | integrity | performance | redis | hygiene | ai-agentic | all
  strict: false
  duplicate_fetch:
    ignore_strict_mode_pairs: false

limits:
  max_body_bytes: 65536

noise:
  hmr: true
  static_assets: true
  next_static: true

budgets:
  fail_on: high # critical | high | performance
  routes:
    "/api/orders":
      max_sql: 5
      max_db_ms: 80
      max_duration_ms: 250</code></pre>
      `,
    },
    'mcp-and-ci': {
      group: 'Reference',
      title: 'MCP Bridge & CI Gate',
      lead: 'Give AI coding agents empirical runtime proof over MCP and enforce per-route budgets in CI.',
      html: `
        <h2 id="mcp-bridge">Connect Claude Code, Cursor, or Antigravity via MCP</h2>
        <p>Print ready-to-paste stdio MCP configuration with <code>vein mcp --print-config</code>. Vein exposes 8 compact, strictly redacted tools capped at 4 KB per response: <code>get_status</code>, <code>start_capture</code>, <code>stop_capture</code>, <code>get_findings</code>, <code>get_request</code>, <code>compare_captures</code>, <code>list_captures</code>, and <code>verify_fix</code>.</p>
        <pre data-code-lang="json"><code>{
  "mcpServers": {
    "vein": {
      "command": "vein",
      "args": ["mcp"]
    }
  }
}</code></pre>

        <h2 id="ci-gate">CI Gate with vein check</h2>
        <p>Enforce <code>vein.yml</code> severity thresholds and per-route query/latency budgets in automated test pipelines. Returns exit code <code>1</code> when gates or baseline comparisons regress.</p>
        <pre data-code-lang="bash"><code>vein check --capture cap_after --baseline cap_before --fail-on high --markdown</code></pre>
      `,
    },
    'cli-reference': {
      group: 'Reference',
      title: 'CLI Reference',
      lead: 'Complete reference of vein CLI subcommands and flags.',
      html: `
        <h2 id="subcommands">Subcommands</h2>
        <div class="docs-table-wrap">
          <table class="docs-table">
            <thead>
              <tr>
                <th>Command</th>
                <th>Key Flags</th>
                <th>Purpose</th>
              </tr>
            </thead>
            <tbody>
              <tr><td><code>vein demo</code></td><td><code>--no-open</code>, <code>--port &lt;u16&gt;</code></td><td>Boot isolated offline sandbox pre-seeded with before/after captures and cleanup on exit.</td></tr>
              <tr><td><code>vein init</code></td><td><code>--force</code>, <code>--yes</code></td><td>Detect project stack and generate a tailored <code>vein.yml</code>.</td></tr>
              <tr><td><code>vein dev -- &lt;cmd&gt;</code></td><td><code>--http-port</code>, <code>--pg-port</code>, <code>--ui-port</code>, <code>--target-http</code>, <code>--database-url</code>, <code>--no-open</code>, <code>--insecure-upstream</code></td><td>Start proxies and launch child dev command with auto-wired env vars.</td></tr>
              <tr><td><code>vein start</code></td><td><code>--http-port</code>, <code>--pg-port</code>, <code>--ui-port</code>, <code>--insecure-upstream</code></td><td>Start the per-workspace Vein daemon.</td></tr>
              <tr><td><code>vein stop</code></td><td></td><td>Stop the running Vein daemon in the workspace.</td></tr>
              <tr><td><code>vein status</code></td><td></td><td>Print active daemon ports, UI URL with auth token, redacted upstreams, and parse failure stats.</td></tr>
              <tr><td><code>vein capture</code></td><td><code>start &lt;label&gt;</code>, <code>stop</code>, <code>list</code>, <code>pin &lt;id&gt;</code></td><td>Manage capture windows from the shell.</td></tr>
              <tr><td><code>vein compare</code></td><td><code>&lt;before&gt; &lt;after&gt;</code>, <code>--json</code></td><td>Compare two capture windows with route and finding diffs.</td></tr>
              <tr><td><code>vein findings</code></td><td><code>--capture</code>, <code>--min-severity</code>, <code>--pack</code>, <code>--json</code></td><td>List findings ordered Critical -&gt; High -&gt; Performance.</td></tr>
              <tr><td><code>vein check</code></td><td><code>--capture</code>, <code>--baseline</code>, <code>--fail-on</code>, <code>--json</code>, <code>--markdown</code></td><td>Evaluate severity and budget gates for CI.</td></tr>
              <tr><td><code>vein mcp</code></td><td><code>--print-config</code></td><td>Run stdio MCP bridge or print client JSON configuration.</td></tr>
              <tr><td><code>vein report</code></td><td><code>&lt;capture&gt;</code>, <code>--vs</code>, <code>--format markdown|html</code>, <code>--output</code></td><td>Generate Markdown/Mermaid or self-contained HTML audit reports.</td></tr>
              <tr><td><code>vein export-otlp</code></td><td><code>&lt;capture&gt;</code>, <code>--output</code></td><td>Export OpenTelemetry OTLP/JSON <code>resourceSpans</code> traces.</td></tr>
              <tr><td><code>vein explain</code></td><td><code>&lt;sql&gt;</code>, <code>--json</code></td><td>Run opt-in read-only PostgreSQL <code>EXPLAIN (FORMAT JSON)</code> on a <code>SELECT</code>.</td></tr>
              <tr><td><code>vein catalog</code></td><td><code>--capture</code>, <code>--format json|openapi|matrix</code></td><td>Generate auto-discovered API catalog or Security Exposure Matrix.</td></tr>
            </tbody>
          </table>
        </div>
      `,
    },
  };

  const ALL_ORDER = NAV_GROUPS.flatMap((g) => g.pages);

  const navEl = document.querySelector('[data-docs-nav]');
  const articleEl = document.querySelector('[data-docs-article]');
  const pagerEl = document.querySelector('[data-docs-pager]');
  const tocEl = document.querySelector('[data-docs-toc]');
  const breadcrumbEl = document.querySelector('[data-docs-breadcrumb]');
  const sidebarEl = document.querySelector('[data-docs-sidebar]');
  const backdropEl = document.querySelector('[data-docs-backdrop]');
  const mobileBtn = document.querySelector('[data-docs-mobile-nav-btn]');

  let currentSlug = 'introduction';
  let tocClickLockUntil = 0;

  function renderSidebar() {
    if (!navEl) return;
    navEl.innerHTML = NAV_GROUPS.map(
      (group) => `
      <div class="docs-group" data-docs-group>
        <button type="button" class="docs-group-btn" aria-expanded="true">
          <span>${group.title}</span>
          <svg class="docs-group-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <polyline points="6 9 12 15 18 9" />
          </svg>
        </button>
        <ul class="docs-group-list">
          ${group.pages
            .map(
              (slug) =>
                `<li><a class="docs-nav-link" href="#${slug}" data-doc-slug="${slug}">${PAGES[slug].title}</a></li>`
            )
            .join('')}
        </ul>
      </div>
    `
    ).join('');

    navEl.querySelectorAll('.docs-group-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const grp = btn.closest('[data-docs-group]');
        if (!grp) return;
        const collapsed = grp.classList.toggle('is-collapsed');
        btn.setAttribute('aria-expanded', String(!collapsed));
      });
    });
  }

  function mountRulesCatalog() {
    const root = document.getElementById('rules-root');
    if (!root) return;

    const counts = {
      all: RULES.length,
      security: RULES.filter((r) => r[2] === 'security').length,
      integrity: RULES.filter((r) => r[2] === 'integrity').length,
      performance: RULES.filter((r) => r[2] === 'performance').length,
      redis: RULES.filter((r) => r[2] === 'redis').length,
      hygiene: RULES.filter((r) => r[2] === 'hygiene').length,
      ai_agentic: RULES.filter((r) => r[2] === 'ai_agentic').length,
    };

    root.innerHTML = `
      <div class="docs-filter-bar" role="region" aria-label="Rule filters">
        <button type="button" class="docs-filter-btn is-active" data-pack-filter="all">All (${counts.all})</button>
        <button type="button" class="docs-filter-btn" data-pack-filter="security">Security (${counts.security})</button>
        <button type="button" class="docs-filter-btn" data-pack-filter="integrity">Integrity (${counts.integrity})</button>
        <button type="button" class="docs-filter-btn" data-pack-filter="performance">SQL &amp; ORM (${counts.performance})</button>
        <button type="button" class="docs-filter-btn" data-pack-filter="redis">Redis (${counts.redis})</button>
        <button type="button" class="docs-filter-btn" data-pack-filter="hygiene">Hygiene (${counts.hygiene})</button>
        <button type="button" class="docs-filter-btn" data-pack-filter="ai_agentic">AI Agentic (${counts.ai_agentic})</button>
        <input id="rule-search" class="docs-rule-search" type="search" placeholder="Filter by rule ID or standard..." aria-label="Filter rules by ID or standard" />
      </div>
      <p id="rules-visible-count" class="docs-rules-count">Showing ${counts.all} of ${counts.all} rules</p>
      <div class="docs-table-wrap">
        <table class="docs-table">
          <thead>
            <tr>
              <th>Rule ID</th>
              <th>Severity</th>
              <th>Pack</th>
              <th>Standards &amp; Default</th>
            </tr>
          </thead>
          <tbody id="rules-table-body">
            ${RULES.map(([id, sev, pack, meta]) => {
              const sevClass =
                sev === 'critical' ? 'sev-critical' : sev === 'high' ? 'sev-high' : 'sev-perf';
              return `<tr data-pack="${pack}"><td><code>${id}</code></td><td><span class="sev-tag ${sevClass}">${sev}</span></td><td>${PACK_LABELS[pack]}</td><td>${meta}</td></tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>
    `;

    const filterBtns = Array.from(root.querySelectorAll('.docs-filter-btn'));
    const searchInput = document.getElementById('rule-search');
    const rows = Array.from(root.querySelectorAll('#rules-table-body tr'));
    const visibleCount = document.getElementById('rules-visible-count');
    let activePack = 'all';

    function applyFilter() {
      const q = (searchInput && searchInput.value ? searchInput.value : '').trim().toLowerCase();
      let shown = 0;
      rows.forEach((row) => {
        const pack = row.dataset.pack || '';
        const text = (row.textContent || '').toLowerCase();
        const show = (activePack === 'all' || pack === activePack) && (!q || text.includes(q));
        row.hidden = !show;
        if (show) shown += 1;
      });
      if (visibleCount) {
        visibleCount.textContent = `Showing ${shown} of ${rows.length} rules`;
      }
    }

    filterBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        activePack = btn.dataset.packFilter || 'all';
        filterBtns.forEach((b) => b.classList.toggle('is-active', b === btn));
        applyFilter();
      });
    });

    if (searchInput) {
      searchInput.addEventListener('input', applyFilter);
    }
  }

  function closeMobileSidebar() {
    if (!sidebarEl || !backdropEl || !mobileBtn) return;
    sidebarEl.classList.remove('is-open');
    backdropEl.classList.remove('is-open');
    mobileBtn.setAttribute('aria-expanded', 'false');
  }

  if (mobileBtn && sidebarEl && backdropEl) {
    mobileBtn.addEventListener('click', () => {
      const open = sidebarEl.classList.toggle('is-open');
      backdropEl.classList.toggle('is-open', open);
      mobileBtn.setAttribute('aria-expanded', String(open));
    });
    backdropEl.addEventListener('click', closeMobileSidebar);
  }

  function setActiveToc(id) {
    if (!tocEl || !id) return;
    tocEl.querySelectorAll('a[data-toc-id]').forEach((a) => {
      a.classList.toggle('is-active', a.getAttribute('data-toc-id') === id);
    });
  }

  function renderPage(slug, opts = { pushHash: true, scrollTop: true }) {
    const resolved = LEGACY_HASH_MAP[slug] || slug;
    const targetSlug = PAGES[resolved] ? resolved : 'introduction';
    currentSlug = targetSlug;
    const page = PAGES[targetSlug];

    if (opts.pushHash) {
      history.replaceState(null, '', `#${targetSlug}`);
    }

    document.title = `${page.title} - Vein Docs`;
    if (breadcrumbEl) breadcrumbEl.textContent = page.group;

    const idx = ALL_ORDER.indexOf(targetSlug);
    const nextSlug = idx >= 0 && idx + 1 < ALL_ORDER.length ? ALL_ORDER[idx + 1] : null;
    const prevSlug = idx > 0 ? ALL_ORDER[idx - 1] : null;

    const nextCardHtml = nextSlug
      ? `
      <a class="docs-next-card" href="#${nextSlug}" data-doc-slug="${nextSlug}">
        <div>
          <div class="docs-next-title">Next: ${PAGES[nextSlug].title}</div>
          <div class="docs-next-desc">${PAGES[nextSlug].lead}</div>
        </div>
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <polyline points="9 18 15 12 9 6" />
        </svg>
      </a>
    `
      : '';

    if (articleEl) {
      articleEl.innerHTML = `<h1>${page.title}</h1><p class="docs-lead">${page.lead}</p>${page.html}${nextCardHtml}`;
      mountRulesCatalog();

      articleEl.querySelectorAll('pre').forEach((pre) => {
        const lang = pre.getAttribute('data-code-lang') || 'code';
        const rawText = pre.textContent || '';
        const wrap = document.createElement('div');
        wrap.className = 'docs-pre-wrap';
        wrap.innerHTML = `<div class="docs-pre-head"><span>${lang}</span><button type="button" class="docs-copy-code">Copy</button></div>`;
        pre.parentNode.insertBefore(wrap, pre);
        wrap.appendChild(pre);

        const copyBtn = wrap.querySelector('.docs-copy-code');
        copyBtn.addEventListener('click', () => {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(rawText.trim()).catch(() => {});
          }
          copyBtn.textContent = 'Copied';
          setTimeout(() => {
            copyBtn.textContent = 'Copy';
          }, 1400);
        });
      });
    }

    if (pagerEl) {
      pagerEl.innerHTML = `
        ${
          prevSlug
            ? `<a class="docs-pager-link" href="#${prevSlug}" data-doc-slug="${prevSlug}">
                <span class="docs-pager-dir">Previous</span>
                <span class="docs-pager-name">${PAGES[prevSlug].title}</span>
              </a>`
            : '<span></span>'
        }
        ${
          nextSlug
            ? `<a class="docs-pager-link is-next" href="#${nextSlug}" data-doc-slug="${nextSlug}">
                <span class="docs-pager-dir">Next</span>
                <span class="docs-pager-name">${PAGES[nextSlug].title}</span>
              </a>`
            : ''
        }
      `;
    }

    document.querySelectorAll('[data-docs-nav] .docs-nav-link').forEach((a) => {
      const match = a.getAttribute('data-doc-slug') === targetSlug;
      a.classList.toggle('is-active', match);
      if (match) {
        const grp = a.closest('[data-docs-group]');
        if (grp) {
          grp.classList.remove('is-collapsed');
          grp.querySelector('.docs-group-btn')?.setAttribute('aria-expanded', 'true');
        }
      }
    });

    if (tocEl && articleEl) {
      const headings = Array.from(articleEl.querySelectorAll('h2[id]'));
      tocEl.innerHTML = headings
        .map(
          (h, i) =>
            `<a class="docs-toc-link${i === 0 ? ' is-active' : ''}" href="#${h.id}" data-toc-id="${h.id}">${h.textContent}</a>`
        )
        .join('');
      tocEl.querySelectorAll('a[data-toc-id]').forEach((link) => {
        link.addEventListener('click', (e) => {
          e.preventDefault();
          const id = link.getAttribute('data-toc-id');
          const target = id ? document.getElementById(id) : null;
          if (id) {
            setActiveToc(id);
            tocClickLockUntil = Date.now() + 650;
          }
          if (target) {
            const top = Math.max(0, target.getBoundingClientRect().top + window.scrollY - 84);
            window.scrollTo({ top, behavior: 'smooth' });
          }
        });
      });
    }

    closeMobileSidebar();
    if (opts.scrollTop) window.scrollTo({ top: 0, behavior: 'auto' });
  }

  const copyPageBtn = document.querySelector('[data-copy-page]');
  const copyPageLabel = document.querySelector('[data-copy-page-label]');
  if (copyPageBtn && copyPageLabel) {
    copyPageBtn.addEventListener('click', () => {
      const page = PAGES[currentSlug];
      const tmp = document.createElement('div');
      tmp.innerHTML = page.html;
      const plain = `# ${page.title}\n\n${page.lead}\n\n${tmp.textContent.replace(/\s+\n/g, '\n').trim()}`;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(plain).catch(() => {});
      }
      copyPageLabel.textContent = 'Copied';
      setTimeout(() => {
        copyPageLabel.textContent = 'Copy page';
      }, 1500);
    });
  }

  document.addEventListener('click', (e) => {
    const link = e.target.closest('a[data-doc-slug]');
    if (!link) return;
    e.preventDefault();
    const slug = link.getAttribute('data-doc-slug');
    if (slug) renderPage(slug, { pushHash: true, scrollTop: true });
  });

  window.addEventListener(
    'scroll',
    () => {
      if (!articleEl || !tocEl) return;
      if (Date.now() < tocClickLockUntil) return;
      const headings = Array.from(articleEl.querySelectorAll('h2[id]'));
      if (headings.length === 0) return;
      let activeId = headings[0].id;
      if (
        window.scrollY > 10 &&
        window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 24
      ) {
        activeId = headings[headings.length - 1].id;
      } else {
        for (const h of headings) {
          if (h.getBoundingClientRect().top <= 140) {
            activeId = h.id;
          }
        }
      }
      setActiveToc(activeId);
    },
    { passive: true }
  );

  // Search index across all pages + all 64 rules
  const PAGE_INDEX = ALL_ORDER.map((slug) => {
    const p = PAGES[slug];
    const tmp = document.createElement('div');
    tmp.innerHTML = p.html;
    const plain = `${p.title} ${p.lead} ${tmp.textContent}`.replace(/\s+/g, ' ').trim();
    return {
      slug,
      group: p.group,
      title: p.title,
      lead: p.lead,
      lower: plain.toLowerCase(),
      titleLower: p.title.toLowerCase(),
      leadLower: p.lead.toLowerCase(),
    };
  });

  const RULE_INDEX = RULES.map(([id, sev, pack, meta]) => ({
    slug: 'runtime-rules',
    group: `Rule · ${PACK_LABELS[pack]} (${sev})`,
    title: id,
    lead: meta,
    lower: `${id} ${sev} ${PACK_LABELS[pack]} ${meta}`.toLowerCase(),
    titleLower: id.toLowerCase(),
    leadLower: meta.toLowerCase(),
  }));

  const SEARCH_INDEX = [...PAGE_INDEX, ...RULE_INDEX];
  const searchModal = document.querySelector('[data-search-modal]');
  const searchInput = document.querySelector('[data-search-input]');
  const searchResults = document.querySelector('[data-search-results]');
  let activeMatches = [];
  let selectedIdx = 0;

  function renderSearchResults(query) {
    if (!searchResults) return;
    const q = query.trim().toLowerCase();
    activeMatches = q
      ? SEARCH_INDEX.filter((item) => item.lower.includes(q)).sort((a, b) => {
          const score = (it) =>
            (it.titleLower.includes(q) ? 3 : 0) + (it.leadLower.includes(q) ? 2 : 0) + 1;
          return score(b) - score(a);
        }).slice(0, 12)
      : PAGE_INDEX.slice(0, 7);
    selectedIdx = 0;

    if (activeMatches.length === 0) {
      searchResults.innerHTML = `<div class="search-empty">No matching guides or rules for "${query.replace(/[<>&"]/g, '')}".</div>`;
      return;
    }

    searchResults.innerHTML = activeMatches
      .map(
        (item, idx) => `
      <button type="button" class="search-result-item${idx === 0 ? ' is-selected' : ''}" data-search-slug="${item.slug}" role="option">
        <span class="search-result-group">${item.group}</span>
        <span class="search-result-title">${item.title}</span>
        <span class="search-result-snippet">${item.lead}</span>
      </button>
    `
      )
      .join('');
  }

  function openSearch() {
    if (!searchModal || !searchInput) return;
    searchModal.hidden = false;
    searchInput.value = '';
    renderSearchResults('');
    searchInput.focus();
  }

  function closeSearch() {
    if (!searchModal) return;
    searchModal.hidden = true;
  }

  document.querySelectorAll('[data-search-open]').forEach((btn) => {
    btn.addEventListener('click', openSearch);
  });
  document.querySelectorAll('[data-search-close]').forEach((el) => {
    el.addEventListener('click', closeSearch);
  });

  if (searchInput && searchResults) {
    searchInput.addEventListener('input', () => renderSearchResults(searchInput.value));
    searchInput.addEventListener('keydown', (e) => {
      if (activeMatches.length === 0) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        selectedIdx = (selectedIdx + 1) % activeMatches.length;
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        selectedIdx = (selectedIdx - 1 + activeMatches.length) % activeMatches.length;
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const picked = activeMatches[selectedIdx];
        if (picked) {
          closeSearch();
          renderPage(picked.slug, { pushHash: true, scrollTop: true });
        }
        return;
      }
      searchResults.querySelectorAll('.search-result-item').forEach((el, i) => {
        el.classList.toggle('is-selected', i === selectedIdx);
      });
    });

    searchResults.addEventListener('click', (e) => {
      const itemBtn = e.target.closest('[data-search-slug]');
      if (!itemBtn) return;
      const slug = itemBtn.getAttribute('data-search-slug');
      closeSearch();
      if (slug) renderPage(slug, { pushHash: true, scrollTop: true });
    });
  }

  window.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (searchModal && searchModal.hidden) openSearch();
      else closeSearch();
    } else if (e.key === 'Escape') {
      if (searchModal && !searchModal.hidden) closeSearch();
      else closeMobileSidebar();
    }
  });

  window.addEventListener('hashchange', () => {
    const slug = window.location.hash.replace('#', '');
    if (slug && (PAGES[slug] || LEGACY_HASH_MAP[slug])) {
      renderPage(slug, { pushHash: false, scrollTop: true });
    }
  });

  renderSidebar();
  const initialSlug = window.location.hash.replace('#', '') || 'introduction';
  renderPage(initialSlug, { pushHash: false, scrollTop: false });
})();
