# Vein report: `before-fix` vs `after-fix`

| | Before | After |
| :--- | ---: | ---: |
| Requests | 6 | 6 |
| Avg SQL / request | 1.67 | 0.83 |
| p95 DB time | 350 ms | 9 ms |

## Resolved (2)
- `mass-write` (critical) on `POST /api/orders`: Mass write on `/api/orders`: UPDATE without WHERE clause (1800 rows affected)
- `n-plus-one` (performance) on `GET /api/products`: N+1 query burst (6x in 43 ms across 1 connection(s)) on `/api/products`

## Open (still present) (0)
- None

## Not tested in After (1)
- `slow-db` (performance) on `GET /api/reports/export`: Slow SQL query (350 ms > 200 ms) on `/api/reports/export`

## New regressions (1)
- `mass-write` (critical) on `DELETE /api/cart`: Mass write on `/api/cart`: DELETE without WHERE clause (320 rows affected)

## Only in After (1)
- `DELETE /api/cart`

## Flow sequence

```mermaid
sequenceDiagram
    participant App
    participant DB
    App->>DB: GET /api/products (1 SQL, 4 ms, HTTP 200)
    App->>DB: POST /api/orders (1 SQL, 9 ms, HTTP 201)
    App->>DB: GET /api/invoices (1 SQL, 6 ms, HTTP 200)
    App->>DB: GET /api/me (0 SQL, 0 ms, HTTP 200)
    App->>DB: DELETE /api/cart (1 SQL, 7 ms, HTTP 204)
    App->>DB: GET /api/search/<script>alert(1)</script> (1 SQL, 5 ms, HTTP 200)
```

**Verdict:** not clean: 0 open, 1 not tested, 1 new.
