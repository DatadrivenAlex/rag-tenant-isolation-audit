# RAG Tenant Isolation Audit

A small, runnable security lab for a critical RAG boundary: retrieval must be scoped to the authenticated tenant and the caller's document roles before candidates are ranked. It contrasts safe pre-filtered retrieval with a deliberately diagnostic global-scan pattern, and reports only synthetic candidate IDs for the unsafe comparison.

## Why this matters

A prompt is not an authorization boundary. If a retriever searches a shared corpus and applies tenant checks only after ranking, another tenant's records may affect candidate selection, logs, latency, or downstream traces even if a final filter removes them. This lab makes the boundary explicit and provides regression tests for tenant and role isolation.

## Run locally

```bash
uv sync --extra dev
uv run pytest
uv run ruff check .
uv run tenant-rag-audit
```

The demo uses a deterministic signed-hash token vector implemented with Python's standard library. It is a teaching fixture, not a semantic embedding model or a production vector database.

## Safe retrieval contract

`retrieve(query, principal, documents)`:

1. Requires a tenant context; absent context raises `MissingTenantError` (fail closed).
2. Applies tenant equality and optional role ACL checks before scoring any candidate.
3. Ranks only the permitted corpus and returns source citations with results.
4. Produces a trace of considered document IDs so tests can assert that foreign-tenant and unauthorized-role records never entered the candidate set.

`Principal` must be created from a trusted authentication/authorization layer. Do not accept a tenant ID supplied only by the end-user's query or request body. The library is an illustrative component, not a complete auth system.

## Diagnostic comparison

`retrieve_late_filter_diagnostic` intentionally models a global scan followed by a late authorization filter. It is for synthetic regression demonstrations only: it returns IDs and policy diagnostics, never document text, and must not serve user requests. Late filtering can both expose unauthorized candidates to internal stages and crowd out relevant authorized results from top-k.

Example output:

```json
{
  "secure_policy": "tenant_and_role_prefilter",
  "secure_candidate_ids": ["acme-runbook"],
  "secure_results": ["acme-runbook"],
  "diagnostic_policy": "diagnostic_global_then_filter_never_serve",
  "diagnostic_unauthorized_candidate_ids": ["globex-runbook"]
}
```

## Tests and limits

Tests cover missing tenant context, tenant mismatch, role ACLs, citation fields, deterministic ranking, and candidate-set auditing. All fixtures are synthetic. This project does not connect to Chroma, FAISS, PostgreSQL RLS, an LLM, or an external identity provider; it does not establish production security. Adapt the invariant to the actual vector-store filter semantics, authorization source, cache keys, logs, rerankers, and every retrieval path, then test those integrations separately.

## Layout

- `src/tenant_rag/` — deterministic toy retriever and audit trace
- `tests/` — tenant/role isolation regression tests
- `examples/cross_tenant_fixture.json` — small synthetic fixture
- `.github/workflows/ci.yml` — Python 3.11–3.13 test and lint matrix

## License

Apache-2.0
