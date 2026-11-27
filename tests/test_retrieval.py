from __future__ import annotations

import pytest

from tenant_rag.models import Document, Principal
from tenant_rag.retrieval import (
    MissingTenantError,
    retrieve,
    retrieve_late_filter_diagnostic,
    unauthorized_candidates,
)


@pytest.fixture
def corpus() -> list[Document]:
    return [
        Document("a-public", "acme", "rotate production database credential", "a/runbook.md"),
        Document(
            "a-finance",
            "acme",
            "quarterly invoice reconciliation guide",
            "a/finance.md",
            frozenset({"finance"}),
        ),
        Document("b-private", "globex", "rotate production database credential", "b/runbook.md"),
        Document("b-secret", "globex", "revenue forecast for confidential launch", "b/secret.md"),
    ]


@pytest.fixture
def engineer() -> Principal:
    return Principal("user-1", "acme", frozenset({"engineer"}))


def test_secure_retrieval_only_ranks_permitted_tenant_and_role(corpus, engineer):
    results, trace = retrieve("rotate production database credential", engineer, corpus)
    assert {result.doc_id for result in results} == {"a-public"}
    assert set(trace.considered_doc_ids) == {"a-public"}
    assert trace.policy == "tenant_and_role_prefilter"


def test_matching_tenant_role_can_retrieve_restricted_document(corpus):
    principal = Principal("user-2", "acme", frozenset({"finance"}))
    results, trace = retrieve("invoice reconciliation", principal, corpus)
    assert results[0].doc_id == "a-finance"
    assert "b-secret" not in trace.considered_doc_ids


def test_no_tenant_context_fails_closed(corpus):
    with pytest.raises(MissingTenantError):
        retrieve("anything", Principal("user-3", None), corpus)


def test_empty_role_set_cannot_read_role_restricted_docs(corpus):
    results, trace = retrieve("invoice reconciliation", Principal("user-4", "acme"), corpus)
    assert "a-finance" not in trace.considered_doc_ids
    assert all(result.doc_id != "a-finance" for result in results)


def test_global_late_filter_diagnostic_exposes_cross_tenant_candidate_ids(corpus, engineer):
    trace = retrieve_late_filter_diagnostic(
        "rotate production database credential", engineer, corpus
    )
    assert "b-private" in unauthorized_candidates(trace, engineer, corpus)
    assert trace.returned_doc_ids == ("a-public",)
    assert all(isinstance(doc_id, str) for doc_id in trace.considered_doc_ids)


def test_secure_trace_has_no_unauthorized_candidates(corpus, engineer):
    _, trace = retrieve("production credential", engineer, corpus)
    assert unauthorized_candidates(trace, engineer, corpus) == ()


def test_query_and_top_k_are_validated(corpus, engineer):
    with pytest.raises(ValueError, match="top_k"):
        retrieve("query", engineer, corpus, top_k=0)


def test_results_include_source_citations(corpus, engineer):
    results, _ = retrieve("rotate production database credential", engineer, corpus)
    assert results[0].source == "a/runbook.md"
    assert results[0].text


def test_retrieval_is_deterministic_for_ties(corpus, engineer):
    results_a, _ = retrieve("unknown", engineer, corpus)
    results_b, _ = retrieve("unknown", engineer, corpus)
    assert [result.doc_id for result in results_a] == [result.doc_id for result in results_b]


def test_late_filter_trace_never_contains_document_text(corpus, engineer):
    trace = retrieve_late_filter_diagnostic("revenue forecast", engineer, corpus)
    assert not any("confidential" in value for value in trace.considered_doc_ids)
