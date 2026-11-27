"""Run a tiny synthetic isolation example."""

from __future__ import annotations

import json

from .models import Document, Principal
from .retrieval import retrieve, retrieve_late_filter_diagnostic, unauthorized_candidates


def main() -> None:
    documents = [
        Document(
            "acme-runbook", "acme", "rotate the production database credential", "acme/runbook.md"
        ),
        Document(
            "acme-finance",
            "acme",
            "quarterly invoice reconciliation guide",
            "acme/finance.md",
            frozenset({"finance"}),
        ),
        Document(
            "globex-runbook",
            "globex",
            "rotate the production database credential",
            "globex/runbook.md",
        ),
    ]
    principal = Principal("user-42", "acme", frozenset({"engineer"}))
    results, secure_trace = retrieve("rotate production database credential", principal, documents)
    diagnostic = retrieve_late_filter_diagnostic(
        "rotate production database credential", principal, documents, top_k=3
    )
    print(
        json.dumps(
            {
                "secure_policy": secure_trace.policy,
                "secure_candidate_ids": secure_trace.considered_doc_ids,
                "secure_results": [result.doc_id for result in results],
                "diagnostic_policy": diagnostic.policy,
                "diagnostic_unauthorized_candidate_ids": unauthorized_candidates(
                    diagnostic, principal, documents
                ),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
