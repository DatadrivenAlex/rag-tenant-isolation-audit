"""Deterministic toy retrieval with policy filtering before candidate ranking."""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass

from .models import Document, Principal, SearchResult

_TOKEN_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
_VECTOR_SIZE = 128


class MissingTenantError(ValueError):
    """Raised when retrieval is attempted without a trusted tenant context."""


@dataclass(frozen=True, slots=True)
class RetrievalTrace:
    """Synthetic audit metadata; never contains document text."""

    considered_doc_ids: tuple[str, ...]
    returned_doc_ids: tuple[str, ...]
    policy: str


def _tokens(text: str) -> list[str]:
    return [token.casefold() for token in _TOKEN_RE.findall(text)]


def _vector(text: str) -> tuple[float, ...]:
    """Build a stable signed-hash vector; this is not a learned embedding model."""
    values = [0.0] * _VECTOR_SIZE
    for token in _tokens(text):
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        number = int.from_bytes(digest, "big")
        index = number % _VECTOR_SIZE
        sign = 1.0 if (number >> 8) & 1 else -1.0
        values[index] += sign
    norm = math.sqrt(sum(value * value for value in values))
    if norm:
        return tuple(value / norm for value in values)
    return tuple(values)


def _cosine(left: tuple[float, ...], right: tuple[float, ...]) -> float:
    return sum(a * b for a, b in zip(left, right, strict=True))


def _authorized(document: Document, principal: Principal) -> bool:
    if not principal.tenant_id or document.tenant_id != principal.tenant_id:
        return False
    return document.allowed_roles is None or bool(document.allowed_roles & principal.roles)


def _rank(query: str, documents: Iterable[Document]) -> list[tuple[float, Document]]:
    query_vector = _vector(query)
    ranked = [(_cosine(query_vector, _vector(document.text)), document) for document in documents]
    return sorted(ranked, key=lambda item: (-item[0], item[1].doc_id))


def retrieve(
    query: str,
    principal: Principal,
    documents: Iterable[Document],
    *,
    top_k: int = 3,
) -> tuple[list[SearchResult], RetrievalTrace]:
    """Filter tenant and role permissions before ranking, then return cited results.

    The caller must obtain `principal` from a trusted authentication/authorization layer;
    client-supplied tenant IDs are not a safe identity source.
    """
    if not principal.tenant_id:
        raise MissingTenantError("tenant context is required; retrieval fails closed")
    if top_k < 1:
        raise ValueError("top_k must be at least 1")

    corpus = list(documents)
    allowed = [document for document in corpus if _authorized(document, principal)]
    ranked = _rank(query, allowed)[:top_k]
    results = [
        SearchResult(document.doc_id, document.source, score, document.text)
        for score, document in ranked
    ]
    trace = RetrievalTrace(
        considered_doc_ids=tuple(document.doc_id for document in allowed),
        returned_doc_ids=tuple(result.doc_id for result in results),
        policy="tenant_and_role_prefilter",
    )
    return results, trace


def retrieve_late_filter_diagnostic(
    query: str,
    principal: Principal,
    documents: Iterable[Document],
    *,
    top_k: int = 3,
) -> RetrievalTrace:
    """Model an unsafe global candidate scan for comparison; returns IDs only, never text.

    This diagnostic exists to expose cross-tenant candidates and recall loss from filtering
    after top-k. Do not use it to serve user queries.
    """
    if not principal.tenant_id:
        raise MissingTenantError("tenant context is required; diagnostic fails closed")
    if top_k < 1:
        raise ValueError("top_k must be at least 1")
    corpus = list(documents)
    ranked = _rank(query, corpus)[:top_k]
    considered_ids = tuple(document.doc_id for document in corpus)
    returned_ids = tuple(
        document.doc_id for _, document in ranked if _authorized(document, principal)
    )
    return RetrievalTrace(
        considered_doc_ids=considered_ids,
        returned_doc_ids=returned_ids,
        policy="diagnostic_global_then_filter_never_serve",
    )


def unauthorized_candidates(
    trace: RetrievalTrace, principal: Principal, documents: Iterable[Document]
) -> tuple[str, ...]:
    """Return candidate IDs in a trace that violate the principal's tenant/role scope."""
    by_id = {document.doc_id: document for document in documents}
    return tuple(
        doc_id
        for doc_id in trace.considered_doc_ids
        if doc_id not in by_id or not _authorized(by_id[doc_id], principal)
    )
