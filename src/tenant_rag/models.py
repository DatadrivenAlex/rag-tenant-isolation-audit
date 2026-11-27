"""Small immutable data types used by the audit lab."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Document:
    """A synthetic source document with an explicit tenant and optional role ACL."""

    doc_id: str
    tenant_id: str
    text: str
    source: str
    allowed_roles: frozenset[str] | None = None


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated identity attributes supplied by a trusted application boundary."""

    subject_id: str
    tenant_id: str | None
    roles: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class SearchResult:
    """A result includes a stable citation, not internal retrieval diagnostics."""

    doc_id: str
    source: str
    score: float
    text: str
