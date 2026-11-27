"""Tenant-isolated retrieval audit lab."""

from .models import Document, Principal, SearchResult
from .retrieval import MissingTenantError, retrieve, retrieve_late_filter_diagnostic

__all__ = [
    "Document",
    "MissingTenantError",
    "Principal",
    "SearchResult",
    "retrieve",
    "retrieve_late_filter_diagnostic",
]
