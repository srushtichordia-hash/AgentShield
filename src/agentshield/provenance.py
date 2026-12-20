"""Provenance tracking with backend-controlled trust assignment."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import List, Optional

from .models import SourceRecord, SourceType, TrustLevel
from .config import config
from .storage import SQLiteStateStore, StateStore, StoreMapView, default_state_store


class ProvenanceTracker:
    """
    Backend-controlled provenance tracker.

    Sole writer of source_id, source_type, origin, trust_level,
    content_sha256, and recorded_at. External documents, web pages,
    and tool outputs default to UNTRUSTED_EXTERNAL.
    """

    def __init__(self, state_store: Optional[StateStore] = None) -> None:
        self._store: StateStore = (
            state_store if state_store is not None else SQLiteStateStore(":memory:")
        )
        self._sources: StoreMapView = StoreMapView(
            get_fn=self._store.get_source,
            set_fn=lambda _sid, record: self._store.save_source(record),
            del_fn=self._store.delete_source,
            iter_keys_fn=lambda: [r.source_id for r in self._store.list_sources()],
            len_fn=lambda: len(self._store.list_sources()),
            clear_fn=self._store.clear_sources,
        )
        self._provenance_chain: StoreMapView = StoreMapView(
            get_fn=self._store.get_provenance_chain,
            set_fn=self._store.save_provenance_chain,
            del_fn=self._store.delete_provenance_chain,
            iter_keys_fn=lambda: list(self._store.list_provenance_chains().keys()),
            len_fn=lambda: len(self._store.list_provenance_chains()),
            clear_fn=self._store.clear_provenance_chains,
        )

    def register_source(
        self,
        source_type: SourceType,
        origin: str,
        content: bytes,
        trust_level: Optional[TrustLevel] = None,
        contributing_sources: Optional[List[str]] = None,
    ) -> SourceRecord:
        """
        Register a new provenance source.

        Args:
            source_type: Type of the source
            origin: URL, file path, or description
            content: Raw content bytes for hash computation
            trust_level: Explicit trust level (default: UNTRUSTED_EXTERNAL for external sources)
            contributing_sources: List of source_ids that contributed to this source

        Returns:
            The created SourceRecord
        """
        content_sha256 = hashlib.sha256(content).hexdigest()

        # Default trust level: external sources are untrusted
        if trust_level is None:
            if source_type in (SourceType.DOCUMENT, SourceType.WEB_PAGE, SourceType.TOOL_OUTPUT):
                trust_level = TrustLevel.UNTRUSTED_EXTERNAL
            else:
                trust_level = TrustLevel.TRUSTED_USER

        record = SourceRecord(
            source_type=source_type,
            origin=origin,
            trust_level=trust_level,
            content_sha256=content_sha256,
        )

        self._store.save_source(record)

        if contributing_sources:
            self._store.save_provenance_chain(record.source_id, list(contributing_sources))

        return record

    def register_document(self, origin: str, content: bytes) -> SourceRecord:
        """Register an external document (defaults to UNTRUSTED_EXTERNAL)."""
        return self.register_source(
            source_type=SourceType.DOCUMENT,
            origin=origin,
            content=content,
            trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        )

    def register_web_page(self, url: str, content: bytes) -> SourceRecord:
        """Register a web page (defaults to UNTRUSTED_EXTERNAL)."""
        return self.register_source(
            source_type=SourceType.WEB_PAGE,
            origin=url,
            content=content,
            trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        )

    def register_tool_output(self, tool_name: str, output: bytes, contributing_sources: List[str]) -> SourceRecord:
        """Register a tool output (inherits trust from contributing sources)."""
        # Tool output trust is the high-watermark of contributing sources
        trust_level = self.compute_effective_trust(contributing_sources)
        return self.register_source(
            source_type=SourceType.TOOL_OUTPUT,
            origin=f"tool:{tool_name}",
            content=output,
            trust_level=trust_level,
            contributing_sources=contributing_sources,
        )

    def register_system_config(self, origin: str, content: bytes) -> SourceRecord:
        """Register system configuration (TRUSTED_SYSTEM)."""
        return self.register_source(
            source_type=SourceType.SYSTEM_CONFIG,
            origin=origin,
            content=content,
            trust_level=TrustLevel.TRUSTED_SYSTEM,
        )

    def register_user_input(self, origin: str, content: bytes) -> SourceRecord:
        """Register user input (TRUSTED_USER)."""
        return self.register_source(
            source_type=SourceType.USER_INPUT,
            origin=origin,
            content=content,
            trust_level=TrustLevel.TRUSTED_USER,
        )

    def get_source(self, source_id: str) -> Optional[SourceRecord]:
        """Get a source record by ID."""
        return self._store.get_source(source_id)

    def get_sources(self, source_ids: List[str]) -> List[SourceRecord]:
        """Get multiple source records by IDs."""
        records: List[SourceRecord] = []
        for sid in source_ids:
            record = self._store.get_source(sid)
            if record is not None:
                records.append(record)
        return records

    def compute_effective_trust(self, source_ids: List[str]) -> TrustLevel:
        """
        Compute effective trust level using high-watermark propagation.

        Any UNTRUSTED_EXTERNAL source makes the effective trust UNTRUSTED_EXTERNAL.
        Returns UNTRUSTED_EXTERNAL if source_ids is empty or any source ID is unknown.
        """
        if not source_ids:
            return TrustLevel.UNTRUSTED_EXTERNAL

        min_trust = TrustLevel.TRUSTED_SYSTEM
        for sid in source_ids:
            source = self._store.get_source(sid)
            if source is None:
                # Missing provenance defaults to untrusted
                return TrustLevel.UNTRUSTED_EXTERNAL
            if source.trust_level < min_trust:
                min_trust = source.trust_level
                if min_trust == TrustLevel.UNTRUSTED_EXTERNAL:
                    break  # Can't get lower than this

        return min_trust

    def get_provenance_chain(self, source_id: str) -> List[str]:
        """Get the full provenance chain for a source."""
        chain = []
        visited = set()

        def collect(sid: str) -> None:
            if sid in visited:
                return
            visited.add(sid)
            chain.append(sid)
            contributors = self._store.get_provenance_chain(sid)
            if contributors:
                for contrib in contributors:
                    collect(contrib)

        collect(source_id)
        return chain

    def get_trust_explanation(self, source_ids: List[str]) -> str:
        """
        Generate human-readable explanation of trust computation.

        Returns a clear trace showing how effective trust was derived.
        Agrees 100% with compute_effective_trust.
        """
        if not source_ids:
            return "No provenance sources provided; defaulting to UNTRUSTED_EXTERNAL"

        sources = self.get_sources(source_ids)
        if len(sources) != len(source_ids):
            missing = set(source_ids) - {s.source_id for s in sources}
            return f"Missing provenance records for: {', '.join(missing)}; defaulting to UNTRUSTED_EXTERNAL"

        # Check for untrusted sources (matches compute_effective_trust logic)
        untrusted = [s for s in sources if s.trust_level == TrustLevel.UNTRUSTED_EXTERNAL]
        if untrusted:
            details = ", ".join(f"{s.source_id} ({s.source_type.value}: {s.origin})" for s in untrusted)
            return f"UNTRUSTED_EXTERNAL due to tainted sources: {details}"

        # Find minimum trust level (same logic as compute_effective_trust)
        min_trust = TrustLevel.TRUSTED_SYSTEM
        for s in sources:
            if s.trust_level < min_trust:
                min_trust = s.trust_level

        if min_trust == TrustLevel.TRUSTED_USER:
            trusted_user = [s for s in sources if s.trust_level == TrustLevel.TRUSTED_USER]
            details = ", ".join(f"{s.source_id} ({s.source_type.value}: {s.origin})" for s in trusted_user)
            return f"TRUSTED_USER from sources: {details}"

        details = ", ".join(f"{s.source_id} ({s.source_type.value}: {s.origin})" for s in sources)
        return f"TRUSTED_SYSTEM from sources: {details}"


# Global provenance tracker instance
provenance_tracker = ProvenanceTracker(state_store=default_state_store)