"""
Raven Malware Engine — Data Cleaner
=====================================
Deduplicates and normalises the raw feature dict produced by the pipeline
before it is passed to the output formatter and threat scorer.
"""

from typing import Any, Dict, List


class DataCleaner:
    """
    Deduplicates all list-valued fields in a pipeline feature dict.

    Dicts within lists are deduplicated by their string representation so
    that complex objects (domain metadata, YARA matches) are handled safely.

    Parameters
    ----------
    data : dict
        Raw feature dict from the pipeline.
    """

    # Fields that are lists and need deduplication
    _LIST_FIELDS = (
        "apis",
        "strings",
        "ips",
        "domains",
        "domains_detailed",
        "yara_matches",
    )

    def __init__(self, data: Dict[str, Any]) -> None:
        self.data: Dict[str, Any] = data or {}

    # ── Public API ────────────────────────────────────────────────────────────

    def clean(self) -> Dict[str, Any]:
        """Return a cleaned copy of the feature dict."""
        cleaned: Dict[str, Any] = {}

        for field in self._LIST_FIELDS:
            cleaned[field] = self._unique(self.data.get(field, []))

        # Non-list fields — pass through unchanged
        cleaned["domain_analysis"] = self.data.get("domain_analysis", [])
        cleaned["string_analysis"] = self.data.get("string_analysis",  {})

        return cleaned

    # ── Private ───────────────────────────────────────────────────────────────

    @staticmethod
    def _unique(items: List[Any]) -> List[Any]:
        """Deduplicate a list while preserving insertion order."""
        if not items:
            return []
        seen: set  = set()
        result: List[Any] = []
        for item in items:
            key = str(item) if isinstance(item, dict) else item
            if key not in seen:
                seen.add(key)
                result.append(item)
        return result