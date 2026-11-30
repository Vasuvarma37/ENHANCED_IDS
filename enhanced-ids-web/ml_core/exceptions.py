"""Custom exceptions for ml_core."""

from __future__ import annotations
from typing import List


class MissingColumnsError(ValueError):
    """Raised when the input DataFrame is missing required columns."""

    def __init__(self, missing: List[str]) -> None:
        self.missing = missing
        super().__init__(
            f"Input is missing {len(missing)} required column(s): {missing}"
        )


class EmptyDataError(ValueError):
    """Raised when the input file/DataFrame has no data rows."""

    def __init__(self) -> None:
        super().__init__("Input file has no data rows.")

