"""
ml_core — Enhanced IDS machine-learning pipeline (pure Python, no web code).
"""

from .detector import Detector, normalise_headers, normalise_label, read_csv_auto
from .exceptions import EmptyDataError, MissingColumnsError
from .spec import PreprocessingSpec

__all__ = [
    "Detector",
    "PreprocessingSpec",
    "MissingColumnsError",
    "EmptyDataError",
    "normalise_headers",
    "normalise_label",
    "read_csv_auto",
]
