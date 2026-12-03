"""
ml_core — Enhanced IDS machine-learning pipeline (pure Python, no web code).
"""

from .detector import (
    ATTRIBUTION_GRADIENT_INPUT,
    ATTRIBUTION_SHAP_GRADIENT,
    ATTRIBUTION_SHAP_KERNEL,
    Detector,
    attribution_display_label,
    normalise_attribution_method,
    normalise_headers,
    normalise_label,
    read_csv_auto,
)
from .exceptions import EmptyDataError, MissingColumnsError
from .spec import PreprocessingSpec

__all__ = [
    "ATTRIBUTION_GRADIENT_INPUT",
    "ATTRIBUTION_SHAP_GRADIENT",
    "ATTRIBUTION_SHAP_KERNEL",
    "Detector",
    "PreprocessingSpec",
    "MissingColumnsError",
    "EmptyDataError",
    "attribution_display_label",
    "normalise_attribution_method",
    "normalise_headers",
    "normalise_label",
    "read_csv_auto",
]
