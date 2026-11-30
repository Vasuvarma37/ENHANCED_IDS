"""PreprocessingSpec — typed loader for backend_artifacts/preprocessing_spec.json."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional
import json


_DEFAULT_SPEC = Path(__file__).resolve().parent.parent / "backend_artifacts" / "preprocessing_spec.json"


@dataclass(frozen=True)
class PreprocessingSpec:
    version: int
    model_file: str
    input_columns: List[str]
    id_columns: List[str]
    feature_columns: List[str]
    selected_feature_names: List[str]
    log1p: bool
    median: Dict[str, float]
    mean: Dict[str, float]
    range: Dict[str, float]
    classes: List[str]
    benign_index: int
    benign_class: str
    benign_boost: float
    merged_labels: Dict[str, str]
    duplicate_column_suffix_dropped: str = ".1"

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "PreprocessingSpec":
        p = Path(path) if path else _DEFAULT_SPEC
        with p.open("r", encoding="utf-8") as f:
            d = json.load(f)
        classes = list(d["classes"])
        if "benign_index" in d:
            benign_index = int(d["benign_index"])
            benign_class = classes[benign_index]
        else:
            benign_class = str(d.get("benign_class", "BENIGN"))
            benign_index = classes.index(benign_class)

        id_cols = list(
            d.get(
                "id_columns_dropped_in_training",
                d.get(
                    "id_columns",
                    ["Flow ID", "Source IP", "Destination IP", "Timestamp", "Source Port"],
                ),
            )
        )
        return cls(
            version=int(d.get("version", 1)),
            model_file=str(d.get("model_file", "enhanced_ids_cnn_bigru_attention.keras")),
            input_columns=list(d["input_columns"]),
            id_columns=id_cols,
            feature_columns=list(d["feature_columns"]),
            selected_feature_names=list(d["selected_feature_names"]),
            log1p=bool(d.get("log1p", True)),
            median={k: float(v) for k, v in d["median"].items()},
            mean={k: float(v) for k, v in d["mean"].items()},
            range={k: float(v) for k, v in d["range"].items()},
            classes=classes,
            benign_index=benign_index,
            benign_class=benign_class,
            benign_boost=float(d.get("benign_boost", 1.0)),
            merged_labels={str(k): str(v) for k, v in d.get("merged_labels", {}).items()},
            duplicate_column_suffix_dropped=str(d.get("duplicate_column_suffix_dropped", ".1")),
        )
