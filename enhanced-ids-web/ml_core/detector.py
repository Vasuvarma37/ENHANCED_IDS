"""
ml_core.detector — single canonical preprocessing and Keras inference pipeline.

All paths (CSV upload, PCAP extraction, live capture, replay) call Detector.predict_df().
No web framework imports belong in ml_core.
"""

from __future__ import annotations

import logging
import re
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from .exceptions import EmptyDataError, MissingColumnsError
from .spec import PreprocessingSpec

logger = logging.getLogger(__name__)

# Chunk size for memory-bounded inference (rows)
DEFAULT_CHUNK_SIZE = 50_000
# Keras model.predict batch size (spec: 512-2048)
DEFAULT_BATCH_SIZE = 1024
# Maximum number of flagged rows to explain per predict_df() call
DEFAULT_MAX_EXPLAIN = 200
# Chunk size inside GradientTape so memory stays bounded on up to 200 rows
_EXPLAIN_BATCH_SIZE = 64
# Maximum rows for batch SHAP GradientExplainer per predict_df() call
_SHAP_BATCH_MAX_EXPLAIN = 50
_SHAP_BACKGROUND_ROWS = 16

ATTRIBUTION_GRADIENT_INPUT = "gradient_x_input"
ATTRIBUTION_SHAP_GRADIENT = "shap_gradient"
ATTRIBUTION_SHAP_KERNEL = "shap_kernel"

_ATTRIBUTION_LABELS = {
    ATTRIBUTION_GRADIENT_INPUT: "feature attribution (gradient x input)",
    ATTRIBUTION_SHAP_GRADIENT: "SHAP (GradientExplainer)",
    ATTRIBUTION_SHAP_KERNEL: "SHAP (KernelExplainer)",
}


def normalise_attribution_method(method: Optional[str]) -> str:
    """Normalise explainability method aliases to canonical internal keys."""
    raw = (method or ATTRIBUTION_GRADIENT_INPUT).strip().lower()
    if raw in ("shap", "shap_gradient", "gradient_explainer"):
        return ATTRIBUTION_SHAP_GRADIENT
    if raw in ("shap_kernel", "kernel", "kernel_explainer"):
        return ATTRIBUTION_SHAP_KERNEL
    return ATTRIBUTION_GRADIENT_INPUT


def attribution_display_label(method: Optional[str]) -> str:
    """Return human-readable attribution method string for API and UI."""
    key = normalise_attribution_method(method)
    return _ATTRIBUTION_LABELS[key]


def _signed_log1p(x: np.ndarray) -> np.ndarray:
    """Signed log1p matching training notebook Cell 11: sign(x) * log1p(|x|)."""
    return np.sign(x) * np.log1p(np.abs(x))


def normalise_headers(df: pd.DataFrame, duplicate_suffix: str = ".1") -> pd.DataFrame:
    """Strip BOM/whitespace from headers and drop duplicate/suffixed columns (keep first)."""
    out = df.copy()
    cleaned = [re.sub(r"^\ufeff", "", str(c) if not isinstance(c, str) else c).strip() for c in out.columns]
    out.columns = cleaned
    out = out.loc[:, ~out.columns.duplicated()]
    if duplicate_suffix:
        keep_cols = [c for c in out.columns if not (c if isinstance(c, str) else str(c)).endswith(duplicate_suffix)]
        out = out[keep_cols]
    return out


def normalise_label(label: object, merged_labels: Optional[Dict[str, str]] = None) -> str:
    """Normalise raw CICIDS2017 ground-truth label text using spec.merged_labels."""
    cleaned = re.sub(r"[^A-Za-z0-9]+", " ", str(label)).strip()
    if merged_labels:
        if cleaned in merged_labels:
            return merged_labels[cleaned]
        for pattern, target in merged_labels.items():
            if pattern.endswith("*") and cleaned.startswith(pattern[:-1]):
                return target
    if cleaned.startswith("Web Attack"):
        return "Web Attack"
    return cleaned


def read_csv_auto(path_or_buffer: Any, **kwargs: Any) -> pd.DataFrame:
    """Read CSV with UTF-8/UTF-8-SIG first and Latin-1 fallback (CICIDS Thursday files)."""
    read_opts = {"low_memory": False, "skipinitialspace": True}
    read_opts.update(kwargs)

    is_buffer = hasattr(path_or_buffer, "seek")
    for enc in ("utf-8-sig", "latin-1"):
        if is_buffer:
            path_or_buffer.seek(0)
        try:
            return pd.read_csv(path_or_buffer, encoding=enc, **read_opts)
        except UnicodeDecodeError:
            continue
        except pd.errors.EmptyDataError:
            return pd.DataFrame()
    raise UnicodeDecodeError("csv", b"", 0, 1, "Failed to decode CSV as utf-8-sig or latin-1")


class Detector:
    """
    Canonical CICIDS2017 detector wrapping the trained Keras CNN-BiGRU-Attention model.

    Parameters
    ----------
    model_path : Path
        Path to `enhanced_ids_cnn_bigru_attention.keras`.
    spec : PreprocessingSpec
        Loaded preprocessing specification (`preprocessing_spec.json`).
    eager_load : bool, default True
        Load the Keras model immediately at startup/instantiation.
    batch_size : int, default 1024
        Batch size for `model.predict` (within 512-2048).
    chunk_size : int, default 50_000
        Chunk size for bounded memory processing.
    max_explain : int, default 200
        Maximum number of flagged rows to explain per `predict_df` call.
    """

    def __init__(
        self,
        model_path: Path,
        spec: PreprocessingSpec,
        eager_load: bool = True,
        batch_size: int = DEFAULT_BATCH_SIZE,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        max_explain: int = DEFAULT_MAX_EXPLAIN,
        shap_background_path: Optional[Path] = None,
    ) -> None:
        if not (512 <= batch_size <= 2048):
            raise ValueError(f"batch_size must be between 512 and 2048, got {batch_size}")
        self._spec = spec
        self._model_path = Path(model_path)
        self._batch_size = batch_size
        self._chunk_size = chunk_size
        self._max_explain = max_explain
        self._model = None
        self._shap_background_path = (
            Path(shap_background_path)
            if shap_background_path is not None
            else self._model_path.parent / "parity_fixture_input.csv"
        )
        self._shap_lock = threading.Lock()
        self._shap_bg_model: Optional[np.ndarray] = None
        self._shap_bg_sel: Optional[np.ndarray] = None
        self._shap_grad_explainer: Any = None
        self._shap_kernel_cache: Dict[float, Any] = {}
        if eager_load:
            self._load_model()

    @property
    def spec(self) -> PreprocessingSpec:
        return self._spec

    def _load_model(self):
        if self._model is None:
            import tensorflow as tf

            self._model = tf.keras.models.load_model(str(self._model_path))
            logger.info(
                "Loaded Keras model from %s (TensorFlow %s)",
                self._model_path,
                tf.__version__,
            )
        return self._model

    def predict_df(
        self,
        df: pd.DataFrame,
        benign_boost: Optional[float] = None,
        progress_cb: Optional[Callable[[int, int], None]] = None,
        max_explain: Optional[int] = None,
        explain_method: str = ATTRIBUTION_GRADIENT_INPUT,
    ) -> pd.DataFrame:
        """
        Run the canonical 9-step preprocessing and inference pipeline on *df*.

        Returns a copy of the cleaned DataFrame (1:1 row aligned, ID columns intact)
        with additional columns:
          - predicted_class     : str
          - attack_score        : float  (1 - P(BENIGN) after optional boost)
          - confidence          : float  (P(predicted_class))
          - flagged             : bool   (predicted_class != BENIGN)
          - probabilities       : list[float]  (softmax probs aligned to spec.classes)
          - top_features        : list[dict] | None  (top-5 gradient*input or SHAP for flagged rows)
          - had_invalid_values  : bool   (True if any input column had NaN/inf/non-numeric)

        `result.attrs["invalid_rows"]` holds the total count of rows with invalid values.
        `result.attrs["attribution_method"]` records the display name of the explainability method.
        """
        # 1. Strip whitespace/BOM from column names; drop duplicate columns.
        work = normalise_headers(df, self._spec.duplicate_column_suffix_dropped)
        if work.empty:
            raise EmptyDataError()

        # 2. Identification columns stay untouched on `work` for display/grouping only.
        # 3. Required columns = spec.input_columns.
        missing = [c for c in self._spec.input_columns if c not in work.columns]
        if missing:
            raise MissingColumnsError(missing)

        model = self._load_model()
        boost = float(self._spec.benign_boost if benign_boost is None else benign_boost)
        method_key = normalise_attribution_method(explain_method)
        default_cap = (
            min(self._max_explain, _SHAP_BATCH_MAX_EXPLAIN)
            if method_key == ATTRIBUTION_SHAP_GRADIENT
            else self._max_explain
        )
        explain_cap = default_cap if max_explain is None else max(0, max_explain)
        if method_key == ATTRIBUTION_SHAP_GRADIENT:
            explain_cap = min(explain_cap, _SHAP_BATCH_MAX_EXPLAIN)

        total_rows = len(work)
        all_classes: List[str] = []
        all_scores: List[float] = []
        all_confidences: List[float] = []
        all_flagged: List[bool] = []
        all_probs: List[List[float]] = []
        all_top_features: List[Optional[List[Dict[str, Any]]]] = []
        all_invalid_mask: List[bool] = []
        explained_count = 0

        for chunk_start in range(0, total_rows, self._chunk_size):
            chunk_end = min(chunk_start + self._chunk_size, total_rows)
            chunk = work.iloc[chunk_start:chunk_end]
            explain_budget = max(0, explain_cap - explained_count)

            (
                cls_names,
                scores,
                confidences,
                flagged,
                probs,
                top_feats,
                invalid_mask,
                n_explained,
            ) = self._process_chunk(chunk, model, boost, explain_budget, method_key)

            explained_count += n_explained
            all_classes.extend(cls_names)
            all_scores.extend(scores)
            all_confidences.extend(confidences)
            all_flagged.extend(flagged)
            all_probs.extend(probs)
            all_top_features.extend(top_feats)
            all_invalid_mask.extend(invalid_mask)

            if progress_cb is not None:
                progress_cb(chunk_end, total_rows)

        result = work.copy()
        result["predicted_class"] = all_classes
        result["attack_score"] = all_scores
        result["confidence"] = all_confidences
        result["flagged"] = all_flagged
        result["probabilities"] = all_probs
        result["top_features"] = pd.Series(all_top_features, index=result.index, dtype=object)
        result["had_invalid_values"] = all_invalid_mask
        result.attrs["invalid_rows"] = sum(all_invalid_mask)
        result.attrs["attribution_method"] = attribution_display_label(method_key)
        return result

    def _preprocess(self, df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """
        Steps 4-7 matching training notebook Cells 11 & 15:
          4. Coerce input_columns to numeric; replace +/-inf with NaN.
          5. If spec.log1p: signed log1p, sign(x) * log1p(|x|).
          6. Fill NaN with spec.median.
          7. Select spec.feature_columns and normalise (x - mean) / range as float32
             (no clipping), then take spec.selected_feature_names in stored order and
             reshape to (n, k, 1).
        """
        spec = self._spec
        input_cols = spec.input_columns
        feature_cols = spec.feature_columns
        selected_cols = spec.selected_feature_names

        # 4. Coerce numeric & replace +/-inf with NaN
        X_in = pd.DataFrame(index=df.index)
        for col in input_cols:
            X_in[col] = pd.to_numeric(df[col], errors="coerce")

        arr_in = X_in.to_numpy(dtype=np.float32, copy=True)
        arr_in[~np.isfinite(arr_in)] = np.nan
        invalid_row_mask = np.isnan(arr_in).any(axis=1)

        # 5. Signed log1p (on float32 matching Cell 11)
        if spec.log1p:
            # pyrefly: ignore[bad-argument-type]
            arr_in = _signed_log1p(arr_in)

        # 6. Fill NaN with spec.median
        med_vec = np.array([spec.median[c] for c in input_cols], dtype=np.float32)
        nan_rows, nan_cols = np.where(np.isnan(arr_in))
        if len(nan_rows):
            arr_in[nan_rows, nan_cols] = med_vec[nan_cols]

        # 7. Select spec.feature_columns and normalise (x - mean) / range as float32 (no clipping)
        col_to_idx = {c: idx for idx, c in enumerate(input_cols)}
        feat_indices = [col_to_idx[c] for c in feature_cols]
        arr_feat = arr_in[:, feat_indices].astype(np.float32, copy=False)

        mean_vec = np.array([spec.mean[c] for c in feature_cols], dtype=np.float32)
        range_vec = np.array(
            [1.0 if spec.range[c] == 0.0 else spec.range[c] for c in feature_cols],
            dtype=np.float32,
        )
        arr_norm = ((arr_feat - mean_vec) / range_vec).astype(np.float32, copy=False)
        arr_norm[~np.isfinite(arr_norm)] = 0.0

        # Take spec.selected_feature_names in stored order and reshape to (n, k, 1)
        feat_to_idx = {c: idx for idx, c in enumerate(feature_cols)}
        sel_indices = [feat_to_idx[c] for c in selected_cols]
        X_selected = arr_norm[:, sel_indices].astype(np.float32, copy=False)
        X_model = X_selected.reshape(len(X_selected), len(selected_cols), 1)

        return X_model, X_selected, invalid_row_mask

    def _process_chunk(
        self,
        chunk: pd.DataFrame,
        model: Any,
        benign_boost: float,
        explain_budget: int,
        explain_method: str = ATTRIBUTION_GRADIENT_INPUT,
    ) -> Tuple[
        List[str],
        List[float],
        List[float],
        List[bool],
        List[List[float]],
        List[Optional[List[Dict[str, Any]]]],
        List[bool],
        int,
    ]:
        spec = self._spec
        X_model, X_selected, invalid_row_mask = self._preprocess(chunk)

        # 8. Batched Keras predict -> calibrate benign_boost if > 1 -> argmax
        probs: np.ndarray = model.predict(
            X_model, batch_size=self._batch_size, verbose=0
        ).astype(np.float64, copy=True)

        bi = spec.benign_index
        if benign_boost > 1.0:
            probs[:, bi] *= benign_boost
            row_sums = probs.sum(axis=1, keepdims=True)
            row_sums[row_sums == 0.0] = 1.0
            probs /= row_sums

        class_ids = np.argmax(probs, axis=1)
        cls_names = [spec.classes[int(i)] for i in class_ids]
        scores = (1.0 - probs[:, bi]).clip(0.0, 1.0).tolist()
        confidences = probs[np.arange(len(probs)), class_ids].tolist()
        flagged = [c != spec.benign_class for c in cls_names]

        # 9. Feature attribution / SHAP for flagged rows (capped per request)
        top_feats: List[Optional[List[Dict[str, Any]]]] = [None] * len(chunk)
        n_explained = 0
        if explain_budget > 0:
            flagged_indices = [i for i, is_flag in enumerate(flagged) if is_flag]
            explain_indices = flagged_indices[:explain_budget]
            if explain_indices:
                if explain_method == ATTRIBUTION_SHAP_GRADIENT:
                    explanations = self._explain_shap_gradient_batch(
                        X_model[explain_indices],
                        X_selected[explain_indices],
                        class_ids[explain_indices],
                        model,
                    )
                else:
                    explanations = self._explain_batch(
                        X_model[explain_indices],
                        X_selected[explain_indices],
                        class_ids[explain_indices],
                        model,
                    )
                for pos, row_idx in enumerate(explain_indices):
                    top_feats[row_idx] = explanations[pos]
                n_explained = len(explain_indices)

        return (
            cls_names,
            scores,
            confidences,
            flagged,
            probs.tolist(),
            top_feats,
            invalid_row_mask.tolist(),
            n_explained,
        )

    def _explain_batch(
        self,
        X_model: np.ndarray,
        X_selected: np.ndarray,
        class_ids: np.ndarray,
        model: Any,
    ) -> List[List[Dict[str, Any]]]:
        """Gradient x input attribution for the predicted class via tf.GradientTape."""
        import tensorflow as tf

        feats = self._spec.selected_feature_names
        results: List[List[Dict[str, Any]]] = []

        for start in range(0, len(X_model), _EXPLAIN_BATCH_SIZE):
            end = min(start + _EXPLAIN_BATCH_SIZE, len(X_model))
            x_slice = X_model[start:end]
            x_sel_slice = X_selected[start:end]
            cls_slice = class_ids[start:end]

            # pyrefly: ignore[bad-argument-type]
            x_tf = tf.constant(x_slice, dtype=tf.float32)
            with tf.GradientTape() as tape:
                # pyrefly: ignore[bad-argument-type]
                tape.watch(x_tf)
                preds = model(x_tf, training=False)
                indices = tf.stack(
                    # pyrefly: ignore[bad-argument-type]
                    [
                        tf.range(len(cls_slice), dtype=tf.int32),
                        # pyrefly: ignore[no-matching-overload]
                        tf.cast(cls_slice, tf.int32),
                    ],
                    axis=1,
                )
                # pyrefly: ignore[bad-argument-type]
                target_scores = tf.gather_nd(preds, indices)
                # pyrefly: ignore[bad-argument-type]
                scalar_sum = tf.reduce_sum(target_scores)

            # pyrefly: ignore[no-matching-overload]
            grads = tape.gradient(scalar_sum, x_tf)
            if grads is None:
                attrib = x_sel_slice.astype(np.float64)
            else:
                grads_2d = np.asarray(grads, dtype=np.float32).reshape(len(x_slice), len(feats))
                attrib = grads_2d * x_sel_slice

            for i in range(len(x_slice)):
                row_attr = attrib[i]
                top5_idx = np.argsort(np.abs(row_attr))[::-1][:5]
                results.append(
                    [
                        {
                            "feature": feats[int(j)],
                            "value": float(x_sel_slice[i, int(j)]),
                            "attribution": float(row_attr[int(j)]),
                        }
                        for j in top5_idx
                    ]
                )

        return results

    def _ensure_shap_background(self, model: Any) -> Tuple[np.ndarray, np.ndarray]:
        """Build or return a balanced multi-class CICIDS2017 SHAP background dataset."""
        with self._shap_lock:
            if self._shap_bg_model is not None and self._shap_bg_sel is not None:
                return self._shap_bg_model, self._shap_bg_sel

            n_sel = len(self._spec.selected_feature_names)
            zero_sel = np.zeros((1, n_sel), dtype=np.float32)

            if self._shap_background_path.is_file():
                try:
                    raw_bg = read_csv_auto(self._shap_background_path)
                    clean_bg = normalise_headers(raw_bg, self._spec.duplicate_column_suffix_dropped)
                    if not clean_bg.empty and all(c in clean_bg.columns for c in self._spec.input_columns):
                        X_m, X_s, _ = self._preprocess(clean_bg)
                        probs = model.predict(X_m, batch_size=self._batch_size, verbose=0)
                        pred_ids = np.argmax(probs, axis=1)
                        picked: List[int] = []
                        per_class_limit = max(1, _SHAP_BACKGROUND_ROWS // max(1, len(self._spec.classes)))
                        for cls_idx in range(len(self._spec.classes)):
                            matches = np.where(pred_ids == cls_idx)[0][: per_class_limit + 1]
                            picked.extend(int(i) for i in matches)
                        if not picked:
                            picked = list(range(min(_SHAP_BACKGROUND_ROWS, len(X_s))))
                        picked = picked[: _SHAP_BACKGROUND_ROWS - 1]
                        bg_sel = np.vstack([zero_sel, X_s[picked]]).astype(np.float32, copy=False)
                        bg_model = bg_sel.reshape(len(bg_sel), n_sel, 1)
                        self._shap_bg_sel = bg_sel
                        self._shap_bg_model = bg_model
                        return bg_model, bg_sel
                except Exception as exc:
                    logger.warning("Falling back to zero SHAP background: %s", exc)

            bg_sel = zero_sel
            bg_model = bg_sel.reshape(1, n_sel, 1)
            self._shap_bg_sel = bg_sel
            self._shap_bg_model = bg_model
            return bg_model, bg_sel

    @staticmethod
    def _extract_shap_matrix(shap_values: Any, n_rows: int, n_feats: int, n_classes: int) -> np.ndarray:
        """Normalise SHAP return layouts across versions into shape (n_rows, n_feats, n_classes)."""
        if isinstance(shap_values, list):
            stacked = np.stack(
                [np.asarray(arr, dtype=np.float64).reshape(n_rows, n_feats) for arr in shap_values],
                axis=-1,
            )
            return stacked
        arr = np.asarray(shap_values, dtype=np.float64)
        if arr.ndim == 4 and arr.shape == (n_rows, n_feats, 1, n_classes):
            return arr[:, :, 0, :]
        if arr.ndim == 3 and arr.shape == (n_rows, n_feats, n_classes):
            return arr
        return arr.reshape(n_rows, n_feats, n_classes)

    def _explain_shap_gradient_batch(
        self,
        X_model: np.ndarray,
        X_selected: np.ndarray,
        class_ids: np.ndarray,
        model: Any,
        nsamples: int = 50,
    ) -> List[List[Dict[str, Any]]]:
        """Compute Expected Gradients SHAP values via shap.GradientExplainer."""
        import shap

        bg_model, _ = self._ensure_shap_background(model)
        with self._shap_lock:
            if self._shap_grad_explainer is None:
                self._shap_grad_explainer = shap.GradientExplainer(model, bg_model)
            explainer = self._shap_grad_explainer

        feats = self._spec.selected_feature_names
        n_rows = len(X_model)
        raw_sv = explainer.shap_values(X_model, nsamples=nsamples)
        sv_3d = self._extract_shap_matrix(raw_sv, n_rows, len(feats), len(self._spec.classes))

        results: List[List[Dict[str, Any]]] = []
        for i in range(n_rows):
            cls_id = int(class_ids[i])
            row_attr = sv_3d[i, :, cls_id]
            top5_idx = np.argsort(np.abs(row_attr))[::-1][:5]
            results.append(
                [
                    {
                        "feature": feats[int(j)],
                        "value": float(X_selected[i, int(j)]),
                        "attribution": float(row_attr[int(j)]),
                    }
                    for j in top5_idx
                ]
            )
        return results

    def explain_flow_shap(
        self,
        row_df: pd.DataFrame,
        benign_boost: Optional[float] = None,
        nsamples: int = 120,
    ) -> Dict[str, Any]:
        """
        Compute exact single-flow KernelSHAP breakdown across all selected features
        using shap.KernelExplainer (aligned with the training notebook Section 12).
        """
        import shap

        work = normalise_headers(row_df, self._spec.duplicate_column_suffix_dropped)
        if work.empty:
            raise EmptyDataError()
        missing = [c for c in self._spec.input_columns if c not in work.columns]
        if missing:
            raise MissingColumnsError(missing)

        model = self._load_model()
        boost = float(self._spec.benign_boost if benign_boost is None else benign_boost)
        _, X_sel, _ = self._preprocess(work.iloc[[0]])
        _, bg_sel = self._ensure_shap_background(model)

        spec = self._spec
        bi = spec.benign_index
        n_feats = len(spec.selected_feature_names)

        def _predict_calibrated(x2d: np.ndarray) -> np.ndarray:
            arr2d = np.asarray(x2d, dtype=np.float32)
            x3d = arr2d.reshape(len(arr2d), n_feats, 1)
            probs = model.predict(x3d, verbose=0, batch_size=256).astype(np.float64, copy=True)
            if boost > 1.0:
                probs[:, bi] *= boost
                row_sums = probs.sum(axis=1, keepdims=True)
                row_sums[row_sums == 0.0] = 1.0
                probs /= row_sums
            return probs

        cache_key = round(boost, 4)
        with self._shap_lock:
            explainer = self._shap_kernel_cache.get(cache_key)
            if explainer is None:
                explainer = shap.KernelExplainer(_predict_calibrated, bg_sel)
                self._shap_kernel_cache[cache_key] = explainer

        probs_row = _predict_calibrated(X_sel)[0]
        cls_id = int(np.argmax(probs_row))
        pred_prob = float(probs_row[cls_id])

        raw_sv = explainer.shap_values(X_sel, nsamples=nsamples, silent=True)
        sv_3d = self._extract_shap_matrix(raw_sv, 1, n_feats, len(spec.classes))
        row_shap = sv_3d[0, :, cls_id]
        base_vals = np.asarray(explainer.expected_value, dtype=np.float64).reshape(-1)
        base_value = float(base_vals[cls_id])

        order = np.argsort(np.abs(row_shap))[::-1]
        contributions = [
            {
                "feature": spec.selected_feature_names[int(j)],
                "value": float(X_sel[0, int(j)]),
                "attribution": float(row_shap[int(j)]),
            }
            for j in order
        ]

        return {
            "method": attribution_display_label(ATTRIBUTION_SHAP_KERNEL),
            "predicted_class": spec.classes[cls_id],
            "predicted_probability": pred_prob,
            "base_value": base_value,
            "shap_sum": float(np.sum(row_shap)),
            "contributions": contributions,
        }

    def normalise_label(self, label: object) -> str:
        """Apply training label normalisation + merged_labels map."""
        return normalise_label(label, self._spec.merged_labels)
