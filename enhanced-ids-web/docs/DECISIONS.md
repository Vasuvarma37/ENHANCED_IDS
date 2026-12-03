# Architectural Decisions

## D1 — Primary Model: Keras CNN-BiGRU-Attention
**Decision:** Use `backend_artifacts/enhanced_ids_cnn_bigru_attention.keras` as the primary and only v1 model, loaded once at startup with TensorFlow 2.21.0 (matching training notebook Cell 5) and Keras 3.
**Context:** Per updated specification, LightGBM references are ignored and CNN-BiGRU-Attention is the sole v1 model.

## D2 — Preprocessing Spec (`backend_artifacts/preprocessing_spec.json`)
**Decision:** Load `backend_artifacts/preprocessing_spec.json` (`version: 2`) exported alongside the model directly in `ml_core/spec.py` (`PreprocessingSpec.load()`).
**Details:** Uses all 77 `input_columns`, 77 log-domain `median` values, 69 `feature_columns` (`mean`, `range`), 31 ordered `selected_feature_names`, `classes` (`benign_index: 0`), `benign_boost: 1.0`, `merged_labels` (including wildcard `Web Attack* -> Web Attack`), `id_columns_dropped_in_training`, and `duplicate_column_suffix_dropped: ".1"`.

## D3 — Probability Calibration (`benign_boost`) & `attack_score`
**Decision:** When `benign_boost > 1.0`, multiply `P(BENIGN)` by `benign_boost` and renormalise the row probability vector to sum to 1.0 before computing `argmax`, `flagged = class != BENIGN`, and `attack_score = 1 - P(BENIGN)`.
**Reason:** Positive row renormalisation produces the exact same `argmax` decision as unrenormalised `P(BENIGN) * benign_boost`, while keeping probabilities summing to 1.0 and `attack_score` bounded in `[0, 1]`.

## D4 — Explanations: Gradient x Input + SHAP (`GradientExplainer` & `KernelExplainer`)
**Decision:** Support three complementary explainability modes on the frozen CNN-BiGRU-Attention `(m, 31, 1)` pipeline:
1. **Default fast batch mode (`gradient_x_input`):** `tf.GradientTape` (`gradient * input`) on up to 200 flagged rows per request, labeled `"feature attribution (gradient x input)"`.
2. **Optional batch SHAP mode (`shap_gradient`):** Admin-selectable via `AppSetting.attribution_method` using `shap.GradientExplainer` over a balanced multi-class CICIDS2017 background from `parity_fixture_input.csv` (capped at 50 flagged rows per upload or 16 per live micro-batch), labeled `"SHAP (GradientExplainer)"`.
3. **On-demand single-flow KernelSHAP (`shap_kernel`):** Exposed via `POST /api/analyses/{job_id}/flows/{flow_id}/shap` and `POST /api/live/flows/{event_id}/shap` using `shap.KernelExplainer` across all 31 selected features with calibrated `base_value` and exact local additivity, labeled `"SHAP (KernelExplainer)"`.

## D5 — Chunking & Memory Bounds
**Decision:** Process DataFrames in 50,000-row chunks inside `Detector.predict_df()` and run `model.predict` with `batch_size=1024` (within the 512–2048 range). Rows with NaN/inf are never dropped; `had_invalid_values` (per-row boolean) and `result.attrs["invalid_rows"]` (total rows with invalid values) preserve 1:1 row alignment.

## D6 — Auth & Persistence (Phase 1)
**Decision:**
- Seed `admin` and `analyst` users from `ADMIN_USERNAME`/`ADMIN_PASSWORD` and `ANALYST_USERNAME`/`ANALYST_PASSWORD` environment variables; hash passwords with `argon2-cffi`. Enforce explicit non-default secrets when `ENV=production`.
- Default SQLite (`sqlite+aiosqlite:///./data/ids.db`), Postgres-ready via `DATABASE_URL` env var.
- Enforce `MAX_UPLOAD_MB` (default 500 MB) and store uploads under a UUID temp file always deleted in a `finally` block.
- Group flagged flows into findings by `(source_ip, destination_ip, predicted_class)` when both IPs are present, otherwise by `(predicted_class,)`.

## D7 — PCAP Extractor Choice (`cicflowmeter` Python vs Java CICFlowMeter)
**Evaluated Options:**
1. **Original Java CICFlowMeter (ISCXFlowMeter / CICFlowMeter-V4):** Produces native CICIDS2017 microsecond features and TCP-payload statistics, but no compiled JAR exists in the workspace and running legacy Java CICFlowMeter requires compiling native JNI `libjnetpcap` C bindings against legacy libpcap/Java 8 APIs, plus wrapping a batch GUI/CLI with no cross-platform streaming flow worker.
2. **Python `cicflowmeter==0.5.0` + `scapy==2.8.0`:** Pure Python, cross-platform on Linux (`AF_PACKET`/`libpcap`) and Windows (`Npcap`), installs into the project `.venv`, supports `.pcap`, `.pcapng`, and live sniffing via `FlowSession`, and outputs all **77** `spec.input_columns` plus IP/port/timestamp metadata.

**Decision:** Choose Python `cicflowmeter` (`FlowSession` + `scapy`) invoked directly via `scripts/extract_pcap.py` (bypassing the upstream `cicflowmeter` CLI `create_sniffer` bug where `fields=args.verbose` passes a boolean to `.split(",")`), combined with strict mapping & unit normalisation in `scripts/feature_mapping.py`.

**Observed Extractor vs Training Differences (documented explicitly):**
- **Column naming:** Python `cicflowmeter` uses snake_case (`dst_port`, `flow_duration`, `tot_fwd_pkts`, ...). `scripts/feature_mapping.py` maps all 77 columns 1:1 and raises `ExtractorMappingError` listing every missing required column; missing columns are never fabricated or zero-filled.
- **Time units (critical):** Python `cicflowmeter` emits duration, IAT, active, and idle fields in **seconds**, whereas CICIDS2017 training data uses **microseconds**. `scripts/feature_mapping.py` multiplies those 16 time columns by `1_000_000.0` (while keeping per-second rate columns `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s` unscaled).
- **Packet length & header semantics:** `cicflowmeter==0.5.0` measures full link/IP packet length via `len(packet)` rather than TCP/UDP payload length and computes `fwd_header_len`/`bwd_header_len`/`fwd_seg_size_min` from IP `ihl * 4` rather than TCP `dataofs * 4`, and assigns `0` (not `-1`) for non-TCP initial window bytes. `scripts/check_extractor_parity.py` measures this normalised feature drift against `backend_artifacts/training_feature_stats.csv` and surfaces a UI "Feature Drift" warning whenever drift exceeds threshold.

## D8 — Live Alerts Grouping & Severity Rules
**Decision:** Flagged flows in live/replay mode are grouped into alerts by `(source_ip, destination_ip, predicted_class, bucket_5m)` (5-minute UTC floor buckets) and persisted without raw packet payloads. Severity (`critical`, `high`, `medium`, `low`) is evaluated from admin-configurable score/count thresholds in `AppSetting.severity_rules_json`. Advisory text only; v1 never alters firewall rules.
