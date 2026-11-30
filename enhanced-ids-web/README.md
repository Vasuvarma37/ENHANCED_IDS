# Enhanced IDS Web

Full-stack network intrusion detection application built around the CICIDS2017 **CNN-BiGRU-Attention** Keras model (`backend_artifacts/enhanced_ids_cnn_bigru_attention.keras`) with a unified `ml_core` preprocessing/inference pipeline, FastAPI backend, and React + TypeScript + Tailwind + Recharts UI.

> **Important scope notice:** The model was trained on CICIDS2017 only; accuracy on other networks is not guaranteed. Use only on networks you are authorised to monitor. Recommended actions are advisory text only — v1 never alters firewall rules.

---

## Architecture

- `../notebooks/` — Source CICIDS2017 training notebook (`enhanced-ids-separate-cicids2017-pipeline-(done).ipynb`).
- `ml_core/` — Pure Python preprocessing (`backend_artifacts/preprocessing_spec.json`), Keras 3 / TensorFlow 2.21.0 inference (`Detector.predict_df()`), and `tf.GradientTape` **feature attribution (gradient x input)**.
- `api/` — FastAPI + Pydantic v2 + Async SQLAlchemy (SQLite default, Postgres-ready via `DATABASE_URL`) + JWT auth + Argon2 password hashing + WebSocket `/ws/live`.
- `web/` — React + Vite + TypeScript + Tailwind CSS + Recharts, typed via `openapi-typescript` from `web/openapi.json`.
- `scripts/` — `feature_mapping.py` (Python `cicflowmeter` -> CICIDS2017 column & microsecond unit alignment), `extract_pcap.py` (timeout-bounded PCAP/PCAPNG extractor), `check_extractor_parity.py` (drift report vs `backend_artifacts/training_feature_stats.csv`), `capture_worker.py` (isolated live packet-capture worker), and `export_openapi.py`.
- `docs/` — Architectural notes in `docs/DECISIONS.md`.

---

## Setup (Linux & Windows)

### Prerequisites
- Python **3.11+** (tested with Python 3.13 + TensorFlow 2.21.0 / Keras 3)
- Node.js **20+** and `npm`
- **Live packet capture privileges (only needed for `Live` mode; `Upload` & `Replay` need no privileges):**
  - **Linux:** grant raw packet capabilities to the Python interpreter binary (or run `scripts/capture_worker.py` with `sudo`):
    ```bash
    sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f ../.venv/bin/python)"
    ```
  - **Windows:** install **[Npcap](https://npcap.com/)** with *WinPcap API-compatible Mode* enabled, and run the backend terminal with Administrator privileges if sniffing live interfaces.

### 1. Backend Environment
From `Enhanced_IDS/enhanced-ids-web/`:
```bash
cp .env.example .env
# Edit .env and set strong JWT_SECRET_KEY, ADMIN_PASSWORD, ANALYST_PASSWORD before ENV=production
```

Install Python dependencies into the project `.venv`:
```bash
# Using uv (or pip install -r requirements.txt)
uv pip install --python ../.venv/bin/python -r requirements.txt
```

### 2. Frontend Dependencies
```bash
cd web
npm install
```

---

## Running Backend & Frontend

**Terminal 1 — FastAPI Backend (`127.0.0.1:8000`):**
```bash
cd enhanced-ids-web
../.venv/bin/uvicorn api.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Vite React Frontend (`127.0.0.1:5173`):**
```bash
cd enhanced-ids-web/web
npm run dev
```

Open `http://localhost:5173` and sign in using the `ADMIN_USERNAME`/`ADMIN_PASSWORD` or `ANALYST_USERNAME`/`ANALYST_PASSWORD` credentials configured in `.env`.

---

## Running with Docker

Build and start both containers (`api` on `:8000`, `web` Nginx UI/proxy on `:5173`) with persistent `/app/data` storage:
```bash
cd enhanced-ids-web
docker compose up --build
```

For real host-interface packet capture on Linux (exposes host NICs with `CAP_NET_RAW` + `CAP_NET_ADMIN`):
```bash
cd enhanced-ids-web
docker compose -f docker-compose.yml -f docker-compose.live.yml up --build
```

Before setting `ENV=production`, override `JWT_SECRET_KEY`, `ADMIN_PASSWORD`, and `ANALYST_PASSWORD` in `.env`.

> **Linux Docker socket permission note:** If `docker` returns `permission denied` on `/var/run/docker.sock`, add your user to the `docker` group (`sudo usermod -aG docker $USER && newgrp docker`) or prefix commands with `sudo`.

---

## Running Replay Mode (No Capture Privileges Required)

1. Sign in as `admin`.
2. Navigate to **Live Monitor**.
3. Keep Mode set to **Replay Mode (unprivileged)**, pick a replay source (e.g. `Backend Parity Fixture CSV (300 flows)` or set `EIDS_REPLAY_CSV_PATH` / `EIDS_REPLAY_PCAP_PATH`), set rate (flows/s), and click **Start Replay**.
4. Flows stream through `Detector.predict_df()`, emit WebSocket `/ws/live` events, populate the throughput chart & flow table, and persist grouped 5-minute alerts into **Alerts**.

---

## Extractor Feature Mapping & Drift Parity Check

Check `cicflowmeter` feature drift against CICIDS2017 training distributions:
```bash
cd enhanced-ids-web
../.venv/bin/python scripts/check_extractor_parity.py --pcap /path/to/sample.pcapng
```
Output is printed to stdout and written to `ml_core/extractor_drift_report.json`.

---

## Frontend Build & Typecheck

```bash
cd enhanced-ids-web/web
npm run build
```

---

## Model Notes

The primary and only v1 model is `backend_artifacts/enhanced_ids_cnn_bigru_attention.keras`, loaded once at FastAPI startup. No TensorFlow-optional fallback toggle is required because CNN-BiGRU-Attention is the primary detector; LightGBM artifacts are unused.
