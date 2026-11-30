# Enhanced IDS

Full-stack network intrusion detection system powered by a CICIDS2017 multiclass **CNN-BiGRU-Attention** model (`TensorFlow 2.21.0` / Keras 3), a **FastAPI** backend with unified `ml_core` preprocessing and `tf.GradientTape` **feature attribution (gradient x input)**, and a **React + TypeScript + Tailwind + Recharts** web UI.

> **Scope & Safety Notice:** This model was trained on **CICIDS2017** traffic only; accuracy on other networks is not guaranteed. Deploy only on networks you are authorized to monitor. Mitigation recommendations shown in the UI are advisory text only — the application never modifies firewall or routing rules.

---

## Repository Structure

```text
ENHANCED_IDS/
├── enhanced-ids-web/
│   ├── api/                    # FastAPI app, JWT/Argon2 auth, SQLite/SQLAlchemy, WebSocket /ws/live
│   ├── backend_artifacts/      # Exported Keras model, preprocessing_spec.json, stats, parity fixture
│   ├── docs/DECISIONS.md       # Architecture & extractor design decisions
│   ├── ml_core/                # Single canonical preprocessing, inference & gradient attribution pipeline
│   ├── scripts/                # PCAP extraction, CICFlowMeter feature mapping, drift parity & capture worker
│   ├── web/                    # React + Vite + TypeScript frontend + Nginx Docker build
│   ├── .env.example            # Environment variable template
│   ├── Dockerfile              # Backend container image
│   ├── docker-compose.yml      # Standard container stack (Upload + Replay modes)
│   ├── docker-compose.live.yml # Linux host-NIC capture overlay (NET_RAW + NET_ADMIN)
│   ├── requirements.txt        # Python backend dependencies
│   └── README.md               # Web component reference notes
├── notebooks/                  # Source CICIDS2017 training notebook
├── .gitignore
├── LICENSE                     # MIT License
└── README.md                   # This setup guide
```

---

## 1. Clone the Repository

```bash
git clone https://github.com/Vasuvarma37/ENHANCED_IDS.git
cd ENHANCED_IDS
```

---

## 2. Option A — Quick Start with Docker (Recommended)

### Prerequisites
- Docker Engine and Docker Compose v2 (`docker compose`)

### Start Standard Mode (CSV / PCAP Upload & Replay Mode)

```bash
cd enhanced-ids-web
docker compose up --build
```

- **Web UI:** `http://localhost:5173`
- **API & Swagger Docs:** `http://localhost:8000/docs`
- SQLite database and generated outputs persist in the `ids_data` Docker volume (`/app/data`).
- For production (`ENV=production`), create `enhanced-ids-web/.env` from `.env.example` and replace `JWT_SECRET_KEY`, `ADMIN_PASSWORD`, and `ANALYST_PASSWORD`.

### Enable Real Interface Capture in Docker (Linux Only)

Standard bridged containers only see the container's virtual interface. To expose host NICs for live sniffing on Linux:

```bash
cd enhanced-ids-web
docker compose -f docker-compose.yml -f docker-compose.live.yml up --build
```

> **Linux Docker socket permission note:** If `docker` reports `permission denied` on `/var/run/docker.sock`, add your user to the `docker` group and reload your session:
> ```bash
> sudo usermod -aG docker "$USER" && newgrp docker
> ```

---

## 3. Option B — Manual Local Setup (Without Docker)

### Prerequisites
- **Python 3.11–3.13** (tested on Python 3.13.16 with `tensorflow-cpu==2.21.0`)
- **Node.js 20+** and `npm`

### Step 1: Create Virtual Environment & Install Backend Dependencies

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r enhanced-ids-web/requirements.txt
```

**Windows (PowerShell):**
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r enhanced-ids-web\requirements.txt
```

### Step 2: Configure Environment Variables

```bash
cd enhanced-ids-web
cp .env.example .env
```

*(On Windows PowerShell: `Copy-Item .env.example .env`)*

Edit `enhanced-ids-web/.env` if changing defaults. If you set `ENV=production`, startup validation enforces a `JWT_SECRET_KEY` of at least 32 characters without `change-me`, and non-default admin/analyst passwords.

### Step 3: Install Frontend Dependencies

```bash
cd web
npm install
```

### Step 4: Run Backend & Frontend

**Terminal 1 — FastAPI Backend (`127.0.0.1:8000`):**

- Linux / macOS (from `enhanced-ids-web/`):
  ```bash
  ../.venv/bin/uvicorn api.main:app --host 127.0.0.1 --port 8000
  ```
- Windows PowerShell (from `enhanced-ids-web\`):
  ```powershell
  ..\.venv\Scripts\uvicorn api.main:app --host 127.0.0.1 --port 8000
  ```

**Terminal 2 — Vite React Frontend (`127.0.0.1:5173`):**
```bash
cd enhanced-ids-web/web
npm run dev
```

Open `http://127.0.0.1:5173` (or `http://localhost:5173`) in your browser.

---

## 4. Default Login Credentials

Seeded automatically on first startup from `.env` (or `.env.example` defaults in Compose):

| Role | Username | Default Password | Capabilities |
|---|---|---|---|
| `admin` | `admin` | `change-me-admin` | Upload, Replay, Start/Stop Live Capture, Threshold & Severity Settings |
| `analyst` | `analyst` | `change-me-analyst` | Upload, Results, Alert Triage (`new`, `acknowledged`, `false positive`, `resolved`) |

---

## 5. Features & Capture Modes

- **CSV / PCAP Analysis (`/upload`):** Upload flow CSV files (CICIDS2017 schema) or `.pcap` / `.pcapng` packet captures (default max 500 MB), inspect class distributions, timeline, grouped findings, evaluation metrics (when a `Label` column exists), per-flow **feature attribution (gradient x input)**, and export scored CSVs.
- **Replay Mode (`/live` — No Privileges Needed):** Sign in as `admin`, select **Replay Mode (unprivileged)**, pick `Backend Parity Fixture CSV (300 flows)` (or point `EIDS_REPLAY_CSV_PATH` / `EIDS_REPLAY_PCAP_PATH` in `.env` to your own file), set flows/sec, and click **Start Replay**.
- **Live Interface Capture (`/live` — Privileged):**
  - **Linux (local `.venv`):** Grant raw packet capture capabilities to the resolved Python binary, then restart Uvicorn:
    ```bash
    sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
    ```
  - **Windows:** Install [Npcap](https://npcap.com/) with *WinPcap API-compatible Mode* enabled and run the backend terminal as Administrator.

---

## 6. Health & API Reference

- `GET /healthz` — Liveness probe
- `GET /readyz` — Readiness probe (verifies model loaded and SQLite reachable)
- `GET /docs` — Interactive OpenAPI documentation

---

## License

Licensed under the [MIT License](LICENSE).

