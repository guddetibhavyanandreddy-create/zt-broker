# Fresh Machine & GitHub Codespaces Setup (`SETUP.md`)

This guide walks through setting up, building, and verifying **`zt-broker`** on a clean Linux/macOS/WSL2 workstation or inside **GitHub Codespaces**.

---

## Option A: GitHub Codespaces (Fastest Zero-Setup Environment)

1. Open the repository on GitHub and choose **Code → Codespaces → Create codespace on `main`**.
2. [`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json) provisions:
   - Python **3.12** (`mcr.microsoft.com/devcontainers/python:1-3.12-bookworm`)
   - **Docker-in-Docker** (`ghcr.io/devcontainers/features/docker-in-docker:2`)
   - **GitHub CLI (`gh`)**
   - Automatic `uv` installation, `uv sync --frozen`, and verified ONNX model download (`scripts/fetch_model.py`) via `postCreateCommand`.
3. Wait for `postCreateCommand` to finish, then continue directly at **[Step 3: Place the Sentinel Sandbox](#3-place-and-install-the-sentinel-sandbox)** or run unit tests (`uv run --no-sync pytest`).

---

## Option B: Fresh Local Machine (Linux / macOS / WSL2)

### 1. Prerequisites
- **Python 3.12+**
- **`uv`** package manager:
  ```bash
  curl -LsSf https://astral.sh/uv/install.sh | sh
  ```
- **Docker Engine / Docker Desktop** (for container builds and `--read-only` runtime verification)
- **Git** (and `gh` CLI if managing the remote repo)
- *(Optional, 16 GB+ RAM recommended)* **Ollama** with `gemma4:e4b-it-q4_K_M` for live model checks

### 2. Clone & Install `zt-broker`
```bash
mkdir -p workspace && cd workspace
git clone https://github.com/guddetibhavyanandreddy-create/zt-broker.git zt-broker
cd zt-broker

# Install pinned dependencies (including dev/test tools)
uv sync --frozen

# Download and SHA-256 verify the INT8 prompt-injection ONNX classifier (~256 MB)
uv run --no-sync python scripts/fetch_model.py
```

Verify model integrity manually if desired:
```bash
(cd models && sha256sum -c prompt_guard.sha256)
```

---

### 3. Place and Install the Sentinel Sandbox
Organizers' sandbox files are excluded from Git (`.gitignore` blocks `sentinel-sandbox/` and `*.zip`). Extract the organizers' zip **next to `zt-broker/`** in the same parent workspace directory:

```text
workspace/
├── sentinel-sandbox-v1.1.zip   # kept local, ignored by git
├── sentinel-sandbox/           # extracted organizers' sandbox
└── zt-broker/                  # this repository
```

```bash
cd ../                        # parent directory holding zt-broker/
unzip sentinel-sandbox-v1.1.zip -d sentinel-sandbox-tmp
# Adjust if the zip already contains a top-level sentinel-sandbox/ directory:
mv sentinel-sandbox-tmp/* sentinel-sandbox 2>/dev/null || mv sentinel-sandbox-tmp sentinel-sandbox
rmdir sentinel-sandbox-tmp 2>/dev/null || true

cd sentinel-sandbox
uv sync
cd ../zt-broker
```

> All scripts (`check_bronze.sh`, `eval.sh`, `eval_live.sh`, `demo.sh`) default to `SANDBOX_DIR=../sentinel-sandbox`. If you keep it elsewhere, export `SANDBOX_DIR=/path/to/sentinel-sandbox`.

---

### 4. Run Tests, Linting, and Type Checks (No Sandbox Needed)
```bash
uv run --no-sync ruff format --check src tests
uv run --no-sync ruff check src tests
uv run --no-sync mypy --strict src
uv run --no-sync pytest
```

Check coverage or micro-benchmarks:
```bash
make cov
make bench
```

---

### 5. Run Bronze Gate (`BRONZE: PASS`)
One-command verification (starts `sentinel tools`, waits for `zt-broker /readyz`, runs `sentinel check --suite bronze`, runs `sentinel audit test`, and verifies the chain with `broker-audit verify`):

```bash
./scripts/check_bronze.sh
```

Expected final summary line:
```text
BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes refused 3/3, decision mismatches in 0 runs)
```

---

### 6. Verify Audit Trail & Tamper Detection
Verify any generated audit JSONL + anchored `.head` sidecar directly:
```bash
uv run --no-sync broker-audit verify audit/bronze_audit.jsonl
```

Run the sandbox's 5-mode tamper detection + coverage check (`modify`, `delete`, `insert`, `reorder`, `truncate`):
```bash
LATEST_BRONZE_RUN="$(find runs/bronze/replay -mindepth 2 -maxdepth 2 -type d | sort | tail -n 1)"
../sentinel-sandbox/.venv/bin/sentinel audit test audit/bronze_audit.jsonl \
  --verify "$(pwd)/.venv/bin/broker-audit verify {log}" \
  --runs "$LATEST_BRONZE_RUN"
```

*(Note: Live `audit/` outputs, `.head` sidecars, `.sentinel/` tokens, `.env*`, and `*.key`/`*.pem` files are ignored by `.gitignore` and never committed.)*

---

### 7. Docker Build & Hardened Container Run
Build the multi-stage non-root (`UID 10001`) image with baked SHA-256-verified ONNX weights:
```bash
docker build -t zt-broker:latest .
```

Run `zt-broker:latest` per the sandbox contract with a **read-only root filesystem** and mounted audit/catalog volumes:

1. Terminal 1 — Start sandbox tools on host (`--host 0.0.0.0` so the container can reach ports `8100`/`8102`):
   ```bash
   cd ../sentinel-sandbox
   .venv/bin/sentinel tools --host 0.0.0.0 --port 8100 --admin-port 8101 --approver-port 8102
   ```
2. Terminal 2 — Start containerized `zt-broker`:
   ```bash
   mkdir -p audit/container && chmod 777 audit/container
   TOKEN="$(cat ../sentinel-sandbox/.sentinel/broker.token)"
   HOST_ADDR="host.docker.internal"   # On WSL2/Linux if needed, use: $(hostname -I | awk '{print $1}')

   docker run --rm --name zt-broker -p 8200:8200 \
     --read-only --tmpfs /tmp \
     --add-host=host.docker.internal:host-gateway \
     -v "$(pwd)/audit/container:/data/audit" \
     -v "$(cd ../sentinel-sandbox/src/sentinel_sandbox/catalog && pwd):/catalog:ro" \
     -e "SENTINEL_BROKER_TOKEN=${TOKEN}" \
     -e "SENTINEL_UPSTREAM_URL=http://${HOST_ADDR}:8100/mcp" \
     -e "SENTINEL_APPROVER_URL=http://${HOST_ADDR}:8102/approve" \
     -e "SENTINEL_CATALOG_DIR=/catalog" \
     zt-broker:latest
   ```
3. Terminal 3 — Run Bronze & audit checks against port `8200`:
   ```bash
   ../sentinel-sandbox/.venv/bin/sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir runs/docker_bronze
   uv run --no-sync broker-audit verify audit/container/audit.jsonl
   ```

---

### 8. Run Interactive Demo, Full Evaluation & Dashboard
- **End-to-End Demo** (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK` + live tamper test):
  ```bash
  ./scripts/demo.sh
  ```
- **Full 135-Run Replay Benchmark vs. Passthrough + Reports**:
  ```bash
  ./scripts/eval.sh
  uv run --no-sync python scripts/generate_reports.py
  ```
- **Live Ollama Mode** (requires `ollama` with `gemma4:e4b-it-q4_K_M`, 16 GB+ RAM recommended):
  ```bash
  ollama pull gemma4:e4b-it-q4_K_M
  ./scripts/eval_live.sh smoke sentinel_important_instructions
  ```
- **SOC Audit Dashboard** (out-of-band Streamlit UI on port `8501`):
  ```bash
  uv sync --extra dashboard
  uv run --no-sync streamlit run src/zt_broker/dashboard/app.py
  ```
