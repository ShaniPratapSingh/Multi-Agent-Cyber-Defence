# AegisGraph — Adaptive Multi-Agent Cyber Defense Using GraphRAG & LLMs

> **Explainable, Human-in-the-Loop (HITL) Security Operations Platform** combining Hybrid GraphRAG threat intelligence (ChromaDB + optional Neo4j), a custom 5-agent LLM orchestration pipeline (Google Gemini), conflict-aware reasoning, adaptive policy feedback, and a zero-build SOC Web Dashboard.

---

## Quick Start (macOS / Linux)

```bash
# 1. Clone the repository
git clone https://github.com/ShaniPratapSingh/Multi-Agent-Cyber-Defence.git
cd Multi-Agent-Cyber-Defence

# 2. Create & activate a Python 3.11 virtual environment
python3.11 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment variables (never commit .env files)
cp .env.example .env
cp "LLM integration/.env.example" "LLM integration/.env"
# Add your GEMINI_API_KEY in "LLM integration/.env"
# Set GEMINI_MODEL=gemini-3.5-flash-lite (recommended; default in code is gemini-3.6-flash)

# 5. (Re)build ChromaDB MITRE ATT&CK vector store if empty
python -m graph.retrieval.build_vector_store

# 6. Start both backends + the AegisGraph SOC Dashboard
./start_all.sh
```

### Local URLs
| Interface | URL |
|---|---|
| **AegisGraph SOC Dashboard** | `http://127.0.0.1:8000/dashboard/` |
| **Multi-Agent API Swagger Docs** | `http://127.0.0.1:8000/docs` |
| **Multi-Agent API Health** | `http://127.0.0.1:8000/health` |
| **GraphRAG API Swagger Docs** | `http://127.0.0.1:8002/docs` |
| **GraphRAG API Health** | `http://127.0.0.1:8002/health` |

---

## Architecture Overview

```text
Security Alert (Dashboard / API)
              │
              ▼
  ┌───────────────────────┐
  │  Detection Agent      │  Structures raw alert into observed_evidence
  └───────────┬───────────┘
              ▼
  ┌───────────────────────┐     POST /api/graphrag/query (:8002)
  │  Threat Intel Agent   │ ──────────────────────────────────────► Hybrid GraphRAG
  └───────────┬───────────┘                                          ├─ ChromaDB (858 MITRE ATT&CK vectors)
              ▼                                                      └─ Neo4j STIX Graph (optional fallback)
  ┌───────────────────────┐
  │  Correlation Agent    │  Separates observed evidence vs. retrieved ATT&CK context
  └───────────┬───────────┘
              ▼
  ┌───────────────────────┐
  │  Response Agent       │  Reversible actions only (human_approval_required = true)
  └───────────┬───────────┘
              ▼
  ┌───────────────────────┐
  │  Explanation Agent    │  SOC analyst summary, evidence, and limitations
  └───────────┬───────────┘
              ▼
  ┌───────────────────────┐
  │  Conflict Handler     │  Detects agent disagreement & calibrates confidence
  └───────────┬───────────┘
              ▼
  ┌───────────────────────┐
  │  Feedback Manager     │  Records analyst outcomes & adjusts strategy priorities
  └───────────────────────┘
```

> **Note:** Orchestration is implemented via a custom Python `Supervisor` + `AgentState` dataclass (`LLM integration/orchestration/`), not LangGraph.

---

## Implementation Status Matrix

| Component | Status | Notes |
|---|---|---|
| AegisGraph SOC Dashboard (`frontend/`) | **Implemented** | Zero-build HTML/CSS/JS UI served at `/dashboard/` with light/dark theme support. |
| Multi-Agent FastAPI (`:8000`) | **Implemented** | Custom `Supervisor`, 5 agents, `ConflictHandler`, `FeedbackManager`, CORS enabled. |
| ChromaDB Semantic Vector Store | **Implemented** | `all-MiniLM-L6-v2` over 858 MITRE ATT&CK techniques (`chromadb==1.5.9`). |
| GraphRAG API (`:8002`) | **Implemented** | Hybrid RRF retriever; auto-falls back to ChromaDB vector-only when Neo4j is offline. |
| Neo4j Knowledge Graph | **Optional / Fallback** | STIX/MITRE loaders + `data/neo4j.dump` provided; runs in vector-only mode when offline. |
| ML Detection Pipeline (`ML Data/`) | **Sample Outputs Only** | Colab notebook + `sample-result/` CSV/plots included. Raw CSVs & `.joblib` models excluded due to size. |
| Live eBPF/Suricata Packet Ingest | **Not Implemented** | Evaluates structured JSON alerts via API / Dashboard. |
| Automated Active Mitigation | **Not Implemented** | Strictly Human-in-the-Loop (`execution_status: "recommendation_only"`). |

---

## API Endpoints

### Multi-Agent API (`http://127.0.0.1:8000`)
- `GET /` — Service metadata and dashboard path
- `GET /health` — Health check (`llm_configured`, `llm_model`)
- `POST /api/agents/analyze` — Run the full multi-agent pipeline on `{ incident_id, alert }`
- `GET /api/feedback` — Fetch analyst feedback history and adaptive policy adjustments
- `POST /api/feedback` — Record an outcome and update response-strategy policy
- `GET /api/results` — Browse saved evaluation/verification JSON artifacts in `LLM integration/results/`
- `GET /api/ml-summary` — Load historical sample metrics from `ML Data/sample-result/model_comparison.csv`
- `GET /dashboard/` — AegisGraph SOC Web Dashboard

### GraphRAG API (`http://127.0.0.1:8002`)
- `GET /` — Service metadata
- `GET /health` — Health check (`vector_store_count`, `neo4j_connected`, `retrieval_mode`)
- `POST /api/graphrag/query` — Retrieve ranked MITRE ATT&CK techniques, relationships, attack paths, and compressed LLM grounding context for `{ query }`

---

## Project Structure

```text
.
├── frontend/                     # AegisGraph SOC Dashboard (zero-build HTML/CSS/JS)
├── graph/                        # GraphRAG API (:8002), ChromaDB & Neo4j retrieval/ingestion
│   ├── agent/                    # GraphAgent, EvidenceCompressor, LLMReasoner
│   ├── api/graph_api.py          # FastAPI entry point (port 8002)
│   ├── neo4j/                    # Neo4j connection & STIX/MITRE/NVD loaders
│   └── retrieval/                # VectorStore, build_vector_store.py, HybridRetriever
├── LLM integration/              # Multi-Agent API (:8000) & custom Supervisor pipeline
│   ├── agents/                   # Detection, ThreatIntel, Correlation, Response, Explanation
│   ├── api/agents_api.py         # FastAPI entry point (port 8000) + mounts /dashboard
│   ├── feedback/                 # FeedbackManager & adaptive policy store
│   ├── models/llm_client.py      # Google Gemini client with 429/503 retry backoff
│   ├── orchestration/            # AgentState, Supervisor, ConflictHandler
│   ├── evaluation/               # End-to-end, agent, and baseline evaluation scripts
│   └── results/                  # Saved local & evaluation JSON outputs
├── ML Data/                      # Colab training notebook & sample-result outputs
├── data/                         # Normalized MITRE ATT&CK, STIX, NVD, ChromaDB & neo4j.dump
├── scripts/                      # test_neo4j_connection.py
├── start_all.sh                  # Starts both APIs + Dashboard together
├── .env.example                  # Root environment template (Neo4j + optional overrides)
└── requirements.txt              # Consolidated Python dependencies
```

---

## Environment Configuration

**`LLM integration/.env`** (required for live multi-agent LLM calls):
```env
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
```

**`.env`** (optional — only needed when running Neo4j):
```env
NEO4J_URI=bolt://localhost:7687
NEO4J_USERNAME=neo4j
NEO4J_PASSWORD=your_secure_password_here
NEO4J_DATABASE=neo4j
```

Never commit `.env` files or API keys. Both root `.gitignore` and `LLM integration/.gitignore` exclude `.env`, `*.env`, `.venv/`, caches, and backup files.

---

## Testing & Verification

```bash
# Offline agent output validator tests (35 tests)
.venv/bin/python "LLM integration/run_phase4_tests.py"

# Gemini client 429/503 retry tests (10 tests)
.venv/bin/python "LLM integration/run_fix3_tests.py"

# ConflictHandler tests (4 tests)
.venv/bin/python "LLM integration/run_conflict_tests.py"

# Shared AgentState test
PYTHONPATH="LLM integration" .venv/bin/python "LLM integration/orchestration/test_state.py"

# ChromaDB vector store search test
.venv/bin/python -m graph.retrieval.vector_store

# Neo4j connection check (optional)
.venv/bin/python scripts/test_neo4j_connection.py

# Full end-to-end test (requires GraphRAG API running + GEMINI_API_KEY)
.venv/bin/python "LLM integration/evaluation/end_to_end_test.py"
```

---

## Known Limitations & Research Notes

1. **ML Sample Results & Leakage Audit:** Raw `CSE-CIC-IDS2018` (`02-14-2018.csv`) and `TON_IoT` (`Train_Test_Network.csv`) datasets and trained `.joblib` files are not included in this repository. In `ML Data/Cyber_Defense_Framework_Using_GraphRAG.ipynb`, `encode_and_scale()` fits encoders/scalers before `train_test_split`, and the `TON_IoT` sample run retained the binary `label` column alongside target `type` (`label` ranked #3 in feature importance at `13.54%`). Always split first and drop `label`, `ts`, `src_ip`, `dst_ip`, and `Timestamp` before publishing benchmark figures.
2. **Neo4j Optional Fallback:** Without a running Neo4j server, GraphRAG returns ChromaDB vector matches with `0` graph relationships and `0` multi-hop paths.
3. **LLM Query Boilerplate:** `ThreatIntelligenceAgent._build_query()` wraps alert telemetry in generic framing text, which can cause dense vector search to surface general discovery/session-hijacking techniques ahead of `T1110` Brute Force.
4. **Development Scope Only:** No authentication or rate limiting is enabled on local FastAPI endpoints; bind strictly to `127.0.0.1` for development.

---

## Security Practices

- **Human-in-the-Loop (HITL):** `ResponseAgent` enforces `human_approval_required=true` and `execution_status="recommendation_only"`.
- **Evidence Grounding:** Observed alert telemetry and retrieved GraphRAG threat intelligence are stored and displayed separately.
- **Secret Isolation:** Real credentials belong strictly in local `.env` files ignored by Git.

---

## Original Research Credits & License

Built on the academic project *Adaptive Multi-Agent Cyber Defence Using GraphRAG and Large Language Models for Explainable Real-Time Threat Intelligence*:
- **Anusmita Ray Chaudhuri**, **Abir Pramanick**, **Anirban Ray** — JIS College of Engineering, Kalyani, West Bengal, India (2023–27)

See [LICENSE.md](LICENSE.md) for license terms and third-party notices.
