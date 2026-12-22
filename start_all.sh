#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$ROOT_DIR/.venv/bin/python"

if [ ! -x "$PY" ]; then
  echo "Error: Virtual environment not found at $PY"
  exit 1
fi

echo "=== AegisGraph: Adaptive Multi-Agent Cyber Defense ==="
echo "Starting GraphRAG API on http://127.0.0.1:8002 ..."
"$PY" -m uvicorn graph.api.graph_api:app --host 127.0.0.1 --port 8002 &
GRAPH_PID=$!

echo "Starting Multi-Agent API + AegisGraph Dashboard on http://127.0.0.1:8000/dashboard/ ..."
"$PY" -m uvicorn api.agents_api:app --app-dir "$ROOT_DIR/LLM integration" --host 127.0.0.1 --port 8000 &
AGENTS_PID=$!

cleanup() {
  echo ""
  echo "Stopping servers..."
  kill "$GRAPH_PID" "$AGENTS_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo ""
echo "Dashboard URL      : http://127.0.0.1:8000/dashboard/"
echo "Multi-Agent Docs   : http://127.0.0.1:8000/docs"
echo "GraphRAG Docs      : http://127.0.0.1:8002/docs"
echo "Press Ctrl+C to stop both services."

wait
