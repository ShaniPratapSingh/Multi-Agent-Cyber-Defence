from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from graph.agent.graph_agent import GraphAgent


app = FastAPI(
    title="AegisGraph — GraphRAG Intelligence API",
    description="Neo4j + ChromaDB GraphRAG API for cybersecurity threat intelligence",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1:8002",
        "http://localhost:8002",
        "http://127.0.0.1:3000",
        "http://localhost:3000",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


# Initialize Graph Agent once when API starts
graph_agent = GraphAgent()


class GraphRAGRequest(BaseModel):
    query: str


@app.get("/")
def root():
    return {
        "service": "AegisGraph — GraphRAG Intelligence API",
        "status": "running"
    }


@app.get("/health")
def health():
    vector_count = 0
    try:
        vector_count = graph_agent.retriever.vector_store.collection.count()
    except Exception:
        vector_count = 0

    neo4j_connected = bool(getattr(graph_agent.retriever.graph, "driver", None))

    return {
        "status": "healthy",
        "service": "graph-intelligence",
        "vector_store_count": vector_count,
        "neo4j_connected": neo4j_connected,
        "retrieval_mode": "hybrid" if neo4j_connected else "vector-only",
    }


@app.post("/api/graphrag/query")
def graphrag_query(request: GraphRAGRequest):

    if not request.query.strip():
        raise HTTPException(
            status_code=400,
            detail="Query cannot be empty"
        )

    try:
        result = graph_agent.analyze(request.query)

        return result

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=str(e)
        )