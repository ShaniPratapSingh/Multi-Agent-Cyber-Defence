import csv
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

BASE_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from feedback.feedback_manager import FeedbackManager
from models import llm_client
from orchestration.state import AgentState
from orchestration.supervisor import Supervisor


# ============================================================
# FASTAPI APPLICATION
# ============================================================

app = FastAPI(
    title="AegisGraph — Multi-Agent Cyber Defense API",
    description=(
        "AegisGraph API for multi-agent cybersecurity analysis "
        "using LLM reasoning, GraphRAG context, conflict handling, "
        "and adaptive feedback."
    ),
    version="1.0.0",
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

FRONTEND_DIR = PROJECT_ROOT / "frontend"
if FRONTEND_DIR.is_dir():
    app.mount(
        "/dashboard",
        StaticFiles(directory=str(FRONTEND_DIR), html=True),
        name="dashboard",
    )


class FeedbackRequest(BaseModel):
    incident_id: str = Field(..., min_length=1)
    recommendation: str = Field(..., min_length=1)
    action: str = Field(..., min_length=1)
    outcome: str = Field(..., min_length=1)
    success: bool
    analyst_feedback: str = ""
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)


# ============================================================
# REQUEST MODEL
# ============================================================

class AnalyzeRequest(BaseModel):
    incident_id: str = Field(
        ...,
        min_length=1,
        description="Unique security incident identifier."
    )

    alert: Dict[str, Any] = Field(
        ...,
        description="Security alert received by the multi-agent system."
    )


# ============================================================
# RESPONSE MODEL
# ============================================================

class AnalyzeResponse(BaseModel):
    incident_id: str
    threat_summary: str
    techniques: List[Any]
    attack_chain: List[Any]
    confidence: float
    recommended_response: Dict[str, Any]
    explanation: str
    evidence: List[Any]
    limitations: List[str]


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def safe_list(value: Any) -> List[Any]:
    """
    Convert an arbitrary value into a safe list.

    Examples:
        None          -> []
        []            -> []
        ["a", "b"]    -> ["a", "b"]
        {"x": 1}      -> [{"x": 1}]
        "technique"   -> ["technique"]
    """

    if value is None:
        return []

    if isinstance(value, list):
        return value

    if isinstance(value, tuple):
        return list(value)

    return [value]


def safe_dict(value: Any) -> Dict[str, Any]:
    """
    Convert an arbitrary value into a dictionary.
    """

    if isinstance(value, dict):
        return dict(value)

    return {}


def safe_string(value: Any, default: str = "") -> str:
    """
    Convert a value into a safe string.
    """

    if value is None:
        return default

    if isinstance(value, str):
        value = value.strip()

        if value:
            return value

        return default

    return str(value)


def safe_confidence(value: Any) -> float:
    """
    Convert confidence into a valid number between 0 and 1.
    """

    try:
        confidence = float(value)
    except (TypeError, ValueError):
        return 0.0

    if not 0.0 <= confidence <= 1.0:
        return 0.0

    return round(confidence, 4)


def extract_threat_summary(
    state: AgentState
) -> str:
    """
    Extract the best available threat summary.
    """

    explanation = safe_dict(
        state.explanation
    )

    detection = safe_dict(
        state.detection
    )

    candidates = [
        explanation.get("threat_summary"),
        explanation.get("summary"),
        explanation.get("behavior_summary"),
        detection.get("behavior_summary"),
        detection.get("threat_summary"),
    ]

    for candidate in candidates:

        value = safe_string(candidate)

        if value:
            return value

    return (
        "Threat summary was not produced by the "
        "available analysis agents."
    )


def extract_techniques(
    state: AgentState
) -> List[Any]:
    """
    Extract techniques from correlation output.

    If correlation does not provide techniques,
    retrieve only explicitly available technique-related
    objects from GraphRAG evidence.
    """

    correlation = safe_dict(
        state.correlation
    )

    techniques = safe_list(
        # AttackCorrelationAgent writes "retrieved_techniques";
        # fall back to "techniques" for backward compatibility.
        correlation.get("retrieved_techniques")
        or correlation.get("techniques")
    )

    if techniques:
        return techniques

    threat_intelligence = safe_dict(
        state.threat_intelligence
    )

    retrieved_context = safe_dict(
        threat_intelligence.get(
            "retrieved_context"
        )
    )

    graph_evidence = safe_list(
        retrieved_context.get("evidence")
    )

    extracted = []

    for item in graph_evidence:

        if not isinstance(item, dict):
            continue

        if (
            "technique" in item
            or "technique_id" in item
            or "attack_pattern" in item
        ):
            extracted.append(item)

    return extracted


def extract_attack_chain(
    state: AgentState
) -> List[Any]:
    """
    Extract attack-chain information from
    AttackCorrelationAgent output.
    """

    correlation = safe_dict(
        state.correlation
    )

    return safe_list(
        correlation.get("attack_chain")
    )


def extract_response(
    state: AgentState
) -> Dict[str, Any]:
    """
    Extract response recommendation safely.
    """

    response = safe_dict(
        state.response
    )

    if response:
        return response

    return {
        "status": "unavailable",
        "message": (
            "No response recommendation was produced."
        )
    }


def extract_explanation(
    state: AgentState
) -> str:
    """
    Extract explanation from ExplanationAgent.
    """

    explanation = safe_dict(
        state.explanation
    )

    candidates = [
        explanation.get("explanation"),
        explanation.get("reasoning"),
        explanation.get("summary"),
    ]

    for candidate in candidates:

        value = safe_string(candidate)

        if value:
            return value

    return (
        "No additional explanation was produced."
    )


def extract_evidence(
    state: AgentState
) -> List[Any]:
    """
    Keep observed evidence and retrieved knowledge
    clearly separated.
    """

    final_evidence = []

    detection = safe_dict(
        state.detection
    )

    observed_evidence = safe_list(
        detection.get("observed_evidence")
    )

    for item in observed_evidence:

        final_evidence.append(
            {
                "source_type": "observed_evidence",
                "content": item,
            }
        )

    threat_intelligence = safe_dict(
        state.threat_intelligence
    )

    retrieved_context = safe_dict(
        threat_intelligence.get(
            "retrieved_context"
        )
    )

    retrieved_evidence = safe_list(
        retrieved_context.get("evidence")
    )

    for item in retrieved_evidence:

        final_evidence.append(
            {
                "source_type": "retrieved_knowledge",
                "content": item,
            }
        )

    return final_evidence


def extract_limitations(
    state: AgentState
) -> List[str]:
    """
    Extract unique limitations safely.
    """

    limitations = []

    for item in safe_list(
        state.limitations
    ):

        value = safe_string(item)

        if value and value not in limitations:
            limitations.append(value)

    return limitations


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/")
def root() -> Dict[str, str]:

    return {
        "service": "AegisGraph — Multi-Agent Cyber Defense API",
        "status": "running",
        "endpoint": "/api/agents/analyze",
        "dashboard": "/dashboard/",
    }


@app.get("/health")
def health() -> Dict[str, Any]:

    return {
        "status": "healthy",
        "service": "multi-agent-api",
        "llm_configured": bool(llm_client.api_key),
        "llm_model": llm_client.model_name,
    }


@app.get("/api/feedback")
def get_feedback() -> Dict[str, Any]:
    manager = FeedbackManager()
    return {
        "history": manager.get_history(),
        "policy": manager.get_all_policy(),
    }


@app.post("/api/feedback")
def submit_feedback(request: FeedbackRequest) -> Dict[str, Any]:
    try:
        manager = FeedbackManager()
        record = manager.record_feedback(
            incident_id=request.incident_id,
            recommendation=request.recommendation,
            action=request.action,
            outcome=request.outcome,
            success=request.success,
            analyst_feedback=request.analyst_feedback,
            confidence=request.confidence,
        )
        updated_policy = manager.get_policy(request.recommendation)
        return {
            "status": "recorded",
            "record": record,
            "policy": updated_policy,
        }
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/results")
def get_results() -> Dict[str, Any]:
    results_dir = BASE_DIR / "results"
    items = []
    if results_dir.is_dir():
        for path in sorted(
            results_dir.glob("*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        ):
            try:
                data = json.loads(path.read_text(encoding="utf-8-sig"))
                items.append({
                    "filename": path.name,
                    "data": data,
                })
            except (json.JSONDecodeError, OSError):
                continue
    return {"results": items}


@app.get("/api/ml-summary")
def get_ml_summary() -> Dict[str, Any]:
    csv_path = PROJECT_ROOT / "ML Data" / "sample-result" / "model_comparison.csv"
    dataset_dir = PROJECT_ROOT / "ML Data" / "dataset"
    rows = []
    if csv_path.exists():
        with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                rows.append(row)
    return {
        "status": "sample_results_only",
        "datasets_present": dataset_dir.is_dir() and any(dataset_dir.iterdir()),
        "models_present": any((PROJECT_ROOT / "ML Data").rglob("*.joblib")),
        "known_limitations": [
            "Raw datasets (02-14-2018.csv, Train_Test_Network.csv) and trained .joblib models are not stored in this repository; values shown are historical sample outputs from ML Data/sample-result/model_comparison.csv.",
            "TON_IoT sample run included the binary 'label' column alongside target 'type' (target leakage, #3 feature at 13.54% importance).",
            "Notebook cells 18-20 fit LabelEncoder and StandardScaler before train_test_split (preprocessing-before-split leakage).",
        ],
        "rows": rows,
    }


# ============================================================
# ANALYZE ENDPOINT
# ============================================================

@app.post(
    "/api/agents/analyze",
    response_model=AnalyzeResponse
)
def analyze(
    request: AnalyzeRequest
) -> AnalyzeResponse:

    # --------------------------------------------------------
    # INPUT VALIDATION
    # --------------------------------------------------------

    incident_id = request.incident_id.strip()

    if not incident_id:

        raise HTTPException(
            status_code=400,
            detail="incident_id must not be empty."
        )

    alert = safe_dict(
        request.alert
    )

    if not alert:

        raise HTTPException(
            status_code=400,
            detail="alert must not be empty."
        )

    # --------------------------------------------------------
    # CREATE SHARED STATE
    # --------------------------------------------------------

    try:

        state = AgentState(
            incident_id=incident_id,
            alert=alert,
        )

        # ----------------------------------------------------
        # RUN SUPERVISOR
        # ----------------------------------------------------

        supervisor = Supervisor()

        state = supervisor.analyze(
            state
        )

        # ----------------------------------------------------
        # VERIFY STATE
        # ----------------------------------------------------

        if not isinstance(
            state,
            AgentState
        ):

            raise RuntimeError(
                "Supervisor did not return a valid AgentState."
            )

        # ----------------------------------------------------
        # EXTRACT FINAL RESULTS
        # ----------------------------------------------------

        threat_summary = extract_threat_summary(
            state
        )

        techniques = extract_techniques(
            state
        )

        attack_chain = extract_attack_chain(
            state
        )

        recommended_response = extract_response(
            state
        )

        explanation = extract_explanation(
            state
        )

        evidence = extract_evidence(
            state
        )

        limitations = extract_limitations(
            state
        )

        confidence = safe_confidence(
            state.confidence
        )

        # ----------------------------------------------------
        # FINAL API RESPONSE
        # ----------------------------------------------------

        result = AnalyzeResponse(
            incident_id=state.incident_id,
            threat_summary=threat_summary,
            techniques=techniques,
            attack_chain=attack_chain,
            confidence=confidence,
            recommended_response=recommended_response,
            explanation=explanation,
            evidence=evidence,
            limitations=limitations,
        )

        return result

    # --------------------------------------------------------
    # HTTP ERRORS
    # --------------------------------------------------------

    except HTTPException:
        raise

    # --------------------------------------------------------
    # INTERNAL ERROR
    # --------------------------------------------------------

    except Exception as exc:

        import traceback

        print("\n")
        print("=" * 70)
        print("MULTI-AGENT API INTERNAL ERROR")
        print("=" * 70)

        traceback.print_exc()

        print("=" * 70)
        print("\n")

        raise HTTPException(
            status_code=500,
            detail=(
                "Multi-agent analysis failed. "
                f"Error: {type(exc).__name__}: {str(exc)}"
            ),
        ) from exc