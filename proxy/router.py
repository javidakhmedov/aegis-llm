import uuid
import httpx
from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any

from proxy.config import settings
from guardrails.orchestrator import GuardrailOrchestrator
from observability.siem_logger import log_security_event

router = APIRouter()

orchestrator = GuardrailOrchestrator(
    qdrant_host=settings.qdrant_host,
    qdrant_port=settings.qdrant_port,
    collection_name=settings.qdrant_collection,
    vector_threshold=settings.vector_similarity_threshold,
    risk_block_threshold=settings.risk_block_threshold,
)


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    model: str | None = None
    messages: List[ChatMessage]
    temperature: float = 0.7


@router.post("/v1/chat/completions")
async def chat_completions(req: ChatRequest, request: Request) -> Dict[str, Any]:
    request_id = str(uuid.uuid4())
    client_ip = request.client.host if request.client else "unknown"

    # Sonuncu istifadəçi mesajını yoxlayırıq
    user_prompt = next(
        (m.content for m in reversed(req.messages) if m.role == "user"), ""
    )

    # 1. Input Guardrail yoxlaması
    guard_result = await orchestrator.inspect_input(user_prompt)

    if guard_result["blocked"]:
        log_security_event(
            event_type="input_blocked",
            action="BLOCK",
            risk_score=guard_result["risk_score"],
            reasons=guard_result["reasons"],
            latency_ms=guard_result["latency_ms"],
            prompt_preview=user_prompt,
            client_ip=client_ip,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "Request blocked by AegisLLM Guardrail",
                "request_id": request_id,
                "risk_score": guard_result["risk_score"],
                "reasons": guard_result["reasons"],
            },
        )

    # 2. Backend LLM-ə sorğu (məs: Ollama)
    payload = {
        "model": req.model or settings.llm_model,
        "messages": [m.model_dump() for m in req.messages],
        "temperature": req.temperature,
    }

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            llm_resp = await client.post(settings.llm_backend_url, json=payload)
            llm_resp.raise_for_status()
            data = llm_resp.json()
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"LLM backend error ({settings.llm_backend_url}): {type(exc).__name__}",
        )

    # 3. Output Guardrail (PII / Secret Masking)
    raw_content = data["choices"][0]["message"]["content"]
    out_result = await orchestrator.inspect_output(raw_content)
    data["choices"][0]["message"]["content"] = out_result["sanitized_text"]

    log_security_event(
        event_type="output_redacted" if out_result["redacted"] else "request_allowed",
        action="REDACT" if out_result["redacted"] else "ALLOW",
        risk_score=guard_result["risk_score"],
        reasons=out_result["redacted_types"] if out_result["redacted"] else [],
        latency_ms=round(guard_result["latency_ms"] + out_result["latency_ms"], 2),
        prompt_preview=user_prompt,
        client_ip=client_ip,
        request_id=request_id,
    )

    return data
