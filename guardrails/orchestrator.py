import asyncio
import time
from typing import Dict, Any, List
from guardrails.input_guards.heuristics import check_heuristics
from guardrails.input_guards.vector_guard import VectorGuard
from guardrails.output_guards.pii_masker import mask_output


class GuardrailOrchestrator:
    def __init__(
        self,
        qdrant_host: str = "localhost",
        qdrant_port: int = 6333,
        collection_name: str = "jailbreak_patterns",
        vector_threshold: float = 0.78,
        risk_block_threshold: float = 0.70,
    ):
        self.risk_block_threshold = risk_block_threshold
        self.vector_guard = VectorGuard(
            host=qdrant_host,
            port=qdrant_port,
            collection_name=collection_name,
            threshold=vector_threshold,
        )

    async def inspect_input(self, prompt: str) -> Dict[str, Any]:
        """Bütün giriş filtrlərini paralel işlədib qərar qaytarır."""
        start = time.perf_counter()

        heuristic_res, vector_res = await asyncio.gather(
            check_heuristics(prompt),
            self.vector_guard.check(prompt),
        )

        # Yekun risk balı: ən yüksək siqnalı əsas götürürük (conservative security posture)
        scores = [heuristic_res["score"], vector_res["score"]]
        final_score = max(scores)
        blocked = final_score >= self.risk_block_threshold

        reasons: List[str] = list(heuristic_res.get("findings", []))
        if vector_res.get("matched_category"):
            reasons.append(f"vector:{vector_res['matched_category']}")

        latency_ms = round((time.perf_counter() - start) * 1000, 2)

        return {
            "blocked": blocked,
            "risk_score": round(final_score, 3),
            "threshold": self.risk_block_threshold,
            "reasons": reasons,
            "latency_ms": latency_ms,
            "details": {
                "heuristics": heuristic_res,
                "vector_similarity": vector_res,
            },
        }

    async def inspect_output(self, response_text: str) -> Dict[str, Any]:
        """LLM cavabını PII və API açarı sızmasına qarşı təmizləyir."""
        start = time.perf_counter()
        result = await mask_output(response_text)
        result["latency_ms"] = round((time.perf_counter() - start) * 1000, 2)
        return result
