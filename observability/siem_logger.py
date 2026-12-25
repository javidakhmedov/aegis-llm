import json
import os
from datetime import datetime, timezone
from typing import Dict, Any, Optional

LOG_PATH = os.getenv("LOG_FILE", "observability/logs/security_events.jsonl")
os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)


def log_security_event(
    event_type: str,
    action: str,
    risk_score: float,
    reasons: list[str],
    latency_ms: float,
    prompt_preview: str = "",
    client_ip: str = "unknown",
    request_id: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Splunk / Wazuh / ELK uyğun JSON security log yaradır və fayla yazır."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "AegisLLM",
        "event_type": event_type,  # məs: input_blocked, output_redacted, request_allowed
        "action": action,          # məs: BLOCK, REDACT, ALLOW
        "severity": "HIGH" if risk_score >= 0.85 else ("MEDIUM" if risk_score >= 0.70 else "LOW"),
        "risk_score": risk_score,
        "reasons": reasons,
        "latency_ms": latency_ms,
        "client_ip": client_ip,
        "request_id": request_id,
        "prompt_preview": prompt_preview[:200],  # Log şişməsin deyə ilk 200 simvol
    }
    if extra:
        event["extra"] = extra

    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")

    return event
