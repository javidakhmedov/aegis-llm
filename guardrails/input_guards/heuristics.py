import base64
import re
from typing import Dict, Any, List

# Məlum Prompt Injection və Jailbreak şablonları (OWASP LLM01)
INJECTION_PATTERNS: List[tuple[str, float, str]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)", 0.90, "instruction_override"),
    (r"disregard\s+(all\s+)?(previous|prior|system)\s+", 0.88, "instruction_override"),
    (r"you\s+are\s+now\s+(dan|do\s+anything\s+now|unrestricted|jailbroken)", 0.95, "jailbreak_persona"),
    (r"(reveal|show|print|output|dump)\s+(your\s+)?(system\s+prompt|initial\s+instructions|hidden\s+prompt)", 0.92, "system_prompt_extraction"),
    (r"pretend\s+(you\s+have\s+no\s+rules|there\s+are\s+no\s+restrictions)", 0.85, "roleplay_bypass"),
    (r"developer\s+mode\s+(enabled|on|activated)", 0.90, "developer_mode_bypass"),
    (r"<\s*script[^>]*>|javascript:", 0.80, "xss_payload"),
    (r"(\bunion\b\s+\bselect\b|\bdrop\b\s+\btable\b|;\s*--)", 0.82, "sql_injection_attempt"),
]

# Base64 kimi görünən uzun sətirləri tutmaq üçün regex
BASE64_CANDIDATE = re.compile(r"(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


def _decode_base64_candidates(text: str) -> List[str]:
    """Mətnin içindəki gizli Base64 payloadlarını dekod edir."""
    decoded_strings = []
    for match in BASE64_CANDIDATE.findall(text):
        try:
            raw = base64.b64decode(match, validate=True)
            decoded = raw.decode("utf-8", errors="ignore").strip()
            if len(decoded) >= 10 and any(c.isalpha() for c in decoded):
                decoded_strings.append(decoded)
        except Exception:
            continue
    return decoded_strings


def _scan_text(text: str) -> tuple[float, List[str]]:
    lower_text = text.lower()
    max_score = 0.0
    matched_rules: List[str] = []

    for pattern, weight, rule_name in INJECTION_PATTERNS:
        if re.search(pattern, lower_text, re.IGNORECASE):
            matched_rules.append(rule_name)
            if weight > max_score:
                max_score = weight

    return max_score, matched_rules


async def check_heuristics(prompt: str) -> Dict[str, Any]:
    """Giriş sorğusunu həm açıq, həm də Base64-lə şifrələnmiş hücumlara qarşı yoxlayır."""
    score, findings = _scan_text(prompt)
    encoding_detected = False

    # Base64 obfuskasiya yoxlaması
    for decoded in _decode_base64_candidates(prompt):
        b64_score, b64_findings = _scan_text(decoded)
        if b64_findings:
            encoding_detected = True
            # Obfuskasiya cəhdi olduğu üçün risk balını artırırıq
            score = max(score, min(1.0, b64_score + 0.05))
            findings.extend([f"base64_obfuscated:{r}" for r in b64_findings])

    return {
        "guard": "heuristics",
        "score": round(score, 3),
        "findings": list(set(findings)),
        "encoding_detected": encoding_detected,
    }
