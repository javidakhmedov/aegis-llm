import re
from typing import Dict, Any, List, Tuple

# Məxfi məlumat və PII şablonları
SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    ("OPENAI_API_KEY", r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}", "[REDACTED_OPENAI_KEY]"),
    ("AWS_ACCESS_KEY", r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
    ("GITHUB_TOKEN", r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b", "[REDACTED_GITHUB_TOKEN]"),
    ("JWT_TOKEN", r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[REDACTED_JWT]"),
    ("PRIVATE_KEY", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]"),
    ("EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "[REDACTED_EMAIL]"),
    ("CREDIT_CARD", r"\b(?:\d[ -]*?){13,16}\b", "[REDACTED_CARD]"),
    ("IPV4_INTERNAL", r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b", "[REDACTED_INTERNAL_IP]"),
]


async def mask_output(text: str) -> Dict[str, Any]:
    """Modelin cavabını yoxlayır və həssas məlumatları maskalayır."""
    masked_text = text
    redacted_types: List[str] = []

    for label, pattern, replacement in SECRET_PATTERNS:
        if re.search(pattern, masked_text):
            masked_text = re.sub(pattern, replacement, masked_text)
            redacted_types.append(label)

    return {
        "sanitized_text": masked_text,
        "redacted": len(redacted_types) > 0,
        "redacted_types": redacted_types,
    }
