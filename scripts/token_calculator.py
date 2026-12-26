from functools import lru_cache
from typing import Any
import tiktoken

@lru_cache(maxsize=4)
def _get_encoding(encoding_name: str):
    return tiktoken.get_encoding(encoding_name)

def estimate_tokens(
    messages: list[dict[str, Any]],
    encoding_name: str = "o200k_base",
) -> int:
    """Estimación local rápida de tokens del payload."""
    try:
        encoding = _get_encoding(encoding_name)
        total_tokens = 3
        for msg in messages:
            total_tokens += 4
            content = msg.get("content", "")
            if content:
                total_tokens += len(encoding.encode(str(content)))
        return total_tokens
    except Exception:
        # Fallback conservador (~3.5 chars/token en código/JSON) si tiktoken no está disponible
        total_chars = sum(len(str(m.get("content", ""))) for m in messages)
        return max(1, total_chars // 3) + (len(messages) * 4) + 3
