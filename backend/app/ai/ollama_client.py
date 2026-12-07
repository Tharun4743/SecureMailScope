"""Ollama local LLM HTTP client with availability checks and configurable models."""

import json
import logging
from typing import Any, Dict, List, Optional

import httpx

from app.config import get_settings

logger = logging.getLogger(__name__)


class OllamaUnavailableError(RuntimeError):
    """Raised when Ollama is offline, unreachable, or returns unusable responses."""


class OllamaClient:
    """Thin resilient wrapper over Ollama's local REST API."""

    def __init__(self, base_url: Optional[str] = None, timeout: Optional[float] = None) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.timeout = timeout or settings.ollama_timeout_seconds

    def list_models(self) -> List[str]:
        try:
            with httpx.Client(timeout=1.0) as client:
                resp = client.get(f"{self.base_url}/api/tags")
                resp.raise_for_status()
                data = resp.json()
                return [m.get("name", "") for m in data.get("models", []) if m.get("name")]
        except Exception:
            return []

    def is_available(self) -> bool:
        try:
            with httpx.Client(timeout=0.25) as client:
                resp = client.get(f"{self.base_url}/api/tags")
                return resp.status_code == 200
        except Exception:
            return False

    def generate_structured_json(
        self,
        model_name: str,
        system_prompt: str,
        user_prompt: str,
    ) -> Dict[str, Any]:
        payload = {
            "model": model_name,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(f"{self.base_url}/api/chat", json=payload)
                resp.raise_for_status()
                raw = resp.json()
        except Exception as exc:
            raise OllamaUnavailableError(f"Ollama request failed: {exc}") from exc

        content = (raw.get("message") or {}).get("content", "")
        if not content:
            raise OllamaUnavailableError("Ollama returned empty message content.")

        try:
            parsed = json.loads(content)
            if not isinstance(parsed, dict):
                raise ValueError("Expected top-level JSON object")
            return parsed
        except Exception as exc:
            raise OllamaUnavailableError(f"Ollama returned non-JSON output: {exc}") from exc
