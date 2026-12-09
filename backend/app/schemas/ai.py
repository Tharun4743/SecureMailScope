"""Schemas for AI Security Intelligence Engine requests and grounded responses."""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


class AIAnalyzeRequest(BaseModel):
    scan_id: str = Field(..., min_length=1, max_length=64)
    model_name: Optional[str] = Field(
        default=None,
        max_length=128,
        pattern=r"^[A-Za-z0-9._:/-]+$",
        description="Optional Ollama model override (e.g. llama3.1:8b, qwen2.5:7b)",
    )
    force_refresh: bool = False


class AIRecommendationItemOut(BaseModel):
    id: str
    finding_id: Optional[str] = None
    priority_rank: int
    risk_priority: str
    vulnerability_explanation: str
    security_impact: str
    recommended_fix: str
    config_guidance: str
    referenced_finding_ids: List[str] = Field(default_factory=list)


class AIAnalysisOut(BaseModel):
    scan_id: str
    domain: str
    model_name: str
    ollama_available: bool
    is_fallback: bool
    executive_summary: str
    historical_comparison: Optional[str] = None
    recommendations: List[AIRecommendationItemOut] = Field(default_factory=list)
    generated_at: datetime
    disclaimer: str = (
        "AI interpretations strictly reference verified deterministic findings from this scan. "
        "Evidence and severity determinations originate exclusively from deterministic analyzers."
    )
