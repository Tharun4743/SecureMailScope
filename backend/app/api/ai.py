"""AI Security Intelligence API endpoints backed by Ollama + grounded fallback."""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session, joinedload

from app.ai.advisor import AISecurityAdvisor
from app.ai.ollama_client import OllamaClient
from app.config import get_settings
from app.database.connection import get_db
from app.database.models import AIRecommendation, ScanRecord, User
from app.schemas.ai import AIAnalysisOut, AIAnalyzeRequest, AIRecommendationItemOut
from app.schemas.common import ScanStatus, UserRole
from app.services.auth_service import ensure_scan_access, require_roles

router = APIRouter(prefix="/api/ai", tags=["ai"])


@router.get("/status")
def get_ai_status(
    _user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    settings = get_settings()
    client = OllamaClient()
    available = client.is_available()
    models = client.list_models() if available else []
    return {
        "ollama_available": available,
        "ollama_base_url": settings.ollama_base_url,
        "default_model": settings.ollama_model,
        "installed_models": models,
        "fallback_ready": True,
    }


@router.get("/scans/{scan_id}", response_model=AIAnalysisOut)
def get_scan_ai_analysis(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    scan = db.query(ScanRecord).options(joinedload(ScanRecord.domain)).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    ensure_scan_access(scan, current_user)

    recs = (
        db.query(AIRecommendation)
        .filter(AIRecommendation.scan_id == scan_id)
        .order_by(AIRecommendation.priority_rank.asc())
        .all()
    )
    if not recs:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No AI analysis recorded for this scan yet. Trigger POST /api/ai/analyze.",
        )

    return AIAnalysisOut(
        scan_id=scan.id,
        domain=scan.domain.domain_name,
        model_name=recs[0].model_name,
        ollama_available=not recs[0].is_fallback,
        is_fallback=recs[0].is_fallback,
        executive_summary=recs[0].executive_summary,
        historical_comparison=recs[0].historical_comparison,
        recommendations=[
            AIRecommendationItemOut(
                id=r.id,
                finding_id=r.finding_id,
                priority_rank=r.priority_rank,
                risk_priority=r.risk_priority,
                vulnerability_explanation=r.vulnerability_explanation,
                security_impact=r.security_impact,
                recommended_fix=r.recommended_fix,
                config_guidance=r.config_guidance,
                referenced_finding_ids=r.referenced_finding_ids or [],
            )
            for r in recs
        ],
        generated_at=recs[0].created_at,
    )


@router.post("/analyze", response_model=AIAnalysisOut)
def analyze_scan_with_ai(
    payload: AIAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
):
    scan = db.query(ScanRecord).options(joinedload(ScanRecord.domain)).filter(ScanRecord.id == payload.scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    ensure_scan_access(scan, current_user)
    if scan.status != ScanStatus.COMPLETED.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Scan status is '{scan.status}'. AI analysis requires a COMPLETED scan.",
        )

    if not payload.force_refresh and not payload.model_name and scan.ai_recommendations:
        recs = sorted(scan.ai_recommendations, key=lambda x: x.priority_rank)
        return AIAnalysisOut(
            scan_id=scan.id,
            domain=scan.domain.domain_name,
            model_name=recs[0].model_name,
            ollama_available=not recs[0].is_fallback,
            is_fallback=recs[0].is_fallback,
            executive_summary=recs[0].executive_summary,
            historical_comparison=recs[0].historical_comparison,
            recommendations=[
                AIRecommendationItemOut(
                    id=r.id,
                    finding_id=r.finding_id,
                    priority_rank=r.priority_rank,
                    risk_priority=r.risk_priority,
                    vulnerability_explanation=r.vulnerability_explanation,
                    security_impact=r.security_impact,
                    recommended_fix=r.recommended_fix,
                    config_guidance=r.config_guidance,
                    referenced_finding_ids=r.referenced_finding_ids or [],
                )
                for r in recs
            ],
            generated_at=recs[0].created_at,
        )

    previous_scan = (
        db.query(ScanRecord)
        .filter(
            ScanRecord.domain_id == scan.domain_id,
            ScanRecord.id != scan.id,
            ScanRecord.status == ScanStatus.COMPLETED.value,
            ScanRecord.created_at < scan.created_at,
        )
        .order_by(ScanRecord.created_at.desc())
        .first()
    )

    advisor = AISecurityAdvisor()
    result = advisor.generate_advice(
        scan=scan,
        domain_name=scan.domain.domain_name,
        findings=scan.findings,
        previous_scan=previous_scan,
        model_override=payload.model_name,
    )
    persisted = advisor.persist_recommendations(db, scan, result)
    db.commit()

    return AIAnalysisOut(
        scan_id=scan.id,
        domain=scan.domain.domain_name,
        model_name=result["model_name"],
        ollama_available=result["ollama_available"],
        is_fallback=result["is_fallback"],
        executive_summary=result["executive_summary"],
        historical_comparison=result.get("historical_comparison"),
        recommendations=[
            AIRecommendationItemOut(
                id=r.id,
                finding_id=r.finding_id,
                priority_rank=r.priority_rank,
                risk_priority=r.risk_priority,
                vulnerability_explanation=r.vulnerability_explanation,
                security_impact=r.security_impact,
                recommended_fix=r.recommended_fix,
                config_guidance=r.config_guidance,
                referenced_finding_ids=r.referenced_finding_ids or [],
            )
            for r in persisted
        ],
        generated_at=datetime.now(timezone.utc),
    )
