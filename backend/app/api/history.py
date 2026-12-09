"""Assessment history & score comparison API endpoint."""

from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session, joinedload, selectinload

from app.database.connection import get_db
from app.database.models import Domain, ScanRecord, User
from app.schemas.common import UserRole
from app.schemas.scan import HistoryItemOut, HistoryOut
from app.services.auth_service import require_roles
from app.services.serializers import compute_finding_counts

router = APIRouter(prefix="/api", tags=["history"])


@router.get("/history", response_model=HistoryOut)
def get_assessment_history(
    domain: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    query = (
        db.query(ScanRecord)
        .join(Domain)
        .options(joinedload(ScanRecord.domain), selectinload(ScanRecord.findings))
    )
    if current_user is not None and current_user.role != UserRole.ADMIN.value:
        query = query.filter(ScanRecord.initiated_by == current_user.id)
    if domain and domain.strip():
        clean = domain.strip().lower()
        query = query.filter(Domain.domain_name.contains(clean))

    scans = query.order_by(ScanRecord.created_at.asc()).all()

    # Track prior scan per domain chronologically to calculate real deltas
    prev_by_domain: Dict[str, ScanRecord] = {}
    enriched: List[HistoryItemOut] = []

    for scan in scans:
        dname = scan.domain.domain_name
        counts = compute_finding_counts(scan)
        actionable_count = counts["Critical"] + counts["High"] + counts["Medium"] + counts["Low"]

        prev = prev_by_domain.get(dname)
        prev_score = prev.overall_score if prev else None
        score_delta = (
            round(scan.overall_score - prev_score, 2)
            if (scan.overall_score is not None and prev_score is not None)
            else None
        )
        vuln_delta = None
        if prev is not None:
            prev_counts = compute_finding_counts(prev)
            prev_act = prev_counts["Critical"] + prev_counts["High"] + prev_counts["Medium"] + prev_counts["Low"]
            vuln_delta = actionable_count - prev_act

        enriched.append(
            HistoryItemOut(
                scan_id=scan.id,
                domain=dname,
                status=scan.status,
                overall_score=scan.overall_score,
                previous_score=prev_score,
                score_delta=score_delta,
                risk_level=scan.risk_level,
                finding_counts=counts,
                vulnerability_delta=vuln_delta,
                started_at=scan.started_at,
                completed_at=scan.completed_at,
            )
        )
        if scan.status == "COMPLETED":
            prev_by_domain[dname] = scan

    # Return newest first
    enriched.reverse()
    sliced = enriched[:limit]
    return HistoryOut(total=len(enriched), items=sliced)
