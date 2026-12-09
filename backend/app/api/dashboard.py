"""Dashboard aggregation endpoint backed strictly by database records."""

from collections import defaultdict
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session, joinedload, selectinload

from app.database.connection import get_db
from app.database.models import AssessmentResult, Domain, ScanRecord, SecurityFinding, User
from app.engines.risk_engine import SEVERITY_ORDER
from app.engines.scoring_engine import CATEGORY_WEIGHTS
from app.schemas.common import ScanStatus, UserRole
from app.schemas.scan import (
    CategoryBreakdownItem,
    DashboardOut,
    SeverityDistributionItem,
    TrendPoint,
)
from app.services.auth_service import require_roles
from app.services.serializers import serialize_finding, serialize_scan_summary

router = APIRouter(prefix="/api", tags=["dashboard"])


@router.get("/dashboard", response_model=DashboardOut)
def get_dashboard(
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    scans_q = (
        db.query(ScanRecord)
        .options(joinedload(ScanRecord.domain))
        .filter(ScanRecord.status == ScanStatus.COMPLETED.value)
    )
    if current_user is not None and current_user.role != UserRole.ADMIN.value:
        scans_q = scans_q.filter(ScanRecord.initiated_by == current_user.id)

    completed_scans = scans_q.order_by(ScanRecord.created_at.desc()).all()

    # Derive latest completed scan per domain in a single pass (avoids N+1 per-domain queries)
    latest_scan_by_domain: Dict[str, ScanRecord] = {}
    for s in completed_scans:
        if s.domain_id not in latest_scan_by_domain:
            latest_scan_by_domain[s.domain_id] = s

    if current_user is None or current_user.role == UserRole.ADMIN.value:
        total_domains_assessed = db.query(Domain).count()
    else:
        total_domains_assessed = len(latest_scan_by_domain)

    latest_scores = [
        s.overall_score for s in latest_scan_by_domain.values() if s.overall_score is not None
    ]
    overall_posture_score = round(sum(latest_scores) / len(latest_scores), 2) if latest_scores else None
    latest_scan_ids: List[str] = [s.id for s in latest_scan_by_domain.values()]

    sev_counts: Dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    crit_high_findings = []
    if latest_scan_ids:
        findings = (
            db.query(SecurityFinding)
            .options(selectinload(SecurityFinding.evidences))
            .filter(SecurityFinding.scan_id.in_(latest_scan_ids))
            .all()
        )
        for f in findings:
            if f.status in ("FAIL", "WARNING"):
                sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
                if f.severity in ("Critical", "High"):
                    crit_high_findings.append(f)
            elif f.severity == "Informational":
                sev_counts["Informational"] += 1

        crit_high_findings.sort(
            key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), -x.deduction, x.assessed_at)
        )

    # Category averages across latest scans
    cat_scores: Dict[str, List[float]] = defaultdict(list)
    if latest_scan_ids:
        assessments = (
            db.query(AssessmentResult)
            .filter(AssessmentResult.scan_id.in_(latest_scan_ids))
            .all()
        )
        for a in assessments:
            if a.raw_score is not None:
                cat_scores[a.module_name].append(a.raw_score)

    category_breakdown = []
    for mod, weight in CATEGORY_WEIGHTS.items():
        vals = cat_scores.get(mod, [])
        avg = round(sum(vals) / len(vals), 2) if vals else None
        category_breakdown.append(
            CategoryBreakdownItem(
                module=mod,
                average_score=avg,
                tested_count=len(vals),
                weight_percent=round(weight * 100, 1),
            )
        )

    # Historical trends (chronological order of last 25 completed scans)
    trends = [
        TrendPoint(
            date=(s.completed_at or s.created_at).strftime("%Y-%m-%d %H:%M"),
            domain=s.domain.domain_name,
            score=round(s.overall_score, 2),
            scan_id=s.id,
        )
        for s in reversed(completed_scans[:25])
        if s.overall_score is not None
    ]

    return DashboardOut(
        overall_posture_score=overall_posture_score,
        total_domains_assessed=total_domains_assessed,
        total_scans_completed=len(completed_scans),
        vulnerability_distribution=[
            SeverityDistributionItem(severity=k, count=v) for k, v in sev_counts.items()
        ],
        critical_and_high_findings=[serialize_finding(f) for f in crit_high_findings[:12]],
        recent_assessments=[serialize_scan_summary(s) for s in completed_scans[:10]],
        category_breakdown=category_breakdown,
        historical_trends=trends,
    )
