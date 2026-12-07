"""Report Center download & audit history endpoints (PDF, JSON, CSV)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.models import ReportRecord, ScanRecord, User
from app.schemas.common import UserRole
from app.services.auth_service import require_roles
from app.services.report_service import ReportService

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _load_scan_or_404(db: Session, scan_id: str) -> ScanRecord:
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return scan


@router.get("")
def list_generated_reports(
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    rows = db.query(ReportRecord).order_by(ReportRecord.created_at.desc()).limit(100).all()
    return [
        {
            "id": r.id,
            "scan_id": r.scan_id,
            "domain": r.scan.domain.domain_name if r.scan and r.scan.domain else "",
            "report_format": r.report_format,
            "file_name": r.file_name,
            "checksum_sha256": r.checksum_sha256,
            "file_size_bytes": r.file_size_bytes,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.get("/{scan_id}/pdf")
def download_pdf_report(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    scan = _load_scan_or_404(db, scan_id)
    svc = ReportService()
    raw_bytes, fname = svc.generate_pdf_bytes(scan)
    svc.record_export(
        db_session=db,
        scan_id=scan.id,
        report_format="pdf",
        file_name=fname,
        payload_bytes=raw_bytes,
        generated_by=current_user.id if current_user else None,
    )
    return Response(
        content=raw_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/{scan_id}/json")
def download_json_report(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    scan = _load_scan_or_404(db, scan_id)
    svc = ReportService()
    raw_bytes, fname = svc.generate_json_bytes(scan)
    svc.record_export(
        db_session=db,
        scan_id=scan.id,
        report_format="json",
        file_name=fname,
        payload_bytes=raw_bytes,
        generated_by=current_user.id if current_user else None,
    )
    return Response(
        content=raw_bytes,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/{scan_id}/csv")
def download_csv_report(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    scan = _load_scan_or_404(db, scan_id)
    svc = ReportService()
    raw_bytes, fname = svc.generate_csv_bytes(scan)
    svc.record_export(
        db_session=db,
        scan_id=scan.id,
        report_format="csv",
        file_name=fname,
        payload_bytes=raw_bytes,
        generated_by=current_user.id if current_user else None,
    )
    return Response(
        content=raw_bytes,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )
