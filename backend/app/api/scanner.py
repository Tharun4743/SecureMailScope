"""Scanner, Domain Results, Findings & Certificate Upload API endpoints."""

from typing import List, Optional

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session, joinedload, selectinload

from app.analyzers.certificate_analyzer import CertificateAnalyzer
from app.config import get_settings
from app.database.connection import get_db
from app.database.models import CertificateRecord, Domain, ScanRecord, SecurityFinding, User
from app.schemas.certificate import ArtifactFindingOut, CertificateAnalyzeResponse
from app.schemas.common import ScanStatus, UserRole
from app.schemas.scan import (
    CertificateSummaryOut,
    DomainResultsOut,
    FindingOut,
    ScanCreateRequest,
    ScanDetailOut,
)
from app.services.auth_service import ensure_scan_access, require_roles
from app.services.scan_service import ScanService
from app.services.serializers import (
    serialize_certificate,
    serialize_finding,
    serialize_scan_detail,
    serialize_scan_summary,
)
from app.utils.network_guard import RateLimitExceededError, scan_rate_limiter
from app.utils.openpgp_parser import PrivateKeyRejectedError
from app.utils.validators import (
    ALLOWED_PCAP_EXTENSIONS,
    DomainValidationError,
    normalize_and_validate_domain,
    sanitize_upload_filename,
    validate_dkim_selectors,
)

router = APIRouter(prefix="/api", tags=["scanner"])


@router.post("/scans", response_model=ScanDetailOut, status_code=status.HTTP_201_CREATED)
def create_and_run_scan(
    payload: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    async_scan: bool = Query(default=False, description="Run assessment asynchronously and poll status"),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
):
    if not payload.authorized_confirmation:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization confirmation is required before running an active security assessment.",
        )

    client_key = current_user.id if current_user else (request.client.host if request.client else "local")
    try:
        scan_rate_limiter.check_and_record(client_key)
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc

    try:
        clean_domain = normalize_and_validate_domain(payload.domain)
        clean_selectors = validate_dkim_selectors(payload.dkim_selectors)
    except DomainValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    service = ScanService()
    scan = service.create_scan_record(
        db=db,
        domain_name=clean_domain,
        dkim_selectors=clean_selectors,
        user_id=current_user.id if current_user else None,
        initial_status=ScanStatus.PENDING.value if async_scan else ScanStatus.RUNNING.value,
    )

    if async_scan:
        background_tasks.add_task(service.execute_scan_in_background, scan.id, payload.run_ai_analysis)
        return serialize_scan_detail(scan)

    completed = service.run_scan(db=db, scan_id=scan.id, run_ai_analysis=payload.run_ai_analysis)
    return serialize_scan_detail(completed)


@router.get("/scans/{scan_id}", response_model=ScanDetailOut)
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    scan = (
        db.query(ScanRecord)
        .options(
            joinedload(ScanRecord.domain),
            selectinload(ScanRecord.assessments),
            selectinload(ScanRecord.findings).selectinload(SecurityFinding.evidences),
            selectinload(ScanRecord.certificates),
        )
        .filter(ScanRecord.id == scan_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    ensure_scan_access(scan, current_user)
    return serialize_scan_detail(scan)


@router.get("/scans/{scan_id}/findings", response_model=List[FindingOut])
def get_scan_findings(
    scan_id: str,
    module: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    finding_status: Optional[str] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    ensure_scan_access(scan, current_user)

    query = (
        db.query(SecurityFinding)
        .options(selectinload(SecurityFinding.evidences))
        .filter(SecurityFinding.scan_id == scan_id)
    )
    if module:
        query = query.filter(SecurityFinding.module_name == module)
    if severity:
        query = query.filter(SecurityFinding.severity == severity)
    if finding_status:
        query = query.filter(SecurityFinding.status == finding_status)

    rows = query.all()
    return [serialize_finding(r) for r in rows]


@router.get("/domains/{domain}/results", response_model=DomainResultsOut)
def get_domain_results(
    domain: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)),
):
    try:
        clean_domain = normalize_and_validate_domain(domain)
    except DomainValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    domain_obj = db.query(Domain).filter(Domain.domain_name == clean_domain).first()
    if not domain_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No assessment records found for domain '{clean_domain}'.",
        )

    scans_q = (
        db.query(ScanRecord)
        .options(
            joinedload(ScanRecord.domain),
            selectinload(ScanRecord.assessments),
            selectinload(ScanRecord.findings).selectinload(SecurityFinding.evidences),
            selectinload(ScanRecord.certificates),
        )
        .filter(ScanRecord.domain_id == domain_obj.id)
    )
    if current_user is not None and current_user.role != UserRole.ADMIN.value:
        scans_q = scans_q.filter(ScanRecord.initiated_by == current_user.id)

    scans = scans_q.order_by(ScanRecord.created_at.desc()).all()
    if current_user is not None and current_user.role != UserRole.ADMIN.value and not scans:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No assessment records found for domain '{clean_domain}'.",
        )

    latest = scans[0] if scans else None
    scoped_latest_score = (
        domain_obj.latest_score
        if current_user is None or current_user.role == UserRole.ADMIN.value
        else (latest.overall_score if latest else None)
    )
    scoped_last_at = (
        domain_obj.last_scanned_at
        if current_user is None or current_user.role == UserRole.ADMIN.value
        else (latest.completed_at or latest.started_at if latest else None)
    )
    scoped_total = (
        domain_obj.total_scans
        if current_user is None or current_user.role == UserRole.ADMIN.value
        else len(scans)
    )

    return DomainResultsOut(
        domain=domain_obj.domain_name,
        total_scans=scoped_total,
        latest_score=scoped_latest_score,
        last_scanned_at=scoped_last_at,
        latest_scan=serialize_scan_detail(latest) if latest else None,
        history=[serialize_scan_summary(s) for s in scans],
    )


@router.post("/certificates/analyze", response_model=CertificateAnalyzeResponse)
async def analyze_certificate_artifact(
    file: UploadFile = File(...),
    target_hostname: Optional[str] = Form(default=None),
    scan_id: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
):
    settings = get_settings()
    try:
        safe_name = sanitize_upload_filename(file.filename or "artifact.pem")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    raw_bytes = await file.read(settings.max_upload_bytes + 1)
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum {settings.max_upload_bytes // (1024 * 1024)} MiB limit.",
        )

    clean_host: Optional[str] = None
    if target_hostname and target_hostname.strip():
        try:
            clean_host = normalize_and_validate_domain(target_hostname)
        except DomainValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    linked_scan = None
    if scan_id:
        linked_scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
        if not linked_scan:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target scan_id not found.")
        ensure_scan_access(linked_scan, current_user)

    analyzer = CertificateAnalyzer()
    try:
        result = await run_in_threadpool(
            analyzer.analyze_uploaded_artifact,
            raw_bytes=raw_bytes,
            filename=safe_name,
            target_hostname=clean_host,
        )
    except PrivateKeyRejectedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    # Persist analyzed public certificate metadata cleanly (never persisting .eml body)
    cert_outputs: List[CertificateSummaryOut] = []
    for cd in result["certificates"]:
        row = CertificateRecord(
            scan_id=linked_scan.id if linked_scan else None,
            domain_id=linked_scan.domain_id if linked_scan else None,
            uploaded_by=current_user.id if current_user else None,
            source_type=cd.source_type,
            subject=cd.subject,
            issuer=cd.issuer,
            serial_number=cd.serial_number,
            san_list=cd.san_list,
            key_algorithm=cd.key_algorithm,
            key_size=cd.key_size,
            ecc_curve=cd.ecc_curve,
            signature_algorithm=cd.signature_algorithm,
            hash_algorithm=cd.hash_algorithm,
            not_before=cd.not_before,
            not_after=cd.not_after,
            is_expired=cd.is_expired,
            is_self_signed=cd.is_self_signed,
            chain_valid=cd.chain_valid,
            hostname_match=cd.hostname_match,
            weak_crypto_flags=cd.weak_crypto_flags,
            fingerprint_sha256=cd.fingerprint_sha256,
            raw_metadata=cd.raw_metadata,
        )
        db.add(row)
        db.flush()
        cert_outputs.append(serialize_certificate(row))
    db.commit()

    findings_out: List[ArtifactFindingOut] = []
    for fd in result["findings"]:
        obs = "; ".join(e.observed_value for e in fd.evidences) if fd.evidences else fd.technical_explanation
        findings_out.append(
            ArtifactFindingOut(
                rule_id=fd.rule_id,
                title=fd.title,
                severity=fd.severity,
                status=fd.status,
                observed_evidence=obs,
                expected_config=fd.expected_config,
                technical_explanation=fd.technical_explanation,
                recommended_remediation=fd.recommended_remediation,
            )
        )

    return CertificateAnalyzeResponse(
        artifact_type=result["artifact_type"],
        filename=safe_name,
        status=result["status"],
        summary=result["summary"],
        certificates=cert_outputs,
        findings=findings_out,
        eml_security_headers=result.get("eml_security_headers"),
    )


@router.post("/pcap/analyze", response_model=ScanDetailOut, status_code=status.HTTP_201_CREATED)
async def analyze_pcap_capture(
    request: Request,
    file: UploadFile = File(...),
    target_domain: Optional[str] = Form(default=None),
    run_ai_analysis: bool = Form(default=True),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
):
    client_key = current_user.id if current_user else (request.client.host if request.client else "local")
    try:
        scan_rate_limiter.check_and_record(client_key)
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc

    try:
        safe_name = sanitize_upload_filename(file.filename or "capture.pcap", allowed_extensions=ALLOWED_PCAP_EXTENSIONS)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    settings = get_settings()
    max_pcap_bytes = settings.max_pcap_bytes
    raw_bytes = await file.read(max_pcap_bytes + 1)
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded capture file is empty.")
    if len(raw_bytes) > max_pcap_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded capture file exceeds maximum {max_pcap_bytes // (1024 * 1024)} MiB limit.",
        )

    clean_domain: Optional[str] = None
    if target_domain and target_domain.strip():
        try:
            clean_domain = normalize_and_validate_domain(target_domain)
        except DomainValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    service = ScanService()
    try:
        completed = await run_in_threadpool(
            service.run_pcap_scan,
            db=db,
            raw_bytes=raw_bytes,
            filename=safe_name,
            target_domain=clean_domain,
            user_id=current_user.id if current_user else None,
            run_ai_analysis=run_ai_analysis,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    return serialize_scan_detail(completed)
