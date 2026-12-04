"""Auditorías: análisis, detalle, historial privado, PDF, correo y eliminación.

Regla de acceso a los detalles: cualquier persona puede analizar un sitio y ver el
indicador de riesgo, pero los hallazgos, el PDF y el envío por correo requieren una
cuenta. Un invitado puede registrarse después y reclamar su análisis con el token.
"""
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field, HttpUrl, field_validator
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models.audit import AuditRecord, ContactRequest, Finding, User, WhatsAppClick
from ..security import (
    can_access_audit,
    client_ip,
    get_optional_user,
    new_access_token,
    normalize_cl_mobile,
    normalize_company,
    normalize_email,
    normalize_full_name,
    rate_limiter,
    require_user,
)
from ..services import dom_inspector
from ..services.dom_inspector import DomInspectionError
from ..services.mailer import MailDeliveryError, MailNotConfiguredError, send_report_email
from ..services.pdf_generator import generate_audit_pdf
from ..services.rules import build_findings
from ..services.tls_check import check_tls
from ..services.url_guard import UnsafeTargetError, validate_public_url

logger = logging.getLogger("ebm.audits")
router = APIRouter(prefix="/api/v1", tags=["auditorías"])

MAX_URL_LENGTH = 2048
_audit_slots = asyncio.Semaphore(settings.max_concurrent_audits)


class AuditRequest(BaseModel):
    url: HttpUrl
    authorized: bool = Field(default=False, description="Declaración de autorización para analizar el sitio")

    @field_validator("url")
    @classmethod
    def url_max_length(cls, value: HttpUrl) -> HttpUrl:
        # Mismo largo que la columna audits.url (VARCHAR(2048)); SQLite no lo aplica por sí solo.
        if len(str(value)) > MAX_URL_LENGTH:
            raise ValueError(f"La URL supera el largo máximo de {MAX_URL_LENGTH} caracteres.")
        return value


class EmailRequest(BaseModel):
    email: str = Field(max_length=254)


class ContactAnswer(BaseModel):
    wants_contact: bool
    consent: bool = False
    full_name: str = Field(default="", max_length=120)
    email: str = Field(default="", max_length=254)
    phone: str = Field(default="", max_length=20)
    company: str = Field(default="", max_length=120)


def as_aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def security_score(risk_percentage: int | None) -> int:
    """Nivel de seguridad mostrado al usuario: más alto = más seguro (100 - riesgo)."""
    return 100 - max(0, min(int(risk_percentage or 0), 100))


def findings_summary(audit: AuditRecord) -> dict:
    statuses = [f.status for f in audit.findings]
    return {"brechas": statuses.count("BRECHA"), "alertas": statuses.count("ALERTA"),
            "cumple": statuses.count("CUMPLE"), "total": len(statuses)}


def serialize_audit(audit: AuditRecord, full: bool = True) -> dict:
    data = {
        "id": audit.id,
        "url": audit.url,
        "final_url": audit.final_url,
        "risk_percentage": audit.risk_percentage,
        "security_score": security_score(audit.risk_percentage),
        "status": audit.status,
        "created_at": as_aware(audit.created_at),
        "expires_at": as_aware(audit.expires_at),
        "owned": audit.user_id is not None,
    }
    if full:
        data["findings"] = [
            {
                "category": f.category,
                "status": f.status,
                "severity": f.severity,
                "explanation": f.explanation,
                "evidence": f.evidence,
                "limitation": f.limitation,
            }
            for f in audit.findings
        ]
    return data


NOT_FOUND_MESSAGE = "Auditoría no encontrada."
LOCKED_MESSAGE = "Inicia sesión o crea una cuenta gratuita para ver el detalle y descargar el informe."


def can_view_details(audit: AuditRecord, user: Optional[User]) -> bool:
    """Solo el dueño del análisis o un administrador ven los hallazgos."""
    return user is not None and (user.role == "admin" or audit.user_id == user.id)


def serialize_for(audit: AuditRecord, user: Optional[User]) -> dict:
    if can_view_details(audit, user):
        data = serialize_audit(audit)
        data["details_locked"] = False
        return data
    data = serialize_audit(audit, full=False)
    data["details_locked"] = True
    # Solo cuántos puntos tienen problemas (sin el detalle), para que el invitado
    # sepa qué gana al crear una cuenta.
    data["summary"] = findings_summary(audit)
    return data


def _get_accessible_audit(audit_id: int, db: Session, user: Optional[User], token: Optional[str]) -> AuditRecord:
    audit = db.get(AuditRecord, audit_id)
    now = datetime.now(timezone.utc)
    # Respuesta idéntica para "no existe" y "sin permiso": no revela qué IDs existen.
    if audit is None or as_aware(audit.expires_at) < now or not can_access_audit(audit, user, token):
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_FOUND_MESSAGE)
    if user is not None and user.role == "admin" and audit.user_id != user.id:
        logger.info("Acceso administrativo a auditoría id=%s por usuario id=%s", audit.id, user.id)
    return audit


def _get_detailed_audit(audit_id: int, db: Session, user: Optional[User], token: Optional[str]) -> AuditRecord:
    audit = _get_accessible_audit(audit_id, db, user, token)
    if not can_view_details(audit, user):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, LOCKED_MESSAGE)
    return audit


@router.post("/audit/quick")
async def quick_audit(body: AuditRequest, request: Request,
                      user: Optional[User] = Depends(get_optional_user), db: Session = Depends(get_db)):
    if not body.authorized:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Debes declarar que tienes autorización para analizar este sitio.")
    rate_key = f"audit:user:{user.id}" if user else f"audit:ip:{client_ip(request)}"
    rate_limiter.check(rate_key, settings.audit_rate_per_hour, 3600)

    url_str = str(body.url)
    try:
        target = await asyncio.to_thread(validate_public_url, url_str)
    except UnsafeTargetError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc

    try:
        await asyncio.wait_for(_audit_slots.acquire(), timeout=20)
    except asyncio.TimeoutError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "El servicio está ocupado con otros análisis. Intenta en un minuto.") from exc
    try:
        # HTTPS se comprueba siempre en 443, aunque la URL ingresada sea http.
        tls_task = asyncio.to_thread(check_tls, target["hostname"], target["addresses"], 443)
        dom_task = dom_inspector.inspect_website_dom(url_str, target)
        tls_result, dom_result = await asyncio.wait_for(
            asyncio.gather(tls_task, dom_task), timeout=settings.audit_timeout_seconds
        )
    except asyncio.TimeoutError as exc:
        raise HTTPException(status.HTTP_504_GATEWAY_TIMEOUT,
                            "El análisis superó el tiempo máximo permitido y no se completó.") from exc
    except UnsafeTargetError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except DomInspectionError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    finally:
        _audit_slots.release()

    findings, risk = build_findings(tls_result, dom_result)
    token, token_hash = new_access_token()
    now = datetime.now(timezone.utc)
    retention = timedelta(days=settings.user_retention_days) if user else timedelta(hours=settings.guest_retention_hours)

    audit = AuditRecord(
        user_id=user.id if user else None,
        url=url_str,
        final_url=dom_result.get("final_url"),
        risk_percentage=risk,
        status="completed",
        dom_inspection={"tls": tls_result, "dom": dom_result},
        access_token_hash=token_hash,
        created_at=now,
        expires_at=now + retention,
        findings=[Finding(position=i, **f) for i, f in enumerate(findings)],
    )
    db.add(audit)
    db.commit()
    db.refresh(audit)

    result = serialize_for(audit, user)
    # El token se entrega una sola vez; en la base solo se guarda su hash. Al invitado
    # le permite eliminar su análisis o reclamarlo después de crear una cuenta.
    result["access_token"] = token
    return result


@router.get("/audit/{audit_id}")
def get_audit(audit_id: int, user: Optional[User] = Depends(get_optional_user), db: Session = Depends(get_db),
              x_audit_token: Optional[str] = Header(default=None, max_length=128)):
    return serialize_for(_get_accessible_audit(audit_id, db, user, x_audit_token), user)


@router.post("/audit/{audit_id}/claim")
def claim_audit(audit_id: int, user: User = Depends(require_user), db: Session = Depends(get_db),
                x_audit_token: Optional[str] = Header(default=None, max_length=128)):
    """Asocia a la cuenta un análisis hecho como invitado (requiere el token del análisis)."""
    if not x_audit_token:
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_FOUND_MESSAGE)
    audit = _get_accessible_audit(audit_id, db, None, x_audit_token)
    if audit.user_id is not None and audit.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_FOUND_MESSAGE)
    if audit.user_id is None:
        audit.user_id = user.id
        # Pasa a la conservación de las cuentas, contada desde la fecha del análisis.
        created_at = as_aware(audit.created_at) or datetime.now(timezone.utc)
        audit.expires_at = created_at + timedelta(days=settings.user_retention_days)
        db.commit()
        db.refresh(audit)
        logger.info("Auditoría id=%s asociada a la cuenta id=%s", audit.id, user.id)
    return serialize_for(audit, user)


@router.get("/audit/{audit_id}/pdf")
def download_pdf(audit_id: int, user: Optional[User] = Depends(get_optional_user), db: Session = Depends(get_db),
                 x_audit_token: Optional[str] = Header(default=None, max_length=128)):
    audit = _get_detailed_audit(audit_id, db, user, x_audit_token)
    pdf = generate_audit_pdf(audit.url, audit.risk_percentage, serialize_audit(audit)["findings"],
                             created_at=audit.created_at, final_url=audit.final_url)
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="informe_ley21719_{audit.id}.pdf"'},
    )


@router.post("/audit/{audit_id}/email")
async def email_report(audit_id: int, body: EmailRequest, request: Request,
                       user: Optional[User] = Depends(get_optional_user), db: Session = Depends(get_db),
                       x_audit_token: Optional[str] = Header(default=None, max_length=128)):
    audit = _get_detailed_audit(audit_id, db, user, x_audit_token)
    rate_limiter.check(f"email:{client_ip(request)}", settings.email_rate_per_hour, 3600)
    to_address = normalize_email(body.email)
    pdf = generate_audit_pdf(audit.url, audit.risk_percentage, serialize_audit(audit)["findings"],
                             created_at=audit.created_at, final_url=audit.final_url)
    try:
        await asyncio.to_thread(send_report_email, to_address, audit.url, pdf, f"informe_ley21719_{audit.id}.pdf")
    except MailNotConfiguredError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except MailDeliveryError as exc:
        logger.warning("Fallo de envío de correo para auditoría id=%s", audit.id)
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    # No se almacena la dirección de destino (minimización de datos).
    return {"ok": True, "message": "El informe fue enviado al correo indicado."}


@router.delete("/audit/{audit_id}")
def delete_audit(audit_id: int, user: Optional[User] = Depends(get_optional_user), db: Session = Depends(get_db),
                 x_audit_token: Optional[str] = Header(default=None, max_length=128)):
    audit = _get_accessible_audit(audit_id, db, user, x_audit_token)
    db.delete(audit)
    db.commit()
    return {"ok": True}


@router.get("/history")
def history(limit: int = Query(default=20, ge=1, le=100), offset: int = Query(default=0, ge=0, le=10_000),
            user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Historial privado: solo los análisis de la propia cuenta (los administradores usan /admin)."""
    query = (db.query(AuditRecord)
             .filter(AuditRecord.expires_at > datetime.now(timezone.utc))
             .filter(AuditRecord.user_id == user.id))
    total = query.count()
    items = query.order_by(AuditRecord.created_at.desc()).offset(offset).limit(limit).all()
    return {"total": total, "items": [serialize_audit(a, full=False) for a in items]}


@router.post("/audit/{audit_id}/contact")
def contact_answer(audit_id: int, body: ContactAnswer, request: Request,
                   user: Optional[User] = Depends(get_optional_user), db: Session = Depends(get_db),
                   x_audit_token: Optional[str] = Header(default=None, max_length=128)):
    """Respuesta a «¿Quieres que nuestro equipo te contacte para mejorar tu sitio?».

    «No» no guarda nada. «Sí» guarda una solicitud con los datos de la cuenta o, para un
    invitado, con los datos que escribe y su consentimiento explícito.
    """
    audit = _get_accessible_audit(audit_id, db, user, x_audit_token)
    if not body.wants_contact:
        return {"ok": True, "saved": False, "message": "Entendido. No te contactaremos."}
    if not body.consent:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Para contactarte necesitamos que autorices el uso de tus datos con ese fin.")
    rate_limiter.check(f"contact:{client_ip(request)}", 5, 3600)
    if user is not None:
        data = {"full_name": user.full_name or normalize_full_name(body.full_name),
                "email": user.email,
                "phone": user.phone or (normalize_cl_mobile(body.phone) if body.phone.strip() else None),
                "company": user.company or normalize_company(body.company)}
    else:
        data = {"full_name": normalize_full_name(body.full_name),
                "email": normalize_email(body.email),
                "phone": normalize_cl_mobile(body.phone) if body.phone.strip() else None,
                "company": normalize_company(body.company)}
    existing = db.query(ContactRequest).filter(ContactRequest.audit_id == audit.id).first()
    contact = existing or ContactRequest(audit_id=audit.id)
    contact.user_id = user.id if user is not None else None
    contact.site_url = audit.url
    contact.security_score = security_score(audit.risk_percentage)
    for field, value in data.items():
        setattr(contact, field, value)
    if existing is None:
        db.add(contact)
    db.commit()
    logger.info("Solicitud de contacto registrada para la auditoría id=%s", audit.id)
    return {"ok": True, "saved": True,
            "message": "¡Listo! Nuestro equipo te contactará para ayudarte a mejorar tu sitio."}


@router.post("/audit/{audit_id}/whatsapp-click")
def whatsapp_click(audit_id: int, request: Request, user: Optional[User] = Depends(get_optional_user),
                   db: Session = Depends(get_db), x_audit_token: Optional[str] = Header(default=None, max_length=128)):
    """Cuenta un clic en «Escríbenos por WhatsApp» para medir la conversión (sin datos personales)."""
    audit = _get_accessible_audit(audit_id, db, user, x_audit_token)
    rate_limiter.check(f"wa-click:{client_ip(request)}", 30, 3600)
    db.add(WhatsAppClick(audit_id=audit.id, site_url=audit.url, security_score=security_score(audit.risk_percentage),
                         has_account=user is not None))
    db.commit()
    return {"ok": True}
