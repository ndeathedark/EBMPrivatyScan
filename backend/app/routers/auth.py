"""Registro con verificación del correo, inicio de sesión y gestión de la cuenta (HU04, RF14).

El registro se hace en dos pasos: /register guarda un registro pendiente y envía un
código de 6 dígitos al correo; /verify crea la cuenta solo si el código es correcto.
Así se comprueba que quien se registra controla ese correo.
"""
import hmac
import logging
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models.audit import PendingRegistration, User
from ..services.mailer import MailDeliveryError, MailNotConfiguredError, send_verification_email
from .audits import as_aware
from ..security import (
    _DUMMY_HASH,
    clear_session,
    client_ip,
    create_session,
    get_optional_user,
    hash_password,
    hash_verification_code,
    new_verification_code,
    normalize_email,
    rate_limiter,
    require_user,
    validate_password_policy,
    verify_password,
)

logger = logging.getLogger("ebm.auth")
router = APIRouter(prefix="/api/v1/auth", tags=["autenticación"])


class RegisterRequest(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)
    accept_privacy: bool = False


class VerifyRequest(BaseModel):
    email: str = Field(max_length=254)
    code: str = Field(max_length=12)


class ResendRequest(BaseModel):
    email: str = Field(max_length=254)


CODE_RE = re.compile(r"^\d{6}$")
INVALID_CODE_MESSAGE = "El código no es válido o ya venció. Solicita uno nuevo."


class LoginRequest(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)


class DeleteAccountRequest(BaseModel):
    password: str = Field(max_length=128)


def user_public(user: User) -> dict:
    return {"id": user.id, "email": user.email, "role": user.role, "created_at": as_aware(user.created_at)}


def _mask(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}"


def _deliver_code(email: str, code: str) -> None:
    """Envía el código. Sin SMTP en desarrollo, lo escribe en el log del backend para
    poder probar (docker compose logs backend); en producción el SMTP es obligatorio."""
    try:
        send_verification_email(email, code, settings.verification_code_minutes)
    except MailNotConfiguredError as exc:
        if settings.is_production:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                                "El registro no está disponible: falta configurar el envío de correo.") from exc
        logger.warning("SMTP no configurado (solo desarrollo). Código de verificación para %s: %s",
                       _mask(email), code)
    except MailDeliveryError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY,
                            "No pudimos enviar el código a ese correo. Revisa la dirección e inténtalo de nuevo.") from exc


def _issue_code(db: Session, pending: PendingRegistration) -> None:
    """Genera un código nuevo (invalida el anterior), lo guarda como hash y lo envía."""
    now = datetime.now(timezone.utc)
    code = new_verification_code()
    pending.code_hash = hash_verification_code(pending.email, code)
    pending.attempts = 0
    pending.last_sent_at = now
    pending.expires_at = now + timedelta(minutes=settings.verification_code_minutes)
    db.commit()
    try:
        _deliver_code(pending.email, code)
    except HTTPException:
        # Si el código no salió, no queda un registro pendiente que nadie pueda confirmar.
        db.delete(pending)
        db.commit()
        raise


def _pending_response(email: str) -> dict:
    return {
        "verification_required": True,
        "email": email,
        "expires_in_minutes": settings.verification_code_minutes,
        "resend_after_seconds": settings.verification_resend_seconds,
    }


def _get_valid_pending(db: Session, email: str) -> PendingRegistration:
    pending = db.query(PendingRegistration).filter(PendingRegistration.email == email).first()
    if pending is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, INVALID_CODE_MESSAGE)
    if as_aware(pending.expires_at) < datetime.now(timezone.utc):
        db.delete(pending)
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, INVALID_CODE_MESSAGE)
    return pending


@router.post("/register", status_code=status.HTTP_202_ACCEPTED)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    """Paso 1: valida los datos, guarda el registro pendiente y envía el código."""
    rate_limiter.check(f"register:{client_ip(request)}", settings.login_rate_per_15min, 900)
    if not body.accept_privacy:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Debes aceptar la política de privacidad de la plataforma.")
    email = normalize_email(body.email)
    validate_password_policy(body.password)
    # Límite por correo: evita usar el registro para enviar correos masivos a un tercero.
    rate_limiter.check(f"register-email:{email}", 5, 3600)
    if db.query(User).filter(User.email == email).first():
        # Mensaje genérico: no confirma de forma explícita qué correos están registrados.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No fue posible crear la cuenta con esos datos.")
    pending = db.query(PendingRegistration).filter(PendingRegistration.email == email).first()
    if pending is None:
        pending = PendingRegistration(email=email, password_hash="", code_hash="",
                                      expires_at=datetime.now(timezone.utc))
        db.add(pending)
    pending.password_hash = hash_password(body.password)
    _issue_code(db, pending)
    logger.info("Registro pendiente de verificación para %s", _mask(email))
    return _pending_response(email)


@router.post("/verify", status_code=status.HTTP_201_CREATED)
def verify_email(body: VerifyRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    """Paso 2: si el código es correcto, crea la cuenta e inicia la sesión."""
    rate_limiter.check(f"verify:{client_ip(request)}", settings.login_rate_per_15min * 2, 900)
    email = normalize_email(body.email)
    code = (body.code or "").strip()
    if not CODE_RE.match(code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "El código tiene 6 dígitos.")
    pending = _get_valid_pending(db, email)
    if not hmac.compare_digest(hash_verification_code(email, code), pending.code_hash):
        pending.attempts += 1
        remaining = settings.verification_max_attempts - pending.attempts
        if remaining <= 0:
            db.delete(pending)
            db.commit()
            logger.warning("Registro anulado por intentos fallidos para %s", _mask(email))
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "Superaste el número de intentos. Vuelve a crear la cuenta para recibir un código nuevo.")
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"El código no es correcto. Te quedan {remaining} intento(s).")
    if db.query(User).filter(User.email == email).first():
        db.delete(pending)
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No fue posible crear la cuenta con esos datos.")
    user = User(email=email, password_hash=pending.password_hash, role="user")
    db.add(user)
    db.delete(pending)
    db.commit()
    db.refresh(user)
    create_session(response, user)
    logger.info("Correo verificado; cuenta creada id=%s", user.id)
    return user_public(user)


@router.post("/resend-code")
def resend_code(body: ResendRequest, request: Request, db: Session = Depends(get_db)):
    """Envía un código nuevo (el anterior deja de servir), con una espera mínima entre envíos."""
    rate_limiter.check(f"resend:{client_ip(request)}", settings.login_rate_per_15min, 900)
    email = normalize_email(body.email)
    pending = _get_valid_pending(db, email)
    waited = (datetime.now(timezone.utc) - as_aware(pending.last_sent_at)).total_seconds()
    if waited < settings.verification_resend_seconds:
        retry = int(settings.verification_resend_seconds - waited) + 1
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            f"Espera {retry} segundos antes de pedir otro código.",
                            headers={"Retry-After": str(retry)})
    rate_limiter.check(f"register-email:{email}", 5, 3600)
    _issue_code(db, pending)
    return _pending_response(email)


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    rate_limiter.check(f"login:{ip}", settings.login_rate_per_15min, 900)
    email = (body.email or "").strip().lower()
    rate_limiter.check(f"login-account:{email}", settings.login_rate_per_15min, 900)
    user = db.query(User).filter(User.email == email).first()
    password_ok = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)
    if not user or not password_ok or not user.is_active:
        logger.warning("Inicio de sesión fallido desde %s", ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Correo o contraseña incorrectos.")
    create_session(response, user)
    logger.info("Inicio de sesión id=%s rol=%s", user.id, user.role)
    return user_public(user)


@router.post("/logout")
def logout(response: Response):
    clear_session(response)
    return {"ok": True}


@router.get("/me")
def me(user: User | None = Depends(get_optional_user)):
    if user is None:
        return {"authenticated": False}
    return {"authenticated": True, "user": user_public(user)}


@router.delete("/me")
def delete_account(body: DeleteAccountRequest, response: Response,
                   user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Supresión de la cuenta y de todas sus auditorías (derecho de supresión)."""
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "La contraseña no es correcta.")
    db.delete(user)
    db.commit()
    clear_session(response)
    logger.info("Cuenta eliminada id=%s", user.id)
    return {"ok": True}
