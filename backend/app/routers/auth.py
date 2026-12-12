"""Registro con verificación del correo, inicio de sesión y gestión de la cuenta (HU04, RF14).

El registro se hace en dos pasos: /register guarda un registro pendiente y envía un
código de 6 dígitos al correo; /verify crea la cuenta solo si el código es correcto.
Así se comprueba que quien se registra controla ese correo.
"""
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models.audit import AccountDeletion, PasswordReset, PendingRegistration, User
from ..services.mailer import (
    MailDeliveryError,
    MailNotConfiguredError,
    send_password_changed_email,
    send_account_deleted_email,
    send_account_deletion_email,
    send_password_reset_email,
    send_verification_email,
)
from .audits import as_aware
from ..security import (
    _DUMMY_HASH,
    clear_session,
    client_ip,
    create_session,
    get_optional_user,
    hash_password,
    hash_verification_code,
    normalize_cl_mobile,
    normalize_company,
    normalize_name_part,
    normalize_rut,
    new_verification_code,
    normalize_email,
    rate_limiter,
    require_user,
    revoke_sessions,
    validate_password_policy,
    verify_password,
)

logger = logging.getLogger("ebm.auth")
router = APIRouter(prefix="/api/v1/auth", tags=["autenticación"])


class RegisterRequest(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)
    accept_privacy: bool = False
    first_names: str = Field(default="", max_length=60)
    last_names: str = Field(default="", max_length=60)
    rut: str = Field(default="", max_length=14)
    phone: str = Field(default="", max_length=20)
    company: str = Field(default="", max_length=120)


class VerifyRequest(BaseModel):
    email: str = Field(max_length=254)
    code: str = Field(max_length=12)


class ResendRequest(BaseModel):
    email: str = Field(max_length=254)


class ForgotPasswordRequest(BaseModel):
    email: str = Field(max_length=254)


class VerifyResetCodeRequest(BaseModel):
    email: str = Field(max_length=254)
    code: str = Field(max_length=12)


class ResetPasswordRequest(BaseModel):
    email: str = Field(max_length=254)
    reset_token: str = Field(max_length=128)
    new_password: str = Field(max_length=128)


CODE_RE = re.compile(r"^\d{6}$")
INVALID_CODE_MESSAGE = "El código no es válido o ya venció. Solicita uno nuevo."


class LoginRequest(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)


class DeleteCodeRequest(BaseModel):
    password: str = Field(max_length=128)


class DeleteAccountRequest(BaseModel):
    code: str = Field(max_length=12)


def user_public(user: User) -> dict:
    """Datos de la propia cuenta (nunca la contraseña ni su hash)."""
    return {"id": user.id, "email": user.email, "role": user.role, "created_at": as_aware(user.created_at),
            "full_name": user.full_name, "first_names": user.first_names, "last_names": user.last_names,
            "rut": user.rut, "phone": user.phone, "company": user.company}


def _mask(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}"


def _deliver_code(email: str, code: str, purpose: str = "register") -> None:
    """Envía el código. Sin SMTP en desarrollo, lo escribe en el log del backend para
    poder probar (docker compose logs backend); en producción el SMTP es obligatorio."""
    senders = {"register": (send_verification_email, "Código de verificación"),
               "reset": (send_password_reset_email, "Código de recuperación"),
               "delete": (send_account_deletion_email, "Código para eliminar la cuenta")}
    sender, label = senders[purpose]
    try:
        sender(email, code, settings.verification_code_minutes)
    except MailNotConfiguredError as exc:
        if settings.is_production:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                                "Esta función no está disponible: falta configurar el envío de correo.") from exc
        logger.warning("SMTP no configurado (solo desarrollo). %s para %s: %s", label, _mask(email), code)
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
    first_names = normalize_name_part(body.first_names, "nombres")
    last_names = normalize_name_part(body.last_names, "apellidos")
    profile = {
        "first_names": first_names,
        "last_names": last_names,
        "full_name": f"{first_names} {last_names}",
        "rut": normalize_rut(body.rut),
        "phone": normalize_cl_mobile(body.phone),
        "company": normalize_company(body.company),
    }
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
    for field, value in profile.items():
        setattr(pending, field, value)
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
    user = User(email=email, password_hash=pending.password_hash, role="user", full_name=pending.full_name,
                first_names=pending.first_names, last_names=pending.last_names, rut=pending.rut, phone=pending.phone, company=pending.company)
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


# ---------------------------------------------------------- eliminación de la cuenta
def _send_delete_code(db: Session, user: User, deletion: AccountDeletion | None) -> dict:
    """Genera y envía un código nuevo para eliminar la cuenta (con espera mínima entre envíos)."""
    now = datetime.now(timezone.utc)
    wait = settings.verification_resend_seconds
    if deletion is not None and (now - as_aware(deletion.last_sent_at)).total_seconds() < wait:
        left = int(wait - (now - as_aware(deletion.last_sent_at)).total_seconds()) + 1
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            f"Espera {left} segundos antes de pedir otro código.")
    rate_limiter.check(f"delete-email:{user.id}", 5, 3600)
    code = new_verification_code()
    if deletion is None:
        deletion = AccountDeletion(user_id=user.id, code_hash="", expires_at=now)
        db.add(deletion)
    deletion.code_hash = hash_verification_code(user.email, code, purpose="delete")
    deletion.attempts = 0
    deletion.last_sent_at = now
    deletion.expires_at = now + timedelta(minutes=settings.verification_code_minutes)
    db.commit()
    try:
        _deliver_code(user.email, code, purpose="delete")
    except HTTPException:
        db.delete(deletion)
        db.commit()
        raise
    logger.info("Código para eliminar la cuenta enviado a la cuenta id=%s", user.id)
    return {"sent": True, "email": _mask(user.email),
            "expires_in_minutes": settings.verification_code_minutes, "resend_after_seconds": wait}


@router.post("/me/delete-code")
def request_delete_code(body: DeleteCodeRequest, user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Paso 1 de la eliminación: confirma la contraseña y envía un código al correo de la cuenta."""
    rate_limiter.check(f"delete-pw:{user.id}", settings.login_rate_per_15min, 900)
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "La contraseña no es correcta.")
    return _send_delete_code(db, user, db.get(AccountDeletion, user.id))


@router.post("/me/delete-code/resend")
def resend_delete_code(user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Reenvía el código. Solo funciona si la contraseña ya se confirmó en el paso 1."""
    deletion = db.get(AccountDeletion, user.id)
    if deletion is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Primero confirma tu contraseña.")
    return _send_delete_code(db, user, deletion)


@router.delete("/me")
def delete_account(body: DeleteAccountRequest, response: Response,
                   user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Paso 2: con el código del correo, elimina la cuenta y todos sus análisis (derecho de supresión)."""
    code = (body.code or "").strip()
    if not CODE_RE.match(code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "El código tiene 6 dígitos.")
    deletion = db.get(AccountDeletion, user.id)
    if deletion is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Primero confirma tu contraseña para recibir el código.")
    if as_aware(deletion.expires_at) < datetime.now(timezone.utc):
        db.delete(deletion)
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, INVALID_CODE_MESSAGE)
    if not hmac.compare_digest(hash_verification_code(user.email, code, purpose="delete"), deletion.code_hash):
        deletion.attempts += 1
        remaining = settings.verification_max_attempts - deletion.attempts
        if remaining <= 0:
            db.delete(deletion)
            db.commit()
            logger.warning("Eliminación de cuenta anulada por intentos fallidos id=%s", user.id)
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "Superaste el número de intentos. Solicita un código nuevo.")
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"El código no es correcto. Te quedan {remaining} intento(s).")
    email, user_id = user.email, user.id
    db.delete(user)
    db.commit()
    clear_session(response)
    logger.info("Cuenta eliminada id=%s", user_id)
    try:
        send_account_deleted_email(email)
    except (MailNotConfiguredError, MailDeliveryError):
        pass    # el aviso es informativo: la cuenta ya se eliminó
    return {"ok": True}

# ------------------------------------------------------- recuperación de contraseña
RESET_SENT_MESSAGE = ("Si el correo tiene una cuenta, te enviamos un código de 6 dígitos. "
                      "Revisa también la carpeta de spam.")


@router.post("/password/forgot", status_code=status.HTTP_202_ACCEPTED)
def forgot_password(body: ForgotPasswordRequest, request: Request, db: Session = Depends(get_db)):
    """Paso 1: envía un código al correo de la cuenta.

    La respuesta es la misma exista o no la cuenta, para no revelar qué correos están registrados.
    """
    rate_limiter.check(f"forgot:{client_ip(request)}", settings.login_rate_per_15min, 900)
    email = normalize_email(body.email)
    if settings.is_production and not settings.smtp_enabled:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "Esta función no está disponible: falta configurar el envío de correo.")
    response = {"ok": True, "message": RESET_SENT_MESSAGE, "email": email,
                "expires_in_minutes": settings.verification_code_minutes,
                "resend_after_seconds": settings.verification_resend_seconds}
    user = db.query(User).filter(User.email == email).first()
    if user is None or not user.is_active:
        return response
    now = datetime.now(timezone.utc)
    reset = db.get(PasswordReset, user.id)
    if reset is not None and (now - as_aware(reset.last_sent_at)).total_seconds() < settings.verification_resend_seconds:
        return response   # espera mínima entre envíos; el código anterior sigue sirviendo
    try:
        rate_limiter.check(f"forgot-email:{email}", 5, 3600)   # máximo de correos por hora a una dirección
    except HTTPException:
        return response
    code = new_verification_code()
    if reset is None:
        reset = PasswordReset(user_id=user.id, code_hash="", expires_at=now)
        db.add(reset)
    reset.code_hash = hash_verification_code(email, code, purpose="reset")
    reset.token_hash = None
    reset.verified_at = None
    reset.attempts = 0
    reset.last_sent_at = now
    reset.expires_at = now + timedelta(minutes=settings.verification_code_minutes)
    db.commit()
    try:
        _deliver_code(email, code, purpose="reset")
    except HTTPException:
        # Fallo del servidor de correo: se informa en el log, pero la respuesta no cambia.
        db.delete(reset)
        db.commit()
        logger.warning("No se pudo enviar el código de recuperación a %s", _mask(email))
        return response
    logger.info("Código de recuperación enviado a la cuenta id=%s", user.id)
    return response


RESET_TOKEN_MINUTES = 10
SESSION_EXPIRED_MESSAGE = "La verificación venció. Solicita un código nuevo."


def _get_active_reset(db: Session, email: str) -> tuple[User, PasswordReset]:
    """Cuenta y solicitud de recuperación vigentes, o error genérico (no revela si el correo existe)."""
    user = db.query(User).filter(User.email == email).first()
    reset = db.get(PasswordReset, user.id) if user is not None else None
    if user is None or reset is None or not user.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, INVALID_CODE_MESSAGE)
    if as_aware(reset.expires_at) < datetime.now(timezone.utc):
        db.delete(reset)
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, INVALID_CODE_MESSAGE)
    return user, reset


@router.post("/password/verify-code")
def verify_reset_code(body: VerifyResetCodeRequest, request: Request, db: Session = Depends(get_db)):
    """Paso 2: comprueba el código. Si es correcto, entrega un permiso temporal de un solo
    uso para elegir la contraseña nueva; el código deja de servir."""
    rate_limiter.check(f"reset:{client_ip(request)}", settings.login_rate_per_15min * 2, 900)
    email = normalize_email(body.email)
    code = (body.code or "").strip()
    if not CODE_RE.match(code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "El código tiene 6 dígitos.")
    user, reset = _get_active_reset(db, email)
    if reset.token_hash or not hmac.compare_digest(hash_verification_code(email, code, purpose="reset"),
                                                   reset.code_hash):
        reset.attempts += 1
        remaining = settings.verification_max_attempts - reset.attempts
        if remaining <= 0:
            db.delete(reset)
            db.commit()
            logger.warning("Recuperación anulada por intentos fallidos en la cuenta id=%s", user.id)
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "Superaste el número de intentos. Solicita un código nuevo.")
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"El código no es correcto. Te quedan {remaining} intento(s).")
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    reset.token_hash = hash_verification_code(email, token, purpose="reset-token")
    reset.code_hash = ""                     # el código ya se usó
    reset.verified_at = now
    reset.expires_at = now + timedelta(minutes=RESET_TOKEN_MINUTES)
    db.commit()
    logger.info("Código de recuperación verificado en la cuenta id=%s", user.id)
    return {"verified": True, "reset_token": token, "expires_in_minutes": RESET_TOKEN_MINUTES}


@router.post("/password/reset")
def reset_password(body: ResetPasswordRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    """Paso 3: con el permiso del paso 2, guarda la contraseña nueva, cierra las demás sesiones e ingresa."""
    rate_limiter.check(f"reset-final:{client_ip(request)}", settings.login_rate_per_15min * 2, 900)
    email = normalize_email(body.email)
    token = (body.reset_token or "").strip()
    try:
        user, reset = _get_active_reset(db, email)
    except HTTPException as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, SESSION_EXPIRED_MESSAGE) from exc
    if not token or not reset.token_hash or not hmac.compare_digest(
            hash_verification_code(email, token, purpose="reset-token"), reset.token_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, SESSION_EXPIRED_MESSAGE)
    validate_password_policy(body.new_password)
    if verify_password(body.new_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "La contraseña nueva debe ser distinta de la anterior.")
    user.password_hash = hash_password(body.new_password)
    db.delete(reset)
    revoke_sessions(db, user)
    db.commit()
    create_session(response, user)
    logger.info("Contraseña restablecida en la cuenta id=%s; sesiones anteriores cerradas", user.id)
    try:
        send_password_changed_email(user.email)
    except (MailNotConfiguredError, MailDeliveryError):
        pass    # el aviso es informativo: si no se puede enviar, el cambio igual se completa
    return user_public(user)
