"""Autenticación, autorización y controles anti-abuso de la plataforma."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from .config import settings
from .database import get_db
from .models.audit import AuditRecord, User, UserSecurity

SESSION_COOKIE = "ebm_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "EBMPrivatyScan"
JWT_ALGORITHM = "HS256"
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "true").lower() in {"1", "true", "yes"}

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[A-Za-z]{2,63}$")

# ---------------------------------------------------------------------------
# Contraseñas: scrypt (biblioteca estándar, recomendado por OWASP) con sal única
# ---------------------------------------------------------------------------
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(digest).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if algorithm != "scrypt":
            return False
        expected = base64.b64decode(digest_b64)
        candidate = hashlib.scrypt(
            password.encode("utf-8"), salt=base64.b64decode(salt_b64),
            n=int(n), r=int(r), p=int(p), dklen=len(expected),
        )
        return hmac.compare_digest(candidate, expected)
    except (ValueError, TypeError):
        return False


# Hash ficticio para igualar el tiempo de respuesta cuando el usuario no existe
# (evita enumerar cuentas midiendo tiempos).
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def validate_password_policy(password: str) -> None:
    if len(password) < 10 or len(password) > 128:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "La contraseña debe tener entre 10 y 128 caracteres.")
    if password.lower() == password or password.upper() == password or not re.search(r"\d", password):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "La contraseña debe combinar mayúsculas, minúsculas y al menos un número.",
        )


def new_verification_code() -> str:
    """Código numérico de 6 dígitos generado con un RNG criptográfico."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_verification_code(email: str, code: str, purpose: str = "register") -> str:
    """HMAC-SHA256 con SECRET_KEY: el código nunca se guarda en texto plano y, al
    depender del correo y del propósito, no sirve para otro registro ni para otra acción."""
    prefix = "" if purpose == "register" else f"{purpose}:"
    message = f"{prefix}{email}:{code}".encode("utf-8")
    return hmac.new(settings.secret_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


NAME_RE = re.compile(r"^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ'’.\- ]{2,120}$")


def normalize_rut(value: str) -> str:
    """Valida un RUT chileno con su dígito verificador (módulo 11) y lo deja como 12345678-5."""
    raw = re.sub(r"[.\s]", "", (value or "")).upper()
    match = re.fullmatch(r"(\d{7,8})-?([\dK])", raw)
    if not match:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "El RUT no tiene un formato válido. Ejemplo: 12.345.678-5")
    number, dv = match.groups()
    total, factor = 0, 2
    for digit in reversed(number):
        total += int(digit) * factor
        factor = 2 if factor == 7 else factor + 1
    expected = 11 - total % 11
    special_dv = {11: "0", 10: "K"}
    expected_dv = special_dv.get(expected, str(expected))
    if dv != expected_dv:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "El RUT no es válido: revisa el dígito verificador.")
    return f"{int(number)}-{dv}"


def normalize_cl_mobile(value: str) -> str:
    """Celular chileno: 9 dígitos que empiezan con 9 (con o sin +56). Queda como +56912345678."""
    digits = re.sub(r"[\s().\-]", "", value or "")
    digits = digits.removeprefix("+")
    if digits.startswith("56") and len(digits) == 11:
        digits = digits[2:]
    if not re.fullmatch(r"9\d{8}", digits):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "El celular debe ser chileno, de 9 dígitos y comenzar con 9. Ejemplo: +56 9 1234 5678")
    return f"+56{digits}"


def normalize_full_name(value: str) -> str:
    name = re.sub(r"\s+", " ", (value or "")).strip()
    if not NAME_RE.match(name) or len(name.split(" ")) < 2:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Escribe tu nombre y apellido (solo letras).")
    return name


def normalize_name_part(value: str, label: str) -> str:
    """Nombres o apellidos: solo letras (con tildes), espacios, apóstrofo, punto y guion."""
    text = re.sub(r"\s+", " ", (value or "")).strip()
    if len(text) > 60 or not NAME_RE.match(text):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Escribe tus {label} (solo letras).")
    return text


def normalize_company(value: str | None) -> str | None:
    company = re.sub(r"\s+", " ", (value or "")).strip()
    if not company:
        return None
    if len(company) > 120 or re.search(r"[<>{}\\]", company):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "El nombre de la empresa no es válido.")
    return company


def normalize_email(email: str) -> str:
    email = (email or "").strip().lower()
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "El correo electrónico no tiene un formato válido.")
    return email


# ---------------------------------------------------------------------------
# Sesión: JWT firmado en cookie HttpOnly + SameSite=Strict
# ---------------------------------------------------------------------------
def create_session(response: Response, user: User) -> None:
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": str(user.id),
            "role": user.role,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=settings.access_token_minutes)).timestamp()),
            "jti": secrets.token_hex(8),
            "sv": user.security.session_version if user.security else 0,
        },
        settings.secret_key,
        algorithm=JWT_ALGORITHM,
    )
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.access_token_minutes * 60,
        httponly=True,              # inaccesible desde JavaScript (mitiga robo por XSS)
        secure=settings.cookie_secure,
        samesite="strict",          # no se envía en solicitudes de otros sitios (mitiga CSRF)
        path="/api",
    )


def clear_session(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/api", samesite="strict", secure=settings.cookie_secure, httponly=True)


def get_optional_user(request: Request, db: Session = Depends(get_db)) -> Optional[User]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[JWT_ALGORITHM], options={"require": ["exp", "sub"]})
        user_id = int(payload["sub"])
        session_version = int(payload.get("sv", 0))
    except (jwt.PyJWTError, ValueError, KeyError, TypeError):
        return None
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        return None
    current = user.security.session_version if user.security else 0
    if session_version != current:
        return None     # sesión emitida antes del último cambio de contraseña
    return user


def revoke_sessions(db: Session, user: User) -> None:
    """Invalida todas las sesiones abiertas de la cuenta (las cookies JWT no se pueden borrar a distancia)."""
    if user.security is None:
        user.security = UserSecurity(user_id=user.id, session_version=1)
    else:
        user.security.session_version += 1
    db.flush()


def require_user(user: Optional[User] = Depends(get_optional_user)) -> User:
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Debes iniciar sesión para acceder a esta función.")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No tienes permisos para esta acción.")
    return user


# ---------------------------------------------------------------------------
# Acceso a auditorías: dueño, administrador o portador del token del informe
# ---------------------------------------------------------------------------
def hash_access_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_access_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    return token, hash_access_token(token)


def can_access_audit(audit: AuditRecord, user: Optional[User], token: Optional[str]) -> bool:
    if user is not None and (user.role == "admin" or audit.user_id == user.id):
        return True
    if token and hmac.compare_digest(hash_access_token(token), audit.access_token_hash):
        return True
    return False


# ---------------------------------------------------------------------------
# Limitador de tasa en memoria (ventana deslizante). Para varias réplicas se
# debe reemplazar por uno compartido (p. ej. Redis) o limitar en Nginx/WAF.
# ---------------------------------------------------------------------------
class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                retry = int(window_seconds - (now - hits[0])) + 1
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    "Se alcanzó el límite de solicitudes. Intenta nuevamente más tarde.",
                    headers={"Retry-After": str(retry)},
                )
            hits.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()


def client_ip(request: Request) -> str:
    if TRUST_PROXY_HEADERS:
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    return request.client.host if request.client else "desconocido"
