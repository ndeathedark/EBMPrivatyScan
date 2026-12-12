"""Modelo de datos alineado con el diagrama entidad-relación del informe
(USUARIO 1—N AUDITORIA 1—N HALLAZGO)."""
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# Referencias repetidas en varios modelos (claves foráneas y borrado en cascada).
USERS_ID = "users.id"
AUDITS_ID = "audits.id"
CASCADE_ALL = "all, delete-orphan"

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(254), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="user")  # "user" | "admin"
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    # Datos de contacto pedidos por la empresa. Son opcionales en la base porque las
    # cuentas creadas antes de esta versión no los tienen (init_db agrega las columnas).
    full_name = Column(String(120), nullable=True)   # nombres + apellidos (para buscar y mostrar)
    first_names = Column(String(60), nullable=True)
    last_names = Column(String(60), nullable=True)
    rut = Column(String(12), nullable=True)          # normalizado: 12345678-5
    phone = Column(String(16), nullable=True)        # normalizado: +56912345678
    company = Column(String(120), nullable=True)

    audits = relationship("AuditRecord", back_populates="owner", cascade=CASCADE_ALL)
    # Tablas propias (no requieren migrar "users"); se borran junto con la cuenta.
    password_reset = relationship("PasswordReset", uselist=False, cascade=CASCADE_ALL)
    account_deletion = relationship("AccountDeletion", uselist=False, cascade=CASCADE_ALL)
    security = relationship("UserSecurity", uselist=False, cascade=CASCADE_ALL)
    contact_requests = relationship("ContactRequest", cascade=CASCADE_ALL)


class PasswordReset(Base):
    """Solicitud de recuperación de contraseña con un código de 6 dígitos (solo su hash).

    Paso 1: se envía el código. Paso 2: la persona lo verifica y recibe un permiso
    temporal (token_hash). Paso 3: solo con ese permiso puede guardar la contraseña nueva.
    """
    __tablename__ = "password_resets"

    user_id = Column(Integer, ForeignKey(USERS_ID, ondelete="CASCADE"), primary_key=True)
    code_hash = Column(String(64), nullable=False)
    attempts = Column(Integer, nullable=False, default=0)
    token_hash = Column(String(64), nullable=True)                 # permiso tras verificar el código
    verified_at = Column(DateTime(timezone=True), nullable=True)
    last_sent_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)


class AccountDeletion(Base):
    """Solicitud de eliminación de cuenta: tras confirmar la contraseña se envía un código
    de 6 dígitos al correo (solo se guarda su hash) y la cuenta se borra al ingresarlo."""
    __tablename__ = "account_deletions"

    user_id = Column(Integer, ForeignKey(USERS_ID, ondelete="CASCADE"), primary_key=True)
    code_hash = Column(String(64), nullable=False)
    attempts = Column(Integer, nullable=False, default=0)
    last_sent_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)


class UserSecurity(Base):
    """Versión de las sesiones de la cuenta: al cambiar la contraseña sube en 1 y toda
    sesión emitida con la versión anterior deja de valer en cualquier dispositivo."""
    __tablename__ = "user_security"

    user_id = Column(Integer, ForeignKey(USERS_ID, ondelete="CASCADE"), primary_key=True)
    session_version = Column(Integer, nullable=False, default=0)


class PendingRegistration(Base):
    """Registro a la espera de confirmar el correo con un código de 6 dígitos.

    La cuenta (User) recién se crea cuando el código es correcto: así un correo ajeno
    no queda asociado a una cuenta y las cuentas existentes no requieren migración.
    Solo se guardan hashes: scrypt para la contraseña y HMAC-SHA256 para el código.
    """
    __tablename__ = "pending_registrations"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(254), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    code_hash = Column(String(64), nullable=False)
    attempts = Column(Integer, nullable=False, default=0)
    full_name = Column(String(120), nullable=True)
    first_names = Column(String(60), nullable=True)
    last_names = Column(String(60), nullable=True)
    rut = Column(String(12), nullable=True)
    phone = Column(String(16), nullable=True)
    company = Column(String(120), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_sent_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)


class ContactRequest(Base):
    """Respuesta «Sí» a la pregunta del final del análisis: la persona pide que el equipo
    la contacte para mejorar su sitio. Solo se guarda con consentimiento explícito."""
    __tablename__ = "contact_requests"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey(USERS_ID, ondelete="CASCADE"), nullable=True, index=True)
    audit_id = Column(Integer, ForeignKey(AUDITS_ID, ondelete="SET NULL"), nullable=True, index=True)
    site_url = Column(String(2048), nullable=False)
    security_score = Column(Integer, nullable=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(254), nullable=False)
    phone = Column(String(16), nullable=True)
    company = Column(String(120), nullable=True)
    status = Column(String(20), nullable=False, default="pendiente")   # pendiente | contactado
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class WhatsAppClick(Base):
    """Clic en «Escríbenos por WhatsApp» (conversión). No guarda datos de la persona:
    solo el sitio analizado, su nivel de seguridad y la fecha."""
    __tablename__ = "whatsapp_clicks"

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(Integer, ForeignKey(AUDITS_ID, ondelete="SET NULL"), nullable=True, index=True)
    site_url = Column(String(2048), nullable=False)
    security_score = Column(Integer, nullable=True)
    has_account = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class AuditRecord(Base):
    __tablename__ = "audits"

    id = Column(Integer, primary_key=True, index=True)
    # Opcional: las auditorías de invitado no tienen dueño (FK nula).
    user_id = Column(Integer, ForeignKey(USERS_ID, ondelete="CASCADE"), nullable=True, index=True)
    url = Column(String(2048), nullable=False)
    final_url = Column(String(2048), nullable=True)
    risk_percentage = Column(Integer, nullable=False)
    status = Column(String(20), nullable=False, default="completed")
    dom_inspection = Column(JSON, nullable=True)
    # Hash SHA-256 de un token aleatorio que permite al invitado ver/descargar
    # su informe sin exponer los IDs secuenciales (evita IDOR).
    access_token_hash = Column(String(64), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)

    owner = relationship("User", back_populates="audits")
    findings = relationship(
        "Finding",
        back_populates="audit",
        cascade=CASCADE_ALL,
        order_by="Finding.position",
    )


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(Integer, ForeignKey(AUDITS_ID, ondelete="CASCADE"), nullable=False, index=True)
    position = Column(Integer, nullable=False, default=0)
    category = Column(String(80), nullable=False)
    status = Column(String(20), nullable=False)      # CUMPLE | BRECHA | ALERTA | NO_CONCLUYENTE | NO_APLICA
    severity = Column(String(10), nullable=False)    # alta | media | baja | info
    explanation = Column(Text, nullable=False)
    evidence = Column(JSON, nullable=True)
    limitation = Column(Text, nullable=True)

    audit = relationship("AuditRecord", back_populates="findings")
