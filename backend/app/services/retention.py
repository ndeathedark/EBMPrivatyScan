"""Eliminación automática de auditorías vencidas (minimización y plazo de conservación)."""
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from ..config import settings
from ..models.audit import AuditRecord, ContactRequest, PasswordReset, PendingRegistration, WhatsAppClick

logger = logging.getLogger(__name__)


def purge_expired(db: Session) -> int:
    now = datetime.now(timezone.utc)
    expired = db.query(AuditRecord).filter(AuditRecord.expires_at < now).all()
    for audit in expired:
        db.delete(audit)  # elimina en cascada sus hallazgos
    # Registros sin confirmar: se borran al vencer el código (minimización de datos).
    pending = db.query(PendingRegistration).filter(PendingRegistration.expires_at < now).delete()
    pending += db.query(PasswordReset).filter(PasswordReset.expires_at < now).delete()
    # Las solicitudes de contacto se conservan como máximo el mismo plazo que los análisis con cuenta.
    contact_limit = now - timedelta(days=settings.user_retention_days)
    pending += db.query(ContactRequest).filter(ContactRequest.created_at < contact_limit).delete()
    pending += db.query(WhatsAppClick).filter(WhatsAppClick.created_at < contact_limit).delete()
    if expired or pending:
        db.commit()
        logger.info("Retención: %d auditoría(s) y %d código(s) vencidos eliminados.", len(expired), pending)
    return len(expired)
