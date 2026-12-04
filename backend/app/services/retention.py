"""Eliminación automática de auditorías vencidas (minimización y plazo de conservación)."""
import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models.audit import AuditRecord, PasswordReset, PendingRegistration

logger = logging.getLogger(__name__)


def purge_expired(db: Session) -> int:
    now = datetime.now(timezone.utc)
    expired = db.query(AuditRecord).filter(AuditRecord.expires_at < now).all()
    for audit in expired:
        db.delete(audit)  # elimina en cascada sus hallazgos
    # Registros sin confirmar: se borran al vencer el código (minimización de datos).
    pending = db.query(PendingRegistration).filter(PendingRegistration.expires_at < now).delete()
    pending += db.query(PasswordReset).filter(PasswordReset.expires_at < now).delete()
    if expired or pending:
        db.commit()
        logger.info("Retención: %d auditoría(s) y %d código(s) vencidos eliminados.", len(expired), pending)
    return len(expired)
