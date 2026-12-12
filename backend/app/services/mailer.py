"""Envío del informe por correo (RF13). Las credenciales se leen del entorno."""
import smtplib
import ssl
from email.message import EmailMessage

from ..config import settings


MAIL_NOT_CONFIGURED = "El envío por correo no está configurado en este servidor."

class MailNotConfiguredError(RuntimeError):
    pass


class MailDeliveryError(RuntimeError):
    pass


def _deliver(msg: EmailMessage) -> None:
    context = ssl.create_default_context()
    try:
        if settings.smtp_port == 465:
            server = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=15, context=context)
        else:
            server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15)
        with server:
            if settings.smtp_port != 465 and settings.smtp_starttls:
                server.starttls(context=context)
            if settings.smtp_user:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        raise MailDeliveryError("El servidor de correo rechazó o no completó el envío.") from exc


def send_verification_email(to_address: str, code: str, minutes: int) -> None:
    if not settings.smtp_enabled:
        raise MailNotConfiguredError(MAIL_NOT_CONFIGURED)
    msg = EmailMessage()
    msg["Subject"] = f"{code} es tu código de verificación de EBMPrivatyScan"
    msg["From"] = settings.smtp_from
    msg["To"] = to_address
    msg.set_content(
        "Hola:\n\n"
        "Para terminar de crear tu cuenta en EBMPrivatyScan, ingresa este código:\n\n"
        f"    {code}\n\n"
        f"El código vence en {minutes} minutos y solo sirve una vez. Nadie de EBMPrivatyScan "
        "te lo pedirá por teléfono ni por mensaje.\n\n"
        "Si no intentaste crear una cuenta, ignora este correo: sin el código, la cuenta no se crea.\n"
    )
    _deliver(msg)


def send_password_reset_email(to_address: str, code: str, minutes: int) -> None:
    if not settings.smtp_enabled:
        raise MailNotConfiguredError(MAIL_NOT_CONFIGURED)
    msg = EmailMessage()
    msg["Subject"] = f"{code} es tu código para recuperar la contraseña de EBMPrivatyScan"
    msg["From"] = settings.smtp_from
    msg["To"] = to_address
    msg.set_content(
        "Hola:\n\n"
        "Recibimos una solicitud para cambiar la contraseña de tu cuenta en EBMPrivatyScan.\n"
        "Ingresa este código para elegir una contraseña nueva:\n\n"
        f"    {code}\n\n"
        f"El código vence en {minutes} minutos y solo sirve una vez. Nadie de EBMPrivatyScan "
        "te lo pedirá por teléfono ni por mensaje.\n\n"
        "Si no lo pediste tú, ignora este correo: tu contraseña actual sigue funcionando.\n"
    )
    _deliver(msg)


def send_account_deletion_email(to_address: str, code: str, minutes: int) -> None:
    if not settings.smtp_enabled:
        raise MailNotConfiguredError(MAIL_NOT_CONFIGURED)
    msg = EmailMessage()
    msg["Subject"] = f"{code} es tu código para eliminar tu cuenta de EBMPrivatyScan"
    msg["From"] = settings.smtp_from
    msg["To"] = to_address
    msg.set_content(
        "Hola:\n\n"
        "Recibimos una solicitud para ELIMINAR tu cuenta de EBMPrivatyScan junto con todos tus análisis.\n"
        "Si estás de acuerdo, ingresa este código en la plataforma:\n\n"
        f"    {code}\n\n"
        f"El código vence en {minutes} minutos y solo sirve una vez. La eliminación es permanente.\n\n"
        "Si no lo pediste tú, no ingreses el código y cambia tu contraseña: alguien más podría\n"
        "conocerla. Tu cuenta no se elimina sin este código.\n"
    )
    _deliver(msg)


def send_account_deleted_email(to_address: str) -> None:
    if not settings.smtp_enabled:
        raise MailNotConfiguredError(MAIL_NOT_CONFIGURED)
    msg = EmailMessage()
    msg["Subject"] = "Tu cuenta de EBMPrivatyScan fue eliminada"
    msg["From"] = settings.smtp_from
    msg["To"] = to_address
    msg.set_content(
        "Hola:\n\n"
        "Tu cuenta de EBMPrivatyScan y todos tus análisis fueron eliminados de forma permanente.\n"
        "Si quieres volver a usar la plataforma, puedes crear una cuenta nueva cuando quieras.\n"
    )
    _deliver(msg)


def send_password_changed_email(to_address: str) -> None:
    if not settings.smtp_enabled:
        raise MailNotConfiguredError(MAIL_NOT_CONFIGURED)
    msg = EmailMessage()
    msg["Subject"] = "Tu contraseña de EBMPrivatyScan fue cambiada"
    msg["From"] = settings.smtp_from
    msg["To"] = to_address
    msg.set_content(
        "Hola:\n\n"
        "La contraseña de tu cuenta en EBMPrivatyScan se cambió recién y se cerraron las sesiones abiertas "
        "en otros dispositivos.\n\n"
        "Si no fuiste tú, recupera la contraseña de inmediato desde «Ingresar → ¿Olvidaste tu contraseña?».\n"
    )
    _deliver(msg)


def send_report_email(to_address: str, audited_url: str, pdf_bytes: bytes, filename: str) -> None:
    if not settings.smtp_enabled:
        raise MailNotConfiguredError(MAIL_NOT_CONFIGURED)

    msg = EmailMessage()
    msg["Subject"] = "Informe preliminar de privacidad web (Ley N° 21.719)"
    msg["From"] = settings.smtp_from
    msg["To"] = to_address
    msg.set_content(
        "Hola:\n\n"
        "Adjuntamos el informe preliminar generado por EBMPrivatyScan para el sitio:\n"
        f"{audited_url}\n\n"
        "El informe describe evidencia visible desde un navegador y es orientativo: no constituye "
        "certificación de cumplimiento ni asesoría jurídica.\n\n"
        "Si no solicitaste este correo, puedes ignorarlo.\n"
    )
    msg.add_attachment(pdf_bytes, maintype="application", subtype="pdf", filename=filename)
    _deliver(msg)
