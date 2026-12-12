from datetime import datetime, timedelta, timezone

from app.database import SessionLocal
from app.models.audit import AccountDeletion, AuditRecord, PasswordReset, PendingRegistration, User
from app.security import hash_password
from app.services.retention import purge_expired

from .conftest import CHANGED_NOTICES, CSRF, DELETE_CODES, DELETED_NOTICES, RESET_CODES, SENT_CODES

AUDIT = {"url": "https://ejemplo.cl", "authorized": True}
STRONG = "ClaveSegura2026"
PROFILE = {"first_names": "Ana María", "last_names": "Pérez Soto", "rut": "12.345.678-5", "phone": "+56 9 8765 4321", "company": "Clima Sur SpA"}


def guest_audit(client):
    r = client.post("/api/v1/audit/quick", json=AUDIT, headers=CSRF)
    assert r.status_code == 200, r.text
    return r.json()


def start_registration(client, email):
    r = client.post("/api/v1/auth/register", json={"email": email, "password": STRONG, "accept_privacy": True, **PROFILE},
                    headers=CSRF)
    assert r.status_code == 202, r.text
    return SENT_CODES[email][-1]


def verify(client, email, code):
    return client.post("/api/v1/auth/verify", json={"email": email, "code": code}, headers=CSRF)


def register(client, email):
    """Registro completo: pide el código y lo confirma (crea la cuenta e inicia sesión)."""
    r = verify(client, email, start_registration(client, email))
    assert r.status_code == 201, r.text


def wrong_code(code):
    return f"{(int(code) + 1) % 1_000_000:06d}"


def test_csrf_header_required(client):
    assert client.post("/api/v1/audit/quick", json=AUDIT).status_code == 403


def test_authorization_declaration_required(client):
    r = client.post("/api/v1/audit/quick", json={"url": "https://ejemplo.cl"}, headers=CSRF)
    assert r.status_code == 400


def test_invalid_and_private_urls(client):
    assert client.post("/api/v1/audit/quick", json={"url": "not-a-url", "authorized": True}, headers=CSRF).status_code == 422
    r = client.post("/api/v1/audit/quick", json={"url": "http://127.0.0.1/", "authorized": True}, headers=CSRF)
    assert r.status_code == 400


def test_url_too_long_is_rejected(client):
    url = "https://ejemplo.cl/" + "a" * 2030          # 2.049 caracteres
    r = client.post("/api/v1/audit/quick", json={"url": url, "authorized": True}, headers=CSRF)
    assert r.status_code == 422


def test_guest_sees_only_risk(client):
    data = guest_audit(client)
    assert data["access_token"]
    assert data["details_locked"] is True
    assert "findings" not in data
    assert isinstance(data["risk_percentage"], int)
    aid, token = data["id"], {"X-Audit-Token": data["access_token"]}
    assert client.get(f"/api/v1/audit/{aid}").status_code == 404                     # sin token: no expone el ID
    assert client.get(f"/api/v1/audit/{aid}", headers={"X-Audit-Token": "falso"}).status_code == 404
    assert "findings" not in client.get(f"/api/v1/audit/{aid}", headers=token).json()
    assert client.get(f"/api/v1/audit/{aid}/pdf", headers=token).status_code == 401
    r = client.post(f"/api/v1/audit/{aid}/email", json={"email": "x@empresa.cl"}, headers={**CSRF, **token})
    assert r.status_code == 401
    assert client.get("/api/v1/history").status_code == 401                            # historial ya no es público


def test_registered_user_sees_details(client):
    register(client, "dora@empresa.cl")
    data = guest_audit(client)
    assert data["details_locked"] is False
    assert data["findings"]
    pdf = client.get(f"/api/v1/audit/{data['id']}/pdf")
    assert pdf.content.startswith(b"%PDF")


def test_guest_can_claim_after_registering(client):
    data = guest_audit(client)
    register(client, "elisa@empresa.cl")
    token = {**CSRF, "X-Audit-Token": data["access_token"]}
    claimed = client.post(f"/api/v1/audit/{data['id']}/claim", headers=token)
    assert claimed.status_code == 200
    assert claimed.json()["findings"]
    assert client.get("/api/v1/history").json()["total"] == 1
    # Otra cuenta no puede reclamar el mismo análisis aunque conozca el token.
    client.post("/api/v1/auth/logout", headers=CSRF)
    client.cookies.clear()
    register(client, "fede@empresa.cl")
    assert client.post(f"/api/v1/audit/{data['id']}/claim", headers=token).status_code == 404


def test_claim_requires_login_and_token(client):
    data = guest_audit(client)
    assert client.post(f"/api/v1/audit/{data['id']}/claim",
                       headers={**CSRF, "X-Audit-Token": data["access_token"]}).status_code == 401
    register(client, "gabi@empresa.cl")
    assert client.post(f"/api/v1/audit/{data['id']}/claim", headers=CSRF).status_code == 404


def test_security_headers(client):
    r = client.get("/api/v1/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"


def test_weak_password_and_missing_consent(client):
    r = client.post("/api/v1/auth/register", json={"email": "a@b.cl", "password": "123", "accept_privacy": True, **PROFILE}, headers=CSRF)
    assert r.status_code == 400
    r = client.post("/api/v1/auth/register", json={"email": "a@b.cl", "password": STRONG}, headers=CSRF)
    assert r.status_code == 400


def test_history_is_private_per_account(client):
    register(client, "ana@empresa.cl")
    mine = guest_audit(client)                               # con sesión: queda asociada a Ana
    assert client.get("/api/v1/history").json()["total"] == 1
    session_cookie = client.cookies.get("ebm_session")
    assert session_cookie
    client.post("/api/v1/auth/logout", headers=CSRF)
    client.cookies.clear()

    register(client, "bruno@empresa.cl")
    assert client.get("/api/v1/history").json()["total"] == 0
    assert client.get(f"/api/v1/audit/{mine['id']}").status_code == 404                # sin acceso cruzado
    assert client.get("/api/v1/admin/audits").status_code == 403


def test_anonymous_cannot_use_admin(client):
    assert client.get("/api/v1/admin/audits").status_code == 401
    assert client.get("/api/v1/admin/sites").status_code == 401
    assert client.get("/api/v1/admin/stats").status_code == 401


def test_admin_can_see_all(client):
    with SessionLocal() as db:
        db.add(User(email="admin@admi.cl", password_hash=hash_password(STRONG), role="admin"))
        db.commit()
    guest_audit(client)
    r = client.post("/api/v1/auth/login", json={"email": "admin@admi.cl", "password": STRONG}, headers=CSRF)
    assert r.status_code == 200
    audits = client.get("/api/v1/admin/audits").json()
    assert audits["total"] >= 1
    assert audits["items"][0]["owner"] == "Invitado"
    assert audits["items"][0]["site"] == "ejemplo.cl"
    sites = client.get("/api/v1/admin/sites?q=EJEMPLO").json()
    assert sites["items"][0]["site"] == "ejemplo.cl"
    assert client.get("/api/v1/admin/sites?q=noexiste").json()["total"] == 0
    stats = client.get("/api/v1/admin/stats").json()
    assert stats["sites"] >= 1
    # El administrador sí ve el detalle de cualquier análisis.
    detail = client.get(f"/api/v1/audit/{audits['items'][0]['id']}").json()
    assert detail["details_locked"] is False


def test_login_rate_limit(client):
    codes = [client.post("/api/v1/auth/login", json={"email": "x@y.cl", "password": "Mala12345x"}, headers=CSRF).status_code
             for _ in range(12)]
    assert codes[0] == 401
    assert codes[-1] == 429


def test_delete_audit_and_account(client):
    register(client, "carla@empresa.cl")
    data = guest_audit(client)
    assert client.delete(f"/api/v1/audit/{data['id']}", headers=CSRF).status_code == 200
    guest_audit(client)
    r = client.post("/api/v1/auth/me/delete-code", json={"password": STRONG}, headers=CSRF)
    assert r.status_code == 200
    assert r.json()["email"] == "c***@empresa.cl"
    code = DELETE_CODES["carla@empresa.cl"][-1]
    with SessionLocal() as db:
        row = db.query(AccountDeletion).one()
        assert code not in row.code_hash                    # solo se guarda el hash del código
    r = client.request("DELETE", "/api/v1/auth/me", json={"code": code}, headers=CSRF)
    assert r.status_code == 200
    assert DELETED_NOTICES == ["carla@empresa.cl"]
    assert client.get("/api/v1/auth/me").json() == {"authenticated": False}
    with SessionLocal() as db:
        assert db.query(User).filter(User.email == "carla@empresa.cl").first() is None
        assert db.query(AccountDeletion).count() == 0


def delete_account(client, code):
    return client.request("DELETE", "/api/v1/auth/me", json={"code": code}, headers=CSRF)


def test_delete_account_requires_password_and_email_code(client):
    register(client, "delia@empresa.cl")
    # Sin pedir el código no se puede eliminar, ni con la contraseña (el método antiguo).
    assert delete_account(client, "123456").status_code == 400
    r = client.request("DELETE", "/api/v1/auth/me", json={"password": STRONG}, headers=CSRF)
    assert r.status_code == 422
    # Contraseña incorrecta: no se envía código.
    r = client.post("/api/v1/auth/me/delete-code", json={"password": "Incorrecta2026x"}, headers=CSRF)
    assert r.status_code == 403
    assert "delia@empresa.cl" not in DELETE_CODES
    # El reenvío solo funciona después de confirmar la contraseña.
    assert client.post("/api/v1/auth/me/delete-code/resend", headers=CSRF).status_code == 400
    client.post("/api/v1/auth/me/delete-code", json={"password": STRONG}, headers=CSRF)
    code = DELETE_CODES["delia@empresa.cl"][-1]
    r = client.post("/api/v1/auth/me/delete-code/resend", headers=CSRF)     # dentro de la espera
    assert r.status_code == 429
    assert "Espera" in r.json()["detail"]
    # Códigos incorrectos: se descuentan intentos y al quinto se anula la solicitud.
    for remaining in (4, 3, 2, 1):
        assert f"Te quedan {remaining}" in delete_account(client, wrong_code(code)).json()["detail"]
    assert "Superaste" in delete_account(client, wrong_code(code)).json()["detail"]
    assert delete_account(client, code).status_code == 400           # el código anulado ya no sirve
    # Código vencido.
    client.post("/api/v1/auth/me/delete-code", json={"password": STRONG}, headers=CSRF)
    code = DELETE_CODES["delia@empresa.cl"][-1]
    with SessionLocal() as db:
        db.query(AccountDeletion).one().expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    assert delete_account(client, code).status_code == 400
    # Reenvío pasada la espera: solo vale el código nuevo.
    client.post("/api/v1/auth/me/delete-code", json={"password": STRONG}, headers=CSRF)
    with SessionLocal() as db:
        db.query(AccountDeletion).one().last_sent_at = datetime.now(timezone.utc) - timedelta(minutes=2)
        db.commit()
    assert client.post("/api/v1/auth/me/delete-code/resend", headers=CSRF).status_code == 200
    old, new = DELETE_CODES["delia@empresa.cl"][-2:]
    if old != new:
        assert delete_account(client, old).status_code == 400
    with SessionLocal() as db:
        assert db.query(User).filter(User.email == "delia@empresa.cl").first() is not None   # sigue existiendo
    assert delete_account(client, new).status_code == 200
    assert login(client, "delia@empresa.cl", STRONG).status_code == 401


def test_delete_code_needs_session(client):
    r = client.post("/api/v1/auth/me/delete-code", json={"password": STRONG}, headers=CSRF)
    assert r.status_code == 401
    assert delete_account(client, "123456").status_code == 401


def test_email_not_configured_is_reported(client):
    register(client, "hugo@empresa.cl")
    data = guest_audit(client)
    r = client.post(f"/api/v1/audit/{data['id']}/email", json={"email": "destino@empresa.cl"}, headers=CSRF)
    assert r.status_code == 503


def test_retention_purge(client):
    data = guest_audit(client)
    with SessionLocal() as db:
        audit = db.get(AuditRecord, data["id"])
        audit.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
        assert purge_expired(db) >= 1
        assert db.get(AuditRecord, data["id"]) is None


def test_admin_sees_users_and_full_history_without_passwords(client):
    with SessionLocal() as db:
        db.add(User(email="jefa@admi.cl", password_hash=hash_password(STRONG), role="admin"))
        db.commit()
    register(client, "ivan@empresa.cl")
    guest_audit(client)                                   # análisis de la cuenta de Iván
    client.post("/api/v1/auth/logout", headers=CSRF)
    client.cookies.clear()
    guest_audit(client)                                   # análisis de un invitado
    client.post("/api/v1/auth/login", json={"email": "jefa@admi.cl", "password": STRONG}, headers=CSRF)

    users = client.get("/api/v1/admin/users?q=ivan").json()
    assert users["total"] == 1
    ivan = users["items"][0]
    assert ivan["email"] == "ivan@empresa.cl"
    assert ivan["audits"] == 1
    assert "password" not in str(users).lower()          # nunca se expone la contraseña ni su hash
    assert "scrypt" not in str(users)

    history = client.get(f"/api/v1/admin/audits?owner={ivan['id']}").json()
    assert history["total"] == 1
    assert history["items"][0]["owner"] == "ivan@empresa.cl"
    by_email = client.get("/api/v1/admin/audits?q=ivan@empresa").json()
    assert by_email["total"] == 1
    guests = client.get("/api/v1/admin/audits?owner=guest").json()
    assert all(item["owner"] == "Invitado" for item in guests["items"])
    assert client.get("/api/v1/admin/audits?owner=1%20OR%201=1").status_code == 422


def test_regular_user_cannot_list_users(client):
    register(client, "juan@empresa.cl")
    assert client.get("/api/v1/admin/users").status_code == 403


# ------------------------------------------------------- verificación del correo
def test_account_is_created_only_after_email_code(client):
    code = start_registration(client, "kari@empresa.cl")
    assert len(code) == 6
    assert code.isdigit()
    # Antes de confirmar: no hay cuenta, ni sesión, ni se puede iniciar sesión.
    assert client.get("/api/v1/auth/me").json() == {"authenticated": False}
    with SessionLocal() as db:
        assert db.query(User).filter(User.email == "kari@empresa.cl").first() is None
    r = client.post("/api/v1/auth/login", json={"email": "kari@empresa.cl", "password": STRONG}, headers=CSRF)
    assert r.status_code == 401
    # Con el código correcto se crea la cuenta y queda la sesión iniciada.
    r = verify(client, "kari@empresa.cl", code)
    assert r.status_code == 201
    assert r.json()["email"] == "kari@empresa.cl"
    assert client.get("/api/v1/auth/me").json()["authenticated"] is True
    with SessionLocal() as db:
        assert db.query(PendingRegistration).filter_by(email="kari@empresa.cl").first() is None
    # El código no sirve dos veces y el correo ya no se puede volver a registrar.
    assert verify(client, "kari@empresa.cl", code).status_code == 400
    r = client.post("/api/v1/auth/register", json={"email": "kari@empresa.cl", "password": STRONG,
                                                    "accept_privacy": True, **PROFILE}, headers=CSRF)
    assert r.status_code == 400


def test_code_is_stored_only_as_hash(client):
    code = start_registration(client, "lia@empresa.cl")
    with SessionLocal() as db:
        pending = db.query(PendingRegistration).filter_by(email="lia@empresa.cl").one()
        assert code not in pending.code_hash
        assert len(pending.code_hash) == 64
        assert STRONG not in pending.password_hash
        assert pending.password_hash.startswith("scrypt$")


def test_wrong_code_attempts_and_lockout(client):
    code = start_registration(client, "mario@empresa.cl")
    assert verify(client, "mario@empresa.cl", "12ab56").status_code == 400
    for remaining in (4, 3, 2, 1):
        r = verify(client, "mario@empresa.cl", wrong_code(code))
        assert r.status_code == 400
        assert f"Te quedan {remaining}" in r.json()["detail"]
    r = verify(client, "mario@empresa.cl", wrong_code(code))
    assert "Superaste" in r.json()["detail"]
    # Tras el bloqueo, ni el código correcto sirve: hay que registrarse de nuevo.
    assert verify(client, "mario@empresa.cl", code).status_code == 400


def test_expired_code_is_rejected(client):
    code = start_registration(client, "nora@empresa.cl")
    with SessionLocal() as db:
        pending = db.query(PendingRegistration).filter_by(email="nora@empresa.cl").one()
        pending.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    assert verify(client, "nora@empresa.cl", code).status_code == 400
    with SessionLocal() as db:
        assert db.query(PendingRegistration).filter_by(email="nora@empresa.cl").first() is None


def test_resend_code_has_cooldown_and_replaces_old_code(client):
    old = start_registration(client, "olga@empresa.cl")
    r = client.post("/api/v1/auth/resend-code", json={"email": "olga@empresa.cl"}, headers=CSRF)
    assert r.status_code == 429
    assert "Retry-After" in r.headers
    with SessionLocal() as db:
        pending = db.query(PendingRegistration).filter_by(email="olga@empresa.cl").one()
        pending.last_sent_at = datetime.now(timezone.utc) - timedelta(minutes=2)
        db.commit()
    r = client.post("/api/v1/auth/resend-code", json={"email": "olga@empresa.cl"}, headers=CSRF)
    assert r.status_code == 200
    new = SENT_CODES["olga@empresa.cl"][-1]
    if new != old:
        assert verify(client, "olga@empresa.cl", old).status_code == 400
    assert verify(client, "olga@empresa.cl", new).status_code == 201


def test_failed_delivery_does_not_leave_pending_registration(client, monkeypatch):
    from app.routers import auth as auth_router
    from app.services.mailer import MailDeliveryError

    def broken(*_args, **_kwargs):
        raise MailDeliveryError("sin conexión")

    monkeypatch.setattr(auth_router, "send_verification_email", broken)
    r = client.post("/api/v1/auth/register", json={"email": "pia@empresa.cl", "password": STRONG,
                                                    "accept_privacy": True, **PROFILE}, headers=CSRF)
    assert r.status_code == 502
    with SessionLocal() as db:
        assert db.query(PendingRegistration).filter_by(email="pia@empresa.cl").first() is None


def test_retention_removes_expired_pending_registrations(client):
    start_registration(client, "quique@empresa.cl")
    with SessionLocal() as db:
        pending = db.query(PendingRegistration).filter_by(email="quique@empresa.cl").one()
        pending.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
        purge_expired(db)
        assert db.query(PendingRegistration).filter_by(email="quique@empresa.cl").first() is None


def test_without_smtp_in_development_code_goes_to_log(client, monkeypatch, caplog):
    from app.routers import auth as auth_router
    from app.services.mailer import send_verification_email

    monkeypatch.setattr(auth_router, "send_verification_email", send_verification_email)  # SMTP sin configurar
    with caplog.at_level("WARNING", logger="ebm.auth"):
        r = client.post("/api/v1/auth/register", json={"email": "rosa@empresa.cl", "password": STRONG,
                                                        "accept_privacy": True, **PROFILE}, headers=CSRF)
    assert r.status_code == 202
    logged = [m for m in caplog.messages if "Código de verificación" in m]
    assert logged
    assert "rosa@empresa.cl" not in logged[0]  # el correo se enmascara en el log
    code = logged[0].rsplit(" ", 1)[-1]
    assert verify(client, "rosa@empresa.cl", code).status_code == 201



# ------------------------------------------------------- recuperación de contraseña
NEW_PASSWORD = "OtraClave2027x"


def reset_row(db, email):
    return db.query(PasswordReset).join(User, User.id == PasswordReset.user_id).filter(User.email == email).one()


def forgot(client, email):
    return client.post("/api/v1/auth/password/forgot", json={"email": email}, headers=CSRF)


def verify_code(client, email, code):
    return client.post("/api/v1/auth/password/verify-code", json={"email": email, "code": code}, headers=CSRF)


def reset(client, email, token, new_password=NEW_PASSWORD):
    return client.post("/api/v1/auth/password/reset",
                       json={"email": email, "reset_token": token, "new_password": new_password}, headers=CSRF)


def token_for(client, email, code):
    r = verify_code(client, email, code)
    assert r.status_code == 200, r.text
    return r.json()["reset_token"]


def login(client, email, password):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password}, headers=CSRF)


def test_forgot_does_not_reveal_if_account_exists(client):
    register(client, "tomas@empresa.cl")
    client.post("/api/v1/auth/logout", headers=CSRF)
    known, unknown = forgot(client, "tomas@empresa.cl"), forgot(client, "nadie@empresa.cl")
    assert known.status_code == unknown.status_code == 202
    assert known.json()["message"] == unknown.json()["message"]
    assert "tomas@empresa.cl" in RESET_CODES
    assert "nadie@empresa.cl" not in RESET_CODES


def test_reset_password_with_code_changes_password_and_closes_other_sessions(client):
    from fastapi.testclient import TestClient
    from app import main

    register(client, "ursula@empresa.cl")               # sesión abierta en el "otro dispositivo"
    assert client.get("/api/v1/auth/me").json()["authenticated"] is True
    with TestClient(main.app) as other:
        assert forgot(other, "ursula@empresa.cl").status_code == 202
        code = RESET_CODES["ursula@empresa.cl"][-1]
        with SessionLocal() as db:
            assert code not in reset_row(db, "ursula@empresa.cl").code_hash
        token = token_for(other, "ursula@empresa.cl", code)
        with SessionLocal() as db:
            row = reset_row(db, "ursula@empresa.cl")
            assert token not in (row.token_hash or "")      # solo se guarda el hash del permiso
            assert row.verified_at is not None
        assert verify_code(other, "ursula@empresa.cl", code).status_code == 400   # el código ya se usó
        r = reset(other, "ursula@empresa.cl", token)
        assert r.status_code == 200
        assert r.json()["email"] == "ursula@empresa.cl"
        assert other.get("/api/v1/auth/me").json()["authenticated"] is True      # ingresa con la nueva
    assert client.get("/api/v1/auth/me").json() == {"authenticated": False}      # la sesión antigua se cerró
    assert login(client, "ursula@empresa.cl", STRONG).status_code == 401
    assert login(client, "ursula@empresa.cl", NEW_PASSWORD).status_code == 200
    assert CHANGED_NOTICES == ["ursula@empresa.cl"]
    assert reset(client, "ursula@empresa.cl", token, "OtraMas2028y").status_code == 400   # un solo uso


def test_password_cannot_change_without_verifying_code(client):
    register(client, "pia@empresa.cl")
    forgot(client, "pia@empresa.cl")
    code = RESET_CODES["pia@empresa.cl"][-1]
    for token in ("", code, "inventado-123"):              # ni el código ni un permiso falso sirven
        r = reset(client, "pia@empresa.cl", token)
        assert r.status_code == 400
        assert "venció" in r.json()["detail"]
    assert login(client, "pia@empresa.cl", STRONG).status_code == 200


def test_reset_code_attempts_expiry_and_password_rules(client):
    register(client, "vale@empresa.cl")
    forgot(client, "vale@empresa.cl")
    code = RESET_CODES["vale@empresa.cl"][-1]
    for remaining in (4, 3, 2, 1):
        r = verify_code(client, "vale@empresa.cl", wrong_code(code))
        assert f"Te quedan {remaining}" in r.json()["detail"]
    assert "Superaste" in verify_code(client, "vale@empresa.cl", wrong_code(code)).json()["detail"]
    assert verify_code(client, "vale@empresa.cl", code).status_code == 400
    # Con un código nuevo y verificado, la contraseña débil o igual a la anterior se rechaza
    # sin perder el permiso.
    rate_limiter_reset()
    forgot(client, "vale@empresa.cl")
    token = token_for(client, "vale@empresa.cl", RESET_CODES["vale@empresa.cl"][-1])
    assert reset(client, "vale@empresa.cl", token, "debil").status_code == 400
    r = reset(client, "vale@empresa.cl", token, STRONG)
    assert r.status_code == 400
    assert "distinta" in r.json()["detail"]
    # Un permiso vencido ya no sirve.
    with SessionLocal() as db:
        reset_row(db, "vale@empresa.cl").expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    assert reset(client, "vale@empresa.cl", token).status_code == 400
    # Un código vencido tampoco sirve.
    rate_limiter_reset()
    with SessionLocal() as db:
        db.query(PasswordReset).delete()
        db.commit()
    forgot(client, "vale@empresa.cl")
    code = RESET_CODES["vale@empresa.cl"][-1]
    with SessionLocal() as db:
        reset_row(db, "vale@empresa.cl").expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    assert verify_code(client, "vale@empresa.cl", code).status_code == 400
    assert login(client, "vale@empresa.cl", STRONG).status_code == 200      # la contraseña no cambió


def test_forgot_resend_waits_and_keeps_previous_code(client):
    register(client, "walter@empresa.cl")
    forgot(client, "walter@empresa.cl")
    forgot(client, "walter@empresa.cl")                 # dentro de la espera: no envía otro
    assert len(RESET_CODES["walter@empresa.cl"]) == 1
    with SessionLocal() as db:
        reset_row(db, "walter@empresa.cl").last_sent_at = datetime.now(timezone.utc) - timedelta(minutes=2)
        db.commit()
    forgot(client, "walter@empresa.cl")
    assert len(RESET_CODES["walter@empresa.cl"]) == 2
    old, new = RESET_CODES["walter@empresa.cl"]
    if old != new:
        assert verify_code(client, "walter@empresa.cl", old).status_code == 400
    assert reset(client, "walter@empresa.cl", token_for(client, "walter@empresa.cl", new)).status_code == 200


def rate_limiter_reset():
    from app.security import rate_limiter
    rate_limiter.reset()



# ------------------------------------------------------- datos de la cuenta (RUT, celular)
def test_registration_validates_rut_phone_and_name(client):
    base = {"email": "xavi@empresa.cl", "password": STRONG, "accept_privacy": True}
    cases = [
        (dict(PROFILE, rut="12.345.678-9"), "dígito verificador"),
        (dict(PROFILE, rut="abc"), "formato"),
        (dict(PROFILE, phone="22345678"), "celular"),
        (dict(PROFILE, phone="+56 2 2345 6789"), "celular"),
        (dict(PROFILE, first_names=""), "nombres"),
        (dict(PROFILE, last_names=""), "apellidos"),
        (dict(PROFILE, first_names="<script>x</script>"), "nombres"),
        (dict(PROFILE, last_names="Pérez 123"), "apellidos"),
    ]
    for profile, expected in cases:
        r = client.post("/api/v1/auth/register", json={**base, **profile}, headers=CSRF)
        assert r.status_code == 400, (profile, r.text)
        assert expected in r.json()["detail"], (profile, r.text)
    assert "xavi@empresa.cl" not in SENT_CODES          # con datos inválidos no se envía el código


def test_profile_is_normalized_and_visible_to_owner_and_admin(client):
    profile = {"first_names": "  Yolanda  ", "last_names": " Díaz   Rojas ", "rut": "5126663-3", "phone": "912345678", "company": ""}
    r = client.post("/api/v1/auth/register", json={"email": "yoli@empresa.cl", "password": STRONG,
                                                    "accept_privacy": True, **profile}, headers=CSRF)
    assert r.status_code == 202
    me = verify(client, "yoli@empresa.cl", SENT_CODES["yoli@empresa.cl"][-1]).json()
    assert (me["first_names"], me["last_names"]) == ("Yolanda", "Díaz Rojas")
    assert (me["full_name"], me["rut"], me["phone"], me["company"]) == ("Yolanda Díaz Rojas", "5126663-3", "+56912345678", None)
    client.post("/api/v1/auth/logout", headers=CSRF)
    with SessionLocal() as db:
        db.add(User(email="admin3@admi.cl", password_hash=hash_password(STRONG), role="admin"))
        db.commit()
    login(client, "admin3@admi.cl", STRONG)
    users = client.get("/api/v1/admin/users", params={"q": "5126663"}).json()["items"]
    assert users
    assert users[0]["rut"] == "5126663-3"
    assert users[0]["phone"] == "+56912345678"
    assert "password_hash" not in users[0]


# ------------------------------------------------------- nivel de seguridad (porcentaje invertido)
def test_security_score_is_inverse_of_risk_and_guest_gets_summary(client):
    data = guest_audit(client)
    assert data["security_score"] == 100 - data["risk_percentage"]
    assert data["details_locked"]
    assert "findings" not in data
    assert data["summary"]["brechas"] >= 1
    assert data["summary"]["total"] >= data["summary"]["brechas"]


# ------------------------------------------------------- solicitud de contacto (SÍ/NO)
def contact(client, audit, token=None, **body):
    headers = dict(CSRF, **({"X-Audit-Token": token} if token else {}))
    return client.post(f"/api/v1/audit/{audit}/contact", json=body, headers=headers)


def test_contact_answer_no_saves_nothing_and_yes_requires_consent(client):
    from app.models.audit import ContactRequest
    data = guest_audit(client)
    assert contact(client, data["id"], data["access_token"], wants_contact=False).json()["saved"] is False
    r = contact(client, data["id"], data["access_token"], wants_contact=True, full_name="Zoe Ruiz",
                email="zoe@tienda.cl")
    assert r.status_code == 400
    assert "autorices" in r.json()["detail"]
    with SessionLocal() as db:
        assert db.query(ContactRequest).filter_by(audit_id=data["id"]).count() == 0
    # Sin el token del análisis no se puede responder por otra persona.
    assert contact(client, data["id"], None, wants_contact=True, consent=True, full_name="Zoe Ruiz",
                   email="zoe@tienda.cl").status_code == 404


def test_contact_yes_is_saved_and_admin_can_manage_it(client):
    data = guest_audit(client)
    r = contact(client, data["id"], data["access_token"], wants_contact=True, consent=True,
                full_name="Zoe Ruiz", email="ZOE@tienda.cl", phone="9 1111 2222", company="Tienda Z")
    assert r.status_code == 200
    assert r.json()["saved"] is True
    register(client, "andres@empresa.cl")                      # con cuenta: usa los datos de la cuenta
    mine = guest_audit(client)
    assert contact(client, mine["id"], wants_contact=True, consent=True).json()["saved"] is True
    # Un usuario común no puede ver las solicitudes.
    assert client.get("/api/v1/admin/contacts").status_code == 403
    client.post("/api/v1/auth/logout", headers=CSRF)
    with SessionLocal() as db:
        db.add(User(email="admin4@admi.cl", password_hash=hash_password(STRONG), role="admin"))
        db.commit()
    login(client, "admin4@admi.cl", STRONG)
    items = {c["email"]: c for c in client.get("/api/v1/admin/contacts").json()["items"]}
    guest, account = items["zoe@tienda.cl"], items["andres@empresa.cl"]
    assert guest["phone"] == "+56911112222"
    assert guest["has_account"] is False
    assert guest["security_score"] == data["security_score"]
    assert account["full_name"] == f"{PROFILE['first_names']} {PROFILE['last_names']}"
    assert account["phone"] == "+56987654321"
    assert client.get("/api/v1/admin/stats").json()["pending_contacts"] >= 2
    r = client.patch(f"/api/v1/admin/contacts/{guest['id']}", json={"status": "contactado"}, headers=CSRF)
    assert r.status_code == 200
    assert r.json()["status"] == "contactado"
    assert client.delete(f"/api/v1/admin/contacts/{guest['id']}", headers=CSRF).status_code == 200


# ------------------------------------------------------- WhatsApp: botón y conversión
def test_whatsapp_number_is_hidden_until_configured(client, monkeypatch):
    import dataclasses
    from app import main
    from app.config import settings
    assert client.get("/api/v1/config").json() == {"whatsapp_number": None}
    configured = dataclasses.replace(settings, whatsapp_number="+56 9 1234 5678")
    assert configured.whatsapp_link_number == "56912345678"
    assert dataclasses.replace(settings, whatsapp_number="123").whatsapp_link_number is None
    monkeypatch.setattr(main, "settings", configured)
    assert client.get("/api/v1/config").json() == {"whatsapp_number": "56912345678"}


def test_whatsapp_click_is_counted_without_personal_data(client):
    from app.models.audit import WhatsAppClick
    data = guest_audit(client)
    url = f"/api/v1/audit/{data['id']}/whatsapp-click"
    assert client.post(url, headers=CSRF).status_code == 404                       # sin token: no
    assert client.post(url, headers=dict(CSRF, **{"X-Audit-Token": data["access_token"]})).status_code == 200
    with SessionLocal() as db:
        click = db.query(WhatsAppClick).filter_by(audit_id=data["id"]).one()
        assert click.security_score == data["security_score"]
        assert click.has_account is False
    with SessionLocal() as db:
        db.add(User(email="admin5@admi.cl", password_hash=hash_password(STRONG), role="admin"))
        db.commit()
    login(client, "admin5@admi.cl", STRONG)
    assert client.get("/api/v1/admin/stats").json()["whatsapp_clicks"] >= 1
    report = client.get("/api/v1/admin/whatsapp").json()
    assert report["clicks"] >= 1
    assert report["items"][0]["site"] == "ejemplo.cl"
