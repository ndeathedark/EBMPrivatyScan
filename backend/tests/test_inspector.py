import asyncio
import socket
import ssl
import time

from app.services import dom_inspector
from app.services.dom_inspector import _Inspection, analyse_policy_text
from app.services.tls_check import _classify_error

TARGET = {"hostname": "ejemplo.cl", "addresses": ["93.184.215.14"]}


class FakeFrame:
    parent_frame = None


class FakeRequest:
    def __init__(self, url, resource_type="script", navigation=False):
        self.url = url
        self.resource_type = resource_type
        self._navigation = navigation
        self.frame = FakeFrame()

    def is_navigation_request(self):
        return self._navigation


class FakeRoute:
    def __init__(self, request):
        self.request = request
        self.action = None

    async def continue_(self):
        self.action = "continue"

    async def abort(self, *_args):
        self.action = "abort"


def run_route(inspection, request):
    route = FakeRoute(request)
    asyncio.run(inspection.handle_route(route))
    return route.action


def test_private_destination_is_blocked():
    inspection = _Inspection("https://ejemplo.cl", TARGET)
    assert run_route(inspection, FakeRequest("http://127.0.0.1/admin")) == "abort"
    assert inspection.blocked == ["127.0.0.1"]


def test_third_party_tracker_is_recorded(monkeypatch):
    monkeypatch.setattr(dom_inspector, "validate_public_url", lambda url: {})
    inspection = _Inspection("https://ejemplo.cl", TARGET)
    action = run_route(inspection, FakeRequest("https://www.googletagmanager.com/gtm.js"))
    assert action == "continue"
    assert inspection.trackers_in("load") == ["Google Tag Manager (gestor de etiquetas)"]


def test_images_are_recorded_but_not_downloaded(monkeypatch):
    monkeypatch.setattr(dom_inspector, "validate_public_url", lambda url: {})
    inspection = _Inspection("https://ejemplo.cl", TARGET)
    action = run_route(inspection, FakeRequest("https://www.facebook.com/tr?id=1", resource_type="image"))
    assert action == "abort"
    assert "www.facebook.com" in inspection.third_party_hosts("load")


def test_policy_regexes_are_fast_on_hostile_input():
    hostile = "a" * 20000 + "@" + "b." * 5000 + " " + "Palabra " * 3000
    start = time.perf_counter()
    analyse_policy_text(hostile)
    assert time.perf_counter() - start < 2


def test_policy_extracts_email_and_organization():
    result = analyse_policy_text("Responsable: Servicios Maule SpA. Escríbenos a datos@maule.cl")
    assert result["has_contact_email"]
    assert result["organization"] == "Servicios Maule SpA"


def test_tls_errors_are_never_success():
    assert _classify_error(ConnectionRefusedError())[0] == "no_https"
    assert _classify_error(socket.timeout())[0] == "timeout"
    assert _classify_error(ssl.SSLError())[0] == "invalid_certificate"


def _policy_pdf_bytes() -> bytes:
    import io as _io
    from reportlab.pdfgen import canvas
    buf = _io.BytesIO()
    pdf = canvas.Canvas(buf)
    for i, line in enumerate(["POLITICA DE PRIVACIDAD - Demo SpA", "Actualizada el 1 de marzo de 2026.",
                              "Tratamos sus datos personales conforme a la Ley 21.719.",
                              "Contacto: datos@demo.cl"]):
        pdf.drawString(60, 740 - 20 * i, line)
    pdf.save()
    return buf.getvalue()


def test_pdf_policy_text_is_extracted_and_analysed():
    from app.services.pdf_policy import looks_like_pdf_url, pdf_text
    text = pdf_text(_policy_pdf_bytes())
    analysis = analyse_policy_text(text)
    assert analysis["mentions_law_21719"]
    assert analysis["has_contact_email"]
    assert looks_like_pdf_url("https://cdn.empresa.cl/docs/Politica_Privacidad_2025.PDF")
    assert not looks_like_pdf_url("https://empresa.cl/politica-de-privacidad/")


def test_pdf_download_never_reaches_private_addresses():
    from app.services.pdf_policy import read_pdf_policy
    # Sin ALLOW_PRIVATE_TARGETS: una política "en PDF" en una IP interna se ignora (anti-SSRF).
    assert read_pdf_policy("http://127.0.0.1:8080/politica.pdf") is None
    assert read_pdf_policy("http://169.254.169.254/latest/politica.pdf") is None


def test_policy_scripts_traverse_shadow_dom_and_skip_hash_links():
    assert "shadowRoot" in dom_inspector.POLICY_LINKS_JS
    assert "shadowRoot" in dom_inspector.BANNER_JS
    assert "javascript:" in dom_inspector.POLICY_LINKS_JS
    assert "aviso-fijo" in dom_inspector.BANNER_JS


def test_pdf_download_uses_strict_tls():
    import ssl
    from app.services.pdf_policy import _tls_context
    context = _tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
