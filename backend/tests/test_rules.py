import copy

from app.services.dom_inspector import analyse_policy_text, looks_like_privacy_policy
from app.services.rules import build_findings

from .conftest import FAKE_DOM, FAKE_TLS


def by_cat(findings):
    return {f["category"]: f for f in findings}


def test_findings_and_risk():
    findings, risk = build_findings(FAKE_TLS, FAKE_DOM)
    f = by_cat(findings)
    assert f["Conexión segura (HTTPS)"]["status"] == "CUMPLE"
    assert f["Rastreadores antes del consentimiento"]["status"] == "BRECHA"
    assert f["Banner de consentimiento de cookies"]["status"] == "ALERTA"
    assert f["Formularios y consentimiento"]["status"] == "BRECHA"      # casilla premarcada
    assert f["Política de privacidad"]["status"] == "BRECHA"
    assert f["Canal WhatsApp"]["status"] == "ALERTA"
    assert all(item["explanation"] for item in findings)
    assert all(item["limitation"] for item in findings)
    assert 0 < risk <= 100


def test_clean_site_has_low_risk():
    dom = copy.deepcopy(FAKE_DOM)
    dom.update({
        "cookie_banner": {"found": False}, "trackers_before_consent": [],
        "cookies_before_consent": {"total": 0, "tracking": [], "third_party_domains": []},
        "forms": [], "whatsapp": {"count": 0},
        "privacy_policy": {"url": "https://ejemplo.cl/privacidad", "fetched": True, "analysis": analyse_policy_text(
            "Política actualizada el 3 de marzo de 2026. Ley 21.719. Derechos de acceso, rectificación, "
            "supresión, oposición y portabilidad. Contacto: datos@ejemplo.cl")},
    })
    findings, risk = build_findings(FAKE_TLS, dom)
    assert risk == 0
    assert by_cat(findings)["Política de privacidad"]["status"] == "CUMPLE"


def test_connection_error_is_not_success():
    findings, _ = build_findings({"state": "timeout", "detail": "x"}, FAKE_DOM)
    assert by_cat(findings)["Conexión segura (HTTPS)"]["status"] == "NO_CONCLUYENTE"


def test_policy_analysis_detects_outdated_law():
    a = analyse_policy_text("Conforme a la Ley 19.628, Comercial Sur SpA trata sus datos.")
    assert a["mentions_law_19628"]
    assert not a["mentions_law_21719"]
    assert a["organization"]
    assert a["organization"].endswith("SpA")


def test_partial_load_is_reported_as_limitation():
    dom = copy.deepcopy(FAKE_DOM)
    dom["partial_load"] = True
    findings, _ = build_findings(FAKE_TLS, dom)
    assert all("no terminó de cargar" in f["limitation"] for f in findings)


def _policy_finding(policy):
    dom = dict(FAKE_DOM, privacy_policy=policy)
    findings, _ = build_findings(FAKE_TLS, dom)
    return next(f for f in findings if f["category"] == "Política de privacidad")


def test_policy_found_but_not_linked_is_alert_not_breach():
    analysis = analyse_policy_text("Política de privacidad. Actualizada el 1 de marzo de 2026. Ley 21.719. "
                                   "Derechos de acceso, rectificación, supresión. Contacto: datos@empresa.cl")
    finding = _policy_finding({"url": "https://ejemplo.cl/politica-de-privacidad/", "linked": False,
                               "fetched": True, "analysis": analysis})
    assert finding["status"] == "ALERTA"
    assert "no se encontró un enlace" in finding["explanation"]
    linked = _policy_finding({"url": "https://ejemplo.cl/politica-de-privacidad/", "linked": True,
                              "fetched": True, "analysis": analysis})
    assert linked["status"] == "CUMPLE"


def test_policy_absent_is_breach():
    assert _policy_finding({"url": None, "fetched": False})["status"] == "BRECHA"


def test_generic_legal_page_is_not_taken_as_privacy_policy():
    assert not looks_like_privacy_policy("Aviso legal. Propiedad intelectual del sitio.")
    assert looks_like_privacy_policy("Términos y condiciones. Privacidad: tratamos sus datos personales...")
    assert looks_like_privacy_policy("PolÃ\xadtica de privacidad y datos personales")   # texto mal codificado



def test_cookie_banner_is_not_taken_as_privacy_policy():
    dom = dict(FAKE_DOM, privacy_policy={"url": None, "fetched": False})
    finding = next(f for f in build_findings(FAKE_TLS, dom)[0] if f["category"] == "Política de privacidad")
    assert finding["status"] == "BRECHA"
    assert "aviso de cookies" in finding["explanation"]
    assert finding["evidence"]["aviso_de_cookies_encontrado"]
