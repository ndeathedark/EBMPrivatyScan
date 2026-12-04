"""Lectura de políticas de privacidad publicadas en PDF (caso frecuente en empresas grandes).

La descarga no usa el navegador: se valida cada dirección con url_guard (también en cada
redirección) y la conexión se fija a la IP ya validada, igual que el resto del análisis
(anti-SSRF y anti DNS rebinding). Se limitan el tamaño, el tiempo y las páginas leídas.
"""
import http.client
import io
import logging
import socket
import ssl
import urllib.parse

from pypdf import PdfReader
from pypdf.errors import PyPdfError

from .url_guard import UnsafeTargetError, validate_public_url

logger = logging.getLogger(__name__)

MAX_PDF_BYTES = 8 * 1024 * 1024
MAX_PDF_PAGES = 40
MAX_REDIRECTS = 3
TIMEOUT_SECONDS = 10
REDIRECT_CODES = (301, 302, 303, 307, 308)
USER_AGENT = "Mozilla/5.0 EBMPrivatyScan/2.0 (lectura de politica de privacidad)"


def _tls_context() -> ssl.SSLContext:
    """Contexto TLS estricto: verifica el certificado y el nombre del sitio (TLS 1.2 o superior)."""
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class _PinnedConnection(http.client.HTTPConnection):
    """Conexión HTTP(S) a una IP ya validada; con TLS, el certificado se valida contra el nombre del sitio."""

    def __init__(self, host: str, ip: str, port: int, use_tls: bool, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip
        self._use_tls = use_tls

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = _tls_context().wrap_socket(sock, server_hostname=self.host) if self._use_tls else sock


def looks_like_pdf_url(url: str) -> bool:
    return urllib.parse.urlsplit(url).path.lower().endswith(".pdf")


def _read_limited(resp: http.client.HTTPResponse) -> bytes | None:
    declared = resp.getheader("Content-Length")
    if declared and declared.isdigit() and int(declared) > MAX_PDF_BYTES:
        return None
    data = resp.read(MAX_PDF_BYTES + 1)
    if len(data) > MAX_PDF_BYTES or not data.startswith(b"%PDF-"):
        return None
    return data


def _get_once(url: str) -> tuple[int, str | None, bytes | None]:
    """Una solicitud GET a una dirección validada: (estado, redirección, PDF)."""
    target = validate_public_url(url)          # lanza UnsafeTargetError si no es público
    if not target["addresses"]:
        return 0, None, None
    parts = urllib.parse.urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    conn = _PinnedConnection(target["hostname"], target["addresses"][0], target["port"],
                             use_tls=target["scheme"] == "https", timeout=TIMEOUT_SECONDS)
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "application/pdf,*/*;q=0.5"})
        resp = conn.getresponse()
        if resp.status in REDIRECT_CODES:
            return resp.status, resp.getheader("Location"), None
        return resp.status, None, _read_limited(resp) if resp.status == 200 else None
    finally:
        conn.close()


def download_pdf(url: str) -> bytes | None:
    """Descarga un PDF público. Devuelve None si no es un PDF, es muy grande o falla.

    Cada redirección se vuelve a validar, para que no pueda llevar a una dirección interna.
    """
    for _ in range(MAX_REDIRECTS + 1):
        status, location, data = _get_once(url)
        if status not in REDIRECT_CODES:
            return data
        if not location:
            return None
        url = urllib.parse.urljoin(url, location)
    return None


def pdf_text(data: bytes) -> str:
    reader = PdfReader(io.BytesIO(data))
    chunks = []
    for page in reader.pages[:MAX_PDF_PAGES]:
        chunks.append(page.extract_text() or "")
        if sum(len(c) for c in chunks) > 200_000:
            break
    return "\n".join(chunks)[:200_000]


def read_pdf_policy(url: str) -> str | None:
    """Texto de una política en PDF, o None si no se pudo obtener o leer."""
    try:
        data = download_pdf(url)
        return pdf_text(data) if data else None
    except UnsafeTargetError:
        logger.info("PDF de política omitido: destino no público.")
        return None
    except (OSError, http.client.HTTPException, PyPdfError, ValueError) as exc:   # ssl.SSLError deriva de OSError
        logger.info("No se pudo leer el PDF de la política: %s", exc.__class__.__name__)
        return None
