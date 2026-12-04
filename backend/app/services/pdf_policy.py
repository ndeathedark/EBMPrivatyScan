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
USER_AGENT = "Mozilla/5.0 EBMPrivatyScan/2.0 (lectura de politica de privacidad)"


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, **kwargs):
        super().__init__(host, port, **kwargs)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, port: int, **kwargs):
        super().__init__(host, port, context=ssl.create_default_context(), **kwargs)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        # El certificado se valida contra el nombre del sitio, no contra la IP.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def looks_like_pdf_url(url: str) -> bool:
    return urllib.parse.urlsplit(url).path.lower().endswith(".pdf")


def download_pdf(url: str) -> bytes | None:
    """Descarga un PDF público. Devuelve None si no es un PDF, es muy grande o falla."""
    for _ in range(MAX_REDIRECTS + 1):
        target = validate_public_url(url)          # lanza UnsafeTargetError si no es público
        if not target["addresses"]:
            return None
        parts = urllib.parse.urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        cls = _PinnedHTTPSConnection if target["scheme"] == "https" else _PinnedHTTPConnection
        conn = cls(target["hostname"], target["addresses"][0], target["port"], timeout=TIMEOUT_SECONDS)
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "application/pdf,*/*;q=0.5"})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                if not location:
                    return None
                url = urllib.parse.urljoin(url, location)
                continue
            if resp.status != 200:
                return None
            declared = resp.getheader("Content-Length")
            if declared and declared.isdigit() and int(declared) > MAX_PDF_BYTES:
                return None
            data = resp.read(MAX_PDF_BYTES + 1)
            if len(data) > MAX_PDF_BYTES or not data.startswith(b"%PDF-"):
                return None
            return data
        finally:
            conn.close()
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
    except (OSError, http.client.HTTPException, ssl.SSLError, PyPdfError, ValueError) as exc:
        logger.info("No se pudo leer el PDF de la política: %s", exc.__class__.__name__)
        return None
