from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import ssl
from datetime import datetime, timezone as dt_timezone
from typing import Any, Optional
from urllib.parse import urlparse

from django.conf import settings
from django.http import HttpRequest


class ArcamitteJSONLogFormatter(logging.Formatter):
    """Formateador JSON estructurado para ingestión directa en SIEM/ELK (ENS op.exp.10)."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=dt_timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def build_hardened_ssl_context(ca_bundle: str = "") -> ssl.SSLContext:
    """
    Crea un contexto TLS endurecido con versión mínima TLS 1.2 y validación estricta
    de certificados X.509 (CCN-STIC-807 / ENS mp.com.2 / mp.com.3).
    """
    ctx = ssl.create_default_context(cafile=ca_bundle.strip() or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


def validate_outbound_https_url(
    url: str,
    *,
    service_name: str = "servicio externo",
    allow_http_in_debug: bool = True,
) -> str:
    """
    Valida URLs salientes (SIEM, TSA RFC 3161) frente a esquemas inseguros y SSRF
    hacia direcciones loopback, privadas o de metadatos cloud (169.254.169.254)
    en producción (ENS op.ext.4 / mp.com.2).
    """
    clean = (url or "").strip()
    parsed = urlparse(clean)
    debug = bool(getattr(settings, "DEBUG", False))
    allow_private = bool(getattr(settings, "ARCAMITTE_ALLOW_PRIVATE_OUTBOUND_URLS", debug))

    allowed_schemes = ("https", "http") if (debug and allow_http_in_debug) else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.netloc or not parsed.hostname:
        raise ValueError(
            f"URL inválida para {service_name}: requiere esquema {'/'.join(allowed_schemes)}:// y host válido."
        )

    if not allow_private:
        hostname = parsed.hostname.lower()
        if hostname in ("localhost", "localhost.localdomain"):
            raise ValueError(
                f"Destino loopback prohibido en producción para {service_name}: '{hostname}'."
            )
        ips_to_check: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        try:
            ips_to_check.append(ipaddress.ip_address(hostname))
        except ValueError:
            try:
                infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
                for info in infos:
                    sockaddr = info[4]
                    if sockaddr:
                        ips_to_check.append(ipaddress.ip_address(sockaddr[0]))
            except OSError:
                # Si no hay resolución DNS local (ej. tests mockeados), la comprobación de red
                # recaerá en la capa de transporte; nunca fallar silenciosamente sobre IPs literales.
                pass

        for ip_obj in ips_to_check:
            if (
                ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_unspecified
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_private
            ):
                raise ValueError(
                    f"Destino de red interna/metadatos bloqueado (SSRF) para {service_name}: '{ip_obj}'."
                )

    return clean


def sanitize_email_subject(value: Optional[str], max_length: int = 180) -> str:
    """Elimina CR/LF y caracteres de control para prevenir inyección de cabeceras SMTP (ENS mp.s.1)."""
    if not value:
        return ""
    clean = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(value)).strip()
    return clean[:max_length]


def _validate_ip_string(raw_ip: Optional[str]) -> Optional[str]:
    """Valida que una cadena corresponda a una dirección IPv4 o IPv6 legítima."""
    if not raw_ip or not isinstance(raw_ip, str):
        return None
    candidate = raw_ip.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _parse_trusted_proxy_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw_proxies = getattr(settings, "ARCAMITTE_TRUSTED_PROXIES", None) or []
    if isinstance(raw_proxies, str):
        raw_proxies = [item.strip() for item in raw_proxies.split(",") if item.strip()]
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in raw_proxies:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return networks


def _is_ip_in_networks(
    ip_str: str,
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in networks)


def get_client_ip(request: HttpRequest) -> Optional[str]:
    """
    Obtiene la dirección IP remota del cliente de forma segura (Anti-IP Spoofing CWE-348).
    Solo confía en HTTP_X_FORWARDED_FOR si ARCAMITTE_TRUST_X_FORWARDED_FOR está activo:
    - Si ARCAMITTE_TRUSTED_PROXIES está configurado, exige que REMOTE_ADDR sea un proxy
      confiable y recorre X-Forwarded-For de derecha a izquierda descartando proxies conocidos.
    - Si ARCAMITTE_TRUSTED_PROXIES está vacío, selecciona desde la derecha según
      ARCAMITTE_TRUSTED_PROXY_COUNT (por defecto 1), impidiendo el spoofing del salto izquierdo.
    """
    remote_addr = request.META.get("REMOTE_ADDR")
    valid_remote = _validate_ip_string(remote_addr)

    if getattr(settings, "ARCAMITTE_TRUST_X_FORWARDED_FOR", False):
        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
        if x_forwarded_for:
            hops = [h.strip() for h in x_forwarded_for.split(",") if h.strip()]
            trusted_networks = _parse_trusted_proxy_networks()

            if trusted_networks:
                if valid_remote and _is_ip_in_networks(valid_remote, trusted_networks):
                    for hop in reversed(hops):
                        valid_hop = _validate_ip_string(hop)
                        if not valid_hop:
                            return valid_remote
                        if not _is_ip_in_networks(valid_hop, trusted_networks):
                            return valid_hop
            elif hops:
                proxy_count = max(
                    1,
                    int(getattr(settings, "ARCAMITTE_TRUSTED_PROXY_COUNT", 1) or 1),
                )
                target_idx = max(0, len(hops) - proxy_count)
                valid_xff = _validate_ip_string(hops[target_idx])
                if valid_xff:
                    return valid_xff

    return valid_remote


def sanitize_content_disposition_filename(filename: Optional[str], default: str = "documento_confidencial") -> str:
    """
    Sanitiza el nombre de archivo para cabeceras Content-Disposition,
    eliminando rutas, retornos de carro, comillas y caracteres de control (OWASP A03).
    """
    if not filename:
        return default
    base = os.path.basename(str(filename)).strip()
    clean = re.sub(r'[\r\n"\\<>|:*?\x00-\x1f]', "_", base)
    return clean or default


def apply_no_store_headers(response: Any) -> Any:
    """
    Aplica cabeceras estrictas anti-almacenamiento en caché para flujos binarios
    confidenciales descifrados (NIST SP 800-53 SC-28 / ENS mp.info).
    """
    response["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response["Pragma"] = "no-cache"
    response["Expires"] = "0"
    response["X-Content-Type-Options"] = "nosniff"
    return response


# Re-export centralizado de utilidades de seguridad para evitar duplicación
from arcamitte.security_utils import (  # noqa: E402
    get_safe_redirect_url,
    handle_api_exception,
    hash_api_token,
    redirect_to_next_or_default,
    safe_redirect,
)

__all__ = [
    "ArcamitteJSONLogFormatter",
    "apply_no_store_headers",
    "build_hardened_ssl_context",
    "get_client_ip",
    "get_safe_redirect_url",
    "handle_api_exception",
    "hash_api_token",
    "redirect_to_next_or_default",
    "safe_redirect",
    "sanitize_content_disposition_filename",
    "sanitize_email_subject",
    "validate_outbound_https_url",
]
