"""
Módulo de Sellado Criptográfico Cualificado de Tiempo (RFC 3161 / RFC 5652 CMS).

Cumplimiento Normativo y Estándares:
- Reglamento eIDAS (Reglamento UE Nº 910/2014): Sellos de tiempo electrónicos cualificados.
- ENS (Esquema Nacional de Seguridad) - Nivel ALTO: No repudio de origen y prueba temporal fehaciente.
- RFC 3161: Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP).
- RFC 5652: Cryptographic Message Syntax (CMS) SignedData verification.

Genera solicitudes ASN.1 DER TimeStampReq y verifica criptográficamente la respuesta
TimeStampResp completa: PKIStatusInfo, CMS SignedData, TSTInfo (messageImprint + nonce),
atributos firmados (contentType + messageDigest), firma digital X.509 de la TSA y,
cuando se configura un bundle de confianza (rfc3161_ca_bundle), la cadena de CA.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import logging
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from django.conf import settings

MAX_TSR_RESPONSE_BYTES = 1024 * 1024  # 1 MiB máximo de respuesta TSA


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Impide redirecciones HTTP 30x en peticiones salientes hacia la TSA (Anti-SSRF/Downgrade)."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        raise TimestampingError(
            f"La TSA respondió con una redirección HTTP no permitida ({code})."
        )

logger = logging.getLogger("arcamitte.security")

# Constantes ASN.1 DER para RFC 3161 / RFC 5652
ALGORITHM_IDENTIFIER_SHA256 = (
    b"\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00"
)

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.1.113549.1.9.16.1.4"  # alias defensivo
OID_ID_CT_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_RSASSA_PSS = "1.2.840.113549.1.1.10"

_HASH_OIDS: dict[str, tuple[type[hashes.HashAlgorithm], str]] = {
    OID_SHA256: (hashes.SHA256, "sha256"),
    OID_SHA384: (hashes.SHA384, "sha384"),
    OID_SHA512: (hashes.SHA512, "sha512"),
}


class TimestampingError(Exception):
    """Excepción base para fallos durante el sellado o verificación RFC 3161."""


@dataclass(frozen=True)
class _DerNode:
    tag: int
    value: bytes
    raw: bytes


def _encode_der_length(length: int) -> bytes:
    """Codifica la longitud de un elemento ASN.1 en formato DER canónico."""
    if length < 128:
        return bytes([length])
    len_bytes: list[int] = []
    temp = length
    while temp > 0:
        len_bytes.append(temp & 0xFF)
        temp >>= 8
    len_bytes.reverse()
    return bytes([0x80 | len(len_bytes)]) + bytes(len_bytes)


def _decode_der_length(data: bytes, offset: int) -> Tuple[int, int]:
    """Decodifica la longitud ASN.1 DER desde offset. Retorna (length, bytes_consumidos)."""
    if offset >= len(data):
        raise ValueError("Fin inesperado al leer longitud DER.")
    first = data[offset]
    if first < 128:
        return first, 1
    num_bytes = first & 0x7F
    if num_bytes == 0 or offset + 1 + num_bytes > len(data):
        raise ValueError("Longitud DER indefinida o truncada.")
    length = int.from_bytes(data[offset + 1:offset + 1 + num_bytes], "big")
    return length, 1 + num_bytes


def _parse_der_node(data: bytes, offset: int = 0) -> Tuple[_DerNode, int]:
    """Parsea un único elemento TLV ASN.1 DER y retorna (nodo, nuevo_offset)."""
    if offset >= len(data):
        raise ValueError("Fin inesperado de flujo DER.")
    tag = data[offset]
    length, len_bytes = _decode_der_length(data, offset + 1)
    start = offset + 1 + len_bytes
    end = start + length
    if end > len(data):
        raise ValueError("Elemento DER truncado.")
    return _DerNode(tag=tag, value=data[start:end], raw=data[offset:end]), end


def _parse_der_children(data: bytes) -> list[_DerNode]:
    """Parsea todos los nodos hijos secuenciales dentro de un contenedor DER."""
    nodes: list[_DerNode] = []
    cursor = 0
    while cursor < len(data):
        node, cursor = _parse_der_node(data, cursor)
        nodes.append(node)
    return nodes


def _decode_oid(raw_oid: bytes) -> str:
    """Decodifica el valor de un OBJECT IDENTIFIER ASN.1 a cadena punteada."""
    if not raw_oid:
        raise ValueError("OID vacío.")
    first = raw_oid[0]
    arcs = [first // 40, first % 40]
    val = 0
    for byte in raw_oid[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def _decode_der_integer(node: _DerNode) -> int:
    if node.tag != 0x02 or not node.value:
        raise ValueError("Se esperaba un INTEGER ASN.1.")
    return int.from_bytes(node.value, "big", signed=True)


def _extract_algorithm_oid(alg_node: _DerNode) -> str:
    if alg_node.tag != 0x30:
        raise ValueError("AlgorithmIdentifier inválido.")
    children = _parse_der_children(alg_node.value)
    if not children or children[0].tag != 0x06:
        raise ValueError("OID ausente en AlgorithmIdentifier.")
    return _decode_oid(children[0].value)


def build_rfc3161_request(
    hash_bytes: bytes,
    nonce: Optional[int] = None,
    cert_req: bool = True,
) -> bytes:
    """Construye una estructura ASN.1 DER TimeStampReq conforme a RFC 3161."""
    if len(hash_bytes) != 32:
        raise ValueError(
            f"El hash SHA-256 debe tener exactamente 32 bytes de longitud (recibidos {len(hash_bytes)})."
        )

    hashed_msg_der = b"\x04" + _encode_der_length(len(hash_bytes)) + hash_bytes
    imprint_content = ALGORITHM_IDENTIFIER_SHA256 + hashed_msg_der
    imprint_der = b"\x30" + _encode_der_length(len(imprint_content)) + imprint_content

    version_der = b"\x02\x01\x01"

    if nonce is None:
        nonce = secrets.randbits(63)
    nonce_bytes = nonce.to_bytes(max(1, (nonce.bit_length() + 8) // 8), "big")
    nonce_der = b"\x02" + _encode_der_length(len(nonce_bytes)) + nonce_bytes

    cert_req_der = b"\x01\x01\xff" if cert_req else b""

    body = version_der + imprint_der + nonce_der + cert_req_der
    return b"\x30" + _encode_der_length(len(body)) + body


def request_rfc3161_timestamp(
    hash_bytes: bytes,
    tsa_url: Optional[str] = None,
    timeout: Optional[int] = None,
) -> bytes:
    """Envía una petición TimeStampReq a la TSA configurada y verifica criptográficamente el sello."""
    effective_tsa_url = (
        tsa_url
        if tsa_url is not None
        else getattr(settings, "ARCAMITTE_RFC3161_TSA_URL", "https://timestamp.digicert.com")
    )
    effective_timeout = (
        timeout
        if timeout is not None
        else getattr(settings, "ARCAMITTE_RFC3161_TIMEOUT", 10)
    )

    if not effective_tsa_url:
        raise TimestampingError("No hay una URL de TSA configurada para el sellado de tiempo.")

    from arcamitte.utils import build_hardened_ssl_context, validate_outbound_https_url

    try:
        effective_tsa_url = validate_outbound_https_url(
            effective_tsa_url, service_name="TSA RFC 3161"
        )
    except ValueError as exc:
        raise TimestampingError(str(exc)) from exc

    nonce = secrets.randbits(63)
    req_data = build_rfc3161_request(hash_bytes, nonce=nonce)

    headers = {
        "Content-Type": "application/timestamp-query",
        "User-Agent": "Arcamitte-Crypto-Gateway/1.0",
        "Accept": "application/timestamp-reply",
    }

    req = urllib.request.Request(  # noqa: S310
        url=effective_tsa_url,
        data=req_data,
        headers=headers,
        method="POST",
    )

    ca_bundle = str(getattr(settings, "ARCAMITTE_RFC3161_CA_BUNDLE", "") or "").strip()
    ssl_ctx = build_hardened_ssl_context(ca_bundle=ca_bundle)
    opener = urllib.request.build_opener(
        _NoRedirectHandler(), urllib.request.HTTPSHandler(context=ssl_ctx)
    )
    try:
        with opener.open(req, timeout=effective_timeout) as resp:  # noqa: S310  # nosec B310
            resp_bytes = resp.read(MAX_TSR_RESPONSE_BYTES + 1)
            if len(resp_bytes) > MAX_TSR_RESPONSE_BYTES:
                raise TimestampingError(
                    "La respuesta de la TSA excede el tamaño máximo permitido (1 MiB)."
                )
    except TimestampingError:
        raise
    except urllib.error.HTTPError as exc:
        raise TimestampingError(f"Error HTTP del servidor TSA ({exc.code}): {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise TimestampingError(f"Fallo de conexión de red con la TSA '{effective_tsa_url}': {exc.reason}") from exc
    except Exception as exc:
        raise TimestampingError(f"Error imprevisto al contactar con la TSA: {exc}") from exc

    is_valid, msg = verify_rfc3161_timestamp(resp_bytes, hash_bytes, expected_nonce=nonce)
    if not is_valid:
        raise TimestampingError(f"La respuesta de la TSA no es válida: {msg}")

    logger.info(
        "[RFC3161] Sello de tiempo verificado criptográficamente de '%s' (%d bytes).",
        effective_tsa_url,
        len(resp_bytes),
    )
    return resp_bytes


def _validate_pki_status(status_node: _DerNode) -> Tuple[bool, str]:
    if status_node.tag != 0x30:
        return False, "Cabecera PKIStatusInfo ausente o malformada."
    children = _parse_der_children(status_node.value)
    if not children or children[0].tag != 0x02:
        return False, "Código de estado PKIStatus no es un INTEGER ASN.1."
    status_val = _decode_der_integer(children[0])
    if status_val not in (0, 1):
        status_desc = {
            2: "rejection",
            3: "waiting",
            4: "revocationWarning",
            5: "revocationNotification",
        }.get(status_val, f"desconocido ({status_val})")
        return False, f"La TSA rechazó la solicitud con código: {status_desc}."
    return True, "OK"


def _parse_asn1_generalized_time(raw_bytes: bytes) -> Optional[datetime.datetime]:
    """Parsea un valor ASN.1 GeneralizedTime (UTC, formato YYYYMMDDHHMMSS[.frac]Z)."""
    try:
        text = raw_bytes.decode("ascii").strip()
        if not text.endswith("Z"):
            return None
        core = text[:-1]
        if "." in core:
            main_part, frac_part = core.split(".", 1)
            micro = int((frac_part + "000000")[:6])
        else:
            main_part, micro = core, 0
        if len(main_part) != 14 or not main_part.isdigit():
            return None
        return datetime.datetime(
            int(main_part[0:4]),
            int(main_part[4:6]),
            int(main_part[6:8]),
            int(main_part[8:10]),
            int(main_part[10:12]),
            int(main_part[12:14]),
            micro,
            tzinfo=datetime.timezone.utc,
        )
    except (ValueError, UnicodeDecodeError):
        return None


def _validate_tst_info(
    tst_info_bytes: bytes,
    original_hash: bytes,
    expected_nonce: Optional[int],
) -> Tuple[bool, str, Optional[datetime.datetime]]:
    tst_node, end = _parse_der_node(tst_info_bytes, 0)
    if tst_node.tag != 0x30 or end != len(tst_info_bytes):
        return False, "Estructura TSTInfo DER malformada.", None

    fields = _parse_der_children(tst_node.value)
    if len(fields) < 5:
        return False, "TSTInfo incompleto (faltan campos obligatorios RFC 3161).", None

    imprint_node = fields[2]
    if imprint_node.tag != 0x30:
        return False, "MessageImprint ausente en TSTInfo.", None
    imprint_parts = _parse_der_children(imprint_node.value)
    if len(imprint_parts) != 2 or imprint_parts[1].tag != 0x04:
        return False, "MessageImprint malformado en TSTInfo.", None

    alg_oid = _extract_algorithm_oid(imprint_parts[0])
    if alg_oid not in _HASH_OIDS:
        return False, f"Algoritmo MessageImprint no soportado ({alg_oid}); se requiere SHA-256/384/512.", None

    if not hmac.compare_digest(imprint_parts[1].value, original_hash):
        return False, "La huella digital original no coincide con el MessageImprint del sello.", None

    # Parsear TSTInfo.genTime (fields[4], tag 0x18 GeneralizedTime obligatorio RFC 3161) — ENS mp.info.4
    if fields[4].tag != 0x18:
        return False, "Campo obligatorio genTime (GeneralizedTime) ausente en TSTInfo.", None
    gen_time: Optional[datetime.datetime] = _parse_asn1_generalized_time(fields[4].value)
    if gen_time is None:
        return False, "Campo genTime malformado en TSTInfo.", None
    if expected_nonce is not None:
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        if abs((now_utc - gen_time).total_seconds()) > 600:
            return False, "Deriva temporal excesiva (>10 min) en TSTInfo.genTime de la TSA.", None

    if expected_nonce is not None:
        nonce_matched = False
        for extra in fields[5:]:
            if extra.tag == 0x02:
                if _decode_der_integer(extra) == expected_nonce:
                    nonce_matched = True
                    break
                return False, "El nonce de TSTInfo no coincide con el nonce solicitado.", gen_time
        if not nonce_matched:
            return False, "Nonce ausente en TSTInfo pese a haber sido enviado en la solicitud.", gen_time

    return True, "OK", gen_time


def _verify_signed_attrs(
    signed_attrs_node: _DerNode,
    tst_info_bytes: bytes,
    hash_name: str,
) -> Tuple[bool, bytes, str]:
    """Valida contentType y messageDigest en signedAttrs y retorna bytes DER SET para firma."""
    attrs = _parse_der_children(signed_attrs_node.value)
    has_content_type = False
    has_message_digest = False
    expected_digest = hashlib.new(hash_name, tst_info_bytes).digest()

    for attr in attrs:
        if attr.tag != 0x30:
            return False, b"", "Atributo malformado en signedAttrs."
        parts = _parse_der_children(attr.value)
        if len(parts) != 2 or parts[0].tag != 0x06 or parts[1].tag != 0x31:
            return False, b"", "Par OID/SET inválido en signedAttrs."
        attr_oid = _decode_oid(parts[0].value)
        values = _parse_der_children(parts[1].value)
        if not values:
            continue

        if attr_oid == OID_CONTENT_TYPE:
            if values[0].tag != 0x06 or _decode_oid(values[0].value) != OID_ID_CT_TST_INFO:
                return False, b"", "El atributo signedAttrs.contentType no corresponde a id-ct-TSTInfo."
            has_content_type = True
        elif attr_oid == OID_MESSAGE_DIGEST:
            if values[0].tag != 0x04 or not hmac.compare_digest(values[0].value, expected_digest):
                return False, b"", "El atributo signedAttrs.messageDigest no coincide con TSTInfo."
            has_message_digest = True

    if not has_content_type or not has_message_digest:
        return False, b"", "Faltan atributos obligatorios (contentType/messageDigest) en signedAttrs."

    # RFC 5652 §5.4: re-etiquetar [0] (0xA0) como SET (0x31) para verificar la firma
    data_to_verify = b"\x31" + _encode_der_length(len(signed_attrs_node.value)) + signed_attrs_node.value
    return True, data_to_verify, "OK"


def _verify_public_key_signature(
    cert: x509.Certificate,
    signature: bytes,
    signed_data: bytes,
    hash_alg: hashes.HashAlgorithm,
    sig_alg_oid: str,
) -> bool:
    pub_key = cert.public_key()
    try:
        if isinstance(pub_key, rsa.RSAPublicKey):
            if sig_alg_oid == OID_RSASSA_PSS:
                pub_key.verify(
                    signature,
                    signed_data,
                    padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=padding.PSS.AUTO),
                    hash_alg,
                )
            else:
                pub_key.verify(signature, signed_data, padding.PKCS1v15(), hash_alg)
            return True
        if isinstance(pub_key, ec.EllipticCurvePublicKey):
            pub_key.verify(signature, signed_data, ec.ECDSA(hash_alg))
            return True
        if isinstance(pub_key, ed25519.Ed25519PublicKey):
            pub_key.verify(signature, signed_data)
            return True
    except InvalidSignature:
        return False
    return False


def _is_cert_valid_at(cert: x509.Certificate, reference_time: datetime.datetime) -> bool:
    not_before = getattr(cert, "not_valid_before_utc", None)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_before is None:
        not_before = cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    if not_after is None:
        not_after = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return not_before <= reference_time <= not_after


def _is_ca_certificate(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        return bool(bc.ca)
    except x509.ExtensionNotFound:
        return False


def _has_timestamping_eku(cert: x509.Certificate) -> bool:
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        return ExtendedKeyUsageOID.TIME_STAMPING in eku
    except x509.ExtensionNotFound:
        return False


def _verify_cert_against_trusted_cas(
    signer_cert: x509.Certificate,
    embedded_certs: list[x509.Certificate],
    trusted_ca_pem: bytes,
    reference_time: Optional[datetime.datetime] = None,
) -> Tuple[bool, str]:
    """
    Valida estrictamente la cadena X.509 partiendo desde signer_cert hasta un
    ancla de confianza en trusted_ca_pem (RFC 3161 §2.3 + RFC 5280 + ENS mp.info.4):
    - Vigencia temporal evaluada en genTime (verificación histórica) o instante actual.
    - BasicConstraints(ca=True) y pathLenConstraint en cada emisor/CA.
    - KeyUsage(digital_signature=True) si la extensión está presente.
    - Fortaleza mínima de clave pública RSA >= 2048 bits (CCN-STIC-807).
    - ExtendedKeyUsage id-kp-timeStamping en signer_cert.
    - Verificación criptográfica eslabón por eslabón hasta la raíz de confianza.
    """
    trusted_cas = x509.load_pem_x509_certificates(trusted_ca_pem)
    if not trusted_cas:
        return False, "El bundle de CAs confiables para RFC 3161 está vacío."

    check_time = reference_time or datetime.datetime.now(datetime.timezone.utc)
    if not _is_cert_valid_at(signer_cert, check_time):
        return False, "El certificado firmante de la TSA está caducado o aún no es válido para la fecha del sello."

    pub_key = signer_cert.public_key()
    if isinstance(pub_key, rsa.RSAPublicKey) and pub_key.key_size < 2048:
        return False, "El certificado TSA utiliza una clave RSA inferior a 2048 bits (insegura bajo CCN-STIC-807)."

    try:
        ku = signer_cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.digital_signature:
            return False, "El certificado firmante de la TSA no autoriza KeyUsage.digital_signature."
    except x509.ExtensionNotFound:
        pass

    if not _has_timestamping_eku(signer_cert):
        return (
            False,
            "El certificado firmante de la TSA carece de la extensión ExtendedKeyUsage id-kp-timeStamping (RFC 3161 §2.3).",
        )

    intermediates = [
        c
        for c in embedded_certs
        if c != signer_cert and _is_ca_certificate(c) and _is_cert_valid_at(c, check_time)
    ]
    valid_trusted_cas = [
        ca for ca in trusted_cas if _is_ca_certificate(ca) and _is_cert_valid_at(ca, check_time)
    ]
    if not valid_trusted_cas:
        return False, "No hay CAs de confianza vigentes con BasicConstraints(ca=True) en el bundle RFC 3161."

    # Recorrido de cadena estricto desde signer_cert hacia arriba (máximo 6 saltos) respetando pathLenConstraint
    visited: set[bytes] = set()
    stack: list[Tuple[x509.Certificate, int]] = [(signer_cert, 0)]
    max_depth = 6

    while stack:
        current_cert, depth = stack.pop()
        fp = current_cert.fingerprint(hashes.SHA256())
        if fp in visited:
            continue
        visited.add(fp)

        for ca_cert in valid_trusted_cas:
            if current_cert == ca_cert:
                return True, "OK"
            if current_cert.issuer == ca_cert.subject:
                try:
                    bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
                    if bc.path_length is not None and depth > bc.path_length:
                        continue
                except x509.ExtensionNotFound:
                    pass
                try:
                    current_cert.verify_directly_issued_by(ca_cert)
                    return True, "OK"
                except (ValueError, TypeError, InvalidSignature):
                    continue

        if depth >= max_depth:
            continue

        for inter in intermediates:
            if current_cert.issuer == inter.subject:
                try:
                    bc = inter.extensions.get_extension_for_class(x509.BasicConstraints).value
                    if bc.path_length is not None and depth > bc.path_length:
                        continue
                except x509.ExtensionNotFound:
                    pass
                try:
                    current_cert.verify_directly_issued_by(inter)
                    stack.append((inter, depth + 1))
                except (ValueError, TypeError, InvalidSignature):
                    continue

    return False, "El certificado firmante de la TSA no está emitido por ninguna CA de confianza configurada."


def _find_matching_signer_cert(
    sid_node: _DerNode,
    certs: list[x509.Certificate],
) -> Optional[x509.Certificate]:
    """Resuelve el certificado X.509 correspondiente a SignerIdentifier (IssuerAndSerialNumber o SKI)."""
    if sid_node.tag == 0x30:
        sid_parts = _parse_der_children(sid_node.value)
        if len(sid_parts) == 2 and sid_parts[1].tag == 0x02:
            expected_issuer_der = sid_parts[0].raw
            serial = _decode_der_integer(sid_parts[1])
            for cert in certs:
                if cert.serial_number == serial and cert.issuer.public_bytes() == expected_issuer_der:
                    return cert
        return None
    elif sid_node.tag == 0x80:
        for cert in certs:
            try:
                ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
                if hmac.compare_digest(ski, sid_node.value):
                    return cert
            except x509.ExtensionNotFound:
                continue
        return None
    return None


def _verify_cms_signer_info(
    signer_info: _DerNode,
    tst_info_bytes: bytes,
    certs: list[x509.Certificate],
    trusted_ca_pem: Optional[bytes],
    reference_time: Optional[datetime.datetime] = None,
) -> Tuple[bool, str]:
    if signer_info.tag != 0x30:
        return False, "SignerInfo CMS malformado."
    parts = _parse_der_children(signer_info.value)
    if len(parts) < 5:
        return False, "SignerInfo CMS incompleto."

    sid_node = parts[1]
    digest_oid = _extract_algorithm_oid(parts[2])
    if digest_oid not in _HASH_OIDS:
        return False, f"Algoritmo digest no soportado en SignerInfo ({digest_oid})."
    hash_cls, hash_name = _HASH_OIDS[digest_oid]

    idx = 3
    signed_attrs_node: Optional[_DerNode] = None
    if parts[idx].tag == 0xA0:
        signed_attrs_node = parts[idx]
        idx += 1

    if idx + 1 >= len(parts):
        return False, "Firma ausente en SignerInfo CMS."

    sig_alg_oid = _extract_algorithm_oid(parts[idx])
    sig_node = parts[idx + 1]
    if sig_node.tag != 0x04 or not sig_node.value:
        return False, "Valor de firma OCTET STRING inválido en SignerInfo CMS."

    if signed_attrs_node is not None:
        ok_attrs, data_to_verify, err_attrs = _verify_signed_attrs(
            signed_attrs_node, tst_info_bytes, hash_name
        )
        if not ok_attrs:
            return False, err_attrs
    else:
        data_to_verify = tst_info_bytes

    signer_cert = _find_matching_signer_cert(sid_node, certs)
    if signer_cert is None:
        return False, "Certificado X.509 firmante de la TSA ausente en SignedData."

    if not _verify_public_key_signature(
        signer_cert, sig_node.value, data_to_verify, hash_cls(), sig_alg_oid
    ):
        return False, "Firma criptográfica CMS/PKCS#7 de la TSA inválida."

    if trusted_ca_pem:
        return _verify_cert_against_trusted_cas(
            signer_cert, certs, trusted_ca_pem, reference_time=reference_time
        )

    if not getattr(settings, "DEBUG", False):
        return (
            False,
            "ARCAMITTE_RFC3161_CA_BUNDLE es obligatorio en producción para verificar la cadena de confianza de la TSA.",
        )

    return True, "OK"


def _load_configured_ca_pem(trusted_ca_pem: Optional[bytes]) -> Optional[bytes]:
    if trusted_ca_pem is not None:
        return trusted_ca_pem
    ca_path_str = getattr(settings, "ARCAMITTE_RFC3161_CA_BUNDLE", "")
    if not ca_path_str:
        return None
    ca_path = Path(ca_path_str)
    if not ca_path.is_file():
        raise TimestampingError(f"No se encontró el archivo CA bundle RFC 3161: {ca_path}")
    return ca_path.read_bytes()


def verify_rfc3161_timestamp(
    tsr_bytes: bytes,
    original_hash: bytes,
    expected_nonce: Optional[int] = None,
    trusted_ca_pem: Optional[bytes] = None,
) -> Tuple[bool, str]:
    """
    Verifica criptográficamente una respuesta RFC 3161 TimeStampResp completa:
    1. PKIStatusInfo == granted (0) o grantedWithMods (1).
    2. ContentInfo CMS SignedData + EncapsulatedContentInfo (id-ct-TSTInfo).
    3. TSTInfo.messageImprint (SHA-256 == original_hash) y nonce opcional.
    4. Firma criptográfica real CMS/PKCS#7 contra el certificado X.509 de la TSA
       (y opcionalmente cadena contra ARCAMITTE_RFC3161_CA_BUNDLE).
    """
    if not tsr_bytes or len(tsr_bytes) < 5:
        return False, "Respuesta TSR demasiado corta o vacía."
    if tsr_bytes[0] != 0x30:
        return False, "La respuesta no es una secuencia ASN.1 DER válida."

    try:
        outer, end = _parse_der_node(tsr_bytes, 0)
        if end != len(tsr_bytes):
            return False, "Bytes residuales al final de TimeStampResp."

        top_fields = _parse_der_children(outer.value)
        if not top_fields:
            return False, "TimeStampResp vacío."

        ok_status, status_msg = _validate_pki_status(top_fields[0])
        if not ok_status:
            return False, status_msg

        if len(top_fields) < 2 or top_fields[1].tag != 0x30:
            return False, "Token CMS TimeStampToken ausente en la respuesta TSA."

        ci_parts = _parse_der_children(top_fields[1].value)
        if len(ci_parts) < 2 or ci_parts[0].tag != 0x06 or _decode_oid(ci_parts[0].value) != OID_SIGNED_DATA:
            return False, "ContentInfo no corresponde a CMS SignedData."
        if ci_parts[1].tag != 0xA0:
            return False, "Contenido explícito [0] ausente en ContentInfo."

        sd_node, _ = _parse_der_node(ci_parts[1].value, 0)
        if sd_node.tag != 0x30:
            return False, "Estructura SignedData inválida."

        sd_parts = _parse_der_children(sd_node.value)
        if len(sd_parts) < 4:
            return False, "SignedData CMS incompleto."

        encap_parts = _parse_der_children(sd_parts[2].value)
        if (
            len(encap_parts) < 2
            or encap_parts[0].tag != 0x06
            or _decode_oid(encap_parts[0].value) != OID_ID_CT_TST_INFO
        ):
            return False, "encapContentInfo no corresponde a id-ct-TSTInfo."
        if encap_parts[1].tag != 0xA0:
            return False, "eContent ausente en encapContentInfo."

        econtent_octet, _ = _parse_der_node(encap_parts[1].value, 0)
        if econtent_octet.tag != 0x04:
            return False, "eContent debe ser OCTET STRING conteniendo TSTInfo DER."
        tst_info_bytes = econtent_octet.value

        ok_tst, tst_msg, gen_time = _validate_tst_info(
            tst_info_bytes, original_hash, expected_nonce
        )
        if not ok_tst:
            return False, tst_msg

        certs: list[x509.Certificate] = []
        signer_infos_node: Optional[_DerNode] = None
        for part in sd_parts[3:]:
            if part.tag == 0xA0:
                for cert_node in _parse_der_children(part.value):
                    certs.append(x509.load_der_x509_certificate(cert_node.raw))
            elif part.tag == 0x31:
                signer_infos_node = part

        if signer_infos_node is None:
            return False, "SET signerInfos ausente en SignedData."
        signer_infos = _parse_der_children(signer_infos_node.value)
        if not signer_infos:
            return False, "SignedData no contiene ningún SignerInfo."

        effective_ca_pem = _load_configured_ca_pem(trusted_ca_pem)
        ok_sig, sig_msg = _verify_cms_signer_info(
            signer_infos[0],
            tst_info_bytes,
            certs,
            effective_ca_pem,
            reference_time=gen_time,
        )
        if not ok_sig:
            return False, sig_msg

        return True, "Sello de tiempo RFC 3161 válido y firma CMS verificada."

    except TimestampingError as exc:
        return False, str(exc)
    except Exception as exc:
        return False, f"Error al validar criptográficamente el acuse TSA: {exc}"


def token_to_base64(tsr_bytes: bytes) -> str:
    """Convierte los bytes del token TSA a representación Base64 para almacenamiento en BD."""
    return base64.b64encode(tsr_bytes).decode("ascii")


def token_from_base64(b64_str: str) -> bytes:
    """Decodifica un token TSA almacenado en Base64 a bytes DER."""
    return base64.b64decode(b64_str.encode("ascii"))
