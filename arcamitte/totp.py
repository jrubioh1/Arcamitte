"""
Módulo de Autenticación Multifactor Nativa (2FA / TOTP - RFC 6238 / RFC 4226).

Proporciona generación de secretos de 256 bits, validación de códigos temporales de 6 dígitos
con ventana de deriva, generación de códigos de rescate (scratch codes) con hash salteado (Scrypt/PBKDF2)
y renderizado de códigos QR en formato SVG Data URI (ENS op.acc.6 / NIST SP 800-63B AAL2).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse
from typing import Tuple

import segno


def generate_totp_secret(num_bytes: int = 32) -> str:
    """
    Genera un secreto criptográficamente seguro de 256 bits (32 bytes, recomendado por
    RFC 6238 y CCN-STIC-807 para HMAC-SHA256) codificado en Base32 estándar sin padding.
    """
    random_bytes = secrets.token_bytes(num_bytes)
    # Base32 estándar sin padding para compatibilidad con todas las aplicaciones
    return base64.b32encode(random_bytes).decode("ascii").replace("=", "")


def _normalize_b32_secret(secret: str) -> bytes:
    """Normaliza y decodifica un secreto Base32 añadiendo el padding si es necesario."""
    clean_secret = secret.strip().replace(" ", "").upper()
    missing_padding = (8 - len(clean_secret) % 8) % 8
    clean_secret += "=" * missing_padding
    return base64.b32decode(clean_secret, casefold=True)


def get_totp_uri(
    secret: str,
    username: str,
    issuer: str = "Arcamitte",
) -> str:
    """
    Construye la URI canónica 'otpauth://totp/...' compatible con Google Authenticator,
    Microsoft Authenticator, Aegis, FreeOTP, Bitwarden y 1Password.
    """
    clean_secret = secret.strip().replace(" ", "").upper()
    label = f"{issuer}:{username}"
    encoded_label = urllib.parse.quote(label)
    params = {
        "secret": clean_secret,
        "issuer": issuer,
        "algorithm": "SHA256",
        "digits": "6",
        "period": "30",
    }
    return f"otpauth://totp/{encoded_label}?{urllib.parse.urlencode(params)}"


def generate_totp_code(
    secret: str,
    timestamp: int | None = None,
    interval: int = 30,
    digits: int = 6,
) -> str:
    """
    Calcula el código TOTP en un instante temporal según RFC 6238 / RFC 4226 con HMAC-SHA256.
    """
    current_time = int(time.time()) if timestamp is None else timestamp
    counter = current_time // interval

    key_bytes = _normalize_b32_secret(secret)
    msg_bytes = struct.pack(">Q", counter)

    hmac_digest = hmac.new(key_bytes, msg_bytes, hashlib.sha256).digest()
    offset = hmac_digest[-1] & 0x0F
    truncated_hash = (
        struct.unpack(">I", hmac_digest[offset : offset + 4])[0] & 0x7FFFFFFF
    )
    modulo = 10**digits
    code = truncated_hash % modulo
    return f"{code:0{digits}d}"


def verify_totp_code_with_counter(
    secret: str,
    code: str,
    window: int = 1,
    interval: int = 30,
    timestamp: int | None = None,
) -> Tuple[bool, int | None]:
    """
    Verifica un código TOTP en tiempo constante contra una ventana de deriva
    (por defecto +/- 1 intervalo) y retorna (es_valido, contador_aceptado) para
    permitir protección anti-replay conforme a RFC 6238 §5.2.
    """
    if not secret or not code:
        return False, None

    clean_code = code.strip().replace(" ", "").replace("-", "")
    if len(clean_code) not in (6, 8) or not clean_code.isdigit():
        return False, None

    current_time = int(time.time()) if timestamp is None else timestamp
    current_counter = current_time // interval

    try:
        key_bytes = _normalize_b32_secret(secret)
    except Exception:
        return False, None

    digits = len(clean_code)
    modulo = 10**digits

    for step in range(-window, window + 1):
        counter = current_counter + step
        msg_bytes = struct.pack(">Q", counter)
        hmac_digest = hmac.new(key_bytes, msg_bytes, hashlib.sha256).digest()
        offset = hmac_digest[-1] & 0x0F
        truncated_hash = (
            struct.unpack(">I", hmac_digest[offset : offset + 4])[0] & 0x7FFFFFFF
        )
        candidate = f"{(truncated_hash % modulo):0{digits}d}"

        if hmac.compare_digest(candidate, clean_code):
            return True, counter

    return False, None


def verify_totp_code(
    secret: str,
    code: str,
    window: int = 1,
    interval: int = 30,
    timestamp: int | None = None,
) -> bool:
    """
    Verifica un código TOTP en tiempo constante contra una ventana de deriva (por defecto +/- 1 intervalo).
    """
    is_valid, _ = verify_totp_code_with_counter(
        secret=secret,
        code=code,
        window=window,
        interval=interval,
        timestamp=timestamp,
    )
    return is_valid


def normalize_scratch_code(code: str) -> str:
    """Normaliza un código de rescate eliminando espacios, guiones y convirtiendo a mayúsculas."""
    return code.strip().replace(" ", "").replace("-", "").upper()


def hash_scratch_code(code: str) -> str:
    """
    Calcula un hash salteado PBKDF2-SHA256 seguro de un código de rescate normalizado
    (protege frente a fuerza bruta offline en GPU ante una fuga de base de datos).
    """
    from django.contrib.auth.hashers import make_password

    clean = normalize_scratch_code(code)
    return make_password(clean)


def verify_scratch_code(candidate_code: str, stored_hash: str) -> bool:
    """
    Verifica un código de rescate contra su hash almacenado en tiempo constante.
    Soporta hashes salteados PBKDF2/Django (formato actual) y hashes hex SHA-256 heredados.
    """
    from django.contrib.auth.hashers import check_password

    clean = normalize_scratch_code(candidate_code)
    if not clean or not stored_hash:
        return False
    if "$" in stored_hash:
        return bool(check_password(clean, stored_hash))
    # Compatibilidad con hashes SHA-256 heredados de 64 caracteres hex
    legacy_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy_hash, stored_hash)


def generate_scratch_codes(count: int = 8) -> Tuple[list[str], list[str]]:
    """
    Genera códigos de rescate unívocos de 80 bits de entropía (32^16) en formato
    XXXX-XXXX-XXXX-XXXX.
    Retorna una tupla: (códigos_en_claro_para_el_usuario, hashes_salteados_para_bd).
    """
    alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"  # Excluye 0, O, 1, I para evitar ambigüedades
    plain_codes: list[str] = []
    hashed_codes: list[str] = []

    for _ in range(count):
        groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4)]
        code_str = "-".join(groups)
        plain_codes.append(code_str)
        hashed_codes.append(hash_scratch_code(code_str))

    return plain_codes, hashed_codes


def generate_qr_svg_data_uri(uri: str) -> str:
    """
    Genera un Data URI con la imagen vectorial SVG del código QR
    para su inclusión segura en plantillas HTML (<img src='data:image/svg+xml...'>).
    """
    qr = segno.make(uri, error="m")
    return qr.svg_data_uri(scale=4)
