"""
Módulo Criptográfico de Cifrado Autenticado en Streaming (AES-256-GCM / ARCA1).

Formato binario autenticado ARCA1:
- Cabecera fija (17 bytes):
    * magic (5 bytes): b"ARCA1"
    * chunk_size (uint32 BE, 4 bytes): tamaño máximo de bloque en claro (4 KiB .. 4 MiB)
    * nonce_prefix (8 bytes): entropía CSPRNG única por documento
- Secuencia de bloques autenticados (i = 0, 1, ..., N-1):
    * ct_len (uint32 BE, 4 bytes): longitud del bloque cifrado (incluyendo tag GCM de 16 bytes)
    * ct (ct_len bytes): AES-256-GCM(key=DEK_32B, nonce=nonce_prefix || uint32_BE(i),
                         plaintext=chunk_i, aad=b"ARCA1" || uint32_BE(chunk_size) || uint32_BE(i) || uint8(is_final))

Propiedades de seguridad:
- Confidencialidad e integridad AEAD con claves simétricas de 256 bits (NIST SP 800-38D).
- Protección criptográfica contra reordenamiento, duplicación, inserción y truncamiento de bloques
  mediante índice de bloque y bandera is_final vinculados en el AAD.
- Uso de memoria constante O(chunk_size) durante cifrado y descifrado de archivos grandes.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import secrets
import struct
import tempfile
from collections.abc import Iterator, Sequence
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEK_V2_PREFIX: bytes = b"ARCA_KEK_V2:"
KEK_V2_NONCE_LEN: int = 12
KEK_V2_HKDF_INFO: bytes = b"arcamitte-kek-v2-aes256gcm"

MAGIC_HEADER: bytes = b"ARCA1"
DEK_LENGTH_BYTES: int = 32
NONCE_PREFIX_LENGTH: int = 8
GCM_TAG_LENGTH: int = 16
DEFAULT_CHUNK_SIZE: int = 64 * 1024
MIN_CHUNK_SIZE: int = 4 * 1024
MAX_CHUNK_SIZE: int = 4 * 1024 * 1024
DEFAULT_SPOOL_MAX_BYTES: int = 2 * 1024 * 1024
MAX_CHUNK_INDEX: int = 0xFFFFFFFF

HEADER_STRUCT = struct.Struct(">5sI8s")
CHUNK_LEN_STRUCT = struct.Struct(">I")
CHUNK_INDEX_STRUCT = struct.Struct(">I")
AAD_STRUCT = struct.Struct(">5sIIB")


class ArcamitteCryptoError(Exception):
    """Excepción para fallos de formato, clave o autenticación AES-256-GCM."""


class SecureSpooledTemporaryFile(tempfile.SpooledTemporaryFile[bytes]):
    """
    SpooledTemporaryFile que sanitiza físicamente el archivo temporal en disco
    (sobrescritura con os.urandom + fsync + truncate(0)) al cerrarse si el flujo
    superó max_size y volcó a disco (ENS mp.si.5 / NIST SP 800-88).
    """

    def _shred_rolled_file(self) -> None:
        if not getattr(self, "_rolled", False):
            return
        file_obj = getattr(self, "_file", None)
        if file_obj is None or getattr(file_obj, "closed", True):
            return
        try:
            file_obj.seek(0, os.SEEK_END)
            size = file_obj.tell()
            if size > 0:
                file_obj.seek(0)
                remaining = size
                while remaining > 0:
                    chunk = min(65536, remaining)
                    file_obj.write(os.urandom(chunk))
                    remaining -= chunk
                file_obj.flush()
                os.fsync(file_obj.fileno())
                file_obj.seek(0)
                file_obj.truncate(0)
                file_obj.flush()
                os.fsync(file_obj.fileno())
        except OSError:
            pass

    def close(self) -> None:
        self._shred_rolled_file()
        super().close()


def generate_master_key() -> str:
    """Genera una clave maestra simétrica CSPRNG de 256 bits (32 bytes en base64 url-safe)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def validate_master_key(raw_key: str | bytes) -> str:
    """Valida que una clave maestra codifique exactamente 32 bytes (256 bits) en base64 url-safe."""
    if isinstance(raw_key, str):
        raw_str = raw_key.strip()
        try:
            raw_bytes = raw_str.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ArcamitteCryptoError("La clave maestra contiene caracteres no ASCII.") from exc
    elif isinstance(raw_key, bytes):
        raw_bytes = raw_key.strip()
        try:
            raw_str = raw_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ArcamitteCryptoError("La clave maestra contiene bytes no ASCII.") from exc
    else:
        raise ArcamitteCryptoError("La clave maestra debe ser str o bytes.")

    try:
        decoded = base64.urlsafe_b64decode(raw_bytes)
    except Exception as exc:
        raise ArcamitteCryptoError("La clave maestra no es base64 url-safe válida.") from exc

    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded) != raw_bytes:
        raise ArcamitteCryptoError(
            "La clave maestra debe codificar exactamente 32 bytes (256 bits) en base64 url-safe."
        )
    return raw_str


def _derive_aes256_kek(raw_master_key: str) -> bytes:
    """
    Deriva una clave simétrica AES-256 (32 bytes íntegros) mediante HKDF-SHA256
    a partir de una clave maestra de 32 bytes base64 url-safe (CCN-STIC-807 Nivel ALTO).
    """
    clean_key = validate_master_key(raw_master_key)
    raw_material = base64.urlsafe_b64decode(clean_key.encode("ascii"))
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEK_V2_HKDF_INFO,
    )
    return hkdf.derive(raw_material)


class ArcamitteKeyring:
    """
    Llavero maestro de envoltura de claves (KEK) conforme a CCN-STIC-807 Nivel ALTO (ENS op.exp.11):
    Cifra, descifra y rota todos los secretos (DEKs, secretos TOTP, cargas Outbox) exclusivamente
    con AES-256-GCM autenticado (formato prefijado 'ARCA_KEK_V2:').
    """

    def __init__(self, key_strings: Sequence[str]) -> None:
        if not key_strings:
            raise ArcamitteCryptoError("El llavero maestro no puede estar vacío.")
        self._aes_keys: list[tuple[bytes, AESGCM]] = []
        for raw_key in key_strings:
            derived = _derive_aes256_kek(raw_key)
            key_id = hashlib.sha256(derived).digest()[:4]
            self._aes_keys.append((key_id, AESGCM(derived)))

    def encrypt(self, data: bytes, *, context: bytes = b"default") -> bytes:
        """Cifra un secreto en AES-256-GCM usando la clave primaria del llavero."""
        key_id, aesgcm = self._aes_keys[0]
        nonce = secrets.token_bytes(KEK_V2_NONCE_LEN)
        aad = KEK_V2_PREFIX + key_id + context
        ct = aesgcm.encrypt(nonce, data, aad)
        packed = base64.urlsafe_b64encode(key_id + nonce + ct)
        return KEK_V2_PREFIX + packed

    def decrypt(self, token: bytes, *, context: bytes = b"default") -> bytes:
        """Descifra un token ARCA_KEK_V2 (AES-256-GCM) probando el llavero completo."""
        if not token.startswith(KEK_V2_PREFIX):
            raise ArcamitteCryptoError(
                "Formato de token KEK no soportado: se requiere prefijo ARCA_KEK_V2: (AES-256-GCM)."
            )
        try:
            raw = base64.urlsafe_b64decode(token[len(KEK_V2_PREFIX) :])
        except Exception as exc:
            raise ArcamitteCryptoError("Token ARCA_KEK_V2 malformado.") from exc
        if len(raw) < 4 + KEK_V2_NONCE_LEN + GCM_TAG_LENGTH:
            raise ArcamitteCryptoError("Token ARCA_KEK_V2 truncado.")
        token_key_id = raw[:4]
        nonce = raw[4 : 4 + KEK_V2_NONCE_LEN]
        ct = raw[4 + KEK_V2_NONCE_LEN :]
        # Probar primero las claves cuyo key_id coincide y luego el resto por robustez
        ordered = [pair for pair in self._aes_keys if pair[0] == token_key_id] + [
            pair for pair in self._aes_keys if pair[0] != token_key_id
        ]
        for key_id, aesgcm in ordered:
            try:
                return aesgcm.decrypt(nonce, ct, KEK_V2_PREFIX + key_id + context)
            except InvalidTag:
                continue
        raise ArcamitteCryptoError(
            "Ninguna clave del llavero pudo autenticar el token ARCA_KEK_V2."
        )

    def rotate(self, token: bytes, *, context: bytes = b"default") -> bytes:
        """Descifra y recifra con la clave primaria activa en AES-256-GCM."""
        plaintext = self.decrypt(token, context=context)
        return self.encrypt(plaintext, context=context)


def sign_audit_payload(payload_bytes: bytes, private_key_pem: bytes) -> tuple[str, str, str]:
    """
    Genera un sello/firma electrónica criptográfica sobre un volcado o recibo de auditoría
    (ENS mp.info.3). Soporta claves Ed25519, ECDSA (P-256/P-384/P-521) y RSA-PSS (SHA-256).
    Retorna (signature_b64, algorithm_name, public_key_sha256_fingerprint).
    """
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    pub_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint = hashlib.sha256(pub_der).hexdigest()

    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        sig = private_key.sign(payload_bytes)
        alg = "Ed25519"
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        sig = private_key.sign(payload_bytes, ec.ECDSA(hashes.SHA384()))
        alg = f"ECDSA-{private_key.curve.name}-SHA384"
    elif isinstance(private_key, rsa.RSAPrivateKey):
        if private_key.key_size < 2048:
            raise ArcamitteCryptoError("Clave RSA de firma electrónica inferior a 2048 bits.")
        sig = private_key.sign(
            payload_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        alg = f"RSA-PSS-{private_key.key_size}-SHA256"
    else:
        raise ArcamitteCryptoError("Algoritmo de clave privada no soportado para firma de auditoría.")

    return base64.b64encode(sig).decode("ascii"), alg, fingerprint


def verify_audit_signature(
    payload_bytes: bytes,
    signature_b64: str,
    public_key_pem: bytes,
    expected_fingerprint: str = "",
) -> bool:
    """Verifica criptográficamente un sello electrónico de auditoría (ENS mp.info.3)."""
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
        pub_der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        actual_fp = hashlib.sha256(pub_der).hexdigest()
        if expected_fingerprint and not secrets.compare_digest(actual_fp, expected_fingerprint):
            return False
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(sig_bytes, payload_bytes)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(sig_bytes, payload_bytes, ec.ECDSA(hashes.SHA384()))
        elif isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                sig_bytes,
                payload_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        else:
            return False
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def generate_dek() -> bytes:
    """Genera una clave simétrica efímera DEK de 256 bits (32 bytes) mediante CSPRNG."""
    return secrets.token_bytes(DEK_LENGTH_BYTES)


def validate_dek(dek: bytes) -> None:
    """Valida que la DEK sea una secuencia binaria exacta de 32 bytes (256 bits)."""
    if not isinstance(dek, (bytes, bytearray)) or len(dek) != DEK_LENGTH_BYTES:
        raise ArcamitteCryptoError(
            f"La DEK AES-256-GCM debe tener exactamente {DEK_LENGTH_BYTES} bytes."
        )


def _read_exact(stream: Any, num_bytes: int) -> bytes:
    """Lee exactamente num_bytes de un stream (o menos solo si alcanza EOF)."""
    chunks: list[bytes] = []
    remaining = num_bytes
    while remaining > 0:
        piece = stream.read(remaining)
        if not piece:
            break
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def _build_chunk_nonce(nonce_prefix: bytes, chunk_index: int) -> bytes:
    if chunk_index > MAX_CHUNK_INDEX:
        raise ArcamitteCryptoError("El flujo excede el límite máximo de bloques AES-GCM.")
    return nonce_prefix + CHUNK_INDEX_STRUCT.pack(chunk_index)


def _build_chunk_aad(chunk_index: int, is_final: bool, chunk_size: int = DEFAULT_CHUNK_SIZE) -> bytes:
    return AAD_STRUCT.pack(MAGIC_HEADER, chunk_size, chunk_index, 1 if is_final else 0)


def encrypt_stream(
    input_stream: Any,
    output_stream: BinaryIO,
    dek: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> int:
    """
    Cifra un flujo binario en streaming usando AES-256-GCM por bloques (formato ARCA1).
    Retorna el total de bytes escritos en output_stream.
    """
    validate_dek(dek)
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ArcamitteCryptoError(
            f"chunk_size debe estar entre {MIN_CHUNK_SIZE} y {MAX_CHUNK_SIZE} bytes."
        )

    if hasattr(input_stream, "seek"):
        input_stream.seek(0)

    aesgcm = AESGCM(bytes(dek))
    nonce_prefix = secrets.token_bytes(NONCE_PREFIX_LENGTH)
    header = HEADER_STRUCT.pack(MAGIC_HEADER, chunk_size, nonce_prefix)
    output_stream.write(header)
    total_written = len(header)

    current_chunk = _read_exact(input_stream, chunk_size)
    chunk_index = 0

    if not current_chunk:
        # Archivo vacío: emitir un bloque final autenticado de 0 bytes
        nonce = _build_chunk_nonce(nonce_prefix, 0)
        aad = _build_chunk_aad(0, is_final=True, chunk_size=chunk_size)
        ct = aesgcm.encrypt(nonce, b"", aad)
        output_stream.write(CHUNK_LEN_STRUCT.pack(len(ct)))
        output_stream.write(ct)
        return total_written + CHUNK_LEN_STRUCT.size + len(ct)

    while True:
        next_chunk = _read_exact(input_stream, chunk_size)
        is_final = len(next_chunk) == 0
        nonce = _build_chunk_nonce(nonce_prefix, chunk_index)
        aad = _build_chunk_aad(chunk_index, is_final=is_final, chunk_size=chunk_size)
        ct = aesgcm.encrypt(nonce, current_chunk, aad)
        output_stream.write(CHUNK_LEN_STRUCT.pack(len(ct)))
        output_stream.write(ct)
        total_written += CHUNK_LEN_STRUCT.size + len(ct)

        if is_final:
            break
        current_chunk = next_chunk
        chunk_index += 1

    return total_written


def encrypt_stream_to_spooled_file(
    input_stream: Any,
    dek: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_in_memory: int = DEFAULT_SPOOL_MAX_BYTES,
) -> SecureSpooledTemporaryFile:
    """
    Cifra input_stream en streaming hacia un SecureSpooledTemporaryFile acotado en RAM.
    El llamador es responsable de cerrar el archivo devuelto (p.ej. con 'with').
    """
    spooled = SecureSpooledTemporaryFile(max_size=max_in_memory)
    try:
        encrypt_stream(input_stream, spooled, dek=dek, chunk_size=chunk_size)  # type: ignore[arg-type]
        spooled.seek(0)
        return spooled
    except Exception:
        spooled.close()
        raise


def iter_decrypt_stream(input_stream: Any, dek: bytes) -> Iterator[bytes]:
    """
    Descifra y autentica en streaming un flujo en formato ARCA1 (AES-256-GCM por bloques).
    Detecta manipulación, reordenamiento, inyección y truncamiento silencioso de bloques.
    """
    validate_dek(dek)
    if hasattr(input_stream, "seek"):
        input_stream.seek(0)

    raw_header = _read_exact(input_stream, HEADER_STRUCT.size)
    if len(raw_header) != HEADER_STRUCT.size:
        raise ArcamitteCryptoError("Cabecera ARCA1 incompleta o flujo demasiado corto.")

    magic, chunk_size, nonce_prefix = HEADER_STRUCT.unpack(raw_header)
    if magic != MAGIC_HEADER:
        raise ArcamitteCryptoError("Formato binario inválido: cabecera mágica ARCA1 ausente.")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ArcamitteCryptoError("Tamaño de bloque declarado en cabecera ARCA1 fuera de rango.")

    aesgcm = AESGCM(bytes(dek))
    max_ct_len = chunk_size + GCM_TAG_LENGTH
    chunk_index = 0

    len_bytes = _read_exact(input_stream, CHUNK_LEN_STRUCT.size)
    if len(len_bytes) != CHUNK_LEN_STRUCT.size:
        raise ArcamitteCryptoError("Flujo ARCA1 vacío o truncado tras la cabecera.")

    while True:
        (ct_len,) = CHUNK_LEN_STRUCT.unpack(len_bytes)
        if not (GCM_TAG_LENGTH <= ct_len <= max_ct_len):
            raise ArcamitteCryptoError("Longitud de bloque cifrado ARCA1 inválida.")

        ct_chunk = _read_exact(input_stream, ct_len)
        if len(ct_chunk) != ct_len:
            raise ArcamitteCryptoError("Bloque cifrado ARCA1 truncado inesperadamente.")

        next_len_bytes = _read_exact(input_stream, CHUNK_LEN_STRUCT.size)
        if 0 < len(next_len_bytes) < CHUNK_LEN_STRUCT.size:
            raise ArcamitteCryptoError("Bytes residuales o bloque truncado al final del flujo ARCA1.")

        is_final = len(next_len_bytes) == 0
        nonce = _build_chunk_nonce(nonce_prefix, chunk_index)
        aad = _build_chunk_aad(chunk_index, is_final=is_final, chunk_size=chunk_size)

        try:
            plaintext = aesgcm.decrypt(nonce, ct_chunk, aad)
        except InvalidTag as exc:
            raise ArcamitteCryptoError(
                f"Fallo de autenticación AES-256-GCM en bloque #{chunk_index}."
            ) from exc

        yield plaintext

        if is_final:
            break
        len_bytes = next_len_bytes
        chunk_index += 1


def decrypt_stream_to_spooled_file(
    input_stream: Any,
    dek: bytes,
    max_in_memory: int = DEFAULT_SPOOL_MAX_BYTES,
) -> SecureSpooledTemporaryFile:
    """
    Autentica y descifra todos los bloques de un flujo ARCA1 hacia un SecureSpooledTemporaryFile.
    Si falla la autenticación de cualquier bloque, cierra y sobrescribe el archivo temporal
    sin exponer texto plano parcial.
    """
    spooled = SecureSpooledTemporaryFile(max_size=max_in_memory)
    try:
        for chunk in iter_decrypt_stream(input_stream, dek=dek):
            spooled.write(chunk)
        spooled.seek(0)
        return spooled
    except Exception:
        spooled.close()
        raise


def decrypt_stream_to_bytes(input_stream: Any, dek: bytes) -> bytes:
    """Descifra un flujo ARCA1 completo a bytes en memoria (p.ej. para watermark PDF)."""
    buf = io.BytesIO()
    for chunk in iter_decrypt_stream(input_stream, dek=dek):
        buf.write(chunk)
    return buf.getvalue()
