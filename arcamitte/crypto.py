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
                         plaintext=chunk_i, aad=b"ARCA1" || uint32_BE(i) || uint8(is_final))

Propiedades de seguridad:
- Confidencialidad e integridad AEAD con claves simétricas de 256 bits (NIST SP 800-38D).
- Protección criptográfica contra reordenamiento, duplicación, inserción y truncamiento de bloques
  mediante índice de bloque y bandera is_final vinculados en el AAD.
- Uso de memoria constante O(chunk_size) durante cifrado y descifrado de archivos grandes.
"""

from __future__ import annotations

import io
import secrets
import struct
import tempfile
from collections.abc import Iterator
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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
) -> tempfile.SpooledTemporaryFile[bytes]:
    """
    Cifra input_stream en streaming hacia un SpooledTemporaryFile acotado en RAM.
    El llamador es responsable de cerrar el archivo devuelto (p.ej. con 'with').
    """
    spooled: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(
        max_size=max_in_memory
    )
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
) -> tempfile.SpooledTemporaryFile[bytes]:
    """
    Autentica y descifra todos los bloques de un flujo ARCA1 hacia un SpooledTemporaryFile.
    Si falla la autenticación de cualquier bloque, cierra y descarta el archivo temporal
    sin exponer texto plano parcial.
    """
    spooled: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(
        max_size=max_in_memory
    )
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
