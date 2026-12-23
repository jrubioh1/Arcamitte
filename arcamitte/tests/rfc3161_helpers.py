from __future__ import annotations

import datetime
import hashlib
from typing import Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from arcamitte.timestamping import (
    ALGORITHM_IDENTIFIER_SHA256,
    _encode_der_length,
    _parse_der_children,
    _parse_der_node,
)


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _encode_der_length(len(value)) + value


def _der_int(value: int) -> bytes:
    if value == 0:
        return _der_tlv(0x02, b"\x00")
    length = (value.bit_length() + 8) // 8
    return _der_tlv(0x02, value.to_bytes(length, "big", signed=True))


def _der_oid(oid_str: str) -> bytes:
    parts = [int(p) for p in oid_str.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
            continue
        encoded: list[int] = []
        v = arc
        while v > 0:
            encoded.append(v & 0x7F)
            v >>= 7
        encoded.reverse()
        for idx, b in enumerate(encoded):
            out.append(b | 0x80 if idx < len(encoded) - 1 else b)
    return _der_tlv(0x06, bytes(out))


_CACHED_TSA_MATERIAL: Optional[
    Tuple[rsa.RSAPrivateKey, x509.Certificate, x509.Certificate, bytes]
] = None


def get_test_tsa_pki() -> Tuple[rsa.RSAPrivateKey, x509.Certificate, x509.Certificate, bytes]:
    """Genera (y cachea en memoria de tests) una CA raíz y un certificado TSA firmado por ella."""
    global _CACHED_TSA_MATERIAL
    if _CACHED_TSA_MATERIAL is not None:
        return _CACHED_TSA_MATERIAL

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Arcamitte Test Root CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tsa_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Arcamitte Test TSA")])
    tsa_cert = (
        x509.CertificateBuilder()
        .subject_name(tsa_name)
        .issuer_name(ca_name)
        .public_key(tsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    _CACHED_TSA_MATERIAL = (tsa_key, tsa_cert, ca_cert, ca_pem)
    return _CACHED_TSA_MATERIAL


def extract_hash_and_nonce_from_tsq(tsq_der: bytes) -> Tuple[bytes, Optional[int]]:
    """Extrae (sha256_hash, nonce) de una TimeStampReq ASN.1 DER."""
    outer, _ = _parse_der_node(tsq_der, 0)
    parts = _parse_der_children(outer.value)
    imprint_parts = _parse_der_children(parts[1].value)
    hash_bytes = imprint_parts[1].value
    nonce: Optional[int] = None
    for extra in parts[2:]:
        if extra.tag == 0x02:
            nonce = int.from_bytes(extra.value, "big", signed=True)
            break
    return hash_bytes, nonce


def build_signed_tsr_bytes(
    hash_bytes: bytes,
    status: int = 0,
    nonce: Optional[int] = None,
    tamper_signature: bool = False,
    tsa_key: Optional[rsa.RSAPrivateKey] = None,
    tsa_cert: Optional[x509.Certificate] = None,
    gen_time: Optional[datetime.datetime] = None,
) -> bytes:
    """Construye un TimeStampResp RFC 3161 real con firma CMS/PKCS#7 criptográficamente válida."""
    pki_status_info = _der_tlv(0x30, _der_int(status))
    if status not in (0, 1):
        return _der_tlv(0x30, pki_status_info)

    default_key, default_cert, _, _ = get_test_tsa_pki()
    key = tsa_key or default_key
    cert = tsa_cert or default_cert

    # 1. TSTInfo
    imprint = _der_tlv(0x30, ALGORITHM_IDENTIFIER_SHA256 + _der_tlv(0x04, hash_bytes))
    effective_gen_time = gen_time or datetime.datetime.now(datetime.timezone.utc)
    gen_time_der = _der_tlv(
        0x18, effective_gen_time.astimezone(datetime.timezone.utc).strftime("%Y%m%d%H%M%SZ").encode("ascii")
    )
    tst_fields = (
        _der_int(1)
        + _der_oid("1.2.3.4.1")
        + imprint
        + _der_int(424242)
        + gen_time_der
    )
    if nonce is not None:
        tst_fields += _der_int(nonce)
    tst_info_der = _der_tlv(0x30, tst_fields)

    # 2. signedAttrs (contentType + messageDigest)
    attr_ct = _der_tlv(
        0x30,
        _der_oid("1.2.840.113549.1.9.3")
        + _der_tlv(0x31, _der_oid("1.2.840.113549.1.9.16.1.4")),
    )
    tst_digest = hashlib.sha256(tst_info_der).digest()
    attr_md = _der_tlv(
        0x30,
        _der_oid("1.2.840.113549.1.9.4") + _der_tlv(0x31, _der_tlv(0x04, tst_digest)),
    )
    attrs_inner = attr_ct + attr_md
    signed_attrs_for_sig = _der_tlv(0x31, attrs_inner)
    signed_attrs_implicit = _der_tlv(0xA0, attrs_inner)

    # 3. Firma RSA-SHA256 real
    sig_bytes = bytearray(
        key.sign(signed_attrs_for_sig, padding.PKCS1v15(), hashes.SHA256())
    )
    if tamper_signature:
        sig_bytes[0] ^= 0xFF

    # 4. SignerInfo
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    issuer_der = cert.issuer.public_bytes()
    sid = _der_tlv(0x30, issuer_der + _der_int(cert.serial_number))
    sig_alg = _der_tlv(0x30, _der_oid("1.2.840.113549.1.1.11") + b"\x05\x00")
    signer_info = _der_tlv(
        0x30,
        _der_int(1)
        + sid
        + ALGORITHM_IDENTIFIER_SHA256
        + signed_attrs_implicit
        + sig_alg
        + _der_tlv(0x04, bytes(sig_bytes)),
    )

    # 5. SignedData -> ContentInfo -> TimeStampResp
    encap_content_info = _der_tlv(
        0x30,
        _der_oid("1.2.840.113549.1.9.16.1.4") + _der_tlv(0xA0, _der_tlv(0x04, tst_info_der)),
    )
    signed_data = _der_tlv(
        0x30,
        _der_int(3)
        + _der_tlv(0x31, ALGORITHM_IDENTIFIER_SHA256)
        + encap_content_info
        + _der_tlv(0xA0, cert_der)
        + _der_tlv(0x31, signer_info),
    )
    content_info = _der_tlv(
        0x30,
        _der_oid("1.2.840.113549.1.7.2") + _der_tlv(0xA0, signed_data),
    )
    return _der_tlv(0x30, pki_status_info + content_info)
