from __future__ import annotations

import datetime
import io
import secrets
import shutil
import struct
import tempfile
from unittest.mock import patch

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.contrib.auth import get_user_model
from django.core.files.base import ContentFile
from django.core.files.storage import Storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils import timezone

from arcamitte.crypto import (
    ArcamitteCryptoError,
    CHUNK_LEN_STRUCT,
    HEADER_STRUCT,
    decrypt_stream_to_bytes,
    decrypt_stream_to_spooled_file,
    encrypt_stream,
    generate_dek,
)
from arcamitte.models import AccessVerificationToken, EncryptedDocument, OrganizationalUnit
from arcamitte.services import (
    admin_download_and_burn_document,
    check_and_auto_close_if_file_missing,
    check_and_expire_document,
    consume_document_stream_with_otp,
    consume_document_with_otp,
    request_document_access,
    terminate_document_manually,
    upload_and_encrypt_document,
)
from arcamitte.tests.pdf_helpers import make_valid_pdf_bytes
from arcamitte.tests.rfc3161_helpers import build_signed_tsr_bytes, get_test_tsa_pki
from arcamitte.timestamping import verify_rfc3161_timestamp

User = get_user_model()
TEST_FERNET_KEY = Fernet.generate_key().decode()


class InMemoryRemoteStorage(Storage):
    """Simula un backend de almacenamiento remoto (S3/MinIO) sin .path local."""

    def __init__(self) -> None:
        self._store: dict[str, bytes] = {}

    def _open(self, name: str, mode: str = "rb") -> ContentFile:
        if name not in self._store:
            raise FileNotFoundError(name)
        return ContentFile(self._store[name], name=name)

    def _save(self, name: str, content: io.IOBase) -> str:
        if hasattr(content, "seek"):
            content.seek(0)
        self._store[name] = content.read()
        return name

    def exists(self, name: str) -> bool:
        return name in self._store

    def delete(self, name: str) -> None:
        self._store.pop(name, None)

    def size(self, name: str) -> int:
        return len(self._store[name])

    def path(self, name: str) -> str:
        raise NotImplementedError("El almacenamiento remoto S3 no expone rutas locales.")


@override_settings(
    ARCAMITTE_FERNET_KEY=TEST_FERNET_KEY,
    ARCAMITTE_FERNET_KEYS=[TEST_FERNET_KEY],
)
class Phase2CryptoStorageRFC3161TestCase(TestCase):
    """Pruebas de criptografía AES-256-GCM en streaming, Crypto-Shredding, Storage remoto y CMS RFC 3161."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._temp_media = tempfile.mkdtemp(prefix="arca_phase2_")
        cls._media_override = override_settings(MEDIA_ROOT=cls._temp_media)
        cls._media_override.enable()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._media_override.disable()
        shutil.rmtree(cls._temp_media, ignore_errors=True)
        super().tearDownClass()

    def setUp(self) -> None:
        self.admin = User.objects.create_superuser(
            username="phase2_admin",
            email="phase2_admin@arcamitte.local",
            password="StrongAdminPassword#2026",
        )
        self.uo = OrganizationalUnit.objects.create(
            numeric_code=8001,
            alias="CRYPTO",
            name="Unidad Criptografía",
            email="crypto@arcamitte.local",
        )
        self.valid_pdf = make_valid_pdf_bytes("phase2-crypto")

    # ------------------------------------------------------------------
    # 1. Cifrado/descifrado AES-256-GCM en streaming (ARCA1)
    # ------------------------------------------------------------------
    def test_aes256_gcm_streaming_roundtrip_multichunk_and_empty(self) -> None:
        """Verifica cifrado/descifrado multi-bloque, exacto y vacío con AES-256-GCM."""
        dek = generate_dek()
        self.assertEqual(len(dek), 32)

        for payload in (b"", secrets.token_bytes(4096), secrets.token_bytes(4096 * 5 + 137)):
            enc_buf = io.BytesIO()
            encrypt_stream(io.BytesIO(payload), enc_buf, dek=dek, chunk_size=4096)
            enc_bytes = enc_buf.getvalue()
            self.assertTrue(enc_bytes.startswith(b"ARCA1"))

            recovered = decrypt_stream_to_bytes(io.BytesIO(enc_bytes), dek=dek)
            self.assertEqual(recovered, payload)

            with decrypt_stream_to_spooled_file(io.BytesIO(enc_bytes), dek=dek, max_in_memory=1024) as spooled:
                self.assertEqual(spooled.read(), payload)

    def test_aes256_gcm_detects_tamper_reorder_and_truncation(self) -> None:
        """Detecta manipulación de bits, intercambio de bloques, truncamiento y clave errónea."""
        dek = generate_dek()
        payload = secrets.token_bytes(4096 * 3 + 50)
        enc_buf = io.BytesIO()
        encrypt_stream(io.BytesIO(payload), enc_buf, dek=dek, chunk_size=4096)
        enc_bytes = enc_buf.getvalue()

        # 1. Clave incorrecta
        with self.assertRaises(ArcamitteCryptoError):
            decrypt_stream_to_bytes(io.BytesIO(enc_bytes), dek=generate_dek())

        # 2. Bit flip en ciphertext
        tampered = bytearray(enc_bytes)
        tampered[-10] ^= 0x01
        with self.assertRaises(ArcamitteCryptoError):
            decrypt_stream_to_bytes(io.BytesIO(bytes(tampered)), dek=dek)

        # 3. Parsear los bloques para probar reordenamiento y truncamiento del bloque final
        header = enc_bytes[: HEADER_STRUCT.size]
        cursor = HEADER_STRUCT.size
        blocks: list[bytes] = []
        while cursor < len(enc_bytes):
            (clen,) = CHUNK_LEN_STRUCT.unpack(enc_bytes[cursor:cursor + 4])
            blocks.append(enc_bytes[cursor:cursor + 4 + clen])
            cursor += 4 + clen
        self.assertEqual(len(blocks), 4)

        # Reordenamiento de bloques 0 y 1 (protegido por chunk_index en AAD)
        reordered = header + blocks[1] + blocks[0] + blocks[2] + blocks[3]
        with self.assertRaises(ArcamitteCryptoError):
            decrypt_stream_to_bytes(io.BytesIO(reordered), dek=dek)

        # Truncamiento eliminando el último bloque (protegido por flag is_final en AAD)
        truncated = header + blocks[0] + blocks[1] + blocks[2]
        with self.assertRaises(ArcamitteCryptoError):
            decrypt_stream_to_bytes(io.BytesIO(truncated), dek=dek)

        # Bytes extra al final
        appended = enc_bytes + struct.pack(">I", 20) + (b"\x00" * 20)
        with self.assertRaises(ArcamitteCryptoError):
            decrypt_stream_to_bytes(io.BytesIO(appended), dek=dek)

    # ------------------------------------------------------------------
    # 2. Crypto-Shredding (destrucción irreversible de DEK en BD)
    # ------------------------------------------------------------------
    def test_crypto_shredding_clears_dek_on_burn_terminate_and_expire(self) -> None:
        """Verifica que encrypted_dek se destruye ('') al quemar, terminar o caducar."""
        # A) Burn por OTP
        doc_otp = upload_and_encrypt_document(
            SimpleUploadedFile("burn_otp.pdf", make_valid_pdf_bytes("burn-otp"), content_type="application/pdf"),
            allowed_emails=["a@arcamitte.local"],
            origin_uo=self.uo,
        )
        self.assertTrue(bool(doc_otp.encrypted_dek))
        from arcamitte.tests.test_helpers import extract_latest_otp

        request_document_access(doc_otp.file_hash, "a@arcamitte.local")
        plain_otp = extract_latest_otp()
        ok, _, _, _ = consume_document_with_otp(doc_otp.file_hash, "a@arcamitte.local", plain_otp)
        self.assertTrue(ok)
        doc_otp.refresh_from_db()
        self.assertEqual(doc_otp.encrypted_dek, "")

        # B) Terminación manual
        doc_term = upload_and_encrypt_document(
            SimpleUploadedFile("burn_term.pdf", make_valid_pdf_bytes("burn-term"), content_type="application/pdf"),
            allowed_emails=["b@arcamitte.local"],
            origin_uo=self.uo,
        )
        ok_t, _ = terminate_document_manually(doc_term, admin_user=self.admin, reason="Revocación")
        self.assertTrue(ok_t)
        doc_term.refresh_from_db()
        self.assertEqual(doc_term.encrypted_dek, "")

        # C) Caducidad automática
        doc_exp = upload_and_encrypt_document(
            SimpleUploadedFile("burn_exp.pdf", make_valid_pdf_bytes("burn-exp"), content_type="application/pdf"),
            allowed_emails=["c@arcamitte.local"],
            origin_uo=self.uo,
            expires_at=timezone.now() - datetime.timedelta(minutes=5),
        )
        self.assertTrue(check_and_expire_document(doc_exp))
        doc_exp.refresh_from_db()
        self.assertEqual(doc_exp.encrypted_dek, "")

        # D) Clausura destructiva administrativa
        doc_adm = upload_and_encrypt_document(
            SimpleUploadedFile("burn_adm.pdf", make_valid_pdf_bytes("burn-adm"), content_type="application/pdf"),
            allowed_emails=["d@arcamitte.local"],
            origin_uo=self.uo,
        )
        ok_a, _, _, _ = admin_download_and_burn_document(doc_adm, admin_user=self.admin)
        self.assertTrue(ok_a)
        doc_adm.refresh_from_db()
        self.assertEqual(doc_adm.encrypted_dek, "")

    # ------------------------------------------------------------------
    # 3. Compatibilidad completa con Storage remoto sin .path (S3/MinIO)
    # ------------------------------------------------------------------
    def test_remote_storage_without_local_path_full_lifecycle(self) -> None:
        """Verifica ingesta, verificación de existencia, streaming y Crypto-Shredding en storage remoto."""
        remote_storage = InMemoryRemoteStorage()
        field = EncryptedDocument._meta.get_field("encrypted_file")

        with patch.object(field, "storage", remote_storage):
            doc = upload_and_encrypt_document(
                SimpleUploadedFile("remote_doc.pdf", self.valid_pdf, content_type="application/pdf"),
                allowed_emails=["s3user@arcamitte.local"],
                origin_uo=self.uo,
            )
            stored_name = doc.encrypted_file.name
            self.assertTrue(remote_storage.exists(stored_name))
            self.assertTrue(check_and_auto_close_if_file_missing(doc))

            # Descarga streaming por OTP y borrado remoto + Crypto-Shredding
            from arcamitte.tests.test_helpers import extract_latest_otp

            request_document_access(doc.file_hash, "s3user@arcamitte.local")
            plain_otp = extract_latest_otp()
            ok, stream, fname, _ = consume_document_stream_with_otp(
                doc.file_hash, "s3user@arcamitte.local", plain_otp
            )
            self.assertTrue(ok)
            self.assertIsNotNone(stream)
            assert stream is not None
            try:
                content = stream.read()
                self.assertTrue(content.startswith(b"%PDF"))
            finally:
                stream.close()
            self.assertEqual(fname, "remote_doc.pdf")
            self.assertFalse(remote_storage.exists(stored_name))

            doc.refresh_from_db()
            self.assertTrue(doc.is_consumed)
            self.assertEqual(doc.encrypted_dek, "")

    # ------------------------------------------------------------------
    # 4. Verificación criptográfica real CMS/PKCS#7 en RFC 3161
    # ------------------------------------------------------------------
    def test_rfc3161_cms_cryptographic_verification_and_ca_chain(self) -> None:
        """Valida firma CMS real, nonce, detección de manipulación y cadena de CA de confianza."""
        _, _, _, trusted_ca_pem = get_test_tsa_pki()
        doc_hash = hashlib_sha256_bytes(b"documento-sellado-rfc3161")
        nonce = 9876543210123

        valid_tsr = build_signed_tsr_bytes(doc_hash, status=0, nonce=nonce)

        # 1. Válido con nonce y CA de confianza
        ok, _ = verify_rfc3161_timestamp(
            valid_tsr, doc_hash, expected_nonce=nonce, trusted_ca_pem=trusted_ca_pem
        )
        self.assertTrue(ok)

        # 2. Firma CMS adulterada debe ser rechazada
        tampered_sig_tsr = build_signed_tsr_bytes(
            doc_hash, status=0, nonce=nonce, tamper_signature=True
        )
        ok_sig, msg_sig = verify_rfc3161_timestamp(tampered_sig_tsr, doc_hash, expected_nonce=nonce)
        self.assertFalse(ok_sig)
        self.assertIn("Firma criptográfica CMS/PKCS#7", msg_sig)

        # 3. Nonce incorrecto debe ser rechazado
        ok_nonce, msg_nonce = verify_rfc3161_timestamp(valid_tsr, doc_hash, expected_nonce=nonce + 1)
        self.assertFalse(ok_nonce)
        self.assertIn("nonce", msg_nonce.lower())

        # 4. Certificado emitido por CA distinta a trusted_ca_pem debe ser rechazado
        rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.datetime.now(datetime.timezone.utc)
        rogue_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rogue CA")])
        rogue_ca = (
            x509.CertificateBuilder()
            .subject_name(rogue_name)
            .issuer_name(rogue_name)
            .public_key(rogue_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(rogue_key, hashes.SHA256())
        )
        rogue_ca_pem = rogue_ca.public_bytes(serialization.Encoding.PEM)
        ok_ca, msg_ca = verify_rfc3161_timestamp(
            valid_tsr, doc_hash, expected_nonce=nonce, trusted_ca_pem=rogue_ca_pem
        )
        self.assertFalse(ok_ca)
        self.assertIn("CA de confianza", msg_ca)


def hashlib_sha256_bytes(data: bytes) -> bytes:
    import hashlib

    return hashlib.sha256(data).digest()
