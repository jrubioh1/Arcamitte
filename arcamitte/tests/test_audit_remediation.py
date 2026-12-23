from __future__ import annotations

import datetime
import hashlib
import io
import os
import struct
import tempfile
from unittest.mock import patch

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.exceptions import PermissionDenied
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db.models import ProtectedError
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from arcamitte.crypto import (
    ArcamitteCryptoError,
    decrypt_stream_to_bytes,
    encrypt_stream_to_spooled_file,
    generate_dek,
)
from arcamitte.models import (
    APIToken,
    AuditExportReceipt,
    DocumentAccessLog,
    EncryptedDocument,
    OrganizationalUnit,
    OutboundJob,
    UserUOMembership,
    get_or_create_user_profile,
)
from arcamitte.outbox import drain_outbox_batch, enqueue_email_job, enqueue_siem_job
from arcamitte.services import (
    check_and_auto_close_if_file_missing,
    request_document_access,
    shred_and_delete_file,
    upload_and_encrypt_document,
    verify_user_totp_or_scratch,
)
from arcamitte.tests.pdf_helpers import make_valid_pdf_bytes
from arcamitte.tests.rfc3161_helpers import build_signed_tsr_bytes
from arcamitte.timestamping import verify_rfc3161_timestamp
from arcamitte.totp import generate_scratch_codes, generate_totp_code, generate_totp_secret
from arcamitte.utils import get_client_ip

User = get_user_model()
TEST_FERNET_KEY = Fernet.generate_key().decode()


@override_settings(ARCAMITTE_FERNET_KEY=TEST_FERNET_KEY)
class AuditRemediationRegressionTestCase(TestCase):
    """
    Suite de regresión dedicada a los hallazgos críticos y altos remediados tras la auditoría.
    """

    def setUp(self) -> None:
        self.client = Client()
        self.rf = RequestFactory()
        self.uo_a = OrganizationalUnit.objects.create(
            numeric_code=8001,
            alias="UOA",
            name="Unidad A",
            email="uoa@arcamitte.local",
            is_active=True,
        )
        self.uo_b = OrganizationalUnit.objects.create(
            numeric_code=8002,
            alias="UOB",
            name="Unidad B",
            email="uob@arcamitte.local",
            is_active=True,
        )
        self.global_admin = User.objects.create_superuser(
            username="rem_global",
            email="rem_global@arcamitte.local",
            password="GlobalStrong#Pass2026!",
        )
        self.admin_a = User.objects.create_user(
            username="rem_admin_a",
            email="rem_admin_a@arcamitte.local",
            password="AdminAStrong#Pass2026!",
        )
        UserUOMembership.objects.create(
            user=self.admin_a,
            uo=self.uo_a,
            role=UserUOMembership.Role.ADMIN,
            is_active=True,
        )
        self.admin_b = User.objects.create_user(
            username="rem_admin_b",
            email="rem_admin_b@arcamitte.local",
            password="AdminBStrong#Pass2026!",
        )
        UserUOMembership.objects.create(
            user=self.admin_b,
            uo=self.uo_b,
            role=UserUOMembership.Role.ADMIN,
            is_active=True,
        )
        self.operator_a = User.objects.create_user(
            username="rem_op_a",
            email="rem_op_a@arcamitte.local",
            password="OpAStrong#Pass2026!",
        )
        UserUOMembership.objects.create(
            user=self.operator_a,
            uo=self.uo_a,
            role=UserUOMembership.Role.OPERATOR,
            is_active=True,
        )

    # 1. NIST SP 800-88 in-place overwrite (r+b, NOT ba+ O_APPEND)
    def test_shred_and_delete_file_overwrites_in_place_before_unlink(self) -> None:
        secret_marker = b"TOP-SECRET-PLAINTEXT-MARKER-9876543210" * 20
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(secret_marker)
            path = tmp.name

        observed_before_remove: list[bytes] = []
        real_remove = os.remove

        def spy_remove(target_path: str) -> None:
            if target_path == path:
                with open(target_path, "rb") as f:
                    observed_before_remove.append(f.read())
            real_remove(target_path)

        from types import SimpleNamespace

        fake_field = SimpleNamespace(
            path=path,
            close=lambda: None,
            delete=lambda save=False: None,
        )
        with patch("arcamitte.services.os.remove", side_effect=spy_remove):
            self.assertTrue(shred_and_delete_file(fake_field))

        self.assertFalse(os.path.exists(path))
        self.assertEqual(len(observed_before_remove), 1)
        # File was overwritten in-place and truncated to 0 before unlink
        self.assertNotIn(b"TOP-SECRET-PLAINTEXT-MARKER", observed_before_remove[0])
        self.assertEqual(observed_before_remove[0], b"")

    # 2. Right-to-left X-Forwarded-For anti-spoofing with CIDR allowlist
    @override_settings(
        ARCAMITTE_TRUST_X_FORWARDED_FOR=True,
        ARCAMITTE_TRUSTED_PROXIES=["10.0.0.0/8"],
    )
    def test_get_client_ip_right_to_left_blocks_xff_spoofing(self) -> None:
        # Attacker spoofs leftmost 1.2.3.4; real client is 198.51.100.77 behind trusted proxy 10.0.0.5
        req = self.rf.get(
            "/",
            REMOTE_ADDR="10.0.0.5",
            HTTP_X_FORWARDED_FOR="1.2.3.4, 198.51.100.77, 10.0.0.2",
        )
        self.assertEqual(get_client_ip(req), "198.51.100.77")

        # Direct connection from untrusted IP attempting to spoof XFF -> ignores XFF
        req_direct = self.rf.get(
            "/",
            REMOTE_ADDR="203.0.113.9",
            HTTP_X_FORWARDED_FOR="1.2.3.4",
        )
        self.assertEqual(get_client_ip(req_direct), "203.0.113.9")

    # 3. ARCA1 header chunk_size bound into AES-GCM AAD
    def test_arca1_header_chunk_size_tampering_fails_authentication(self) -> None:
        dek = generate_dek()
        with encrypt_stream_to_spooled_file(io.BytesIO(b"hello world"), dek, chunk_size=4096) as spooled:
            ciphertext = bytearray(spooled.read())
        # Mutate chunk_size field in ARCA1 header (bytes 5..9)
        ciphertext[5:9] = struct.pack(">I", 8192)
        with self.assertRaises(ArcamitteCryptoError):
            decrypt_stream_to_bytes(io.BytesIO(bytes(ciphertext)), dek)

    # 4. RFC 3161 strict X.509 validation & fail-closed CA bundle
    def test_rfc3161_rejects_missing_eku_and_fails_closed_without_ca_bundle(self) -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "No-EKU Root CA")])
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
        bad_tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        bad_tsa_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Web Cert Not TSA")]))
            .issuer_name(ca_name)
            .public_key(bad_tsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
        doc_hash = hashlib.sha256(b"rfc3161-eku-test").digest()
        tsr_no_eku = build_signed_tsr_bytes(doc_hash, tsa_key=bad_tsa_key, tsa_cert=bad_tsa_cert)

        ok_eku, msg_eku = verify_rfc3161_timestamp(tsr_no_eku, doc_hash, trusted_ca_pem=ca_pem)
        self.assertFalse(ok_eku)
        self.assertIn("id-kp-timeStamping", msg_eku)

        # Fail-closed when DEBUG=False and no CA bundle is configured
        valid_tsr = build_signed_tsr_bytes(doc_hash)
        with override_settings(DEBUG=False, ARCAMITTE_RFC3161_CA_BUNDLE=""):
            ok_no_ca, msg_no_ca = verify_rfc3161_timestamp(valid_tsr, doc_hash)
            self.assertFalse(ok_no_ca)
            self.assertIn("CA", msg_no_ca)

    # 5. /admin/ disabled by default (404)
    def test_django_admin_disabled_by_default_returns_404(self) -> None:
        self.assertEqual(self.client.get("/admin/").status_code, 404)
        self.assertEqual(self.client.get("/admin/login/").status_code, 404)

    # 6. MFAEnforcementMiddleware enforces enrollment & verification in production mode
    @override_settings(ARCAMITTE_ENFORCE_SESSION_MFA=True, ARCAMITTE_MFA_REQUIRED_FOR_STAFF=True)
    def test_mfa_enforcement_middleware_blocks_unverified_staff_sessions(self) -> None:
        self.client.force_login(self.global_admin)
        # No TOTP enrolled yet -> redirected to totp_setup
        resp_setup = self.client.get(reverse("dashboard:home"))
        self.assertEqual(resp_setup.status_code, 302)
        self.assertEqual(resp_setup.url, reverse("dashboard:totp_setup"))

        # Enroll TOTP, still without _arca_mfa_verified=True -> logged out to login
        profile = get_or_create_user_profile(self.global_admin)
        profile.enable_totp(secret=generate_totp_secret(), scratch_hashes=[])
        resp_unverified = self.client.get(reverse("dashboard:home"))
        self.assertEqual(resp_unverified.status_code, 302)
        self.assertEqual(resp_unverified.url, reverse("dashboard:login"))

        # With _arca_mfa_verified=True -> allowed
        self.client.force_login(self.global_admin)
        session = self.client.session
        session["_arca_mfa_verified"] = True
        session.save()
        resp_ok = self.client.get(reverse("dashboard:home"))
        self.assertEqual(resp_ok.status_code, 200)

    # 7. TOTP anti-replay (same 30s step cannot be reused) & brute-force cap
    def test_totp_anti_replay_blocks_second_use_in_same_step(self) -> None:
        profile = get_or_create_user_profile(self.operator_a)
        secret = generate_totp_secret()
        profile.enable_totp(secret=secret, scratch_hashes=[])
        code = generate_totp_code(secret)

        ok1, method1 = verify_user_totp_or_scratch(self.operator_a, code)
        self.assertTrue(ok1)
        self.assertEqual(method1, "totp")

        ok2, method2 = verify_user_totp_or_scratch(self.operator_a, code)
        self.assertFalse(ok2)
        self.assertEqual(method2, "invalid")

    def test_totp_verify_brute_force_limit_and_disable_requires_totp(self) -> None:
        profile = get_or_create_user_profile(self.operator_a)
        secret = generate_totp_secret()
        _, hashes_list = generate_scratch_codes(count=4)
        profile.enable_totp(secret=secret, scratch_hashes=hashes_list)

        # Start pre-auth login flow
        resp_login = self.client.post(
            reverse("dashboard:login"),
            {"username": self.operator_a.username, "password": "OpAStrong#Pass2026!"},
        )
        self.assertEqual(resp_login.status_code, 302)
        self.assertEqual(resp_login.url, reverse("dashboard:totp_verify"))

        # 5 invalid attempts wipe pre-auth session and redirect to login
        for attempt in range(5):
            r = self.client.post(reverse("dashboard:totp_verify"), {"code": "000000"})
            if attempt < 4:
                self.assertEqual(r.status_code, 400)
            else:
                self.assertEqual(r.status_code, 302)
                self.assertEqual(r.url, reverse("dashboard:login"))

        # Con política ENS Nivel ALTO por defecto (obligatoria), el operador no puede desactivar 2FA
        self.client.force_login(self.operator_a)
        valid_code = generate_totp_code(secret)
        resp_mandatory = self.client.post(
            reverse("dashboard:totp_disable"),
            {"confirmation_code": valid_code},
            follow=True,
        )
        self.assertEqual(resp_mandatory.status_code, 200)
        profile.refresh_from_db()
        self.assertTrue(profile.is_totp_enabled)

        # Cuando la política permite 2FA voluntario a operadores: no puede desactivar solo con contraseña, sí con TOTP válido
        from arcamitte.models import PlatformSecurityPolicy

        policy = PlatformSecurityPolicy.get_solo()
        policy.mfa_enforced_for_operators = False
        policy.save(update_fields=["mfa_enforced_for_operators"])

        resp_pwd_only = self.client.post(
            reverse("dashboard:totp_disable"),
            {"confirmation_code": "OpAStrong#Pass2026!"},
            follow=True,
        )
        self.assertEqual(resp_pwd_only.status_code, 200)
        profile.refresh_from_db()
        self.assertTrue(profile.is_totp_enabled)

        resp_totp_ok = self.client.post(
            reverse("dashboard:totp_disable"),
            {"confirmation_code": valid_code},
            follow=True,
        )
        self.assertEqual(resp_totp_ok.status_code, 200)
        profile.refresh_from_db()
        self.assertFalse(profile.is_totp_enabled)

    # 8. Audit & Receipt RBAC + multi-tenant isolation
    def test_audit_and_receipts_block_operator_and_isolate_tenants(self) -> None:
        receipt_a = AuditExportReceipt.objects.create(
            receipt_id="ARCA-EXP-20261213-UOA00001",
            export_hash="a" * 64,
            exported_by=self.admin_a,
            scope_uo=self.uo_a,
            records_count=1,
            timestamp_token="dGVzdA==",
        )
        # OPERATOR cannot access audit logs, receipts or chain verification
        self.client.force_login(self.operator_a)
        self.assertEqual(self.client.get(reverse("dashboard:audit_logs")).status_code, 403)
        self.assertEqual(self.client.get(reverse("dashboard:audit_receipt_list")).status_code, 403)
        self.assertEqual(self.client.get(reverse("dashboard:audit_verify_chain")).status_code, 403)

        # Admin B cannot download UO A's TSR receipt (404 anti-oracle) or verify chain globally (403)
        self.client.force_login(self.admin_b)
        self.assertEqual(
            self.client.get(
                reverse("dashboard:audit_receipt_tsr", kwargs={"receipt_id": receipt_a.receipt_id})
            ).status_code,
            404,
        )
        self.assertEqual(self.client.get(reverse("dashboard:audit_verify_chain")).status_code, 403)

    # 9. Cross-tenant IAM isolation & deactivated user immediate logout
    def test_cross_tenant_iam_isolation_and_deactivation_revokes_session(self) -> None:
        # Admin B cannot unlock Global Admin
        global_profile = get_or_create_user_profile(self.global_admin)
        global_profile.locked_until = timezone.now() + datetime.timedelta(minutes=30)
        global_profile.save(update_fields=["locked_until"])

        self.client.force_login(self.admin_b)
        resp_unlock = self.client.post(
            reverse("dashboard:user_unlock", kwargs={"user_id": self.global_admin.id})
        )
        self.assertEqual(resp_unlock.status_code, 403)
        global_profile.refresh_from_db()
        self.assertIsNotNone(global_profile.locked_until)

        # Deactivating an active user immediately invalidates their session on next request
        op_client = Client()
        op_client.force_login(self.operator_a)
        self.assertEqual(op_client.get(reverse("dashboard:home")).status_code, 200)

        self.operator_a.is_active = False
        self.operator_a.save(update_fields=["is_active"])
        resp_after_deact = op_client.get(reverse("dashboard:home"))
        self.assertEqual(resp_after_deact.status_code, 302)
        self.assertIn(reverse("dashboard:login"), resp_after_deact.url)

    # 10. API validity_hours honored
    def test_api_upload_honors_validity_hours(self) -> None:
        _, raw_token = APIToken.generate_token(
            name="Validity Test Token",
            created_by=self.global_admin,
            scopes=[APIToken.Scope.DOCUMENTS_CREATE],
        )
        api_client = APIClient()
        before = timezone.now()
        resp = api_client.post(
            "/api/v1/documents/",
            data={
                "original_file": SimpleUploadedFile(
                    "valid_hours.pdf", make_valid_pdf_bytes("validity-hours"), content_type="application/pdf"
                ),
                "allowed_emails": "dest@arcamitte.local",
                "validity_hours": 48,
            },
            HTTP_X_API_KEY=raw_token,
        )
        self.assertEqual(resp.status_code, 201)
        doc = EncryptedDocument.objects.get(file_hash=resp.json()["file_hash"])
        delta_hours = (doc.expires_at - before).total_seconds() / 3600.0
        self.assertGreaterEqual(delta_hours, 47.5)
        self.assertLessEqual(delta_hours, 48.5)

    # 11. Transient storage error does NOT crypto-shred encrypted_dek
    def test_transient_storage_error_preserves_encrypted_dek(self) -> None:
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile(
                "transient.pdf", make_valid_pdf_bytes("transient"), content_type="application/pdf"
            ),
            allowed_emails=["dest@arcamitte.local"],
            origin_uo=self.uo_a,
            uploaded_by=self.admin_a,
        )
        original_dek = doc.encrypted_dek
        with patch.object(
            doc.encrypted_file.storage, "exists", side_effect=OSError("S3 timeout")
        ):
            available = check_and_auto_close_if_file_missing(doc)
        self.assertTrue(available)
        doc.refresh_from_db()
        self.assertFalse(doc.is_consumed)
        self.assertEqual(doc.encrypted_dek, original_dek)

    # 12. Transactional Outbox: encrypted at rest, priority order, payload purge, post-delivery OTP_ENVIADO
    @override_settings(ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY=False, ARCAMITTE_ASYNC_EMAIL=True)
    def test_transactional_outbox_encrypts_prioritizes_purges_and_logs_post_delivery(self) -> None:
        mail.outbox.clear()
        low_job = enqueue_siem_job(
            webhook_url="https://siem.example.local/hook",
            webhook_token="super-secret-siem-token",
            body={"event": "TEST_LOW"},
        )
        high_job = enqueue_email_job(
            subject="Urgent OTP",
            message="Su código es 654321",
            from_email="no-reply@arcamitte.local",
            recipient_list=["otp@arcamitte.local"],
            priority=OutboundJob.Priority.HIGH,
        )

        # Payloads are encrypted at rest (no plaintext leak in DB)
        self.assertNotIn("654321", high_job.encrypted_payload)
        self.assertNotIn("super-secret-siem-token", low_job.encrypted_payload)

        # Drain batch of 1 -> must pick HIGH priority job first and purge payload on SENT
        sent, failed = drain_outbox_batch(batch_size=1)
        self.assertEqual((sent, failed), (1, 0))
        high_job.refresh_from_db()
        low_job.refresh_from_db()
        self.assertEqual(high_job.status, OutboundJob.Status.SENT)
        self.assertEqual(high_job.encrypted_payload, "")
        self.assertEqual(low_job.status, OutboundJob.Status.PENDING)
        self.assertEqual(len(mail.outbox), 1)

        # OTP_ENVIADO is NOT logged if SMTP delivery fails (and job stays scheduled for retry)
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile(
                "otp_audit.pdf", make_valid_pdf_bytes("otp-audit"), content_type="application/pdf"
            ),
            allowed_emails=["dest@arcamitte.local"],
            origin_uo=self.uo_a,
        )
        request_document_access(doc.file_hash, "dest@arcamitte.local")
        with patch("arcamitte.outbox.send_mail", side_effect=OSError("SMTP down")):
            sent_fail, failed_cnt = drain_outbox_batch(batch_size=1)
        self.assertEqual(sent_fail, 0)
        self.assertEqual(failed_cnt, 1)
        self.assertFalse(
            DocumentAccessLog.objects.filter(
                document=doc, action=DocumentAccessLog.Action.OTP_ENVIADO
            ).exists()
        )

    # 13. DocumentAccessLog immutability (no UPDATE + PROTECT on document delete)
    def test_document_access_log_immutability_and_protect_on_delete(self) -> None:
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile(
                "immutable.pdf", make_valid_pdf_bytes("immutable"), content_type="application/pdf"
            ),
            allowed_emails=["dest@arcamitte.local"],
            origin_uo=self.uo_a,
        )
        log = DocumentAccessLog.objects.create(
            document=doc,
            email="dest@arcamitte.local",
            action=DocumentAccessLog.Action.SOLICITUD_OTP,
        )
        log.details = "tampered"
        with self.assertRaises(PermissionDenied):
            log.save()
        with self.assertRaises(PermissionDenied):
            doc.delete()
        with self.assertRaises(ProtectedError):
            EncryptedDocument.objects.filter(pk=doc.pk).delete()

    # 14. CSP per-request nonce without unsafe-inline or Tailwind CDN
    def test_csp_header_has_nonce_and_no_unsafe_inline_or_tailwind_cdn(self) -> None:
        resp1 = self.client.get(reverse("dashboard:login"))
        resp2 = self.client.get(reverse("dashboard:login"))
        csp1 = resp1["Content-Security-Policy"]
        csp2 = resp2["Content-Security-Policy"]
        self.assertIn("nonce-", csp1)
        self.assertNotEqual(csp1, csp2)
        self.assertNotIn("cdn.tailwindcss.com", csp1)
        script_src = next(
            part.strip() for part in csp1.split(";") if part.strip().startswith("script-src")
        )
        self.assertNotIn("'unsafe-inline'", script_src)

    # 15. CLI hardening: setup_staging blocked in DEBUG=False; rotate_master_key never prints raw keys
    def test_cli_setup_staging_blocked_in_prod_and_rotate_never_prints_keys(self) -> None:
        with override_settings(DEBUG=False):
            with self.assertRaises(CommandError):
                call_command("setup_staging")

        out = io.StringIO()
        new_key = Fernet.generate_key().decode()
        with override_settings(ARCAMITTE_FERNET_KEYS=[new_key, TEST_FERNET_KEY]):
            call_command("rotate_master_key", use_current_primary=True, stdout=out)
        rendered = out.getvalue()
        self.assertNotIn(new_key, rendered)
        self.assertNotIn(TEST_FERNET_KEY, rendered)
