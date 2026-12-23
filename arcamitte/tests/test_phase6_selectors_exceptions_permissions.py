from __future__ import annotations

import shutil
import tempfile

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from rest_framework import exceptions, status
from rest_framework.test import APIClient

from arcamitte.exceptions import custom_exception_handler
from arcamitte.models import (
    APIToken,
    DocumentAccessLog,
    OrganizationalUnit,
    UserUOMembership,
)
from arcamitte.permissions import (
    can_audit_download,
    can_burn_download,
    can_terminate_document,
    can_view_document,
)
from arcamitte.selectors import (
    get_active_documents_for_user,
    get_active_uos,
    get_document_by_hash_for_user,
    get_recent_audit_logs_for_document,
    get_scoped_audit_logs_for_user,
    get_uo_recipient_emails,
    get_user_active_uos,
)
from arcamitte.services import upload_and_encrypt_document
from arcamitte.tests.pdf_helpers import make_valid_pdf_bytes

User = get_user_model()
TEST_FERNET_KEY = Fernet.generate_key().decode()


@override_settings(
    ARCAMITTE_FERNET_KEY=TEST_FERNET_KEY,
    ARCAMITTE_FERNET_KEYS=[TEST_FERNET_KEY],
)
class Phase6SelectorsExceptionsAndPermissionsTestCase(TestCase):
    """Pruebas unitarias para selectors anti-N+1, custom_exception_handler y permisos unificados."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._temp_media = tempfile.mkdtemp(prefix="arca_phase6_")
        cls._media_override = override_settings(MEDIA_ROOT=cls._temp_media)
        cls._media_override.enable()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._media_override.disable()
        shutil.rmtree(cls._temp_media, ignore_errors=True)
        super().tearDownClass()

    def setUp(self) -> None:
        self.api_client = APIClient()
        self.uo_a = OrganizationalUnit.objects.create(
            numeric_code=7001,
            alias="SEL_A",
            name="Selector Unidad A",
            email="sel_a@arcamitte.local",
        )
        self.uo_b = OrganizationalUnit.objects.create(
            numeric_code=7002,
            alias="SEL_B",
            name="Selector Unidad B",
            email="sel_b@arcamitte.local",
        )
        self.global_admin = User.objects.create_superuser(
            username="p6_admin",
            email="p6_admin@arcamitte.local",
            password="StrongAdminPassword#2026",
        )
        self.user_a = User.objects.create_user(
            username="p6_user_a",
            email="p6_user_a@arcamitte.local",
            password="StrongUserPassword#2026",
        )
        UserUOMembership.objects.create(
            user=self.user_a, uo=self.uo_a, role=UserUOMembership.Role.OPERATOR
        )
        self.admin_a = User.objects.create_user(
            username="p6_admin_a",
            email="p6_admin_a@arcamitte.local",
            password="StrongUserPassword#2026",
        )
        UserUOMembership.objects.create(
            user=self.admin_a, uo=self.uo_a, role=UserUOMembership.Role.ADMIN
        )
        self.user_b = User.objects.create_user(
            username="p6_user_b",
            email="p6_user_b@arcamitte.local",
            password="StrongUserPassword#2026",
        )
        UserUOMembership.objects.create(
            user=self.user_b, uo=self.uo_b, role=UserUOMembership.Role.AUDITOR
        )

        self.doc_a = upload_and_encrypt_document(
            SimpleUploadedFile("sel_a.pdf", make_valid_pdf_bytes("p6-a"), content_type="application/pdf"),
            allowed_emails=["dest@arcamitte.local"],
            origin_uo=self.uo_a,
            uploaded_by=self.user_a,
        )
        DocumentAccessLog.objects.create(
            document=self.doc_a,
            email=self.user_a.email,
            action=DocumentAccessLog.Action.SOLICITUD_OTP,
            origin_uo=self.uo_a,
        )

    def test_custom_exception_handler_enriches_error_responses(self) -> None:
        """custom_exception_handler añade status_code y error_code preservando 'detail'."""
        exc = exceptions.PermissionDenied("Acceso denegado de prueba", code="custom_denied")
        resp = custom_exception_handler(exc, {})
        self.assertIsNotNone(resp)
        assert resp is not None
        self.assertEqual(resp.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(resp.data["status_code"], 403)
        self.assertEqual(resp.data["error_code"], "custom_denied")
        self.assertIn("detail", resp.data)

        # Verificación end-to-end a través de DRF APIView (401/403 con token restringido)
        _, raw_token = APIToken.generate_token(
            name="Restricted Scope",
            created_by=self.global_admin,
            scopes=[APIToken.Scope.UOS_READ],
        )
        api_resp = self.api_client.get("/api/v1/documents/", HTTP_X_API_KEY=raw_token)
        self.assertEqual(api_resp.status_code, status.HTTP_403_FORBIDDEN)
        body = api_resp.json()
        self.assertEqual(body["status_code"], 403)
        self.assertIn("error_code", body)
        self.assertIn("detail", body)

    def test_selectors_enforce_uo_scoping(self) -> None:
        """Los selectors aíslan documentos, UOs y logs por perímetro organizativo."""
        self.assertIn(self.uo_a, get_active_uos())
        self.assertEqual(list(get_user_active_uos(self.user_a)), [self.uo_a])
        self.assertIn("sel_a@arcamitte.local", get_uo_recipient_emails(self.uo_a))
        self.assertIn("p6_user_a@arcamitte.local", get_uo_recipient_emails(self.uo_a))

        self.assertIn(self.doc_a, get_active_documents_for_user(self.user_a))
        self.assertNotIn(self.doc_a, get_active_documents_for_user(self.user_b))
        self.assertEqual(get_document_by_hash_for_user(self.user_a, self.doc_a.file_hash), self.doc_a)
        self.assertIsNone(get_document_by_hash_for_user(self.user_b, self.doc_a.file_hash))

        # Un OPERATOR no accede a logs de auditoría; solo ADMIN/AUDITOR de la UO
        self.assertEqual(get_scoped_audit_logs_for_user(self.user_a).count(), 0)
        self.assertGreaterEqual(get_scoped_audit_logs_for_user(self.admin_a).count(), 1)
        self.assertEqual(get_scoped_audit_logs_for_user(self.user_b).count(), 0)
        # Incluye DOCUMENTO_SUBIDO (ENS op.exp.8) + el log explícito creado en setUp
        self.assertEqual(get_recent_audit_logs_for_document(self.doc_a, limit=10).count(), 2)

    def test_unified_permissions_matrix(self) -> None:
        """Valida la matriz unificada de permisos (view, audit, burn, terminate)."""
        self.assertTrue(can_view_document(self.user_a, self.doc_a))
        self.assertFalse(can_view_document(self.user_b, self.doc_a))
        self.assertFalse(can_audit_download(self.user_a, self.doc_a))
        self.assertTrue(can_audit_download(self.admin_a, self.doc_a))
        self.assertFalse(can_burn_download(self.user_a, self.doc_a))
        self.assertTrue(can_burn_download(self.admin_a, self.doc_a))
        self.assertTrue(can_terminate_document(self.admin_a, self.doc_a))
        self.assertTrue(can_terminate_document(self.global_admin, self.doc_a))
