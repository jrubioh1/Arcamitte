# Plantillas de Aprovisionamiento Masivo (JSON)

Este directorio contiene plantillas de referencia para importar Unidades Organizativas (UO) y cuentas de usuario mediante `python manage.py load_batch <fichero.json>` o desde `/dashboard/unidades-organizativas/carga-masiva/`.

## Requisitos de Seguridad (ENS RD 311/2022 Categoría ALTA)

1. **Sin contraseñas estáticas en fichero:** Las plantillas omiten deliberadamente el atributo `"password"`. Al ejecutarse la importación sin `"password"`, `process_batch_import_json()` genera automáticamente una contraseña temporal CSPRNG de alta entropía y marca `must_change_password=True` para obligar a su cambio inmediato en el primer acceso (`op.acc.6`).
2. **2FA obligatorio por defecto:** En despliegue ENS Nivel ALTO, `PlatformSecurityPolicy` exige TOTP para todos los roles (`is_mfa_enforced: true`).
3. **Segregación de funciones (`op.acc.3`):** El rol `AUDITOR` es de solo inspección, consulta de auditoría y descarga legal preservada; no puede emitir ni modificar documentos.
4. **Límite anti-DoS:** Cada carga masiva está acotada a un máximo de 500 elementos (UOs + usuarios) y 5 MB de fichero JSON.
5. **Dominios de ejemplo:** Sustituya `@arcamitte.local` por el dominio corporativo real antes de importar en producción.
