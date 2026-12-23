# Gobernanza, Normativa de Seguridad y Responsabilidad Compartida (ENS RD 311/2022)

**Medidas ENS cubiertas:** `org.1`, `org.2`, `org.4`, `op.ext.1`, `op.ext.2`, `mp.if.1`–`mp.if.7`, `mp.per.1`–`mp.per.4`, `mp.eq.1`, `mp.eq.3`, `mp.eq.4`, `mp.si.3`, `mp.si.4`, `mp.info.1` (RGPD), `mp.s.3`

---

## 1. Marco de Política de Seguridad y Roles ENS (`org.1`, `mp.per.1`)

Conforme a los artículos 11 y 12 del Real Decreto 311/2022, la entidad que despliega Arcamitte en producción debe aprobar formalmente su Política de Seguridad de la Información designando los roles diferenciados (con separación de funciones entre el Responsable de Seguridad y el Responsable del Sistema en Categoría ALTA):

| Rol ENS (RD 311/2022) | Correspondencia Operativa en Arcamitte | Responsabilidades Principales |
| :--- | :--- | :--- |
| **Responsable de la Información** | Dirección de negocio / Propietario de UO (`OrganizationalUnit`) | Determinar la calificación documental (`mp.info.2`), plazos de vigencia y destinatarios autorizados. |
| **Responsable del Servicio** | Gestor funcional del trámite / Admin de UO (`Role.ADMIN`) | Definir requisitos funcionales, continuidad de servicio y autorización de miembros de su UO. |
| **Responsable de Seguridad** | CISO / **Auditor Global** (`is_global_auditor`) + supervisión independiente | Verificar cumplimiento ENS, revisar la cadena de auditoría (`can_verify_audit_chain`), gestionar incidentes y aprobar controles. |
| **Responsable del Sistema** | Operaciones TI / **Administrador Global** (`is_global_admin`) | Operar la plataforma, aplicar parches, custodiar infraestructura, ejecutar copias de seguridad y mantener la configuración endurecida. |

> [!IMPORTANT]
> **Segregación de funciones (`op.acc.3`):** En producción Categoría ALTA, el perfil técnico que opera el sistema (`is_global_admin`) debe estar diferenciado de la persona que ejerce supervisión independiente de auditoría (`is_global_auditor`). Asimismo, el rol departamental `AUDITOR` queda técnicamente bloqueado para emitir o modificar documentos.

---

## 2. Normativa de Seguridad Aplicable al Sistema (`org.2`, `mp.per.2`)

1. **Identificación y credenciales (`op.acc.1`, `op.acc.6`):**
   - Prohibido compartir cuentas o contraseñas; toda cuenta es nominal y única (correo y usuario únicos case-insensitive).
   - Contraseñas mínimas de 12 caracteres (mayúsculas, minúsculas, dígitos y símbolos), sin reutilizar las últimas 5, renovación cada 90 días y 2FA/TOTP obligatorio para todos los usuarios.
   - Los códigos de rescate 2FA deben custodiarse en un gestor de secretos corporativo; en caso de extravío del dispositivo 2FA, debe solicitarse reseteo auditado al Administrador Global.
2. **Clasificación y manejo de información (`mp.info.2`, `mp.info.5`):**
   - Todo documento ingresado debe calificarse (`PUBLICO`, `USO_INTERNO`, `CONFIDENCIAL`, `RESTRINGIDO`).
   - Los documentos `RESTRINGIDO` aplican obligatoriamente política `FIRST_ACCESS` (*Burn-After-Read* inmediato).
   - Queda prohibido subir ficheros con contenido activo (JavaScript PDF, macros Office).
3. **Tokens de integración M2M (`op.acc.4`):**
   - Deben acotarse siempre a una Unidad Organizativa concreta (`uo`), mínimo conjunto de `scopes`, lista blanca CIDR (`allowed_ips`) y vigencia máxima de 365 días (recomendado 90–180 días).
   - Se prohíbe emitir tokens globales sin justificación formal registrada y sin responsable vigente.
4. **Protección de datos personales (`mp.info.1` — RGPD / LOPDGDD):**
   - La entidad desplegadora debe incluir Arcamitte en su Registro de Actividades de Tratamiento (RAT), realizar la Evaluación de Impacto (EIPD) cuando se traten categorías especiales de datos y formalizar el deber de confidencialidad de los operadores.
   - El sistema minimiza datos personales mediante borrado *Burn-After-Read*, purga automática de tokens y trabajos Outbox (>30 días) y purga de payloads en cola de fallos (DLQ).

---

## 3. Proceso de Autorización de Despliegue y Accesos (`org.4`)

Antes de la puesta en producción o tras cualquier cambio mayor:
1. **Validación técnica automática:** `pytest`, `manage.py check --deploy --fail-level WARNING`, `validate_production_settings()`, SAST/SCA/Trivy/Gitleaks sin hallazgos bloqueantes.
2. **Verificación de línea base:** Confirmar `ARCAMITTE_DEBUG=false`, `ARCAMITTE_ENABLE_DJANGO_ADMIN=false`, `ARCAMITTE_ENABLE_API_DOCS=false`, `ARCAMITTE_CLAMAV_ENABLED=true`, `ARCAMITTE_CLAMAV_FAIL_OPEN=false`, `ARCAMITTE_RFC3161_ENABLED=true`, `ARCAMITTE_RFC3161_FAIL_OPEN=false`, TLS 1.2/1.3 en proxy y SMTP TLS/SSL activo.
3. **Aprobación formal:** Acta de autorización de paso a producción firmada conjuntamente por el Responsable del Sistema y el Responsable de Seguridad.

---

## 4. Requisitos para Proveedores y Recursos Externos (`op.ext.1`, `op.ext.2`)

Todo tercero que provea servicios integrados con Arcamitte (hosting/IaaS, servidor SMTP, TSA cualificada eIDAS, almacenamiento S3, SIEM/SOC) deberá contar con:
- Cláusulas contractuales de conformidad con el ENS Categoría ALTA (o certificación equivalente vigente) y encargo de tratamiento RGPD (art. 28).
- Acuerdos de Nivel de Servicio (SLA) alineados con el RTO/RPO del sistema (ver [`PROCEDIMIENTOS_OPERACION_INCIDENTES_CONTINUIDAD.md`](PROCEDIMIENTOS_OPERACION_INCIDENTES_CONTINUIDAD.md)).
- Obligación de notificación temprana de incidentes de seguridad (< 24 h) y derecho de auditoría.
- Revisión trimestral de cumplimiento de SLAs, vigencia de certificados CA/TSA y rotación de credenciales de interconexión (`op.ext.2`).

---

## 5. Matriz de Responsabilidad Compartida (Medidas Externas al Repositorio)

Las siguientes medidas del Anexo II del RD 311/2022 quedan fuera del ámbito de código del microservicio y son responsabilidad exclusiva de la entidad desplegadora:

| Familia ENS | Medidas | Responsabilidad de la Entidad Desplegadora |
| :--- | :--- | :--- |
| **Instalaciones e infraestructuras** | `mp.if.1` – `mp.if.7` | CPD con control físico biométrico/tarjeta, registro de visitas, climatización, SAI/generador, extinción de incendios, sensores de inundación y registro de entrada/salida de equipos. |
| **Gestión del personal** | `mp.per.1` – `mp.per.4` | Selección de personal, firma de NDAs, programa anual de concienciación y formación continua ENS/RGPD. |
| **Protección de los equipos** | `mp.eq.1`, `mp.eq.3`, `mp.eq.4` | Política de puesto despejado, cifrado y MDM de portátiles/móviles, NAC/802.1X para otros dispositivos de red. *(El bloqueo por inactividad de sesión `mp.eq.2` sí está implementado en Arcamitte).* |
| **Custodia y transporte físico de soportes** | `mp.si.1` (físico), `mp.si.3`, `mp.si.4` | Etiquetado físico, custodia ignífuga y transporte controlado de discos/cintas si se utilizan soportes físicos para backups off-site. |
| **Navegación web de usuarios** | `mp.s.3` | Proxy web corporativo, filtrado DNS y aislamiento de navegación en puestos cliente. |
| **Certificación y auditoría bienal** | Arts. 31 y 34 RD 311/2022 | Auditoría formal bienal de conformidad ENS Categoría ALTA por entidad acreditada ENAC y obtención del Distintivo de Conformidad. |
